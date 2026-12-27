// The text a call stores is bounded before anything is written, on the compiled Worker,
// fully local: a label, an output tag and a basket name at 300 bytes each, all the text of
// one call at 65,536 and 256 more for each output the call names, where a label and an output
// tag count 128 a mention beside their own and 128 more once for each different name of the
// call, and a basket name, once a call, and a certificate's field count 256; no single text
// is longer than 65,536, whatever the outputs. The list of
// arguments is the server's own (`TEXT` in src/door/text.rs), read here: each counted one is
// sent at its bound and one byte under, and is served and stored; one byte over, the call is
// refused as an invalid parameter and every table and the bucket hold what they held. As many
// of those four as the bound holds are served, and what the call stores stays inside the
// suite's limit for one call. A payment of 5,000 outputs for one wallet is served in one call;
// one whose outputs' own fields are long is taken in several; a call that names an output
// twice, or one its transaction does not have, is refused and nothing of it is stored.
// Nothing leaves this process. No deploy.
//
// worker-build --release
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js \
// BSV_SDK_MODULE=<@bsv/sdk>/dist/esm/mod.js node tests/worker_call_text.mjs
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
const { Miniflare } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')
const { AuthFetch, ProtoWallet, PrivateKey } = await import(process.env.BSV_SDK_MODULE ?? '@bsv/sdk')
const NAME = 300, CALL = 65536, OUTPUT = 256
const callRefusal = bound => `the call's text must be at most ${bound} bytes`
const rowsRefusal = bound => `${callRefusal(bound)}, each label and output tag counting 128 beside its own and 128 more once for each different name, each different basket name and each certificate field 256`
// The suite's limit for what one call stores in the database, in bytes.
const STORED_LIMIT = 458752
// What each kind counts beside its bytes: at each mention, and once for each different one.
const WEIGHTS = { label: [128, 128], tag: [128, 128], basket: [0, 256], row: [256, 0], output: [0, 0], counted: [0, 0], json: [0, 0] }
const isItem = held => held === 'row' || held === 'output'
const isName = held => ['label', 'tag', 'basket'].includes(held)

// The server's table: each counted argument, and how it is held.
const KINDS = { LABEL: 'label', TAG: 'tag', BASKET: 'basket', 'Held::Counted': 'counted', 'Held::Json': 'json', 'Held::Row': 'row', 'Held::Output': 'output' }
const rows = [...readFileSync('src/door/text.rs', 'utf8').matchAll(/^ {4}text\("(\w+)", "([^"]+)", ([\w:]+)/gm)]
  .map(([, method, field, held]) => ({ method, field, held: KINDS[held] })).filter(row => row.held)
assert.ok(rows.length > 30, `the table has ${rows.length} counted arguments`)
const steps = field => field.split('.').map(step => ({ names: step.replace(/@\d+|\[\]/g, '').split('|'), list: step.endsWith('[]') }))
const publicName = field => steps(field).map(s => s.names[0] + (s.list ? '[]' : '')).join('.')
const valuesAt = (args, [step, ...rest]) => step.names.filter(n => args?.[n] != null)
  .flatMap(n => step.list ? args[n] : [args[n]]).flatMap(v => rest.length ? valuesAt(v, rest) : [v])
const countOf = (method, args, of) => rows.filter(r => r.method === method)
  .flatMap(r => valuesAt(args, steps(r.field)).map(v => of(r.held, v))).reduce((a, b) => a + b, 0)
const bytesOf = (method, args) => countOf(method, args, (held, v) => isItem(held) ? 0 : Buffer.byteLength(held === 'json' ? JSON.stringify(v) : v))
const weightOf = (method, args) => rows.filter(r => r.method === method).reduce((sum, { field, held }) => {
  const values = valuesAt(args, steps(field)), [mention, once] = WEIGHTS[held]
  return sum + mention * values.length + once * new Set(values).size
}, 0)
const textOf = (method, args) => bytesOf(method, args) + weightOf(method, args)
// The call's bound: the outputs it names are counted by the server's own lines.
const boundOf = (method, args) => CALL + OUTPUT * countOf(method, args, held => held === 'output' ? 1 : 0)
const refusalOf = (method, args) => {
  const bound = boundOf(method, args)
  return bytesOf(method, args) > bound ? callRefusal(bound) : rowsRefusal(bound)
}
// Puts `value` at `field`, in the first item of a list that has the member.
const put = (args, field, value) => {
  const path = steps(field), last = path.pop(), member = s => s.names.at(-1)
  const next = i => member(path[i + 1] ?? last)
  const at = path.reduce((on, s, i) => s.list ? on[member(s)].find(item => next(i) in item) : on[member(s)], args)
  at[member(last)] = last.list ? [value] : value
}

const sha = b => createHash('sha256').update(b).digest()
const hash = b => sha(sha(b))
const txid = b => Buffer.from(hash(b)).reverse().toString('hex')
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b }
const sats = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }
const varint = n => n < 0xfd ? Buffer.from([n]) : Buffer.from([0xfd, n & 0xff, n >> 8])
const raw = (prev, marker, outputs, value) => Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), varint(outputs), ...Array.from({ length: outputs }, () => Buffer.concat([sats(value), Buffer.from([1, 0x51])])), u32(marker)])
const roots = new Map()
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
const mf = new Miniflare({ modules: true, scriptPath: resolve('build/worker/shim.mjs'),
  modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
  compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
  bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict' },
  d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS'],
  // The broadcaster takes every payment, the second source knows every transaction.
  outboundService: async request => {
    const url = new URL(request.url)
    if (url.host === 'arcade.test' && request.method === 'POST') return json({ txStatus: 'RECEIVED' }, 202)
    if (url.host === 'arcade.test' && url.pathname === '/events') return new Response(`data: ${JSON.stringify({ txid: url.searchParams.get('callbackToken'), txStatus: 'SEEN_ON_NETWORK' })}\n\n`, { headers: { 'content-type': 'text/event-stream' } })
    if (url.host === 'arcade.test' && url.pathname === '/policy') return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 } } })
    if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
      const height = Number(url.searchParams.get('height'))
      return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
    }
    if (url.host === 'api.whatsonchain.com' && request.method === 'POST') return json(JSON.parse(await request.text()).txids.map(t => ({ txid: t })))
    return new Response('not found', { status: 404 })
  },
})
let ran = 0, failed = 0
const check = async (name, f) => { ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }
try {
  const base = await mf.ready
  const db = await mf.getD1Database('DB'), blobs = await mf.getR2Bucket('BLOBS')
  for (const name of readdirSync('migrations').filter(n => n.endsWith('.sql')).sort()) {
    const split = spawnSync('python3', ['-c', `import json, sqlite3, sys
statements, pending = [], ''
for char in sys.stdin.read():
 pending += char
 if char == ';' and sqlite3.complete_statement(pending):
  statements.append(pending); pending = ''
print(json.dumps(statements))`], { input: readFileSync('migrations/' + name, 'utf8'), encoding: 'utf8' })
    assert.equal(split.status, 0)
    await db.batch(JSON.parse(split.stdout).map(sql => db.prepare(sql)))
  }
  let id = 0
  const session = key => {
    const client = new AuthFetch(new ProtoWallet(key))
    return async (method, params) => {
      const response = await client.fetch(new URL('/', base).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })
      assert.equal(response.status, 200)
      return JSON.parse(await response.text())
    }
  }
  const key = PrivateKey.fromRandom(), rpc = session(key)
  const user = (await rpc('findOrInsertUser', [key.toPublicKey().toString()])).result.user.userId
  const exec = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).run()
  await exec("INSERT INTO output_baskets (user_id, name) VALUES (?, 'default')", user)
  const basket = await db.prepare('SELECT basket_id FROM output_baskets WHERE user_id = ?').bind(user).first('basket_id')

  // The arguments of one ordinary call of each method, every counted argument in them.
  const coin = async n => {
    const parent = raw(Buffer.alloc(32, 7), n, 1, 100000)
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'coin', ?, ?)", user, `coin-${n}`, txid(parent), parent)
    const from = await db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`coin-${n}`).first('transaction_id')
    await exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, change) VALUES (?, ?, ?, 0, 100000, 'storage', 'change', 'P2PKH', ?, ?, 1, 1)", user, from, basket, txid(parent), Buffer.from([0x51]))
    return txid(parent)
  }
  // A payment of `outputs` outputs of 1,000 satoshis, its input proven.
  const payment = (n, outputs) => {
    const funding = raw(Buffer.alloc(32, 9), n, 1, outputs * 1000), subject = raw(hash(funding), n + 1, outputs, 1000), height = 800000 + n
    roots.set(height, txid(funding))
    const tx = Buffer.concat([u32(0x01010101), hash(subject), u32(0xefbe0002), Buffer.from([1, 0xfe]), u32(height), Buffer.from([1, 1, 0, 2]), hash(funding), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), subject])
    return { tx: tx.toString('hex'), txid: txid(subject) }
  }
  const sender = key.toPublicKey().toString()
  const paid = outputIndex => ({ outputIndex, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: 'c3VmZml4', senderIdentityKey: sender } })
  const certificate = n => ({ type: 'a type', serialNumber: `serial ${n}`, certifier: 'a certifier', subject: 'a subject', verifier: 'a verifier', revocationOutpoint: 'an outpoint', signature: 'a signature', fields: [{ fieldName: 'a field', fieldValue: 'a value', masterKey: 'a key' }] })
  const calls = {
    createAction: async n => ({
      description: 'an action', labels: ['a label'],
      inputs: [{ outpoint: `${await coin(n)}.0`, inputDescription: 'an input' }],
      outputs: [{ lockingScript: '51', satoshis: 1000, outputDescription: 'an output', basket: 'a basket', customInstructions: 'instructions', tags: ['a tag'] }],
    }),
    internalizeAction: async n => ({
      tx: payment(n, 2).tx, description: 'a payment', labels: ['a label'],
      outputs: [
        paid(0),
        { outputIndex: 1, protocol: 'basket insertion', insertionRemittance: { basket: 'a basket', customInstructions: 'instructions', tags: ['a tag'] } },
      ],
    }),
    insertCertificate: async n => certificate(n),
    insertCertificateAuth: async n => certificate(n),
    updateTransactionStatusAfterBroadcast: async n => {
      const t = await coin(n)
      await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'unmined')", t, Buffer.from([0]))
      return { txid: t, success: true, notes: [{ what: 'a note' }] }
    },
  }
  const params = (method, args) => method === 'updateTransactionStatusAfterBroadcast' ? args : [{ identityKey: '' }, args]

  // Every table's rows and the bucket's objects, counted.
  const tables = (await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' ORDER BY name").all()).results.map(t => t.name)
  assert.ok(tables.length >= 15, tables.join())
  const counts = async () => {
    const held = {}
    for (const t of tables) held[t] = await db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).first('n')
    let cursor, objects = 0
    do { const page = await blobs.list({ cursor }); objects += page.objects.length; cursor = page.truncated ? page.cursor : undefined } while (cursor)
    return { ...held, objects }
  }
  const COLUMNS = { tx_labels: ['label'], output_tags: ['tag'], output_baskets: ['name'], transactions: ['description'],
    outputs: ['output_description', 'custom_instructions', 'derivation_prefix', 'derivation_suffix', 'sender_identity_key'],
    certificates: ['type', 'serial_number', 'certifier', 'subject', 'verifier', 'revocation_outpoint', 'signature'],
    certificate_fields: ['field_name', 'field_value', 'master_key'] }
  const stored = async value => {
    for (const [table, columns] of Object.entries(COLUMNS)) {
      if (await db.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE ${columns.map(c => `${c} = ?1`).join(' OR ')}`).bind(value).first('n')) return true
    }
    return false
  }
  const refused = async (call, method, args, message) => {
    const before = await counts()
    const r = await call(method, params(method, args))
    assert.deepEqual(r.error, { code: -32602, message, isError: true, name: 'WERR_INVALID_PARAMETER' }, JSON.stringify(r).slice(0, 300))
    assert.deepEqual(await counts(), before)
  }

  let n = 10
  for (const { method, field, held } of rows.filter(row => !isItem(row.held))) {
    await check(`${method} ${publicName(field)}: at its bound and one byte under it is served, one byte over the call is refused and nothing of it is stored`, async () => {
      const bound = isName(held) ? NAME : boundOf(method, await calls[method](n += 2))
      // The call with this argument's text such that what is bounded is `bytes` long.
      const sized = async bytes => {
        const args = await calls[method](n += 2)
        const letter = String.fromCharCode(97 + n % 26)
        put(args, field, held === 'json' ? [{ what: '' }] : '')
        const room = isName(held) ? bytes : bytes - textOf(method, args)
        const value = `${n} `.padEnd(room, letter)
        put(args, field, held === 'json' ? [{ what: value }] : value)
        assert.equal(isName(held) ? value.length : textOf(method, args), bytes)
        return { args, value }
      }
      for (const bytes of [bound - 1, bound]) {
        const { args, value } = await sized(bytes)
        const r = await rpc(method, params(method, args))
        assert.ok(!r.error && 'result' in r, `${bytes}: ${JSON.stringify(r).slice(0, 300)}`)
        if (held === 'json') {
          const { history } = await db.prepare('SELECT history FROM proven_tx_reqs WHERE txid = ?').bind(args.txid).first()
          assert.ok(JSON.parse(history).notes.some(note => note.what === value), `${bytes}: not stored`)
        } else if (!field.endsWith('inputDescription@1')) assert.ok(await stored(value), `${bytes}: not stored`)
      }
      const { args } = await sized(bound + 1)
      await refused(rpc, method, args, isName(held) ? `${publicName(field)} must be at most 300 bytes` : refusalOf(method, args))
    })
  }

  // Each text of a call that names 10,000 outputs: one byte over 65,536 it is refused by its
  // name; at 65,536 the call goes on to what it is refused for next, an action by the named
  // input it asks for and does not give, a payment by an output its transaction does not have.
  const wide = {
    createAction: [() => ({ description: '', options: { namedInputsOnly: true }, outputs: Array.from({ length: 10000 }, () => ({ lockingScript: '51', satoshis: 1, outputDescription: '', customInstructions: '' })) }),
      'createAction: options.namedInputsOnly requires at least one named input'],
    internalizeAction: [n => ({ tx: payment(n, 2).tx, description: '', outputs: Array.from({ length: 10000 }, (_, i) => i === 1 ? { outputIndex: 1, protocol: 'basket insertion', insertionRemittance: { basket: 'a basket', customInstructions: '' } } : paid(i)) }),
      'Output index 2 is out of range (transaction has 2 outputs)'],
  }
  for (const { method, field } of rows.filter(row => wide[row.method] && row.held === 'counted' && !row.field.startsWith('inputs'))) {
    await check(`${method} of 10,000 outputs, ${publicName(field)}: one byte over 65,536 the call is refused for it and nothing of it is stored, at 65,536 it is not refused for it`, async () => {
      const [build, next] = wide[method]
      for (const [bytes, message] of [[CALL + 1, `${publicName(field)} must be at most 65536 bytes`], [CALL, next]]) {
        const args = build(n += 2)
        put(args, field, 'w'.repeat(bytes))
        await refused(rpc, method, args, message)
      }
    })
  }

  // A caller the server has not seen: no row of its own is written either.
  // (Its largest calls are 1.9 MB: a longer one is signed for longer than the local
  // server keeps an idle connection.)
  const stranger = session(PrivateKey.fromRandom())
  const output = { lockingScript: '51', satoshis: 1000, outputDescription: 'an output' }
  await check('createAction with many labels, each within its own bound and together over the call\'s, is refused and nothing of it is stored', () =>
    refused(stranger, 'createAction', { description: 'an action', labels: Array.from({ length: 220 }, (_, i) => `${i} `.padEnd(300, 'l')), outputs: [output] }, callRefusal(CALL + OUTPUT)))
  await check('createAction with four labels of 475,000 bytes is refused and nothing of it is stored', () =>
    refused(stranger, 'createAction', { description: 'an action', labels: Array.from({ length: 4 }, (_, i) => `${i} `.padEnd(475000, 'l')), outputs: [output] }, 'labels[] must be at most 300 bytes'))
  await check('insertCertificate with four fields of 475,000 bytes is refused and nothing of it is stored', () =>
    refused(stranger, 'insertCertificate', { ...certificate(1), fields: Array.from({ length: 4 }, (_, i) => ({ fieldName: `field ${i}`, fieldValue: 'v'.repeat(475000), masterKey: '' })) }, callRefusal(CALL)))
  await check('insertCertificate with many small fields together over the call\'s bound is refused and nothing of it is stored', () =>
    refused(stranger, 'insertCertificate', { ...certificate(1), fields: Array.from({ length: 700 }, (_, i) => ({ fieldName: `field ${i}`, fieldValue: 'v'.repeat(90), masterKey: '' })) }, callRefusal(CALL)))
  await check('internalizeAction with many tags together over the call\'s bound is refused and nothing of it is stored', async () => {
    const args = await calls.internalizeAction(n += 2)
    args.outputs[1].insertionRemittance.tags = Array.from({ length: 221 }, (_, i) => `${i} `.padEnd(300, 't'))
    await refused(stranger, 'internalizeAction', args, callRefusal(CALL + 2 * OUTPUT))
  })
  await check('insertCertificate and insertCertificateAuth with very many tiny fields are refused and nothing of them is stored', async () => {
    const fields = Array.from({ length: 20000 }, (_, i) => ({ fieldName: i.toString(36), fieldValue: '', masterKey: '' }))
    for (const method of ['insertCertificate', 'insertCertificateAuth']) await refused(stranger, method, { ...certificate(1), fields }, rowsRefusal(CALL))
  })

  // The most different labels, tags, basket names and fields one call names, by where they
  // are stored: the arguments of a call with so many of them, short and long.
  const list = (length, item) => Array.from({ length }, (_, i) => item(i))
  const short = letter => i => `${letter}${i.toString(36)}`
  const full = letter => i => `${letter}${i * 919 % 1000}-`.padEnd(NAME, 'x')
  const created = (more = {}) => ({ lockingScript: '51', satoshis: 1, outputDescription: '', ...more })
  const spend = async (n, outputs, labels = []) => ({ description: '', labels, inputs: [{ outpoint: `${await coin(n)}.0`, inputDescription: '' }], outputs })
  const inserted = (outputIndex, basket, tags = []) => ({ outputIndex, protocol: 'basket insertion', insertionRemittance: { basket, tags } })
  const taken = (n, of, outputs, labels = []) => ({ tx: payment(n, of).tx, description: '', labels, outputs })
  const small = i => ({ fieldName: i.toString(36), fieldValue: '', masterKey: '' })
  const long = i => ({ fieldName: String(i).padStart(4, '0').padEnd(993, 'x'), fieldValue: '', masterKey: '' })
  const most = [
    ['createAction', 'baskets of 300 bytes', 'output_baskets', 218, (n, k) => spend(n, list(k, i => created({ basket: full('c')(i) })))],
    ['createAction', 'tags of one output', 'output_tags', 254, (n, k) => spend(n, [created({ tags: list(k, short('c')) })])],
    ['createAction', 'labels', 'tx_labels', 254, (n, k) => spend(n, [created()], list(k, short('c')))],
    ['internalizeAction', 'baskets of 300 bytes', 'output_baskets', 218, (n, k) => taken(n, k, list(k, i => inserted(i, full('i')(i))))],
    ['internalizeAction', 'tags of one output', 'output_tags', 253, (n, k) => taken(n, 1, [inserted(0, 'b', list(k, short('i')))])],
    ['internalizeAction', 'labels', 'tx_labels', 253, (n, k) => taken(n, 1, [paid(0)], list(k, short('i')))],
    ...['insertCertificate', 'insertCertificateAuth'].flatMap(method => [
      [method, 'fields', 'certificate_fields', 253, (n, k) => ({ ...certificate(n), fields: list(k, small) })],
      [method, 'fields with a name of 993 bytes', 'certificate_fields', 52, (n, k) => ({ ...certificate(n), fields: list(k, i => long(k - 1 - i)) })],
    ]),
  ]
  assert.deepEqual(new Set(most.map(([method]) => method)), new Set(rows.filter(row => isName(row.held) || row.held === 'row').map(row => row.method)))
  // Row ids as long as those of a store in use.
  await exec("INSERT INTO certificates (certificate_id, user_id, type, serial_number, certifier, subject, revocation_outpoint, signature) VALUES (70000, ?, 'z', 'z', 'z', 'z', 'z', 'z')", user)
  await exec("INSERT INTO certificate_fields (certificate_field_id, user_id, certificate_id, field_name, field_value) VALUES (9000000, ?, 70000, 'z', 'z')", user)
  const size = async () => (await db.prepare('SELECT 1').run()).meta.size_after
  for (const [method, items, table, k, build] of most) {
    await check(`${method} with ${k} ${items} is served, and what it stores stays inside the suite's limit for one call; with one more it is refused and nothing of it is stored`, async () => {
      const args = await build(n += 2, k), before = await size(), held = await counts()
      const r = await rpc(method, params(method, args))
      assert.ok(!r.error && 'result' in r, JSON.stringify(r).slice(0, 300))
      const made = (await counts())[table] - held[table]
      assert.ok(made >= k, `${table}: ${made} rows`)
      const added = await size() - before
      assert.ok(before > 0 && added >= 0 && added <= STORED_LIMIT, "what it stored is not inside the suite's limit for one call")
      const over = await build(n += 2, k + 1)
      await refused(rpc, method, over, rowsRefusal(boundOf(method, over)))
    })
  }

  // An output counts its text and no weight, a basket once however many outputs name it, and
  // a tag's name once beside its mentions.
  const three = ['tag-000001', 'tag-000002', 'tag-000003']
  const served = [
    ['createAction with 1,000 outputs', 1000, 'createAction', n => spend(n, list(1000, () => created({ outputDescription: 'an output' })))],
    ['createAction with 253 outputs in a basket each', 253, 'createAction', n => spend(n, list(253, i => created({ basket: short('e')(i) })))],
    ['internalizeAction with 253 outputs in a basket each', 253, 'internalizeAction', n => taken(n, 253, list(253, i => inserted(i, short('j')(i))))],
    ['createAction with 300 outputs in one basket', 300, 'createAction', n => spend(n, list(300, () => created({ basket: 'one basket' })))],
    ['createAction with 144 outputs of three tags each', 144, 'createAction', n => spend(n, list(144, () => created({ outputDescription: 'an output', tags: three }))), 432],
    ['internalizeAction with 144 outputs of three tags each', 144, 'internalizeAction', n => taken(n, 144, list(144, i => inserted(i, 'one basket', three))), 432],
    ['internalizeAction with 500 payment outputs for one wallet', 500, 'internalizeAction', n => taken(n, 500, list(500, paid))],
    ['internalizeAction with 300 outputs in one basket', 300, 'internalizeAction', n => taken(n, 300, list(300, i => inserted(i, 'one basket')))],
  ]
  for (const [name, k, method, build, tags = 0] of served) {
    await check(`${name} is served and every output and tag is stored`, async () => {
      const args = await build(n += 2), held = await counts()
      const r = await rpc(method, params(method, args))
      assert.ok(!r.error && 'result' in r, JSON.stringify(r).slice(0, 300))
      // A created action's change is an output of its own.
      const now = await counts()
      assert.equal(now.outputs - held.outputs, method === 'createAction' ? k + 1 : k)
      assert.equal(now.output_tags_map - held.output_tags_map, tags)
    })
  }

  // The outputs of `of` credited to `wallet`.
  const credited = (of, wallet) => db.prepare('SELECT COUNT(*) AS n, COUNT(DISTINCT vout) AS vouts, SUM(satoshis) AS satoshis FROM outputs o JOIN users u USING (user_id) WHERE o.txid = ? AND u.identity_key = ? AND o.spendable = 1 AND o.change = 1').bind(of, wallet.toPublicKey().toString()).first()
  // An output paid with a remittance of `bytes` bytes, the sender's key 66 of them.
  const remitted = bytes => outputIndex => {
    const output = paid(outputIndex), half = (bytes - 66) / 2
    Object.assign(output.paymentRemittance, { derivationPrefix: 'p'.repeat(half), derivationSuffix: `${outputIndex}-`.padEnd(half, 's') })
    return output
  }

  await check('a payment of 5,000 outputs for one wallet is served in one call, each output credited once', async () => {
    const wallet = PrivateKey.fromRandom(), { tx, txid: of } = payment(n += 2, 5000)
    const args = { tx, description: 'a payment', labels: [], outputs: list(5000, remitted(130)) }
    const { result, error } = await session(wallet)('internalizeAction', params('internalizeAction', args))
    assert.ok(result, JSON.stringify(error))
    assert.deepEqual([result.accepted, result.isMerge, result.satoshis], [true, false, 5000000])
    assert.deepEqual(await credited(of, wallet), { n: 5000, vouts: 5000, satoshis: 5000000 })
  })

  await check('a payment of 900 outputs with fields of 376 bytes each is refused in one call and taken in several, each output credited once', async () => {
    const wallet = PrivateKey.fromRandom(), call = session(wallet), { tx, txid: of } = payment(n += 2, 900)
    const part = (from, to) => ({ tx, description: 'a payment', labels: [], outputs: list(to - from, i => remitted(376)(from + i)) })
    await refused(call, 'internalizeAction', part(0, 900), callRefusal(CALL + 900 * OUTPUT))
    // The parts overlap: an output named again is not credited again.
    for (const [from, to, isMerge, satoshis] of [[0, 500, false, 500000], [450, 800, true, 300000], [700, 900, true, 100000], [700, 900, true, 0]]) {
      const { result, error } = await call('internalizeAction', params('internalizeAction', part(from, to)))
      assert.ok(result, JSON.stringify(error))
      assert.deepEqual([result.accepted, result.isMerge, result.satoshis], [true, isMerge, satoshis])
      assert.deepEqual(await credited(of, wallet), { n: to, vouts: to, satoshis: to * 1000 })
    }
  })

  await check('a payment\'s call that names an output twice, or outputs its transaction does not have, is refused and nothing of it is stored', async () => {
    const twice = 'The outputs parameter must be unique outputIndex values'
    const beyond = 'Output index 2 is out of range (transaction has 2 outputs)'
    for (const [outputs, message] of [
      [[paid(0), paid(0)], twice],
      [list(1000, () => paid(0)), twice],
      [[paid(0), paid(1), paid(2)], beyond],
      [list(1000, paid), beyond],
      [list(1000, i => inserted(i, `basket ${i}`)), beyond],
    ]) await refused(rpc, 'internalizeAction', taken(n += 2, 2, outputs), message)
  })
} finally { await mf.dispose() }
console.log(`Call text witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
