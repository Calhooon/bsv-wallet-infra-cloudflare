// The text a call stores is bounded before anything is written, on the compiled Worker,
// fully local: a label, an output tag and a basket name at 300 bytes each, all the text of
// one call at 65,536. The list of arguments is the server's own (`TEXT` in
// src/door/text.rs), read here: each counted one is sent at its bound and one byte under,
// and is served and stored; one byte over, the call is refused as an invalid parameter and
// every table and the bucket hold what they held. Nothing leaves this process. No deploy.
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
const NAME = 300, CALL = 65536, CALL_REFUSAL = "the call's text must be at most 65536 bytes"

// The server's table: each counted argument, and how it is held.
const KINDS = { LABEL: 'name', TAG: 'name', BASKET: 'name', 'Held::Counted': 'counted', 'Held::Json': 'json' }
const rows = [...readFileSync('src/door/text.rs', 'utf8').matchAll(/^ {4}text\("(\w+)", "([^"]+)", ([\w:]+)/gm)]
  .map(([, method, field, held]) => ({ method, field, held: KINDS[held] })).filter(row => row.held)
assert.ok(rows.length > 30, `the table has ${rows.length} counted arguments`)
const steps = field => field.split('.').map(step => ({ names: step.replace(/@\d+|\[\]/g, '').split('|'), list: step.endsWith('[]') }))
const publicName = field => steps(field).map(s => s.names[0] + (s.list ? '[]' : '')).join('.')
const valuesAt = (args, [step, ...rest]) => step.names.filter(n => args?.[n] != null)
  .flatMap(n => step.list ? args[n] : [args[n]]).flatMap(v => rest.length ? valuesAt(v, rest) : [v])
const textOf = (method, args) => rows.filter(r => r.method === method)
  .flatMap(r => valuesAt(args, steps(r.field)).map(v => Buffer.byteLength(r.held === 'json' ? JSON.stringify(v) : v))).reduce((a, b) => a + b, 0)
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
const raw = (prev, marker, outputs, value) => Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([outputs]), ...Array.from({ length: outputs }, () => Buffer.concat([sats(value), Buffer.from([1, 0x51])])), u32(marker)])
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
  const certificate = n => ({ type: 'a type', serialNumber: `serial ${n}`, certifier: 'a certifier', subject: 'a subject', verifier: 'a verifier', revocationOutpoint: 'an outpoint', signature: 'a signature', fields: [{ fieldName: 'a field', fieldValue: 'a value', masterKey: 'a key' }] })
  const calls = {
    createAction: async n => ({
      description: 'an action', labels: ['a label'],
      inputs: [{ outpoint: `${await coin(n)}.0`, inputDescription: 'an input' }],
      outputs: [{ lockingScript: '51', satoshis: 1000, outputDescription: 'an output', basket: 'a basket', customInstructions: 'instructions', tags: ['a tag'] }],
    }),
    internalizeAction: async n => {
      const funding = raw(Buffer.alloc(32, 9), n, 1, 2000), subject = raw(hash(funding), n + 1, 2, 1000), height = 800000 + n
      roots.set(height, txid(funding))
      const tx = Buffer.concat([u32(0x01010101), hash(subject), u32(0xefbe0002), Buffer.from([1, 0xfe]), u32(height), Buffer.from([1, 1, 0, 2]), hash(funding), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), subject])
      return {
        tx: tx.toString('hex'), description: 'a payment', labels: ['a label'],
        outputs: [
          { outputIndex: 0, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: 'c3VmZml4', senderIdentityKey: key.toPublicKey().toString() } },
          { outputIndex: 1, protocol: 'basket insertion', insertionRemittance: { basket: 'a basket', customInstructions: 'instructions', tags: ['a tag'] } },
        ],
      }
    },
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
  for (const { method, field, held } of rows) {
    await check(`${method} ${publicName(field)}: at its bound and one byte under it is served, one byte over the call is refused and nothing of it is stored`, async () => {
      const bound = held === 'name' ? NAME : CALL
      // The call with this argument's text such that what is bounded is `bytes` long.
      const sized = async bytes => {
        const args = await calls[method](n += 2)
        const letter = String.fromCharCode(97 + n % 26)
        put(args, field, held === 'json' ? [{ what: '' }] : '')
        const room = held === 'name' ? bytes : bytes - textOf(method, args)
        const value = `${n} `.padEnd(room, letter)
        put(args, field, held === 'json' ? [{ what: value }] : value)
        assert.equal(held === 'name' ? value.length : textOf(method, args), bytes)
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
      await refused(rpc, method, args, held === 'name' ? `${publicName(field)} must be at most 300 bytes` : CALL_REFUSAL)
    })
  }

  // A caller the server has not seen: no row of its own is written either.
  // (Its largest calls are 1.9 MB: a longer one is signed for longer than the local
  // server keeps an idle connection.)
  const stranger = session(PrivateKey.fromRandom())
  const output = { lockingScript: '51', satoshis: 1000, outputDescription: 'an output' }
  await check('createAction with many labels, each within its own bound and together over the call\'s, is refused and nothing of it is stored', () =>
    refused(stranger, 'createAction', { description: 'an action', labels: Array.from({ length: 219 }, (_, i) => `${i} `.padEnd(300, 'l')), outputs: [output] }, CALL_REFUSAL))
  await check('createAction with four labels of 475,000 bytes is refused and nothing of it is stored', () =>
    refused(stranger, 'createAction', { description: 'an action', labels: Array.from({ length: 4 }, (_, i) => `${i} `.padEnd(475000, 'l')), outputs: [output] }, 'labels[] must be at most 300 bytes'))
  await check('insertCertificate with four fields of 475,000 bytes is refused and nothing of it is stored', () =>
    refused(stranger, 'insertCertificate', { ...certificate(1), fields: Array.from({ length: 4 }, (_, i) => ({ fieldName: `field ${i}`, fieldValue: 'v'.repeat(475000), masterKey: '' })) }, CALL_REFUSAL))
  await check('insertCertificate with many small fields together over the call\'s bound is refused and nothing of it is stored', () =>
    refused(stranger, 'insertCertificate', { ...certificate(1), fields: Array.from({ length: 700 }, (_, i) => ({ fieldName: `field ${i}`, fieldValue: 'v'.repeat(90), masterKey: '' })) }, CALL_REFUSAL))
  await check('internalizeAction with many tags together over the call\'s bound is refused and nothing of it is stored', async () => {
    const args = await calls.internalizeAction(n += 2)
    args.outputs[1].insertionRemittance.tags = Array.from({ length: 219 }, (_, i) => `${i} `.padEnd(300, 't'))
    await refused(stranger, 'internalizeAction', args, CALL_REFUSAL)
  })
} finally { await mf.dispose() }
console.log(`Call text witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
