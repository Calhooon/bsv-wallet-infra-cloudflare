// The database's size, as each result of the database carries it (`meta.size_after`), on the
// compiled Worker, fully local. The entry below stands between the Worker and its database: it
// hands every result on as it is, with the size the case names in place of the real one, so a
// size is tried with no bytes written.
// A result of any size is answered. Under a ceiling (the setting STORE_CEILING_BYTES), a store at
// it or over it refuses a caller with no wallet yet, a claim that only adds and a certificate,
// with every table and the bucket as they were, and serves everything else; one byte under it,
// with a size that cannot be read, and with no ceiling set, it serves every call.
// Nothing leaves this process. No deploy.
//
// worker-build --release
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js \
// BSV_SDK_MODULE=<@bsv/sdk>/dist/esm/mod.js node tests/worker_store_size.mjs
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
const { Miniflare } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')
const { AuthFetch, ProtoWallet, PrivateKey } = await import(process.env.BSV_SDK_MODULE ?? '@bsv/sdk')
// Past the largest 32-bit number, 4,294,967,295.
const LARGE = 5000000000
const CEILING = 3500000000
const KEY = 'fixture-monitor'
const FULL = { code: -32004, message: 'This store is full: it takes no new wallet, basket insertion or certificate now. Wallets it holds receive and spend as before.', data: { code: 'ERR_STORE_FULL' } }
// Every method the server answers, from its own dispatch.
const METHODS = readFileSync('src/dispatch.rs', 'utf8').split('let result = match method {')[1].split('// Not yet implemented')[0]
  .split('\n').filter(line => line.includes('=>') && !line.trim().startsWith('//')).flatMap(line => [...line.split('=>')[0].matchAll(/"(\w+)"/g)].map(m => m[1]))
assert.ok(METHODS.length > 25, METHODS.join())
// Those that look up no user.
const NO_USER = ['makeAvailable', 'getSettings', 'migrate', 'getCapabilities', 'destroy', 'reviewStatus', 'beginStorageTransaction', 'commitStorageTransaction', 'rollbackStorageTransaction']
const CERTIFICATES = ['insertCertificate', 'insertCertificateAuth']

const sha = b => createHash('sha256').update(b).digest()
const hash = b => sha(sha(b))
const txid = b => Buffer.from(hash(b)).reverse().toString('hex')
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b }
const sats = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }
const raw = (prev, marker, outputs, value) => Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([outputs]), ...Array.from({ length: outputs }, () => Buffer.concat([sats(value), Buffer.from([1, 0x51])])), u32(marker)])
// One transaction alone in a block at `height`: its root is its txid.
const bumped = (tx, height) => Buffer.concat([u32(0xefbe0002), Buffer.from([1, 0xfe]), u32(height), Buffer.from([1, 1, 0, 2]), hash(tx)])
const roots = new Map()
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

// `POST /__size` names the size every later result carries: `real`, `absent`, or a JSON value.
// Its answer is how many results have carried a named one.
const entry = `import Base from './shim.mjs'
export * from './shim.mjs'
let size = 'real', named = 0, dressed = false
const dress = db => {
  if (dressed) return
  dressed = true
  const as = result => {
    if (size === 'real') return result
    named++
    const { size_after, ...meta } = result.meta
    return { ...result, meta: size === 'absent' ? meta : { ...meta, size_after: size } }
  }
  const statement = Object.getPrototypeOf(db.prepare('SELECT 1')), database = Object.getPrototypeOf(db)
  for (const name of ['run', 'all']) {
    const real = statement[name]
    statement[name] = async function (...args) { return as(await real.apply(this, args)) }
  }
  const batch = database.batch
  database.batch = async function (...args) { return (await batch.apply(this, args)).map(as) }
}
export default class extends Base {
  constructor(ctx, env) { super(ctx, env); dress(env.DB) }
  async fetch(request) {
    if (new URL(request.url).pathname !== '/__size') return super.fetch(request)
    size = await request.json()
    return new Response(String(named))
  }
}`
const boot = async (bindings = {}) => {
  const mf = new Miniflare({ modules: true, script: entry, scriptPath: resolve('build/worker/store-size-entry.mjs'),
    modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
    compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
    bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', MONITOR_TRIGGER_KEY: KEY, ...bindings },
    d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS'],
    // The broadcaster takes every payment, the second source knows every transaction.
    outboundService: async request => {
      const url = new URL(request.url)
      if (url.host === 'arcade.test' && request.method === 'POST') return json({ txStatus: 'RECEIVED' }, 202)
      if (url.host === 'arcade.test' && url.pathname === '/events') return new Response(`data: ${JSON.stringify({ txid: url.searchParams.get('callbackToken'), txStatus: 'SEEN_ON_NETWORK' })}\n\n`, { headers: { 'content-type': 'text/event-stream' } })
      if (url.host === 'arcade.test' && url.pathname === '/policy') return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 } } })
      if (url.host === 'headers.test' && url.pathname === '/currentHeight') return json({ status: 'success', value: 900000 })
      if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
        const height = Number(url.searchParams.get('height'))
        return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
      }
      if (url.host === 'api.whatsonchain.com' && request.method === 'POST') return json(JSON.parse(await request.text()).txids.map(t => ({ txid: t })))
      return new Response('not found', { status: 404 })
    },
  })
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
  const exec = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).run()
  const first = (sql, ...args) => db.prepare(sql).bind(...args).first()
  // The size every later result carries; how many have carried a named one.
  const size = async value => Number(await (await mf.dispatchFetch(new URL('/__size', base), { method: 'POST', body: JSON.stringify(value) })).text())
  const pass = async () => (await mf.dispatchFetch(new URL(`/monitor/run?key=${KEY}`, base), { method: 'POST' })).json()
  // A wallet the server holds: its row and its default basket, written at the real size.
  const wallet = async () => {
    const key = PrivateKey.fromRandom(), rpc = session(key), identity = key.toPublicKey().toString()
    const user = (await rpc('findOrInsertUser', [identity])).result.user.userId
    await exec("INSERT INTO output_baskets (user_id, name) VALUES (?, 'default')", user)
    const { basket_id: basket } = await first('SELECT basket_id FROM output_baskets WHERE user_id = ?', user)
    const made = async (reference, tx, status, more = {}) => {
      await exec('INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, input_beef) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', user, reference, status, more.beef ? 1 : 0, 'fixture', txid(tx), tx, more.beef ?? null)
      return (await first('SELECT transaction_id AS id FROM transactions WHERE reference = ?', reference)).id
    }
    // A coin of 100,000 satoshis, spendable, in the default basket.
    const coin = async n => {
      const tx = raw(Buffer.alloc(32, 7), n, 1, 100000), from = await made(`coin-${n}`, tx, 'completed')
      await exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, change) VALUES (?, ?, ?, 0, 100000, 'storage', 'change', 'P2PKH', ?, ?, 1, 1)", user, from, basket, txid(tx), Buffer.from([0x51]))
      return txid(tx)
    }
    // An action made and not yet signed, and its signed transaction; `status` puts it further on.
    const action = async (n, status = 'unsigned') => {
      const parent = raw(Buffer.alloc(32, 8), n, 1, 1000), signed = raw(hash(parent), n + 1, 1, 1000)
      const from = await made(`parent-${n}`, parent, 'completed')
      const at = await made(`action-${n}`, signed, status, { beef: Buffer.concat([bumped(parent, 800000 + n), Buffer.from([1, 1, 0]), parent]) })
      await exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, spent_by) VALUES (?, ?, ?, 0, 1000, 'storage', 'fixture', 'custom', ?, ?, 0, ?)", user, from, basket, txid(parent), Buffer.from([0x51]), at)
      await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'unprocessed')", txid(signed), signed)
      return { reference: `action-${n}`, signed, txid: txid(signed), parent: txid(parent) }
    }
    return { rpc, user, identity, coin, action }
  }
  // Every table's rows and the bucket's objects, counted.
  const counts = async () => {
    const tables = (await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' ORDER BY name").all()).results.map(t => t.name)
    assert.ok(tables.length >= 15, tables.join())
    const held = {}
    for (const t of tables) held[t] = (await first(`SELECT COUNT(*) AS n FROM ${t}`)).n
    const { objects, truncated } = await blobs.list()
    assert.ok(!truncated)
    return { ...held, objects: objects.length }
  }
  await exec("INSERT INTO settings (storage_identity_key, storage_name, chain, dbtype, max_output_script) VALUES (?, 'fixture', 'mainnet', 'D1', 10000)", SENDER)
  return { mf, db, blobs, session, exec, first, size, pass, wallet, counts }
}
// A payment of `outputs` outputs of 1,000 satoshis, its input proven.
const payment = (n, outputs) => {
  const funding = raw(Buffer.alloc(32, 9), n, 1, outputs * 1000), subject = raw(hash(funding), n + 1, outputs, 1000), height = 800000 + n
  roots.set(height, txid(funding))
  const tx = Buffer.concat([u32(0x01010101), hash(subject), bumped(funding, height), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), subject])
  return { tx: tx.toString('hex'), txid: txid(subject) }
}
const SENDER = PrivateKey.fromRandom().toPublicKey().toString()
const paid = outputIndex => ({ outputIndex, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: 'c3VmZml4', senderIdentityKey: SENDER } })
const claimed = outputIndex => ({ outputIndex, protocol: 'basket insertion', insertionRemittance: { basket: 'claims', customInstructions: 'instructions', tags: ['a tag'] } })
const certificate = n => ({ type: 'a type', serialNumber: `serial ${n}`, certifier: 'a certifier', subject: 'a subject', verifier: 'a verifier', revocationOutpoint: 'an outpoint', signature: 'a signature', fields: [{ fieldName: 'a field', fieldValue: 'a value', masterKey: 'a key' }] })
const AUTH = { identityKey: '' }
const take = (rpc, tx, outputs) => rpc('internalizeAction', [AUTH, { tx, description: 'a payment', labels: ['a label'], outputs }])
const create = (rpc, inputs) => rpc('createAction', [AUTH, { description: 'an action', labels: ['a label'], inputs: inputs.map(t => ({ outpoint: `${t}.0`, inputDescription: 'an input' })), outputs: [{ lockingScript: '51', satoshis: 1000, outputDescription: 'an output', basket: 'a basket', tags: ['a tag'] }] }])
const process_ = (rpc, a) => rpc('processAction', [AUTH, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: a.reference, txid: a.txid, rawTx: [...a.signed], sendWith: [] }])
const served = r => { assert.ok(!r.error && 'result' in r, JSON.stringify(r).slice(0, 300)); return r.result }

let ran = 0, failed = 0, n = 10
const check = async (name, f) => { ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }

{
  const s = await boot()
  try {
    const w = await s.wallet()
    // Each case below runs with every result carrying the large size, and says so.
    const large = (name, f) => check(name, async () => {
      const before = await s.size(LARGE)
      try { await f() } finally { assert.ok(await s.size('real') > before, 'no result carried the size') }
    })
    await large('a result whose size is 5,000,000,000 bytes: a first-time caller is given its row', async () => {
      const key = PrivateKey.fromRandom(), identity = key.toPublicKey().toString()
      const { user, isNew } = served(await s.session(key)('findOrInsertUser', [identity]))
      assert.equal(isNew, true)
      assert.equal((await s.first('SELECT user_id FROM users WHERE identity_key = ?', identity)).user_id, user.userId)
    })
    await large('a result whose size is 5,000,000,000 bytes: a payment is taken and credited once', async () => {
      const { tx, txid: of } = payment(n += 2, 2)
      const first = served(await take(w.rpc, tx, [paid(0), paid(1)]))
      assert.deepEqual([first.accepted, first.isMerge, first.satoshis], [true, false, 2000])
      assert.equal(served(await take(w.rpc, tx, [paid(0), paid(1)])).isMerge, true)
      const held = await s.first('SELECT COUNT(*) AS n, SUM(satoshis) AS satoshis FROM outputs WHERE txid = ? AND user_id = ? AND spendable = 1', of, w.user)
      assert.deepEqual({ ...held }, { n: 2, satoshis: 2000 })
    })
    await large('a result whose size is 5,000,000,000 bytes: an action is made, and one that is signed is sent', async () => {
      const made = served(await create(w.rpc, [await w.coin(n += 2)]))
      assert.equal((await s.first('SELECT status FROM transactions WHERE reference = ?', made.reference)).status, 'unsigned')
      const a = await w.action(n += 2)
      served(await process_(w.rpc, a))
      assert.equal((await s.first('SELECT status FROM transactions WHERE reference = ?', a.reference)).status, 'unproven')
    })
    await large('a result whose size is 5,000,000,000 bytes: a certificate is stored under the id it is answered with', async () => {
      const id = served(await w.rpc('insertCertificateAuth', [AUTH, certificate(n += 2)]))
      assert.equal((await s.first('SELECT serial_number FROM certificates WHERE certificate_id = ?', id)).serial_number, `serial ${n}`)
      assert.equal((await s.first('SELECT COUNT(*) AS n FROM certificate_fields WHERE certificate_id = ?', id)).n, 1)
    })
    await large('a result whose size is 5,000,000,000 bytes: the monitor\'s review of a refused transaction is written and counted', async () => {
      const a = await w.action(n += 2, 'unproven')
      await s.exec("UPDATE proven_tx_reqs SET status = 'invalid' WHERE txid = ?", a.txid)
      const result = await s.pass()
      assert.equal(result.status_synced, 1, JSON.stringify(result))
      assert.deepEqual(result.errors.filter(e => e.startsWith('review_status')), [])
      assert.equal((await s.first('SELECT status FROM transactions WHERE reference = ?', a.reference)).status, 'failed')
      assert.equal((await s.first('SELECT spendable FROM outputs WHERE txid = ?', a.parent)).spendable, 1)
    })
    await check('a statement the database refuses is answered as an internal error, alone and in a batch', async () => {
      await s.exec("CREATE TRIGGER fixture_shut BEFORE INSERT ON users BEGIN SELECT RAISE(ABORT, 'fixture: shut'); END")
      await s.exec("CREATE TRIGGER fixture_closed BEFORE INSERT ON certificates BEGIN SELECT RAISE(ABORT, 'fixture: closed'); END")
      try {
        const key = PrivateKey.fromRandom()
        for (const r of [await s.session(key)('findOrInsertUser', [key.toPublicKey().toString()]), await w.rpc('insertCertificate', [AUTH, certificate(n += 2)])]) {
          assert.deepEqual([r.error?.code, r.error?.message], [-32603, 'An internal error has occurred.'], JSON.stringify(r))
        }
      } finally { await s.exec('DROP TRIGGER fixture_shut'); await s.exec('DROP TRIGGER fixture_closed') }
    })
  } finally { await s.mf.dispose() }
}

// The rows of `of` a wallet holds, by output: whether each is spendable.
const rowsOf = async (s, user, of) => (await s.db.prepare('SELECT vout, spendable FROM outputs WHERE txid = ? AND user_id = ? ORDER BY vout').bind(of, user).all()).results.map(o => [o.vout, o.spendable])
// Each call that a wallet the store holds is served at any size, by its method. Each is made of
// a store at the size `at`; what it needs is written first, at the real one.
const SERVED = {
  ...Object.fromEntries(NO_USER.map(method => [method, async (s, w) => { served(await w.rpc(method, method === 'reviewStatus' ? [AUTH, {}] : [])) }])),
  findOrInsertUser: async (s, w) => { assert.equal(served(await w.rpc('findOrInsertUser', [w.identity])).isNew, false) },
  listOutputs: async (s, w) => { served(await w.rpc('listOutputs', [AUTH, { basket: 'default', limit: 10 }])) },
  listActions: async (s, w) => { served(await w.rpc('listActions', [AUTH, { labels: [], limit: 10 }])) },
  listCertificates: async (s, w) => { served(await w.rpc('listCertificates', [AUTH, { certifiers: ['a certifier'], includeFields: true }])) },
  findProvenTxReqs: async (s, w) => { served(await w.rpc('findProvenTxReqs', [AUTH, { txids: ['ab'.repeat(32)] }])) },
  getBalance: async (s, w) => { served(await w.rpc('getBalance', [AUTH, { basket: 'default' }])) },
  getAnalyticsSummary: async (s, w) => { served(await w.rpc('getAnalyticsSummary', [AUTH, { nowMs: Date.now() }])) },
  getBeefForTxid: async (s, w) => { served(await w.rpc('getBeefForTxid', [AUTH, { txid: 'ab'.repeat(32) }])) },
  internalizeAction: async (s, w) => {
    const { tx, txid: of } = payment(n += 2, 2), first = served(await take(w.rpc, tx, [paid(0)]))
    assert.deepEqual([first.accepted, first.isMerge, first.satoshis], [true, false, 1000])
    assert.deepEqual(await rowsOf(s, w.user, of), [[0, 1]])
    // A claim on the transaction the wallet now holds.
    assert.equal(served(await take(w.rpc, tx, [claimed(1)])).isMerge, true)
    assert.deepEqual(await rowsOf(s, w.user, of), [[0, 1], [1, 1]])
    // A call that carries a payment and a claim, in either order.
    for (const outputs of [[paid(0), claimed(1)], [claimed(0), paid(1)]]) {
      const both = payment(n += 2, 2), r = served(await take(w.rpc, both.tx, outputs))
      assert.deepEqual([r.accepted, r.isMerge, r.satoshis], [true, false, 1000])
      assert.deepEqual(await rowsOf(s, w.user, both.txid), [[0, 1], [1, 1]])
    }
  },
  createAction: async (s, w) => {
    const made = served(await create(w.rpc, [await w.coin(n += 2)]))
    assert.equal((await s.first('SELECT status FROM transactions WHERE reference = ?', made.reference)).status, 'unsigned')
  },
  processAction: async (s, w) => {
    const a = await w.action(n += 2)
    served(await process_(w.rpc, a))
    assert.equal((await s.first('SELECT status FROM transactions WHERE reference = ?', a.reference)).status, 'unproven')
  },
  updateTransactionStatusAfterBroadcast: async (s, w) => {
    const a = await w.action(n += 2)
    served(await w.rpc('updateTransactionStatusAfterBroadcast', { txid: a.txid, success: true, notes: [{ what: 'a note' }] }))
    assert.match((await s.first('SELECT history FROM proven_tx_reqs WHERE txid = ?', a.txid)).history, /a note/)
  },
  abortAction: async (s, w) => {
    const coin = await w.coin(n += 2), made = served(await create(w.rpc, [coin]))
    assert.deepEqual(await rowsOf(s, w.user, coin), [[0, 0]])
    assert.equal(served(await w.rpc('abortAction', [AUTH, { reference: made.reference }])).aborted, true)
    assert.deepEqual(await rowsOf(s, w.user, coin), [[0, 1]])
  },
  relinquishOutput: async (s, w) => {
    const coin = await w.coin(n += 2)
    served(await w.rpc('relinquishOutput', [AUTH, { basket: 'default', output: `${coin}.0` }]))
    assert.equal((await s.first('SELECT basket_id FROM outputs WHERE txid = ?', coin)).basket_id, null)
  },
  relinquishCertificate: async (s, w) => {
    const serial = `held ${n += 2}`
    await s.exec("INSERT INTO certificates (user_id, type, serial_number, certifier, subject, revocation_outpoint, signature) VALUES (?, 'a type', ?, 'a certifier', 'a subject', 'an outpoint', 'a signature')", w.user, serial)
    served(await w.rpc('relinquishCertificate', [AUTH, { serialNumber: serial }]))
    assert.equal((await s.first('SELECT is_deleted FROM certificates WHERE serial_number = ?', serial)).is_deleted, 1)
  },
  reserveOutputs: async (s, w) => {
    const coin = await w.coin(n += 2)
    assert.deepEqual(served(await w.rpc('reserveOutputs', [AUTH, { basket: 'default', outputs: [{ txid: coin, vout: 0 }], ttlSeconds: 60 }])).reserved, [`${coin}.0`])
  },
  unreserveOutputs: async (s, w) => {
    const outputs = [{ txid: await w.coin(n += 2), vout: 0 }]
    served(await w.rpc('reserveOutputs', [AUTH, { basket: 'default', outputs, ttlSeconds: 60 }]))
    assert.deepEqual(served(await w.rpc('unreserveOutputs', [AUTH, { basket: 'default', outputs }])).unreserved, [`${outputs[0].txid}.0`])
  },
}
await check('every method the server answers is served at any size to a wallet the store holds, or is a certificate\'s', async () => {
  assert.deepEqual([...Object.keys(SERVED), ...CERTIFICATES].sort(), [...METHODS].sort())
})
// The calls of a caller the server has not seen, by method: each looks up its user.
const asked = (method, identity) => ({
  findOrInsertUser: () => [identity],
  internalizeAction: () => [AUTH, { tx: payment(n += 2, 1).tx, description: 'a payment', labels: [], outputs: [paid(0)] }],
  insertCertificate: () => [AUTH, certificate(n += 2)],
  insertCertificateAuth: () => [AUTH, certificate(n += 2)],
  updateTransactionStatusAfterBroadcast: () => ['ab'.repeat(32), true],
})[method]?.() ?? [AUTH, {}]
const stranger = s => { const key = PrivateKey.fromRandom(); return { rpc: s.session(key), identity: key.toPublicKey().toString() } }
const at = async (s, size, f) => {
  const before = await s.size(size)
  try { await f() } finally { assert.ok(await s.size('real') > before, 'no result carried the size') }
}
const servesAll = async (s, size, what) => {
  const w = await s.wallet()
  for (const [method, f] of Object.entries(SERVED)) await check(`${what}: ${method} of a wallet the store holds is served`, () => NO_USER.includes(method) ? f(s, w) : at(s, size, () => f(s, w)))
  return w
}
// A store that is not full: a new caller, a claim and a certificate are served beside the rest.
const servesEveryCall = async (s, size, what) => {
  const w = await servesAll(s, size, what)
  await check(`${what}: a first-time caller is given its row, by findOrInsertUser and by a read, and its payment is credited`, () => at(s, size, async () => {
    const [a, b, c] = [stranger(s), stranger(s), stranger(s)]
    assert.equal(served(await a.rpc('findOrInsertUser', [a.identity])).isNew, true)
    served(await b.rpc('getBalance', [AUTH, { basket: 'default' }]))
    const { tx, txid: of } = payment(n += 2, 1)
    assert.equal(served(await take(c.rpc, tx, [paid(0)])).satoshis, 1000)
    const users = await Promise.all([a, b, c].map(({ identity }) => s.first('SELECT user_id FROM users WHERE identity_key = ?', identity)))
    assert.ok(users.every(Boolean), 'a caller has no row')
    assert.deepEqual(await rowsOf(s, users[2].user_id, of), [[0, 1]])
  }))
  await check(`${what}: a claim on a transaction the wallet does not hold is served, and a certificate by either name`, () => at(s, size, async () => {
    const { tx, txid: of } = payment(n += 2, 2)
    assert.equal(served(await take(w.rpc, tx, [claimed(0), claimed(1)])).accepted, true)
    assert.deepEqual(await rowsOf(s, w.user, of), [[0, 1], [1, 1]])
    const before = await s.counts()
    for (const method of CERTIFICATES) served(await w.rpc(method, [AUTH, certificate(n += 2)]))
    const now = await s.counts()
    assert.deepEqual([now.certificates - before.certificates, now.certificate_fields - before.certificate_fields], [2, 2])
  }))
}
const refused = async (s, rpc, method, params) => {
  const before = await s.counts(), r = await rpc(method, params)
  assert.deepEqual(r.error, FULL, `${method}: ${JSON.stringify(r).slice(0, 300)}`)
  assert.deepEqual(await s.counts(), before, method)
}

{
  const s = await boot({ STORE_CEILING_BYTES: String(CEILING) })
  try {
    for (const [size, what] of [[CEILING, 'at the ceiling'], [LARGE, 'over the ceiling']]) {
      for (const method of METHODS.filter(m => !NO_USER.includes(m))) {
        await check(`${what}: ${method} of a first-time caller is refused as ERR_STORE_FULL and nothing is written`, () => at(s, size, async () => {
          const { rpc, identity } = stranger(s)
          await refused(s, rpc, method, asked(method, identity))
          assert.equal(await s.first('SELECT user_id FROM users WHERE identity_key = ?', identity), null)
        }))
      }
      const w = await servesAll(s, size, what)
      await check(`${what}: a claim on a transaction the wallet does not hold is refused as ERR_STORE_FULL and nothing is written, no default basket among it`, async () => {
        const { rpc, identity } = stranger(s), { tx } = payment(n += 2, 2)
        served(await rpc('findOrInsertUser', [identity]))
        // Another wallet's holding of the transaction is not this one's.
        served(await take(w.rpc, tx, [paid(0)]))
        await at(s, size, async () => {
          for (const outputs of [[claimed(1)], [claimed(0), claimed(1)], []]) await refused(s, rpc, 'internalizeAction', [AUTH, { tx, description: 'a claim', labels: ['a label'], outputs }])
        })
      })
      for (const method of CERTIFICATES) {
        await check(`${what}: ${method} of a wallet the store holds is refused as ERR_STORE_FULL and nothing is written`, () => at(s, size, () => refused(s, w.rpc, method, [AUTH, certificate(n += 2)])))
      }
      await check(`${what}: createAction of a wallet with no coin is answered as below the ceiling`, async () => {
        const bare = async () => (await create((await s.wallet()).rpc, [])).error
        const below = await bare()
        assert.match(below.message, /Insufficient funds/)
        const { rpc } = await s.wallet()
        await at(s, size, async () => assert.deepEqual((await create(rpc, [])).error, below))
      })
      await check(`${what}: the monitor's pass is written`, () => at(s, size, async () => {
        const a = await w.action(n += 2, 'unproven')
        await s.exec("UPDATE proven_tx_reqs SET status = 'invalid' WHERE txid = ?", a.txid)
        const result = await s.pass()
        assert.equal(result.status_synced, 1, JSON.stringify(result))
        assert.equal((await s.first('SELECT status FROM transactions WHERE reference = ?', a.reference)).status, 'failed')
      }))
    }
    await servesEveryCall(s, CEILING - 1, 'one byte under the ceiling')
    for (const [size, what] of [['absent', 'missing'], [null, 'null'], ['3500000000', 'a text']]) await servesEveryCall(s, size, `under a ceiling, the size ${what}`)
  } finally { await s.mf.dispose() }
}
{
  const s = await boot()
  try { await servesEveryCall(s, LARGE, 'no ceiling set') } finally { await s.mf.dispose() }
}
await check('the ceiling is the same written as a number; a value that names none is no ceiling', async () => {
  for (const [value, full] of [[CEILING, true], ['3.5 GB', false], ['0', false]]) {
    const s = await boot({ STORE_CEILING_BYTES: value })
    try {
      const { rpc, identity } = stranger(s)
      await at(s, LARGE, async () => full ? refused(s, rpc, 'findOrInsertUser', [identity]) : served(await rpc('findOrInsertUser', [identity])))
    } finally { await s.mf.dispose() }
  }
})
console.log(`Store size witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
