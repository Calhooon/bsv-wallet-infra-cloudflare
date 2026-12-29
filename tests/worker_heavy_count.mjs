// How often one address may have this server run large scripts, on the compiled
// Worker, fully local: a call that can have it run more than 16,384 bytes of scripts
// is counted by the caller's address in one of two classes (RATE_LIMIT_MEDIUM, at most
// 102,400 bytes; RATE_LIMIT_LARGE, more). A smaller call is never counted when its
// scripts are ordinary operations, at most 1,024 of them; any other is counted by
// RATE_LIMIT_MEDIUM, by what it has run on each road. The limits are wrangler.toml's; the period
// here is the binding's 10 seconds, so a window passes inside a check.
//
// worker-build --release
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js \
// BSV_SDK_MODULE=<@bsv/sdk>/dist/esm/mod.js node tests/worker_heavy_count.mjs
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
import { postedTxid } from './support/posted_txid.mjs'

const { Miniflare } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')
const { AuthFetch, ProtoWallet, PrivateKey, Transaction, P2PKH, LockingScript, UnlockingScript, TransactionSignature } = await import(process.env.BSV_SDK_MODULE ?? '@bsv/sdk')

const wrangler = readFileSync('wrangler.toml', 'utf8')
const limitOf = name => {
  const m = wrangler.match(new RegExp(`name = "${name}"[\\s\\S]*?simple = \\{ limit = (\\d+), period = (\\d+) \\}`))
  assert.ok(m, `wrangler.toml declares no ${name}`)
  return { limit: Number(m[1]), period: Number(m[2]) }
}
const MEDIUM = limitOf('RATE_LIMIT_MEDIUM'), LARGE = limitOf('RATE_LIMIT_LARGE')
assert.deepEqual([MEDIUM, LARGE], [{ limit: 30, period: 60 }, { limit: 1, period: 60 }])
const PERIOD = 10
const UNCOUNTED = 16_384, MEDIUM_MAX = 102_400, LARGEST = 614_400

// ---- transactions and payments ----------------------------------------------
const sha = b => createHash('sha256').update(b).digest()
const hash = b => sha(sha(b))
const display = h => Buffer.from(h).reverse().toString('hex')
const txidOf = raw => display(hash(raw))
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b }
const varint = n => {
  if (n < 0xfd) return Buffer.from([n])
  if (n < 0x10000) { const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(n, 1); return b }
  return Buffer.concat([Buffer.from([0xfe]), u32(n)])
}
// One input, output 0 of 1,000 satoshis locked by OP_1, and a data output of `data` bytes.
const rawTx = (prev, data) => {
  const sats = Buffer.alloc(8); sats.writeBigUInt64LE(1000n)
  const carrier = Buffer.concat([Buffer.from([0x00, 0x6a, 0x4e]), u32(data), Buffer.alloc(data, 0x5a)])
  return Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff),
    Buffer.from([2]), sats, Buffer.from([1, 0x51]), Buffer.alloc(8), varint(carrier.length), carrier, u32(0)])
}
let made = 0
const prevOf = () => hash(u32(++made))
const rootAt = new Map()
const HEIGHT = 800000
// A BEEF of `raw` alone, proven at a height of its own.
const proven = raw => {
  const height = HEIGHT + ++made
  rootAt.set(height, display(hash(raw)))
  return Buffer.concat([u32(0xefbe0002), Buffer.from([1]), varint(height), Buffer.from([1, 1, 0, 2]), hash(raw),
    Buffer.from([1, 1, 0]), raw])
}
// An AtomicBEEF of exactly `size` bytes: one proven transaction.
const payment = size => {
  const prev = prevOf()
  const make = data => { const raw = rawTx(prev, data); return Buffer.concat([u32(0x01010101), hash(raw), proven(raw)]) }
  const beef = make(size - 200 + (size - make(size - 200).length))
  assert.equal(beef.length, size)
  return beef
}

// ---- the Worker ---------------------------------------------------------------
const posts = []
const logs = []
const outbound = async request => {
  const url = new URL(request.url)
  const json = body => new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } })
  if (request.method === 'POST') posts.push(url.host + url.pathname)
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
    return json({ status: 'success', value: { merkleRoot: rootAt.get(height) ?? '00'.repeat(32), height } })
  }
  if (url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    let body = null
    try { body = Buffer.from(await request.arrayBuffer()) } catch { /* the race's loser, cancelled */ }
    return json({ txid: postedTxid(body), txStatus: 'SEEN_ON_NETWORK' })
  }
  // The network holds every payment a door takes, at rest too.
  if (url.host === 'api.whatsonchain.com' && url.pathname.endsWith('/txs/status') && request.method === 'POST') {
    return json(JSON.parse(await request.text()).txids.map(txid => ({ txid })))
  }
  return new Response('not found', { status: 404 })
}
const BUCKET = 'heavy-beefs'
const worker = {
  modules: true,
  scriptPath: resolve('build/worker/shim.mjs'),
  modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
  compatibilityDate: '2024-01-01',
  bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', BROADCASTER: 'arc', BEEF_AT_REST_BUCKET: BUCKET },
  d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS', 'BEEF_AT_REST'],
  outboundService: outbound,
}
const shared = { host: '127.0.0.1', port: 0, handleStructuredLogs: ({ message }) => { logs.push(String(message).trim()) } }
const RATELIMITS = {
  RATE_LIMIT_MEDIUM: { simple: { limit: MEDIUM.limit, period: PERIOD } },
  RATE_LIMIT_LARGE: { simple: { limit: LARGE.limit, period: PERIOD } },
}
const boot = async options => {
  const mf = new Miniflare({ ...shared, ...options })
  const base = await mf.ready
  const db = await mf.getD1Database('DB')
  for (const name of readdirSync('migrations').filter(n => n.endsWith('.sql')).sort()) {
    // D1.exec splits on newlines; let SQLite find the complete statements.
    const split = spawnSync('python3', ['-c', `import json, sqlite3, sys
statements, pending = [], ''
for char in sys.stdin.read():
 pending += char
 if char == ';' and sqlite3.complete_statement(pending):
  statements.append(pending); pending = ''
print(json.dumps(statements))`], { input: readFileSync('migrations/' + name, 'utf8'), encoding: 'utf8' })
    assert.equal(split.status, 0, split.stderr)
    await db.batch(JSON.parse(split.stdout).map(sql => db.prepare(sql)))
  }
  return { mf, base, db }
}
let id = 0
// A caller: an identity key at an address. `headers` are the latest answer's as they arrived.
const callerAt = (base, address, key = PrivateKey.fromRandom()) => {
  const me = { key, identity: key.toPublicKey().toString(), headers: null }
  const client = new AuthFetch(new ProtoWallet(key), undefined, undefined, undefined, {}, async (url, init = {}) => {
    const headers = new Headers(init.headers)
    headers.set('CF-Connecting-IP', address)
    const response = await fetch(url, { ...init, headers })
    me.headers = response.headers
    return response
  })
  me.call = async (method, params) => {
    const response = await client.fetch(new URL('/', base).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })
    return { status: response.status, body: JSON.parse(await response.text()) }
  }
  me.internalize = beef => me.call('internalizeAction', [{}, { ...(Buffer.isBuffer(beef) ? { tx: beef.toString('hex') } : { beefAtRest: beef }), outputs: [{ outputIndex: 0, protocol: 'basket insertion', insertionRemittance: { basket: 'heavy' } }], description: 'a payment', labels: [], seekPermission: false }])
  return me
}
const judged = r => { assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 400)); assert.ok('result' in r.body, JSON.stringify(r.body).slice(0, 400)) }
const accepted = r => { judged(r); assert.equal(r.body.result.accepted, true) }
const WAIT = { status: 'error', code: 'ERR_RATE_LIMITED', description: 'Not judged yet: wait 60 seconds and present the same payment again. This is no verdict on the payment; do not pay again.' }
const waits = (me, address, r, { limit, period }) => {
  assert.equal(r.status, 429, JSON.stringify(r.body).slice(0, 400))
  assert.deepEqual(r.body, WAIT)
  const name = `${limit}-in-1min`
  const pk = Buffer.from(sha(address).toString('hex').slice(0, 12)).toString('base64')
  assert.deepEqual(['ratelimit', 'ratelimit-policy', 'retry-after'].map(h => me.headers.get(h)),
    [`"${name}"; r=0; t=${period}`, `"${name}"; q=${limit}; w=${period}; pk=:${pk}:`, '60'])
}
// The limiter's window is aligned to its period: wait for one with `ms` left.
const sleep = ms => new Promise(r => setTimeout(r, ms))
const left = () => PERIOD * 1000 - Date.now() % (PERIOD * 1000)
const windowWith = async ms => { if (left() < ms) await sleep(left() + 50) }
const nextWindow = () => sleep(left() + 50)

// ---- payments by their scripts --------------------------------------------------
const OP_TRUE = Buffer.from([0x51])
// OP_1 OP_1 OP_MUL: one operation off the list, and it passes.
const OFF_LIST = Buffer.from([0x51, 0x51, 0x95])
const nops = n => Buffer.concat([Buffer.alloc(n, 0x61), OP_TRUE])
// `rounds` of OP_2DUP OP_2DROP, 3 each, over two elements, then an OP_DROP: 3 * rounds + 1, and it passes.
const copies = rounds => Buffer.concat([OP_TRUE, OP_TRUE, Buffer.from('6e6d'.repeat(rounds), 'hex'), Buffer.from([0x75])])
const lockScript = b => LockingScript.fromBinary([...b])
const coinbaseLike = outputs => {
  const t = new Transaction()
  t.addInput({ sourceTXID: display(prevOf()), sourceOutputIndex: 0, unlockingScript: new UnlockingScript(), sequence: 0xffffffff })
  for (const lock of outputs) t.addOutput({ satoshis: 1000, lockingScript: lock })
  return t
}
// `inputs` ({ lock, unlock? }) as a payment: a proven root pays each lock and the subject spends
// them; with `middle`, the root pays an unproven parent and that parent pays each lock.
const pay = (inputs, middle = false) => {
  const locks = inputs.map(i => i.lock)
  const root = coinbaseLike(middle ? [lockScript(OP_TRUE)] : locks)
  let parent = root
  if (middle) {
    parent = new Transaction()
    parent.addInput({ sourceTransaction: root, sourceOutputIndex: 0, unlockingScript: new UnlockingScript(), sequence: 0xffffffff })
    for (const lock of locks) parent.addOutput({ satoshis: 0, lockingScript: lock })
  }
  const subject = new Transaction()
  inputs.forEach(({ unlock }, vout) => subject.addInput({ sourceTransaction: parent, sourceOutputIndex: vout, unlockingScript: new UnlockingScript(), sequence: 0xffffffff, unlock }))
  subject.addOutput({ satoshis: 0, lockingScript: lockScript(OP_TRUE) })
  subject.inputs.forEach((input, vin) => { if (input.unlock) input.unlockingScript = input.unlock(subject, vin) })
  const raw = t => Buffer.from(t.toBinary())
  return { root: raw(root), parent: raw(parent), child: raw(subject), middle: middle ? raw(parent) : null }
}
const over = lock => pay([{ lock: lockScript(lock) }])
// The input BEEF of a payment (without its subject), and the whole as an AtomicBEEF.
const inputBeef = ({ root, middle }) => {
  const beef = proven(root)
  if (!middle) return beef
  // The one BUMP, then two transactions: the root naming it, and the parent.
  const at = beef.length - root.length - 3
  return Buffer.concat([beef.subarray(0, at), Buffer.from([2]), beef.subarray(at + 1), Buffer.from([0]), middle])
}
const whole = p => {
  const beef = inputBeef(p)
  const at = beef.length - p.root.length - 3 - (p.middle ? p.middle.length + 1 : 0)
  return Buffer.concat([u32(0x01010101), hash(p.child), beef.subarray(0, at), Buffer.from([p.middle ? 3 : 2]), beef.subarray(at + 1), Buffer.from([0]), p.child])
}
const spending = lock => whole(over(lock))
const owner = PrivateKey.fromRandom(), others = [PrivateKey.fromRandom(), PrivateKey.fromRandom()]
const SIGHASH = TransactionSignature.SIGHASH_ALL | TransactionSignature.SIGHASH_FORKID
const signed = (key, subject, vin) => {
  const { sourceTransaction, sourceOutputIndex, sequence } = subject.inputs[vin]
  const source = sourceTransaction.outputs[sourceOutputIndex]
  const preimage = TransactionSignature.format({ sourceTXID: sourceTransaction.id('hex'), sourceOutputIndex, sourceSatoshis: source.satoshis, transactionVersion: subject.version, otherInputs: subject.inputs.filter((_, i) => i !== vin), inputIndex: vin, outputs: subject.outputs, inputSequence: sequence, subscript: source.lockingScript, lockTime: subject.lockTime, scope: SIGHASH })
  const s = key.sign([...sha(Buffer.from(preimage))])
  return Buffer.from(new TransactionSignature(s.r, s.s, SIGHASH).toChecksigFormat())
}
const push = b => Buffer.concat([b.length < 0x4c ? Buffer.from([b.length]) : b.length < 0x100 ? Buffer.from([0x4c, b.length]) : Buffer.from([0x4d, b.length & 0xff, b.length >> 8]), b])
const unlockScript = (...pushes) => UnlockingScript.fromBinary([...Buffer.concat(pushes)])
const publicKey = key => Buffer.from(key.toPublicKey().encode(true))
const toKey = Buffer.from(new P2PKH().lock(owner.toPublicKey().toHash()).toBinary())
const byKey = { unlock: (t, vin) => unlockScript(push(signed(owner, t, vin)), push(publicKey(owner))) }
// Each kind of payment that is never counted, no payment twice, the largest of at most `room` bytes.
const ordinaryPayments = (room = UNCOUNTED) => {
  const keyed = (n, middle) => pay(Array.from({ length: n }, () => ({ lock: lockScript(toKey), ...byKey })), middle)
  // The most inputs that fit.
  const most = middle => { for (let n = 90; ; n--) { const p = keyed(n, middle); if (whole(p).length <= room) return [n, p] } }
  const [[full, fullProven], [fullOver, fullUnproven]] = [most(false), most(true)]
  assert.ok(full >= 85 && fullOver >= 85, `${full} ${fullOver}`)
  const multisig = Buffer.concat([Buffer.from([0x52]), ...[owner, ...others].map(k => push(publicKey(k))), Buffer.from([0x53, 0xae])])
  const token = Buffer.concat([push(publicKey(owner)), Buffer.from([0xac]), push(Buffer.alloc(4, 1)), push(Buffer.alloc(300, 2)), push(Buffer.alloc(71, 3)), Buffer.from([0x6d, 0x75])])
  const envelope = Buffer.concat([toKey, Buffer.from([0x00, 0x63]), push(Buffer.from('ord')), Buffer.from([0x51]), push(Buffer.from('text/plain')), Buffer.from([0x00]), push(Buffer.alloc(2000, 0x41)), Buffer.from([0x68])])
  return [
    { name: '1 input over a proven parent', ...keyed(1, false) }, { name: '1 input over an unproven parent', ...keyed(1, true) },
    { name: '5 inputs over a proven parent', ...keyed(5, false) }, { name: '5 inputs over an unproven parent', ...keyed(5, true) },
    { name: `${full} inputs over a proven parent`, ...fullProven }, { name: `${fullOver} inputs over an unproven parent`, ...fullUnproven },
    { name: 'a 2 of 3 multi-signature', ...pay([{ lock: lockScript(multisig), unlock: (t, vin) => unlockScript(Buffer.from([0]), push(signed(owner, t, vin)), push(signed(others[0], t, vin))) }]) },
    { name: 'a token pushed and dropped', ...pay([{ lock: lockScript(token), unlock: (t, vin) => unlockScript(push(signed(owner, t, vin))) }]) },
    { name: "an inscription's envelope", ...pay([{ lock: lockScript(envelope), ...byKey }]) },
  ]
}
const upload = async (bucket, who, beef) => {
  const key = `small-${++made}`
  const object = await bucket.put(key, new Uint8Array(beef), { customMetadata: { 'recipient-identity-key': who.identity } })
  return { r2Key: key, size: beef.length, etag: object.etag, bucket: BUCKET }
}
// The roads a caller's payment is judged on.
const COMPANION = 'as a sendWith companion'
const ROADS = ['inline', 'at rest', 'processAction over its input BEEF', 'processAction over the stored parents', COMPANION, 'a status call']
// A companion is weighed with the action that sends it: 500 bytes are left for that.
const roomOn = road => road === COMPANION ? UNCOUNTED - 500 : UNCOUNTED
let ref = 0
// The caller's own rows for the subject of `p`: its stored parents, their proof held, or its input BEEF.
const stored = async ({ user, exec }, p, status, beef, withRaw) => {
  const reference = `ordinary-${++ref}`
  const txid = txidOf(p.child)
  if (!beef) {
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'parent', ?, ?)", user, `parent-${reference}`, txidOf(p.parent), p.parent)
    await exec('INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, ?)', txidOf(p.parent), HEIGHT, '00'.repeat(32), txidOf(p.parent), Buffer.from([0]), p.parent)
  }
  await exec('INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, input_beef) VALUES (?, ?, ?, 1, ?, ?, ?, ?)', user, reference, status, 'an action', withRaw ? txid : null, withRaw ? p.child : null, beef ? inputBeef(p) : null)
  return { reference, txid }
}
const ownAction = async (at, p, beef = true) => {
  const { reference, txid } = await stored(at, p, 'unsigned', beef, false)
  return (more = {}) => at.me.call('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: !beef, isDelayed: false, reference, txid, rawTx: [...p.child], sendWith: [], ...more }])
}
const heldTx = async (at, p) => {
  const { txid } = await stored(at, p, 'nosend', true, true)
  await at.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, input_beef, status) VALUES (?, ?, ?, 'nosend')", txid, p.child, inputBeef(p))
  return txid
}
// The payment `p` ready to be judged on `road`: what makes the call.
const onRoad = async (at, road, p) => {
  if (road === 'inline') return () => at.me.internalize(whole(p))
  if (road === 'at rest') { const r = await at.atRestFor(at.me, whole(p)); return () => at.me.internalize(r) }
  if (road === 'processAction over its input BEEF') return ownAction(at, p)
  if (road === 'processAction over the stored parents') return ownAction(at, p, false)
  if (road === COMPANION) { const held = await heldTx(at, p); const own = await ownAction(at, over(OP_TRUE)); return () => own({ isSendWith: true, sendWith: [held] }) }
  const { txid } = await stored(at, p, 'sending', false, true)
  await at.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'sending')", txid, p.child)
  return () => at.me.call('updateTransactionStatusAfterBroadcast', [txid, false, { notes: [] }])
}
let failed = 0, ran = 0
const check = async (name, f) => { ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }

const { mf, base, db } = await boot({ ...worker, ratelimits: RATELIMITS })
try {
  const blobs = await mf.getR2Bucket('BLOBS'), atRest = await mf.getR2Bucket('BEEF_AT_REST')
  const exec = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).run()
  // Every table's rows (a column of bytes by its length), and the store's keys.
  const state = async () => {
    const tables = (await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").all()).results.map(r => r.name)
    const out = { blobs: (await blobs.list()).objects.map(o => `${o.key} ${o.etag}`).sort() }
    for (const t of tables.sort()) {
      const columns = (await db.prepare(`SELECT name, type FROM pragma_table_info('${t}')`).all()).results
        .map(c => /BLOB/i.test(c.type) ? `length("${c.name}") AS "${c.name}"` : `"${c.name}"`)
      const { results } = await db.prepare(`SELECT ${columns.join(', ')} FROM "${t}"`).all()
      out[t] = `${results.length} rows, ${sha(JSON.stringify(results)).toString('hex')}`
    }
    return out
  }
  // `f` meets the wait, and nothing is written or sent by it.
  const waitsAndWritesNothing = async (me, address, limit, f) => {
    const before = await state(), sent = posts.length
    const r = await f()
    waits(me, address, r, limit)
    assert.deepEqual(await state(), before)
    assert.equal(posts.length, sent, 'something was sent')
  }
  const atRestFor = (me, beef) => upload(atRest, me, beef)
  const userOf = async me => (await me.call('findOrInsertUser', [me.identity])).body.result.user.userId
  const idOf = async reference => (await db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(reference).first()).transaction_id
  // An action to be signed: a parent of `data` bytes of data, its child, and the parent proven
  // in the action's input BEEF (`beef`) or stored as the caller's own transaction.
  const action = async (user, data, beef) => {
    const parent = rawTx(prevOf(), data), child = rawTx(hash(parent), 1), reference = `action-${++made}`
    if (!beef) await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'parent', ?, ?)", user, `parent-${reference}`, txidOf(parent), parent)
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, input_beef) VALUES (?, ?, 'unsigned', 1, 'an action', ?)", user, reference, beef ? proven(parent) : null)
    return { child, reference, txid: txidOf(child) }
  }
  const process = (me, a, more = {}) => me.call('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: a.reference, txid: a.txid, rawTx: [...a.child], sendWith: [], ...more }])
  // A held transaction of the caller's, its input BEEF in its request's row or in the bucket.
  const companion = async (user, data, inBucket) => {
    const parent = rawTx(prevOf(), data), child = rawTx(hash(parent), 1), txid = txidOf(child), beef = proven(parent)
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'nosend', 1, 'held', ?, ?)", user, `held-${++made}`, txid, child)
    await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, input_beef, status) VALUES (?, ?, ?, 'nosend')", txid, child, inBucket ? null : beef)
    if (inBucket) {
      const req = (await db.prepare('SELECT proven_tx_req_id AS id FROM proven_tx_reqs WHERE txid = ?').bind(txid).first()).id
      await blobs.put(`proven_tx_reqs/${req}/input_beef`, new Uint8Array(beef))
    }
    return txid
  }

  await check('GET / names four limits, each bound or absent', async () => {
    const { rate_limits } = await (await fetch(new URL('/', base))).json()
    assert.deepEqual(rate_limits, { RATE_LIMIT_IP: 'absent', RATE_LIMIT_IDENTITY: 'absent', RATE_LIMIT_MEDIUM: 'bound', RATE_LIMIT_LARGE: 'bound' })
  })

  await check('a call of 16,384 bytes or less is never counted: more in a row than either limit, all judged', async () => {
    const me = callerAt(base, '198.51.100.1')
    await windowWith(8000)
    for (let i = 0; i < MEDIUM.limit + 2; i++) accepted(await me.internalize(payment(UNCOUNTED)))
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
  })

  await check('the largest payment is judged once a window for any address; the second waits; after the wait the same payment is judged', async () => {
    const me = callerAt(base, '198.51.100.2'), other = callerAt(base, '198.51.100.3')
    const second = payment(LARGEST), third = payment(LARGEST)
    await windowWith(8000)
    accepted(await me.internalize(payment(LARGEST)))
    await waitsAndWritesNothing(me, '198.51.100.2', LARGE, () => me.internalize(second))
    accepted(await other.internalize(third))
    await nextWindow()
    accepted(await me.internalize(second))
  })

  await check('a payment at rest is counted by its size: the second large one waits, and is judged after the wait', async () => {
    const me = callerAt(base, '198.51.100.4')
    const upload = async (key, beef) => {
      const object = await atRest.put(key, new Uint8Array(beef), { customMetadata: { 'recipient-identity-key': me.identity } })
      return { r2Key: key, size: beef.length, etag: object.etag, bucket: BUCKET }
    }
    const first = await upload('first', payment(LARGEST)), second = await upload('second', payment(MEDIUM_MAX + 1))
    await windowWith(6000)
    accepted(await me.internalize(first))
    await waitsAndWritesNothing(me, '198.51.100.4', LARGE, () => me.internalize(second))
    await nextWindow()
    accepted(await me.internalize(second))
  })

  await check('a caller that asks again every two seconds inside the wait is judged in the next window', async () => {
    const me = callerAt(base, '198.51.100.5')
    const again = payment(MEDIUM_MAX + 1)
    await nextWindow()
    const opened = Date.now()
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    let waited = 0, r = await me.internalize(again)
    while (r.status === 429 && Date.now() - opened < 2 * PERIOD * 1000) { waited++; await sleep(2000); r = await me.internalize(again) }
    accepted(r)
    assert.ok(waited >= 2, `waited ${waited} times`)
    assert.ok(Date.now() - opened < (PERIOD + 4) * 1000, `judged after ${Date.now() - opened} ms`)
  })

  await check('a fresh identity does not reset its address, and a wait writes no user row; an IPv6 address is its /56', async () => {
    await windowWith(6000)
    accepted(await callerAt(base, '198.51.100.6').internalize(payment(MEDIUM_MAX + 1)))
    const fresh = callerAt(base, '198.51.100.6')
    await waitsAndWritesNothing(fresh, '198.51.100.6', LARGE, () => fresh.internalize(payment(MEDIUM_MAX + 1)))
    assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM users WHERE identity_key = ?').bind(fresh.identity).first('n'), 0)
    accepted(await callerAt(base, '2001:db8:1234:5601::1').internalize(payment(MEDIUM_MAX + 1)))
    const near = callerAt(base, '2001:db8:1234:56ff::2')
    waits(near, '2001:db8:1234:5600::/56', await near.internalize(payment(MEDIUM_MAX + 1)), LARGE)
  })

  await check('thirty medium calls are judged and the thirty-first waits; a large call is still judged', async () => {
    const me = callerAt(base, '198.51.100.7')
    const payments = Array.from({ length: MEDIUM.limit + 1 }, (_, i) => payment(i % 2 ? MEDIUM_MAX : UNCOUNTED + 1))
    await windowWith(9500)
    for (const p of payments.slice(0, MEDIUM.limit)) accepted(await me.internalize(p))
    await waitsAndWritesNothing(me, '198.51.100.7', MEDIUM, () => me.internalize(payments.at(-1)))
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
  })

  await check('a large wait does not stop a medium call or a small one', async () => {
    const me = callerAt(base, '198.51.100.8')
    await windowWith(6000)
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    waits(me, '198.51.100.8', await me.internalize(payment(MEDIUM_MAX + 1)), LARGE)
    accepted(await me.internalize(payment(MEDIUM_MAX)))
    accepted(await me.internalize(payment(UNCOUNTED)))
  })

  await check('a call refused before any script runs is not counted: over the payment figure, or not a BEEF', async () => {
    const me = callerAt(base, '198.51.100.9')
    await windowWith(6000)
    const over = await me.internalize(payment(LARGEST + 1))
    assert.equal(over.body.error?.data?.code, 'ERR_PAYMENT_SIZE', JSON.stringify(over.body).slice(0, 400))
    const unread = await me.internalize(payment(MEDIUM_MAX + 2).subarray(0, MEDIUM_MAX + 1))
    assert.equal(unread.body.error?.code, -32602, JSON.stringify(unread.body).slice(0, 400))
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
  })

  await check('processAction is weighed with its stored ancestry, in its input BEEF or in the parents it spends; a wait leaves the action as it was', async () => {
    const me = callerAt(base, '198.51.100.10')
    const user = await userOf(me)
    const whole = await action(user, MEDIUM_MAX, true), local = await action(user, MEDIUM_MAX, false), small = await action(user, 1, false)
    await windowWith(6000)
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    await waitsAndWritesNothing(me, '198.51.100.10', LARGE, () => process(me, whole))
    await waitsAndWritesNothing(me, '198.51.100.10', LARGE, () => process(me, local, { isNoSend: true }))
    judged(await process(me, small, { isNoSend: true }))
    await nextWindow()
    judged(await process(me, whole))
    waits(me, '198.51.100.10', await process(me, local, { isNoSend: true }), LARGE)
    await nextWindow()
    judged(await process(me, local, { isNoSend: true }))
  })

  await check('a processAction refused by its output check is not counted', async () => {
    const me = callerAt(base, '198.51.100.15')
    const user = await userOf(me)
    // Output 0 as the action was created: its script is `script`; the signed one is OP_1.
    const created = async (a, script) => {
      await exec("INSERT INTO outputs (user_id, transaction_id, vout, satoshis, provided_by, purpose, type, locking_script, script_length) VALUES (?, ?, 0, 1000, 'you', '', 'custom', ?, 1)", user, await idOf(a.reference), Buffer.from([script]))
      return a
    }
    const local = await created(await action(user, MEDIUM_MAX, false), 0x52), whole = await created(await action(user, MEDIUM_MAX, true), 0x52)
    const small = await created(await action(user, 1, true), 0x52), held = await companion(user, MEDIUM_MAX, false)
    const passes = await created(await action(user, MEDIUM_MAX, false), 0x51), next = await created(await action(user, MEDIUM_MAX, false), 0x51)
    const refused = async (a, more) => {
      const before = await state(), sent = posts.length
      const r = await process(me, a, more)
      assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 400))
      assert.equal(r.body.error?.code, -32602, JSON.stringify(r.body).slice(0, 400))
      assert.ok(r.body.error.message.includes('rawTx output locking script for vout 0 not equal to expected output script.'), r.body.error.message)
      assert.deepEqual(await state(), before)
      assert.equal(posts.length, sent, 'something was sent')
    }
    await windowWith(8000)
    await refused(local, { isNoSend: true })
    await refused(local, { isDelayed: true })
    await refused(local)
    await refused(whole)
    await refused(small, { isSendWith: true, sendWith: [held] })
    judged(await process(me, passes, { isNoSend: true }))
    await waitsAndWritesNothing(me, '198.51.100.15', LARGE, () => process(me, next, { isNoSend: true }))
  })

  await check('sendWith is weighed whole: every companion with its input BEEF, and a name as often as it is named', async () => {
    const me = callerAt(base, '198.51.100.11')
    const user = await userOf(me)
    const a = await action(user, 1, true)
    const held = [await companion(user, 40_000, false), await companion(user, 40_000, true), await companion(user, 40_000, false)]
    await windowWith(6000)
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    await waitsAndWritesNothing(me, '198.51.100.11', LARGE, () => process(me, a, { isSendWith: true, sendWith: held }))
    await waitsAndWritesNothing(me, '198.51.100.11', LARGE, () => process(me, a, { isSendWith: true, sendWith: [held[1], held[1], held[1]] }))
    judged(await process(me, a, { isSendWith: true, sendWith: [held[1]] }))
  })

  await check('a status call is weighed by the stored transaction and the stored parents it spends; a wait writes no note', async () => {
    const me = callerAt(base, '198.51.100.12')
    const user = await userOf(me)
    // A sent transaction of the caller's; `bucket`: its bytes in the bucket, its request's row kept or not.
    const sent = async (parentData, childData, bucket = false, request = true) => {
      const parent = rawTx(prevOf(), parentData), child = rawTx(hash(parent), childData), txid = txidOf(child), reference = `sent-${++made}`
      await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'parent', ?, ?)", user, `parent-${reference}`, txidOf(parent), parent)
      await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'sending', 1, 'sent', ?, ?)", user, reference, txid, bucket ? null : child)
      if (bucket) await blobs.put(`transactions/${await idOf(reference)}/raw_tx`, new Uint8Array(child))
      if (request) await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'sending')", txid, child)
      return txid
    }
    const status = (txid, success) => me.call('updateTransactionStatusAfterBroadcast', [txid, success, { notes: [{ what: 'a note' }] }])
    const byParent = await sent(MEDIUM_MAX, 1), byBoth = await sent(60_000, 60_000)
    const small = await sent(1, 5_000, true), alone = await sent(1, 5_000, true, false), largeAlone = await sent(1, MEDIUM_MAX, true, false)
    await windowWith(6000)
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    await waitsAndWritesNothing(me, '198.51.100.12', LARGE, () => status(byParent, false))
    await waitsAndWritesNothing(me, '198.51.100.12', LARGE, () => status(byBoth, false))
    // Its bytes in the bucket alone: weighed by their length.
    await waitsAndWritesNothing(me, '198.51.100.12', LARGE, () => status(largeAlone, false))
    judged(await status(alone, false))
    judged(await status(small, false))
    // A result `true` runs no script.
    judged(await status(byBoth, true))
    judged(await status(small, true))
    await exec('INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, ?)', byBoth, HEIGHT, '00'.repeat(32), byBoth, Buffer.from([0]), Buffer.from([0]))
    judged(await status(byBoth, true))
    judged(await status(byBoth, false))
    await nextWindow()
    // Nor does it use the address's count: the large call after it is judged, and the next one waits.
    judged(await status(byParent, true))
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    await waitsAndWritesNothing(me, '198.51.100.12', LARGE, () => status(byParent, false))
    await nextWindow()
    judged(await status(byParent, false))
    const history = (await db.prepare('SELECT history FROM proven_tx_reqs WHERE txid = ?').bind(byParent).first()).history
    assert.equal(JSON.parse(history).notes.filter(n => n.what === 'a note').length, 2)
  })

  await check('GET / says what is counted', async () => {
    const { counted } = await (await fetch(new URL('/', base))).json()
    assert.equal(counted, "A call of at most 16384 bytes whose scripts are ordinary operations, at most 1024 of them, is never counted. Any other is counted by the caller's address: 30 a minute up to 102400 bytes, 1 a minute above. Over a count the answer is 429 ERR_RATE_LIMITED: wait 60 seconds and present the same call again.")
  })

  await check('a small call whose scripts are not ordinary is counted: thirty are judged and the thirty-first waits, inline and at rest; an ordinary one is still judged', async () => {
    const me = callerAt(base, '198.51.100.20')
    accepted(await me.internalize(payment(200)))
    const forms = [spending(OFF_LIST), await atRestFor(me, spending(OFF_LIST))]
    await windowWith(9500)
    for (let i = 0; i < MEDIUM.limit; i++) accepted(await me.internalize(forms[i % 2]))
    for (const form of forms) await waitsAndWritesNothing(me, '198.51.100.20', MEDIUM, () => me.internalize(form))
    accepted(await me.internalize(spending(OP_TRUE)))
    await nextWindow()
    accepted(await me.internalize(forms[0]))
  })

  await check("a new caller's small call that waits writes nothing, its user row included, inline and at rest; judged after the wait, the row is there; an ordinary call and a refused one are answered as ever", async () => {
    const address = '198.51.100.23', me = callerAt(base, address)
    accepted(await me.internalize(payment(200)))
    const counted = spending(OFF_LIST), again = spending(OFF_LIST)
    const inline = callerAt(base, address), stored = callerAt(base, address)
    const waiting = [[inline, spending(OFF_LIST)], [stored, await atRestFor(stored, spending(OFF_LIST))]]
    const plain = callerAt(base, address), plainStored = callerAt(base, address)
    const served = [[plain, spending(OP_TRUE)], [plainStored, await atRestFor(plainStored, spending(OP_TRUE))]]
    const cut = callerAt(base, address), absent = callerAt(base, address)
    const refused = [[cut, counted.subarray(0, counted.length - 1)], [absent, { ...await atRestFor(absent, counted), r2Key: 'no-such-key' }]]
    const rows = who => db.prepare('SELECT COUNT(*) AS n FROM users WHERE identity_key = ?').bind(who.identity).first('n')
    await windowWith(9500)
    const opened = Math.floor(Date.now() / (PERIOD * 1000))
    for (let i = 0; i < MEDIUM.limit; i++) accepted(await me.internalize(again))
    for (const [who, form] of waiting) {
      await waitsAndWritesNothing(who, address, MEDIUM, () => who.internalize(form))
      assert.equal(await rows(who), 0)
    }
    for (const [who, form] of served) { accepted(await who.internalize(form)); assert.equal(await rows(who), 1) }
    for (const [who, form] of refused) {
      const { status, body } = await who.internalize(form)
      assert.deepEqual([status, body.error?.code], [200, -32602], JSON.stringify(body).slice(0, 400))
      assert.equal(await rows(who), 1)
    }
    assert.equal(Math.floor(Date.now() / (PERIOD * 1000)), opened, 'the calls passed a window')
    await nextWindow()
    for (const [who, form] of waiting) { accepted(await who.internalize(form)); assert.equal(await rows(who), 1) }
  })

  await check('forty ordinary payments in one window are judged, on every road', async () => {
    const me = callerAt(base, '198.51.100.21')
    const user = await userOf(me)
    const shapes = Array.from({ length: 5 }, () => ordinaryPayments(roomOn(COMPANION))).flat().slice(0, 40)
    const calls = []
    for (const [i, shape] of shapes.entries()) calls.push(await onRoad({ me, user, exec, atRestFor }, ROADS[i % ROADS.length], shape))
    await windowWith(9800)
    const opened = Math.floor(Date.now() / (PERIOD * 1000))
    for (const call of calls) judged(await call())
    assert.equal(Math.floor(Date.now() / (PERIOD * 1000)), opened, 'the calls passed a window')
  })

  // A small call whose scripts are not ordinary and that carries, with no proof, a transaction of
  // the node's confiscation form: its own (`itself`), or one it spends beside the coin off the list.
  // Every road is asked in the same window, each from an address of its own.
  const FORM = Buffer.from([0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x78])
  const carrying = itself => {
    if (itself) {
      const p = over(OFF_LIST), at = p.child.length - 4 - 1 - 1
      assert.deepEqual([p.child[at], p.child[at + 1]], [1, 0x51])
      const child = Buffer.concat([p.child.subarray(0, at), Buffer.from([FORM.length]), FORM, u32(0)])
      return { p: { ...p, child }, of: child }
    }
    const root = coinbaseLike([lockScript(OP_TRUE), lockScript(OFF_LIST)]), middle = new Transaction(), subject = new Transaction()
    const spend = (t, sourceTransaction, sourceOutputIndex) => t.addInput({ sourceTransaction, sourceOutputIndex, unlockingScript: new UnlockingScript(), sequence: 0xffffffff })
    spend(middle, root, 0)
    for (const lock of [FORM, OP_TRUE]) middle.addOutput({ satoshis: 0, lockingScript: lockScript(lock) })
    spend(subject, middle, 1); spend(subject, root, 1)
    subject.addOutput({ satoshis: 0, lockingScript: lockScript(OP_TRUE) })
    const [r, m, child] = [root, middle, subject].map(t => Buffer.from(t.toBinary()))
    return { p: { root: r, parent: r, child, middle: m }, of: m }
  }
  const both = []
  for (const [i, road] of ROADS.entries()) for (const itself of [true, false]) {
    const address = `198.51.100.${40 + 2 * i + (itself ? 0 : 1)}`, me = callerAt(base, address), user = await userOf(me)
    const { p, of } = carrying(itself)
    // The roads over the stored parents: the root's proof is stored, and the parent of the form has none.
    if (!itself) await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'parent', ?, ?)", user, `form-${++ref}`, txidOf(p.middle), p.middle)
    both.push({ name: `${road}, ${itself ? 'its own transaction' : 'one it spends'}`, road, address, me, of, call: await onRoad({ me, user, exec, atRestFor }, road, p), said: [], failed: null })
  }
  const refusedForForm = (r, of) => {
    assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 400))
    assert.deepEqual([r.body.error?.code, r.body.error?.data?.code], [-32602, undefined], JSON.stringify(r.body).slice(0, 400))
    assert.ok(r.body.error.message.includes(`the first output of ${txidOf(of)} is of the node's confiscation form`), r.body.error.message)
  }
  const step = async (b, f) => { if (!b.failed) try { await f() } catch (e) { b.failed = e } }
  const kept = await state(), sentBefore = posts.length
  await nextWindow()
  const openedAt = Math.floor(Date.now() / (PERIOD * 1000))
  await Promise.all(both.map(b => step(b, async () => {
    for (let i = 0; i < MEDIUM.limit; i++) refusedForForm(await b.call(), b.of)
    waits(b.me, b.address, await b.call(), MEDIUM)
  })))
  const closedAt = Math.floor(Date.now() / (PERIOD * 1000)), over30 = await state(), sentThen = posts.length
  await nextWindow()
  for (const b of both) await step(b, async () => refusedForForm(await b.call(), b.of))
  const after = await state()
  for (const b of both) {
    await check(`a small call whose scripts are not ordinary and that carries an unproven transaction of the confiscation form: refused for it within the count, the wait over it, refused for it after the wait, nothing written or sent: ${b.name}`, async () => {
      if (b.failed) throw b.failed
      assert.equal(closedAt, openedAt, 'the calls passed a window')
      assert.deepEqual(over30, kept); assert.deepEqual(after, kept)
      assert.deepEqual([sentThen, posts.length], [sentBefore, sentBefore], 'something was sent')
    })
  }
} finally { await mf.dispose() }

// Both counts' bindings fault on every question, which admits the call and is logged: a
// call that logs nothing asked no count.
const asking = await boot({ workers: [
  { name: 'main', ...worker, wrappedBindings: { RATE_LIMIT_MEDIUM: { scriptName: 'asked' }, RATE_LIMIT_LARGE: { scriptName: 'asked' } } },
  { name: 'asked', modules: true, script: "class Ratelimit { async limit() { throw new Error('asked') } }\nexport default function () { return new Ratelimit() }" },
] })
try {
  const db = asking.db, atRest = await asking.mf.getR2Bucket('BEEF_AT_REST')
  const exec = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).run()
  const me = callerAt(asking.base, '198.51.100.22')
  const user = (await me.call('findOrInsertUser', [me.identity])).body.result.user.userId
  const at = { me, user, exec, atRestFor: (who, beef) => upload(atRest, who, beef) }
  const askedOf = () => ({ medium: logs.filter(l => l.startsWith('rate limit RATE_LIMIT_MEDIUM')).length, large: logs.filter(l => l.startsWith('rate limit RATE_LIMIT_LARGE')).length })
  // How often `f` asks each count. A call that must ask comes after it, so its log is the
  // sign that every earlier one has arrived.
  const asks = async f => {
    const before = askedOf()
    const answer = await f()
    accepted(await me.internalize(spending(OFF_LIST)))
    const until = Date.now() + 5000
    while (askedOf().medium === before.medium && Date.now() < until) await sleep(5)
    await sleep(20)
    const after = askedOf()
    return { answer, medium: after.medium - before.medium - 1, large: after.large - before.large }
  }

  for (const road of ROADS) {
    await check(`an ordinary payment asks no count, ${road}: 1, 5 and the most inputs to a key, over proven and unproven parents, a multi-signature, a token, an inscription`, async () => {
      for (const shape of ordinaryPayments(roomOn(road))) {
        const call = await onRoad(at, road, shape)
        const { answer, medium, large } = await asks(call)
        judged(answer)
        assert.deepEqual({ medium, large }, { medium: 0, large: 0 }, shape.name)
      }
    })
    await check(`one operation more than the figure, or one off the list, asks the medium count once, ${road}`, async () => {
      for (const [lock, count] of [[nops(1024), 0], [nops(1025), 1], [copies(341), 0], [Buffer.concat([copies(341), Buffer.from([0x61])]), 1], [OFF_LIST, 1]]) {
        const { answer, medium, large } = await asks(await onRoad(at, road, { name: 'one lock', ...over(lock) }))
        judged(answer)
        assert.deepEqual({ medium, large }, { medium: count, large: 0 }, `${road} ${lock.length} bytes`)
      }
    })
  }

  await check('a small payment refused by its script, resting on nothing, asks no count', async () => {
    const { answer, medium, large } = await asks(() => me.internalize(spending(Buffer.from([0x00]))))
    assert.equal(answer.body.error?.data?.code, 'ERR_SPEND_REFUSED', JSON.stringify(answer.body).slice(0, 400))
    assert.deepEqual({ medium, large }, { medium: 0, large: 0 })
  })

  await check('sendWith is read whole: two companions of 600 operations each ask the count, one does not, and one named twice does', async () => {
    const send = async names => {
      const a = await ownAction(at, over(OP_TRUE))
      return asks(() => a({ isSendWith: true, sendWith: names }))
    }
    const held = []
    for (let i = 0; i < 4; i++) held.push(await heldTx(at, over(nops(600))))
    for (const [names, count] of [[[held[0]], 0], [[held[1], held[2]], 1], [[held[3], held[3]], 1]]) {
      const { answer, medium, large } = await send(names)
      judged(answer)
      assert.deepEqual({ medium, large }, { medium: count, large: 0 }, names.join())
    }
  })

  await check('bytes at rest that cannot be read to their end ask the medium count', async () => {
    const whole = spending(OP_TRUE)
    const { answer, medium, large } = await asks(async () => me.internalize(await at.atRestFor(me, whole.subarray(0, whole.length - 1))))
    assert.ok(answer.body.error, JSON.stringify(answer.body).slice(0, 400))
    assert.deepEqual({ medium, large }, { medium: 1, large: 0 })
  })
} finally { await asking.mf.dispose() }

// Both counts are over for every caller: a call that asks one meets the wait, and any other
// answer is one no count came before. The buckets keep their objects and fail where told to, by
// an object `fails/<key>` that says how.
const FAILING_BUCKET = `class R2Bucket {
  constructor(real) { this.real = real }
  async how(key) { const how = await this.real.get('fails/' + key); return how ? how.text() : null }
  async head(key) {
    if (await this.how(key) === 'head') throw new Error('the store is away')
    return this.real.head(key)
  }
  async get(key, options) {
    const how = await this.how(key)
    if (how === 'get') throw new Error('the store is away')
    if (how === 'gone') return null
    const object = await this.real.get(key, options)
    if (object === null || how === null || how === 'head') return object
    const bytes = new Uint8Array(await object.arrayBuffer())
    const [length, end] = { stops: [0.5, 'error'], short: [0.5, 'close'], stopsLast: [1, 'error'], long: [1, 'more'] }[how]
    let sent = 0
    const body = new ReadableStream({ pull (c) {
      if (sent++ === 0) return c.enqueue(bytes.slice(0, bytes.length * length))
      if (end === 'error') return c.error(new Error('the store went away'))
      if (end === 'more' && sent === 2) return c.enqueue(new Uint8Array(1))
      c.close()
    } })
    return { key: object.key, version: object.version, size: object.size, etag: object.etag, httpEtag: object.httpEtag, customMetadata: object.customMetadata, httpMetadata: {}, bodyUsed: false, body }
  }
  put(...args) { return this.real.put(...args) }
  delete(...args) { return this.real.delete(...args) }
  list(...args) { return this.real.list(...args) }
}
export default function (env) { return new R2Bucket(env.REAL) }`
const { r2Buckets: _, ...unbucketed } = worker
const bootOver = settings => boot({ workers: [
  { name: 'main', ...unbucketed, bindings: { ...worker.bindings, ...settings }, wrappedBindings: { RATE_LIMIT_MEDIUM: { scriptName: 'over' }, RATE_LIMIT_LARGE: { scriptName: 'over' }, BLOBS: { scriptName: 'blobs' }, BEEF_AT_REST: { scriptName: 'at-rest' } } },
  { name: 'over', modules: true, script: 'class Ratelimit { async limit() { return { success: false } } }\nexport default function () { return new Ratelimit() }' },
  { name: 'blobs', modules: true, script: FAILING_BUCKET, r2Buckets: { REAL: 'blobs' } },
  { name: 'at-rest', modules: true, script: FAILING_BUCKET, r2Buckets: { REAL: 'at-rest' } },
] })
// The answer is the refusal of `code` (the numeric one, and the named one where it has one) that says `words`.
const refusedBy = (r, [code, named, words], what) => {
  const said = JSON.stringify(r.body).slice(0, 400)
  assert.equal(r.status, 200, `${what}: ${said}`)
  assert.deepEqual([r.body.error?.code, r.body.error?.data?.code], [code, named], `${what}: ${said}`)
  assert.ok(r.body.error.message.includes(words), `${what}: ${said}`)
}
const overs = await bootOver({})
try {
  const { mf, base, db } = overs
  const blobs = await mf.getR2Bucket('REAL', 'blobs'), atRest = await mf.getR2Bucket('REAL', 'at-rest')
  const exec = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).run()
  const address = '198.51.100.30', me = callerAt(base, address)
  const user = (await me.call('findOrInsertUser', [me.identity])).body.result.user.userId
  const at = { me, user, exec, atRestFor: (who, beef) => upload(atRest, who, beef) }
  const rowOf = (table, column, value) => db.prepare(`SELECT * FROM ${table} WHERE ${column} = ?`).bind(value).first()
  // The bytes of a row's column in the bucket alone, where a read of them fails as `how` says.
  const inBucket = async (table, idColumn, column, row, bytes, how) => {
    const key = `${table}/${row[idColumn]}/${column}`
    await blobs.put(key, new Uint8Array(bytes))
    if (how) await blobs.put(`fails/${key}`, how)
    if (column === 'input_beef') await exec(`UPDATE ${table} SET input_beef = NULL WHERE ${idColumn} = ?`, row[idColumn])
    else await exec(`UPDATE ${table} SET raw_tx = NULL WHERE ${idColumn} = ?`, row[idColumn])
  }
  const SPEND_REFUSED = [-32602, 'ERR_SPEND_REFUSED', 'does not spend']
  const INTERNAL = [-32603, undefined, 'An internal error has occurred.']
  const OUTPUT_CHECK = [-32602, undefined, 'rawTx output locking script for vout 0 not equal to expected output script.']

  await check('a read of a payment at rest that fails is answered as itself and asks no count, whatever the payment', async () => {
    const answers = { head: INTERNAL, get: INTERNAL, gone: [-32602, undefined, 'no object at'], stops: INTERNAL, short: [-32602, undefined, 'bytes'] }
    for (const lock of [OP_TRUE, OFF_LIST]) {
      for (const [how, answer] of Object.entries(answers)) {
        const form = await at.atRestFor(me, spending(lock))
        await atRest.put(`fails/${form.r2Key}`, how)
        refusedBy(await me.internalize(form), answer, `${how} ${lock.toString('hex')}`)
      }
    }
    // Every byte came before the read failed: the scripts are judged before the call ends.
    for (const [how, answer] of [['stopsLast', answers.stops], ['long', answers.short]]) {
      for (const lock of [OP_TRUE, OFF_LIST]) {
        const form = await at.atRestFor(me, spending(lock))
        await atRest.put(`fails/${form.r2Key}`, how)
        const r = await me.internalize(form)
        lock === OP_TRUE ? refusedBy(r, answer, how) : waits(me, address, r, MEDIUM)
      }
    }
  })

  await check('a processAction refused before a script that is counted would run is answered by that refusal', async () => {
    // An action whose stored output 0 is `script`; the signed one is OP_1.
    const own = async (p, beef, script) => {
      const { reference, txid } = await stored(at, p, 'unsigned', beef, false)
      const row = await rowOf('transactions', 'reference', reference)
      await exec("INSERT INTO outputs (user_id, transaction_id, vout, satoshis, provided_by, purpose, type, locking_script, script_length) VALUES (?, ?, 0, 0, 'you', '', 'custom', ?, 1)", user, row.transaction_id, Buffer.from([script]))
      const call = more => me.call('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference, txid, rawTx: [...p.child], sendWith: [], ...more }])
      return { call, status: async () => (await rowOf('transactions', 'reference', reference)).status }
    }
    const held = async (p, how) => {
      const txid = await heldTx(at, p)
      if (how) await inBucket('proven_tx_reqs', 'proven_tx_req_id', 'input_beef', await rowOf('proven_tx_reqs', 'txid', txid), inputBeef(p), how)
      return txid
    }
    const off = () => over(OFF_LIST), plain = () => over(OP_TRUE), refused = () => over(Buffer.from([0x00]))
    const noSend = { isNoSend: true }, delayed = { isDelayed: true }, sendWith = (...names) => ({ isSendWith: true, sendWith: names })
    const rows = [
      ['its outputs, held', off(), false, 0x52, noSend, OUTPUT_CHECK],
      ['its outputs, delayed', off(), false, 0x52, delayed, OUTPUT_CHECK],
      ['its outputs, sent with no input BEEF', off(), false, 0x52, {}, OUTPUT_CHECK],
      ['its outputs, delayed, with its input BEEF', off(), true, 0x52, delayed, OUTPUT_CHECK],
      ['its outputs, after an ordinary companion', off(), false, 0x52, { ...delayed, ...sendWith(await held(plain())) }, OUTPUT_CHECK],
      ['its script, before a companion', refused(), true, 0x51, sendWith(await held(off())), SPEND_REFUSED],
      ["a companion's script, before the next", plain(), true, 0x51, sendWith(await held(refused()), await held(off())), SPEND_REFUSED],
      ["a companion's read that fails, before the next", plain(), true, 0x51, sendWith(await held(plain(), 'get'), await held(off())), INTERNAL],
      ["a companion's read that fails, its own scripts not ordinary", plain(), true, 0x51, sendWith(await held(off(), 'get')), INTERNAL],
    ]
    for (const [name, p, beef, script, more, answer] of rows) {
      const a = await own(p, beef, script)
      refusedBy(await a.call(more), answer, name)
      assert.equal(await a.status(), 'unsigned', name)
    }
    // With no such refusal, each of them is counted, and writes nothing.
    const counted = [
      ['held', off(), false, noSend], ['delayed, with its input BEEF', off(), true, { ...delayed, ...sendWith(await held(off())) }], ['sent', off(), true, {}],
      ['a companion', plain(), true, sendWith(await held(plain()), await held(off()))],
      ['a companion, before one whose read fails', plain(), true, sendWith(await held(off()), await held(plain(), 'get'))],
    ]
    for (const [name, p, beef, more] of counted) {
      const a = await own(p, beef, 0x51)
      waits(me, address, await a.call(more), MEDIUM)
      assert.equal(await a.status(), 'unsigned', name)
    }
  })

  await check('a read of stored bytes that fails asks no count, on processAction over the stored parents and on a status call', async () => {
    for (const lock of [OP_TRUE, OFF_LIST]) {
      const p = over(lock), action = await ownAction(at, p, false)
      await inBucket('transactions', 'transaction_id', 'raw_tx', await rowOf('transactions', 'txid', txidOf(p.parent)), p.parent, 'get')
      refusedBy(await action(), INTERNAL, 'the parent')
      for (const [how, answer] of [['get', INTERNAL], ['gone', null]]) {
        const p = over(lock), call = await onRoad(at, 'a status call', p)
        await inBucket('transactions', 'transaction_id', 'raw_tx', await rowOf('transactions', 'txid', txidOf(p.child)), p.child, how)
        const r = await call()
        answer ? refusedBy(r, answer, how) : judged(r)
      }
      const q = over(lock), call = await onRoad(at, 'a status call', q)
      await inBucket('transactions', 'transaction_id', 'raw_tx', await rowOf('transactions', 'txid', txidOf(q.child)), q.child, null)
      const r = await call()
      lock === OP_TRUE ? judged(r) : waits(me, address, r, MEDIUM)
    }
  })

  // A sent transaction of the caller's that spends one stored parent, whose output is locked by
  // `lock`: `data` bytes of data, its bytes held as `held` says, its parent stored or not, its
  // proof stored or not. What posts a result for it, and what its rows are.
  const HELD = ['in its row', 'in its request and the bucket', 'in the bucket alone', "in the bucket, another's in its request", 'in its request alone', 'nowhere']
  const posting = async ({ lock = OP_TRUE, data = 1, held = HELD[0], parent = true, proof = false, how = null }) => {
    const spent = Buffer.from(coinbaseLike([lockScript(lock)]).toBinary()), child = rawTx(hash(spent), data), txid = txidOf(child), reference = `posted-${++ref}`
    const prove = (of, raw) => exec('INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, ?)', of, HEIGHT, '00'.repeat(32), of, Buffer.from([0]), raw)
    if (parent) {
      await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'parent', ?, ?)", user, `parent-${reference}`, txidOf(spent), spent)
      await prove(txidOf(spent), spent)
    }
    if (proof) await prove(txid, Buffer.from([0]))
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'sending', 1, 'sent', ?, ?)", user, reference, txid, held === HELD[0] ? child : null)
    const { transaction_id: of } = await rowOf('transactions', 'reference', reference)
    if ([1, 2, 3].includes(HELD.indexOf(held))) await blobs.put(`transactions/${of}/raw_tx`, new Uint8Array(child))
    if (how) await blobs.put(`fails/transactions/${of}/raw_tx`, how)
    const request = { [HELD[1]]: child, [HELD[3]]: rawTx(prevOf(), 1), [HELD[4]]: child }[held]
    if (request) await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'sending')", txid, request)
    const rows = async () => ({ status: (await rowOf('transactions', 'reference', reference)).status, history: (await rowOf('proven_tx_reqs', 'txid', txid))?.history })
    return { post: success => me.call('updateTransactionStatusAfterBroadcast', [txid, success, { notes: [{ what: 'a note' }] }]), rows }
  }
  const unmoved = async (t, f) => { const before = await t.rows(); await f(); assert.deepEqual(await t.rows(), before) }
  const SHAPES = [
    ['an operation off the list', { lock: OFF_LIST }, MEDIUM], ['1,025 operations', { lock: nops(1025) }, MEDIUM],
    ['more than 16,384 bytes', { data: UNCOUNTED }, MEDIUM], ['more than 102,400 bytes', { data: MEDIUM_MAX }, LARGE],
  ]
  // Where its scripts are run by the bytes held.
  const RUN = HELD.slice(0, 4)

  await check('a result `true` asks no count, whatever the scripts and the bytes of the transaction and wherever they are held; a result `false` is counted for the same one', async () => {
    for (const held of RUN) for (const [name, shape, limit] of SHAPES) {
      const t = await posting({ ...shape, held })
      await unmoved(t, async () => waits(me, address, await t.post(false), limit))
      const r = await t.post(true)
      assert.equal(r.status, 200, `${name}, ${held}: ${JSON.stringify(r.body).slice(0, 300)}`); judged(r)
    }
  })

  await check('a result `false` runs the scripts of the bytes held, and none with a stored parent not held or with only its request to read; what runs none asks no count', async () => {
    const FAILS = Buffer.from([0x00])
    for (const held of RUN) {
      const t = await posting({ lock: FAILS, held })
      judged(await t.post(false)); assert.equal((await t.rows()).status, 'failed', held)
      const fine = await posting({ held })
      judged(await fine.post(false)); assert.equal((await fine.rows()).status, 'sending', held)
    }
    for (const more of [...RUN.map(held => ({ held, parent: false })), { held: HELD[4] }]) {
      const said = JSON.stringify(more), t = await posting({ lock: FAILS, ...more })
      judged(await t.post(false)); assert.equal((await t.rows()).status, 'sending', said)
      for (const [name, shape, limit] of SHAPES) {
        // More than 102,400 bytes that the bucket alone holds are weighed before they are read.
        const unread = limit === LARGE && [HELD[2], HELD[3]].includes(more.held)
        const r = await (await posting({ ...shape, ...more })).post(false)
        if (unread) waits(me, address, r, LARGE)
        else assert.equal(r.status, 200, `${name} ${said}: ${JSON.stringify(r.body).slice(0, 300)}`)
      }
    }
  })

  await check('a transaction with a stored proof asks no count and runs no script, whatever holds its bytes and whatever the result; one whose bytes are held nowhere asks none', async () => {
    for (const held of HELD) for (const success of [true, false]) {
      for (const [, shape] of [...SHAPES, ['a script that fails', { lock: Buffer.from([0x00]) }]]) {
        const t = await posting({ ...shape, held, proof: true })
        judged(await t.post(success)); assert.notEqual((await t.rows()).status, 'failed', held)
      }
    }
    for (const success of [true, false]) {
      const t = await posting({ lock: OFF_LIST, held: 'nowhere' })
      await unmoved(t, async () => refusedBy(await t.post(success), INTERNAL, `nowhere ${success}`))
    }
  })

  await check('a read of the bytes in the bucket that fails ends a posted result before the first note, and asks no count', async () => {
    for (const how of ['head', 'get']) for (const held of [HELD[1], HELD[2], HELD[3]]) for (const lock of [OP_TRUE, OFF_LIST]) {
      const t = await posting({ lock, held, how })
      await unmoved(t, async () => refusedBy(await t.post(false), INTERNAL, `${how} ${held}`))
    }
  })
} finally { await overs.mf.dispose() }

await check('a payment at rest over the payment figure is refused by it and asks no count', async () => {
  const { mf, base } = await bootOver({ MAX_PAYMENT_BYTES: '150' })
  try {
    const me = callerAt(base, '198.51.100.31')
    const form = await upload(await mf.getR2Bucket('REAL', 'at-rest'), me, spending(OFF_LIST))
    assert.ok(form.size > 150 && form.size <= UNCOUNTED)
    assert.equal((await me.internalize(form)).body.error?.data?.code, 'ERR_PAYMENT_SIZE')
  } finally { await mf.dispose() }
})

// The large count's binding answers every question with a fault.
await check('a limiter that faults admits', async () => {
  const faulty = await boot({ workers: [
    { name: 'main', ...worker, wrappedBindings: { RATE_LIMIT_LARGE: { scriptName: 'faulty-limiter' } } },
    { name: 'faulty-limiter', modules: true, script: "class Ratelimit { async limit() { throw new Error('the limiter is away') } }\nexport default function () { return new Ratelimit() }" },
  ] })
  try {
    const me = callerAt(faulty.base, '198.51.100.13')
    for (let i = 0; i < 2; i++) accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    const said = () => logs.filter(l => l.startsWith('rate limit RATE_LIMIT_LARGE') && l.endsWith('admitted')).length
    const until = Date.now() + 5000
    while (said() < 2 && Date.now() < until) await sleep(50)
    assert.equal(said(), 2, 'the limiter was not asked')
  } finally { await faulty.mf.dispose() }
})

await check('a Worker without the two bindings admits', async () => {
  const bare = await boot(worker)
  try {
    const me = callerAt(bare.base, '198.51.100.14')
    for (let i = 0; i < 2; i++) accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
  } finally { await bare.mf.dispose() }
})

console.log(`The count of large scripts by address: ${ran - failed} of ${ran} passed`)
if (failed) process.exitCode = 1
