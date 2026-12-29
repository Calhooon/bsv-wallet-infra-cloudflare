// Local compiled-Worker witnesses for bsv-stack-lean #72 and #73, and #50: Arcade's 400
// carrying status 460 to 475 is a policy refusal, a hint, never invalidity (B5).
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
import { postedTxid } from './support/posted_txid.mjs'
const { Miniflare } = await import(process.env.MINIFLARE_MODULE)
const { AuthFetch, ProtoWallet, PrivateKey, Transaction, P2PKH, LockingScript } = await import(process.env.BSV_SDK_MODULE)
const sha = b => createHash('sha256').update(b).digest()
const hash = b => sha(sha(b))
const txid = b => Buffer.from(hash(b)).reverse().toString('hex')
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b }
const sats = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }
const raw = (prev, script, marker, outputs = 1, value = 1000) => Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([outputs]), ...Array.from({ length: outputs }, () => Buffer.concat([sats(value), Buffer.from([1, script])])), u32(marker)])
// A BEEF V2 head with one bump: `parent` alone in a block at `height` (its root is its txid).
const bumped = (parent, height) => Buffer.concat([u32(0xefbe0002), Buffer.from([1, 0xfe]), u32(height), Buffer.from([1, 1, 0, 2]), hash(parent)])
const provenBeef = (parent, height) => Buffer.concat([bumped(parent, height), Buffer.from([1, 1, 0]), parent])
// The verdict bsv-rs 0.9.10 moves (the bytes of tests/shift_count_doors.rs): a funding output
// `<ffff> <count> OP_LSHIFT|OP_RSHIFT <0000> OP_EQUAL`, one opcode a transaction. A count above the
// signed 64-bit range (+2^63, nine bytes, the sign byte clear) shifts every bit out and the script
// is true; a negative count is refused.
const COUNT_ABOVE_I64_MAX = Buffer.from([0, 0, 0, 0, 0, 0, 0, 0x80, 0])
const NEGATIVE_ONE = Buffer.from([0x81])
const OP_LSHIFT = 0x98, OP_RSHIFT = 0x99, OP_EQUAL = 0x87
const shiftLock = (count, op) => Buffer.concat([Buffer.from([2, 0xff, 0xff, count.length]), count, Buffer.from([op, 2, 0, 0, OP_EQUAL])])
// `raw` with one output of 1,000 satoshis locked by `lock` (under 253 bytes).
const rawLock = (prev, lock, marker) => Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), Buffer.from('e803000000000000', 'hex'), Buffer.from([lock.length]), lock, u32(marker)])
const SHIFTS = [
  ['OP_LSHIFT by +2^63', COUNT_ABOVE_I64_MAX, OP_LSHIFT, true],
  ['OP_RSHIFT by +2^63', COUNT_ABOVE_I64_MAX, OP_RSHIFT, true],
  ['OP_LSHIFT by -1', NEGATIVE_ONE, OP_LSHIFT, false],
  ['OP_RSHIFT by -1', NEGATIVE_ONE, OP_RSHIFT, false],
]
let posts = 0
// `watched`: the Worker's database and bucket behind a pass-through that says each statement and each
// bucket read, and whose reads of a key named under `fails/` are faults.
const PASS_THROUGH = `class D1Database {
  constructor(env) { this.db = env.INNER }
  prepare(sql) { console.log('asked D1 ' + sql.replace(/\\s+/g, ' ')); return this.db.prepare(sql) }
  batch(all) { return this.db.batch(all) }
  exec(sql) { return this.db.exec(sql) }
}
class R2Bucket {
  constructor(env) { this.b = env.INNER_BUCKET }
  async read(how, key, options) {
    console.log('asked R2 ' + how + ' ' + key)
    if (await this.b.head('fails/' + key)) throw new Error('the bucket is away')
    return this.b[how](key, options)
  }
  head(key) { return this.read('head', key) }
  get(key, options) { return this.read('get', key, options) }
  put(...a) { return this.b.put(...a) }
  delete(...a) { return this.b.delete(...a) }
  list(...a) { return this.b.list(...a) }
}
export const db = env => new D1Database(env), bucket = env => new R2Bucket(env)`
const boot = async (bindings, outboundService, watched = null) => {
  const options = { modules: true, scriptPath: resolve('build/worker/shim.mjs'),
    modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
    compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
    bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), MONITOR_TRIGGER_KEY: 'fixture-monitor', ...bindings },
    d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS', 'BEEF_AT_REST'], outboundService }
  const { host, port, ...main } = options
  const mf = new Miniflare(!watched ? options : { host, port, handleStructuredLogs: ({ message }) => { watched(String(message).trim()) }, workers: [
    { name: 'main', ...main, d1Databases: { HELD_DB: 'watched' }, r2Buckets: { HELD_BLOBS: 'watched', BEEF_AT_REST: 'at-rest' }, wrappedBindings: { DB: { scriptName: 'pass-through', entrypoint: 'db' }, BLOBS: { scriptName: 'pass-through', entrypoint: 'bucket' } } },
    { name: 'pass-through', modules: true, script: PASS_THROUGH, d1Databases: { INNER: 'watched' }, r2Buckets: { INNER_BUCKET: 'watched' } },
  ] })
  const base = await mf.ready
  const db = await mf.getD1Database(watched ? 'HELD_DB' : 'DB')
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
  const key = PrivateKey.fromRandom()
  let id = 0
  // A session of the fixture's user, or of the user of another key: its own BRC-31 client.
  const session = (of = key) => {
    const client = new AuthFetch(new ProtoWallet(of))
    return async (method, params) => {
      const response = await client.fetch(new URL('/', base).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })
      assert.equal(response.status, 200)
      return JSON.parse(await response.text())
    }
  }
  const rpc = session()
  const user = (await rpc('findOrInsertUser', [key.toPublicKey().toString()])).result.user.userId
  const exec = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).run()
  await exec("INSERT INTO output_baskets (user_id, name) VALUES (?, 'default')", user)
  const basket = (await db.prepare('SELECT basket_id FROM output_baskets WHERE user_id = ?').bind(user).first()).basket_id
  // `beef`: the action's stored input BEEF, its parent proven (true), or the bytes it makes of the parent.
  // `provenAt`: the height of a stored proof of the parent (none: no proof held, so the server
  // does not judge its spend where it holds no input BEEF).
  const seed = async (n, invalid = false, status = 'unsigned', beef = null, lock = null, provenAt = null) => {
    const parent = lock ? rawLock(Buffer.alloc(32, n), lock, n) : raw(Buffer.alloc(32, n), invalid ? 0x00 : 0x51, n)
    const child = raw(hash(parent), 0x51, n + 100)
    if (provenAt !== null) await exec("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, ?)", txid(parent), provenAt, '00'.repeat(32), txid(parent), Buffer.from([0]), parent)
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'fixture', ?, ?)", user, `parent-${n}`, txid(parent), parent)
    const parentId = (await db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`parent-${n}`).first()).transaction_id
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, input_beef) VALUES (?, ?, ?, 1, 'fixture', ?, ?, ?)", user, `child-${n}`, status, txid(child), child, typeof beef === 'function' ? beef(parent) : beef && provenBeef(parent, 800000 + n))
    const childId = (await db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`child-${n}`).first()).transaction_id
    await exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, spent_by) VALUES (?, ?, ?, 0, 1000, 'storage', 'fixture', 'custom', ?, ?, 0, ?)", user, parentId, basket, txid(parent), lock ?? Buffer.from([invalid ? 0x00 : 0x51]), childId)
    await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'unprocessed')", txid(child), child)
    return { child, childId, txid: txid(child), reference: `child-${n}` }
  }
  const row = s => db.prepare('SELECT t.status AS tx_status, r.status AS req_status, r.history, r.attempts FROM transactions t JOIN proven_tx_reqs r ON r.txid = t.txid WHERE t.transaction_id = ?').bind(s.childId).first()
  const locked = async s => {
    const o = await db.prepare('SELECT spendable, spent_by FROM outputs WHERE spent_by = ?').bind(s.childId).first()
    assert.ok(o, 'input was released'); assert.equal(o.spendable, 0)
  }
  return { mf, base, db, rpc, session, exec, seed, row, locked }
}
let failed = 0, ran = 0
// ERR_TX_REFUSED's messages (word for word in tests/refusal_messages.rs): a transaction
// refused, and one whose answer carries no reason; and the words of an invalid refusal held on the request.
const REFUSED = /^Transaction [0-9a-f]{64} was refused at this time\. /
const UNRECORDED = /^Transaction [0-9a-f]{64} is not taken at this time, and this answer carries no reason\. /
const heldWords = t => `Transaction ${t} rejected by network (invalid tx): Arcade submit HTTP 400: local fixture structural refusal`
const check = async (name, f) => { ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }
const { mf, base, db, rpc, session, exec, seed, row, locked } = await boot({ BROADCASTER: 'arc' }, async request => {
  const url = new URL(request.url)
  if (request.method === 'POST' && url.pathname === '/v1/tx') {
    posts++
    return new Response(JSON.stringify({ status: 465, detail: 'local fixture policy refusal: non-mandatory-script-verify-flag' }), { status: 465, headers: { 'content-type': 'application/json' } })
  }
  return new Response('not found', { status: 404 })
})
try {
  const server = await seed(1)
  await check('a server refusal keeps status and inputs, records word, schedules re-ask', async () => {
    const r = await rpc('processAction', [{ identityKey: '' }, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: server.reference, txid: server.txid, rawTx: [...server.child], sendWith: [] }])
    assert.ok('result' in r, JSON.stringify(r)); assert.ok(posts > 0)
    const r0 = await row(server); assert.equal(r0.tx_status, 'sending'); assert.equal(r0.req_status, 'unsent'); await locked(server)
    assert.match(r0.history, /policy refusal/); assert.match(r0.history, /immediateBroadcastHint/)
  })
  const remote = await seed(2, false, 'sending')
  await check('b legacy client false keeps status and inputs, notes and schedules', async () => {
    const r = await rpc('updateTransactionStatusAfterBroadcast', [remote.txid, false]); assert.ok('result' in r, JSON.stringify(r))
    const r0 = await row(remote); assert.equal(r0.tx_status, 'sending'); assert.equal(r0.req_status, 'unsent'); await locked(remote); assert.match(r0.history, /clientBroadcastHint/)
  })
  // A height after Chronicle, the era of a spend with no tip: a coin proven there is judged.
  const PROVEN = 950000
  const invalid = await seed(3, true, 'unsigned', null, null, PROVEN)
  await check('c local script refusal alone fails and releases inputs (a coin whose proof is held)', async () => {
    const before = posts
    await rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: invalid.reference, txid: invalid.txid, rawTx: [...invalid.child], sendWith: [] }])
    const r0 = await row(invalid); assert.match(r0.history, /localScriptVerdict/); assert.equal(r0.tx_status, 'failed'); assert.equal(r0.req_status, 'invalid'); assert.equal(posts, before)
    assert.equal((await db.prepare('SELECT spendable FROM outputs WHERE transaction_id = (SELECT transaction_id FROM transactions WHERE reference = ?)').bind('parent-3').first()).spendable, 1)
  })
  for (const [i, [label, count, op, accepted]] of SHIFTS.entries()) {
    await check(`c2 processAction's local script check, a spend of ${label}: ${accepted ? 'not refused, sent; status and inputs kept on the server\'s policy refusal' : 'refused alone, nothing sent, the inputs released'}`, async () => {
      const s = await seed(10 + i, false, 'unsigned', null, shiftLock(count, op), PROVEN)
      const before = posts
      const r = await rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: s.reference, txid: s.txid, rawTx: [...s.child], sendWith: [] }])
      const r0 = await row(s)
      if (accepted) {
        assert.ok('result' in r, JSON.stringify(r)); assert.ok(posts > before, 'not sent')
        assert.doesNotMatch(r0.history, /localScriptVerdict/); assert.equal(r0.tx_status, 'sending'); assert.equal(r0.req_status, 'unsent'); await locked(s)
      } else {
        assert.match(r0.history, /localScriptVerdict/); assert.equal(r0.tx_status, 'failed'); assert.equal(r0.req_status, 'invalid'); assert.equal(posts, before)
        assert.equal((await db.prepare('SELECT spendable FROM outputs WHERE transaction_id = (SELECT transaction_id FROM transactions WHERE reference = ?)').bind(`parent-${10 + i}`).first()).spendable, 1)
      }
    })
  }
  await check('d findProvenTxReqs returns the request by txid; its history records the policy refusal', async () => {
    const r = await rpc('findProvenTxReqs', [{}, { txids: [server.txid] }]); assert.ok(r.result, JSON.stringify(r)); assert.equal(r.result.length, 1); assert.equal(r.result[0].txid, server.txid); assert.match((await row(server)).history, /policy refusal/)
  })
  await check('e client post notes append to the request\'s history', async () => {
    const notes = [{ when: new Date().toISOString(), what: 'immediateBroadcastHint', outcome: 'invalidTx', words: ['fixture client 465 refusal'] }]
    const r = await rpc('updateTransactionStatusAfterBroadcast', [remote.txid, false, { notes }]); assert.ok('result' in r, JSON.stringify(r))
    const history = (await row(remote)).history; assert.match(history, /fixture client 465 refusal/); await locked(remote)
    assert.ok(JSON.parse(history).notes.length >= 3)
  })
  await check('f another identity cannot read or write request history', async () => {
    const stranger = new AuthFetch(new ProtoWallet(PrivateKey.fromRandom()))
    const body = method => JSON.stringify({ jsonrpc: '2.0', id: 99, method, params: method === 'findProvenTxReqs' ? { txids: [server.txid] } : [server.txid, false, { notes: [{ what: 'forged' }] }] })
    for (const method of ['findProvenTxReqs', 'updateTransactionStatusAfterBroadcast']) {
      const response = await stranger.fetch(new URL('/', base).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body: body(method) })
      const r = JSON.parse(await response.text())
      if (method === 'findProvenTxReqs') assert.deepEqual(r.result, [])
      else assert.ok(r.error, JSON.stringify(r))
    }
    assert.doesNotMatch((await row(server)).history, /forged/)
  })
  // updateTransactionStatusAfterBroadcast in each of its forms: a bare array of the txid first, a
  // bare array of the `auth` object first, and the named object. The user is the connection's.
  const POST_FORMS = [
    ['[txid, success]', (t, ok, extra) => [t, ok, ...extra]],
    ['[auth, txid, success]', (t, ok, extra) => [{ identityKey: '', userId: 1 }, t, ok, ...extra]],
    ['{ txid, success }', (t, ok, extra) => ({ txid: t, success: ok, ...extra[0] })],
  ]
  for (const [i, [form, params]] of POST_FORMS.entries()) {
    await check(`f2 updateTransactionStatusAfterBroadcast takes ${form}: false schedules a re-ask, true does not, the notes are kept`, async () => {
      const s = await seed(90 + i, false, 'sending')
      const ok = await rpc('updateTransactionStatusAfterBroadcast', params(s.txid, true, []))
      assert.deepEqual([ok.result, ok.error], [null, undefined], JSON.stringify(ok))
      const hints = async () => JSON.parse((await row(s)).history).notes.filter(n => n.what === 'clientBroadcastHint').map(n => n.words.success)
      assert.deepEqual(await hints(), [true]); assert.equal((await row(s)).req_status, 'unprocessed')
      const no = await rpc('updateTransactionStatusAfterBroadcast', params(s.txid, false, [{ notes: [{ what: 'formNote', words: [form] }] }]))
      assert.deepEqual([no.result, no.error], [null, undefined], JSON.stringify(no))
      assert.deepEqual(await hints(), [true, false]); assert.equal((await row(s)).req_status, 'unsent'); await locked(s)
      assert.deepEqual(JSON.parse((await row(s)).history).notes.filter(n => n.what === 'formNote').map(n => n.words), [[form]])
    })
  }
  await check('f3 updateTransactionStatusAfterBroadcast with no txid where its form has it: missing txid', async () => {
    for (const params of [[], [{ identityKey: '' }], [{ identityKey: '' }, true], [null, server.txid, true], {}]) {
      const r = await rpc('updateTransactionStatusAfterBroadcast', params)
      assert.equal(r.error?.code, -32602, JSON.stringify(r)); assert.equal(r.error.message, 'missing txid')
    }
  })
  await check('f4 updateTransactionStatusAfterBroadcast touches only the connection\'s own rows, whomever the auth member names', async () => {
    const keyB = PrivateKey.fromRandom(), named = keyB.toPublicKey().toString()
    const userB = (await session(keyB)('findOrInsertUser', [named])).result.user.userId
    const auth = { identityKey: named, userId: userB, isActive: true }
    // A transaction B alone holds: not found for the connection's user, and nothing written.
    const theirs = await seed(94, true, 'sending', null, null, PROVEN)
    await exec('UPDATE transactions SET user_id = ? WHERE transaction_id = ?', userB, theirs.childId)
    const before = await row(theirs)
    const r = await rpc('updateTransactionStatusAfterBroadcast', [auth, theirs.txid, false, { notes: [{ what: 'fromAnother' }] }])
    assert.equal(r.error?.message, 'transaction not found for caller', JSON.stringify(r))
    assert.deepEqual(await row(theirs), before); await locked(theirs)
    // One both hold, whose script fails: the connection's own row is ended, B's stays.
    const shared = await seed(95, true, 'sending', null, null, PROVEN)
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, 'shared-95', 'sending', 0, 'fixture', ?, ?)", userB, shared.txid, shared.child)
    const s = await rpc('updateTransactionStatusAfterBroadcast', [auth, shared.txid, false]); assert.equal(s.error, undefined, JSON.stringify(s))
    assert.equal((await row(shared)).tx_status, 'failed')
    assert.equal((await db.prepare("SELECT status FROM transactions WHERE reference = 'shared-95'").first()).status, 'sending')
  })
  // The rule of an action's own send: it is ended only where a reading refuses it. An input whose
  // parent the stored input BEEF gives by its id alone is not judged, and the action is sent.
  const idOnly = p => Buffer.concat([Buffer.from([2]), hash(p)]), named = p => Buffer.concat([Buffer.from([1, 0]), p]), bare = p => Buffer.concat([Buffer.from([0]), p])
  const storedBeef = (n, proven, ...entries) => p => Buffer.concat([proven ? bumped(p, 800000 + n) : Buffer.concat([u32(0xefbe0002), Buffer.from([0])]), Buffer.from([entries.length]), ...entries.map(e => e(p))])
  const OWN_SENDS = [
    ['its parent an id alone, the proof carried, a script that passes', false, true, [idOnly], true],
    ['its parent an id alone, the proof carried, a script that fails', true, true, [idOnly], true],
    ['its parent an id alone, no proof, a script that passes', false, false, [idOnly], true],
    ['its parent an id alone, no proof, a script that fails', true, false, [idOnly], true],
    ['its parent an id alone no row of this server holds, the proof carried', false, true, [idOnly], true, true],
    ['its parent an id alone no row of this server holds, no proof', false, false, [idOnly], true, true],
    ['the parent\'s bytes naming their proof then its id, a script that fails', true, true, [named, idOnly], true],
    ['its id then the parent\'s bytes naming no proof, a script that fails', true, true, [idOnly, bare], true],
    ['the parent\'s bytes, a script that fails', true, true, [named], false],
    ['its id then the parent\'s bytes naming their proof, a script that fails', true, true, [idOnly, named], false],
  ]
  for (const [i, [label, fails, proven, entries, sent, unheld]] of OWN_SENDS.entries()) {
    await check(`c3 an own action is ended only where a reading refuses it: ${label}: ${sent ? 'sent, its inputs kept' : 'refused, nothing sent'}`, async () => {
      const n = 100 + i
      // The parent's proof is stored too.
      const s = await seed(n, fails, 'unsigned', storedBeef(n, proven, ...entries), null, PROVEN)
      if (unheld) {
        await exec('UPDATE transactions SET raw_tx = NULL, txid = NULL WHERE reference = ?', `parent-${n}`)
        await exec('DELETE FROM proven_txs WHERE txid = ?', txid(raw(Buffer.alloc(32, n), 0x51, n)))
      }
      const before = posts
      const r = await rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: s.reference, txid: s.txid, rawTx: [...s.child], sendWith: [] }])
      const r0 = await row(s)
      if (sent) {
        assert.ok('result' in r, JSON.stringify(r)); assert.ok(posts > before, 'not sent')
        assert.equal(r0.tx_status, 'sending'); await locked(s); assert.doesNotMatch(r0.history, /localScriptVerdict/)
      } else {
        assert.equal(r.error?.data?.code, 'ERR_SPEND_REFUSED', JSON.stringify(r)); assert.equal(posts, before)
        assert.equal(r0.tx_status, 'unsigned'); assert.equal(r0.req_status, 'unprocessed')
      }
    })
  }
  await check('g monitor re-ask treats refusal as a hint and keeps locks', async () => {
    const pending = await seed(4, false, 'sending')
    await exec("UPDATE proven_tx_reqs SET status = 'unsent' WHERE txid = ?", pending.txid)
    const before = posts
    const response = await mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', base), { method: 'POST' })
    assert.equal(response.status, 200, await response.text()); assert.ok(posts > before)
    const r0 = await row(pending); assert.equal(r0.tx_status, 'sending'); assert.equal(r0.req_status, 'unsent'); assert.match(r0.history, /monitorBroadcastHint/); await locked(pending)
  })
  await check('h reader filters, pagination and both argument shapes', async () => {
    const empty = await rpc('findProvenTxReqs', { txids: [] }); assert.ok(empty.result.length > 0)
    const future = await rpc('findProvenTxReqs', { since: '2099-01-01T00:00:00Z' }); assert.deepEqual(future.result, [])
    const page = await rpc('findProvenTxReqs', [{ userId: 999 }, { paged: { limit: 1, offset: 0 }, orderDescending: true, status: ['unsent'] }]); assert.equal(page.result.length, 1)
    const r = await rpc('findProvenTxReqs', { txids: [server.txid], status: ['invalid'] }); assert.deepEqual(r.result, [])
  })
  await check('i client false runs local evaluator against stored parent (a coin whose proof is held)', async () => {
    const bad = await seed(5, true, 'sending', null, null, PROVEN)
    const before = posts
    const r = await rpc('updateTransactionStatusAfterBroadcast', [bad.txid, false]); assert.ok('result' in r, JSON.stringify(r))
    const r0 = await row(bad); assert.equal(r0.tx_status, 'failed'); assert.equal(r0.req_status, 'invalid'); assert.match(r0.history, /localScriptVerdict/); assert.equal(posts, before)
  })
  await check('j concurrent notes preserve both writes and bound history', async () => {
    await Promise.all(['one', 'two'].map(word => rpc('updateTransactionStatusAfterBroadcast', { txid: remote.txid, success: false, notes: [{ when: new Date().toISOString(), what: word }] })))
    let history = JSON.parse((await row(remote)).history); assert.ok(history.notes.some(n => n.what === 'one')); assert.ok(history.notes.some(n => n.what === 'two'))
    const notes = Array.from({ length: 40 }, (_, i) => ({ what: 'bounded', index: i }))
    await rpc('updateTransactionStatusAfterBroadcast', [remote.txid, false, { notes }])
    history = JSON.parse((await row(remote)).history); assert.equal(history.notes.length, 32); assert.ok(history.notes.some(n => n.index === 39)); await locked(remote)
  })
  await check('k a completed request blocks local failure and release', async () => {
    const completed = await seed(6, true, 'sending', null, null, PROVEN)
    await exec("UPDATE proven_tx_reqs SET status = 'completed' WHERE txid = ?", completed.txid)
    await rpc('updateTransactionStatusAfterBroadcast', [completed.txid, false])
    const r0 = await row(completed); assert.equal(r0.tx_status, 'sending'); assert.equal(r0.req_status, 'completed'); await locked(completed)
  })
  await check('l a missing or mismatched local parent gives no failure verdict', async () => {
    for (const [n, bytes] of [[7, null], [8, raw(Buffer.alloc(32, 0xcc), 0x00, 8)]]) {
      const pending = await seed(n, true, 'sending', null, null, PROVEN)
      await exec('UPDATE transactions SET raw_tx = ? WHERE reference = ?', bytes, `parent-${n}`)
      await rpc('updateTransactionStatusAfterBroadcast', [pending.txid, false])
      const r0 = await row(pending); assert.equal(r0.tx_status, 'sending'); assert.equal(r0.req_status, 'unsent'); assert.doesNotMatch(r0.history, /localScriptVerdict/); await locked(pending)
    }
  })
  await check('m toolbox reader orders by update time and since is strict', async () => {
    await exec("UPDATE proven_tx_reqs SET updated_at = '2030-01-01T00:00:00Z' WHERE txid = ?", server.txid)
    const r = await rpc('findProvenTxReqs', [{ partial: {}, orderDescending: true, paged: { limit: 1 } }]); assert.equal(r.result[0].txid, server.txid)
    const exact = await rpc('findProvenTxReqs', { txids: [server.txid], since: '2030-01-01T00:00:00Z' }); assert.deepEqual(exact.result, [])
    await exec("UPDATE proven_tx_reqs SET updated_at = '2000-01-01T00:00:00Z', status = 'completed' WHERE txid = ?", server.txid)
    await rpc('updateTransactionStatusAfterBroadcast', [server.txid, true, { notes: [{ what: 'sync-history' }] }])
    const updated = await rpc('findProvenTxReqs', { txids: [server.txid], since: '2020-01-01T00:00:00Z' }); assert.equal(updated.result.length, 1); assert.match((await row(server)).history, /sync-history/)
  })
  await check('n reader returns inline raw bytes and R2 input BEEF', async () => {
    const pending = await seed(9, false, 'sending')
    const req = await db.prepare('SELECT proven_tx_req_id FROM proven_tx_reqs WHERE txid = ?').bind(pending.txid).first()
    const bucket = await mf.getR2Bucket('BLOBS')
    const bytes = new Uint8Array(5000).fill(42)
    await bucket.put(`proven_tx_reqs/${req.proven_tx_req_id}/input_beef`, bytes)
    const r = await rpc('findProvenTxReqs', { txids: [pending.txid] }); assert.deepEqual(r.result[0].rawTx, [...pending.child]); assert.deepEqual(r.result[0].inputBeef, [...bytes])
  })
} finally { await mf.dispose() }

// The answer of a payment the network is not known to hold yet: not judged, on record.
const notHeldYet = (r, t) => {
  assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602, JSON.stringify(r)); assert.equal(r.error.parameter, 'tx')
  assert.deepEqual(r.error.data, { code: 'ERR_NOT_JUDGED', cause: 'other', txid: t, input: null })
}
// #50 under BROADCASTER arcade: Arcade's 400 carrying status 460 to 475 but 466 is the
// instance's policy answer (B5); 466 is a conflict hint, no word written. The fixture answers every submission with `arcadeCode` and its
// policy with 100 sats per 1,000 bytes; the header service carries each fixture's root.
const POLICY_CODES = [460, 461, 462, 463, 464, 465, 467, 468, 469, 471, 472, 473, 474, 475]
let arcadeCode = 465, arcadePosts = 0, policyReads = 0
const roots = new Map()
const arcade = await boot({ BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'false' }, async request => {
  const url = new URL(request.url)
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  if (url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)) {
    arcadePosts++
    return json({ error: 'transaction failed validation', reason: `local fixture policy refusal ${arcadeCode}`, status: arcadeCode, title: 'fixture' }, 400)
  }
  if (url.host === 'arcade.test' && url.pathname === '/policy') {
    policyReads++
    return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 }, maxtxsizepolicy: 10485760 }, timestamp: '2026-10-27T00:00:00Z' })
  }
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
    return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
  }
  return new Response('not found', { status: 404 })
})
const hints = (history, what) => JSON.parse(history).notes.filter(n => n.what === what && n.outcome === 'policyRefusal')
const policyHint = (history, what, code) => {
  const found = hints(history, what).at(-1)
  assert.ok(found, `no ${what} policyRefusal note: ${history}`)
  assert.equal(found.words.code, code); assert.equal(found.words.instance, 'arcade.test')
  assert.deepEqual(found.words.feeAsked, { satoshis: 100, bytes: 1000 })
  assert.equal(found.words.verdict, 'retry at the fee asked')
}
const processTx = s => arcade.rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: s.reference, txid: s.txid, rawTx: [...s.child], sendWith: [] }])
const monitorRun = async () => {
  const response = await arcade.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', arcade.base), { method: 'POST' })
  assert.equal(response.status, 200, await response.text())
}
try {
  const fee = await arcade.seed(21, false, 'unsigned', true)
  await check('o arcade 400 status 465: a hint with the code and the fee asked, status and inputs kept', async () => {
    const r = await processTx(fee); assert.ok('result' in r, JSON.stringify(r)); assert.ok(arcadePosts > 0); assert.ok(policyReads > 0)
    const r0 = await arcade.row(fee); assert.equal(r0.tx_status, 'sending'); assert.equal(r0.req_status, 'unsent'); await arcade.locked(fee)
    policyHint(r0.history, 'immediateBroadcastHint', 465)
  })
  await check('p the next monitor run re-announces the refused transaction', async () => {
    const before = arcadePosts
    await monitorRun()
    assert.ok(arcadePosts > before, 'the monitor did not re-announce')
    const r0 = await arcade.row(fee); assert.equal(r0.tx_status, 'sending'); assert.equal(r0.req_status, 'unsent'); await arcade.locked(fee)
    policyHint(r0.history, 'monitorBroadcastHint', 465)
  })
  await check('q the codes 460 to 475 as a table: never failed, inputs held, the code recorded', async () => {
    try {
      for (const [i, code] of POLICY_CODES.entries()) {
        arcadeCode = code
        const s = await arcade.seed(40 + i, false, 'unsigned', true)
        await processTx(s)
        const r0 = await arcade.row(s)
        assert.equal(r0.tx_status, 'sending', `code ${code}`); assert.equal(r0.req_status, 'unsent', `code ${code}`); await arcade.locked(s)
        policyHint(r0.history, 'immediateBroadcastHint', code)
      }
    } finally { arcadeCode = 465 }
  })
  await check('q2 arcade 400 status 466: a conflict hint, no fee read, never doubleSpend or failed, inputs held', async () => {
    try {
      arcadeCode = 466
      const s = await arcade.seed(60, false, 'unsigned', true)
      const reads = policyReads
      await processTx(s)
      const r0 = await arcade.row(s)
      assert.equal(r0.tx_status, 'sending'); assert.equal(r0.req_status, 'unsent'); await arcade.locked(s)
      assert.equal(policyReads, reads, 'a conflict hint read /policy')
      const note = JSON.parse(r0.history).notes.filter(n => n.what === 'immediateBroadcastHint').at(-1)
      assert.equal(note.outcome, 'conflictHint'); assert.equal(note.words.code, 466); assert.equal(note.words.feeAsked, null)
      assert.match(note.words.verdict, /conflict hint/)
    } finally { arcadeCode = 465 }
  })
  await check('q3 a monitor run reads /policy once however many refused rows it re-announces', async () => {
    const unsent = (await arcade.db.prepare("SELECT COUNT(*) AS n FROM proven_tx_reqs WHERE status = 'unsent'").first()).n
    assert.ok(unsent >= 10, `only ${unsent} refused rows`)
    const posts = arcadePosts, reads = policyReads
    await monitorRun()
    assert.ok(arcadePosts - posts >= unsent, `re-announced ${arcadePosts - posts} of ${unsent}`)
    assert.equal(policyReads - reads, 1, `${policyReads - reads} /policy reads in one run`)
  })
  await check('r internalizeAction refused at 465 is not failed; the req is queued with the hint and re-announced', async () => {
    const funding = raw(Buffer.alloc(32, 0xaa), 0x51, 77)
    const subject = raw(hash(funding), 0x51, 78)
    roots.set(800077, Buffer.from(hash(funding)).reverse().toString('hex'))
    const atomic = Buffer.concat([u32(0x01010101), hash(subject), bumped(funding, 800077), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), subject])
    const r = await arcade.rpc('internalizeAction', [{ identityKey: '' }, { tx: atomic.toString('hex'), outputs: [{ outputIndex: 0, protocol: 'basket insertion', insertionRemittance: { basket: 'fee' } }], description: 'fee refusal', labels: [], seekPermission: false }])
    notHeldYet(r, txid(subject))
    const t = await arcade.db.prepare('SELECT status FROM transactions WHERE txid = ?').bind(txid(subject)).first()
    assert.equal(t.status, 'sending')
    let req = await arcade.db.prepare('SELECT status, history FROM proven_tx_reqs WHERE txid = ?').bind(txid(subject)).first()
    assert.equal(req.status, 'unsent'); policyHint(req.history, 'internalizeBroadcastHint', 465)
    const before = arcadePosts
    await monitorRun()
    assert.ok(arcadePosts > before, 'the monitor did not re-announce')
    req = await arcade.db.prepare('SELECT status, history FROM proven_tx_reqs WHERE txid = ?').bind(txid(subject)).first()
    assert.equal(req.status, 'unsent'); policyHint(req.history, 'monitorBroadcastHint', 465)
    assert.equal((await arcade.db.prepare('SELECT status FROM transactions WHERE txid = ?').bind(txid(subject)).first()).status, 'sending')
  })
} finally { await arcade.mf.dispose() }

// #50 under production's settings (INTERNALIZE_ZERO_CONF=true, BROADCASTER=arcade): an
// inbound payment Arcade refuses is never credited as spendable; one it accepts (202, then
// SEEN_ON_NETWORK on its event stream) is credited as before, and a refused one becomes
// spendable when a later announce is seen. And one row per inbound payment: two calls for one
// payment at the same moment leave one transaction row and one spendable output (checks w, x, y).
let zeroCode = 461, zeroPosts = 0
// A height listed in `together` has its header answered when two calls have asked for it, so the
// two calls of one payment are let on into the storage at the same moment; `met` counts the
// heights at which two calls met. The two answers are given while D1 is busy with a statement of
// the fixture's own (HOLD, `holding`): workerd finds both answers waiting when the statement
// ends, and the two calls go on from there statement for statement.
const together = new Map()
let met = 0, holding = null
const HOLD = 'WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 800000) SELECT COUNT(*) AS c FROM n'
const zero = await boot({ BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'true' }, async request => {
  const url = new URL(request.url)
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  if (url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)) {
    zeroPosts++
    if (zeroCode === 0) return json({ txStatus: 'RECEIVED' }, 202)
    return json({ error: 'transaction failed validation', reason: `local fixture refusal ${zeroCode}`, status: zeroCode, title: 'fixture' }, 400)
  }
  if (url.host === 'arcade.test' && url.pathname === '/events') {
    const frame = { txid: url.searchParams.get('callbackToken'), txStatus: 'SEEN_ON_NETWORK' }
    return new Response(`data: ${JSON.stringify(frame)}\n\n`, { headers: { 'content-type': 'text/event-stream' } })
  }
  if (url.host === 'arcade.test' && url.pathname === '/policy') return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 } } })
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
    const waiting = together.get(height)
    if (waiting) {
      await new Promise(go => {
        waiting.push(go)
        if (waiting.length === 2) {
          met++
          holding = zero.db.prepare(HOLD).first()
          setTimeout(() => { for (const each of waiting) each() }, 25)
        } else setTimeout(() => { together.delete(height); go() }, 5000)
      })
    }
    return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
  }
  return new Response('not found', { status: 404 })
})
const sender = PrivateKey.fromRandom().toPublicKey().toString()
// An AtomicBEEF of a fresh subject of `outputs` outputs, internalized as a wallet payment of its
// output `index`; its funding is proven at 800000 + n and holds what its outputs pay.
const payment = (n, lock = 0x51, outputs = 1) => {
  const funding = raw(Buffer.alloc(32, n), lock, n, 1, 1000 * outputs)
  const subject = raw(hash(funding), 0x51, n + 1, outputs)
  roots.set(800000 + n, Buffer.from(hash(funding)).reverse().toString('hex'))
  const atomic = Buffer.concat([u32(0x01010101), hash(subject), bumped(funding, 800000 + n), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), subject])
  return { atomic, txid: txid(subject) }
}
const internalize = (rpc, n, atomic, index = 0) => rpc('internalizeAction', [{ identityKey: '' }, { tx: atomic.toString('hex'), outputs: [{ outputIndex: index, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(`s${n + index}`).toString('base64'), senderIdentityKey: sender } }], description: 'zero-conf payment', labels: [], seekPermission: false }])
const inbound = async (n, lock = 0x51) => {
  const { atomic, txid: t } = payment(n, lock)
  return { r: await internalize(zero.rpc, n, atomic), txid: t }
}
const credit = async t => (await zero.db.prepare('SELECT COALESCE(SUM(spendable), 0) AS n, COUNT(*) AS c FROM outputs WHERE txid = ?').bind(t).first())
const zeroReq = t => zero.db.prepare('SELECT r.status, r.history, t.status AS tx_status FROM proven_tx_reqs r JOIN transactions t ON t.txid = r.txid WHERE r.txid = ?').bind(t).first()
const zeroMonitor = async () => {
  const response = await zero.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', zero.base), { method: 'POST' })
  assert.equal(response.status, 200, await response.text())
}
let held465
try {
  for (const [n, code] of [[120, 461], [130, 465]]) {
    await check(`s zero-conf: a payment refused with ${code} leaves no spendable output, the req unsent with the hint`, async () => {
      zeroCode = code
      const { r, txid: t } = await inbound(n)
      notHeldYet(r, t)
      const c = await credit(t); assert.equal(c.c, 1); assert.equal(c.n, 0, `code ${code}: the refused payment was credited spendable`)
      const req = await zeroReq(t); assert.equal(req.status, 'unsent'); assert.equal(req.tx_status, 'sending')
      const hint = hints(req.history, 'internalizeBroadcastHint').at(-1); assert.ok(hint, req.history); assert.equal(hint.words.code, code)
      if (code === 465) held465 = t
    })
  }
  await check('t zero-conf: a payment Arcade accepts is credited spendable as before', async () => {
    zeroCode = 0
    const { r, txid: t } = await inbound(140)
    assert.ok(r.result, JSON.stringify(r)); assert.equal(r.result.accepted, true)
    const c = await credit(t); assert.equal(c.c, 1); assert.equal(c.n, 1)
    const req = await zeroReq(t); assert.equal(req.status, 'unmined'); assert.equal(req.tx_status, 'unproven')
  })
  await check('u zero-conf: the refused payment becomes spendable when a later announce is seen', async () => {
    assert.ok(held465, 'no held payment from s')
    zeroCode = 465; await zeroMonitor(); assert.equal((await credit(held465)).n, 0)
    zeroCode = 0; await zeroMonitor()
    const req = await zeroReq(held465); assert.equal((await credit(held465)).n, 1); assert.equal(req.status, 'unmined'); assert.equal(req.tx_status, 'unproven')
  })
  await check('v internalize: a script the local check refuses is refused before any write or announce', async () => {
    const before = zeroPosts
    const { r, txid: t } = await inbound(150, 0x00)
    assert.ok(r.error, JSON.stringify(r)); assert.match(JSON.stringify(r.error), /local script check/)
    assert.equal(zeroPosts, before); assert.equal((await credit(t)).c, 0)
    assert.equal(await zero.db.prepare('SELECT 1 FROM proven_tx_reqs WHERE txid = ?').bind(t).first(), null)
  })
  // One AtomicBEEF posted by two sessions of the user at the same moment, payment after payment.
  // The header service answers the two calls of a payment together, so both are in the storage
  // at once and their statements reach D1 in whatever order they fall.
  const other = zero.session()
  const balance = async rpc => (await rpc('getBalance', [{ identityKey: '' }, { basket: 'default' }])).result.balance
  const count = async (sql, ...binds) => (await zero.db.prepare(sql).bind(...binds).first()).c
  const atOnce = async (n, calls) => {
    const before = met
    together.set(800000 + n, [])
    const answers = await Promise.all(calls.map(call => call()))
    assert.equal(met - before, 1, `payment ${n}: the two calls were not in flight together`)
    assert.equal((await holding).c, 800000)
    for (const r of answers) { assert.ok(r.result, `payment ${n}: ${JSON.stringify(r)}`); assert.equal(r.result.accepted, true, `payment ${n}`) }
    return answers.map(r => r.result)
  }
  const PAIRS = 40
  await check(`w two calls at once for one payment, ${PAIRS} payments: one transaction row, one spendable output, the balance of one payment, both accepted`, async () => {
    zeroCode = 0
    let expected = await balance(zero.rpc)
    assert.equal(await balance(other), expected)
    for (let i = 0; i < PAIRS; i++) {
      const n = 1000 + 2 * i
      const { atomic, txid: t } = payment(n)
      const answers = await atOnce(n, [zero.rpc, other].map(rpc => () => internalize(rpc, n, atomic, 0)))
      assert.equal(await count('SELECT COUNT(*) AS c FROM transactions WHERE txid = ?', t), 1, `payment ${n}: transaction rows`)
      const c = await credit(t); assert.equal(c.c, 1, `payment ${n}: output rows`); assert.equal(c.n, 1, `payment ${n}: spendable outputs`)
      expected += 1000
      assert.equal(await balance(zero.rpc), expected, `payment ${n}: the balance`)
      assert.deepEqual(answers.map(a => a.isMerge).sort(), [false, true], `payment ${n}: one answer new, one a merge`)
      assert.equal(answers[0].satoshis + answers[1].satoshis, 1000, `payment ${n}: the satoshis of the two answers`)
      const req = await zeroReq(t); assert.equal(req.status, 'unmined', `payment ${n}`); assert.equal(req.tx_status, 'unproven', `payment ${n}`)
    }
  })
  // The transaction is held already (its output 0, by a call alone); its output 1 is then
  // internalized by two calls at once, both merges onto the one transaction row.
  const SECOND = 20
  await check(`x two calls at once for another output of a transaction held, ${SECOND} payments: one row for the output, one payment more on the balance, both accepted as merges`, async () => {
    zeroCode = 0
    let expected = await balance(zero.rpc)
    for (let i = 0; i < SECOND; i++) {
      const n = 2000 + 2 * i
      const { atomic, txid: t } = payment(n, 0x51, 2)
      const first = await internalize(zero.rpc, n, atomic, 0)
      assert.ok(first.result, JSON.stringify(first)); assert.equal(first.result.isMerge, false); assert.equal(first.result.satoshis, 1000)
      const answers = await atOnce(n, [zero.rpc, other].map(rpc => () => internalize(rpc, n, atomic, 1)))
      assert.equal(await count('SELECT COUNT(*) AS c FROM transactions WHERE txid = ?', t), 1, `payment ${n}: transaction rows`)
      const rows = await zero.db.prepare('SELECT vout, COUNT(*) AS c, SUM(spendable) AS n FROM outputs WHERE txid = ? GROUP BY vout ORDER BY vout').bind(t).all()
      assert.deepEqual(rows.results, [{ vout: 0, c: 1, n: 1 }, { vout: 1, c: 1, n: 1 }], `payment ${n}: output rows`)
      expected += 2000
      assert.equal(await balance(zero.rpc), expected, `payment ${n}: the balance`)
      assert.deepEqual(answers.map(a => a.isMerge), [true, true], `payment ${n}: both merges`)
      assert.equal(answers[0].satoshis + answers[1].satoshis, 1000, `payment ${n}: the satoshis of the two answers`)
    }
  })
  // A new user's first two calls, at once: a basket insertion into a basket, under a label and
  // with a tag, none of which the storage holds yet (nor the user's default basket).
  const USERS = 10
  await check(`y the first two calls of a new user at once, ${USERS} users: a basket insertion with a new basket, label and tag leaves one row of each, both accepted`, async () => {
    zeroCode = 0
    for (let i = 0; i < USERS; i++) {
      const n = 3000 + 2 * i
      const key = PrivateKey.fromRandom()
      const sessions = [zero.session(key), zero.session(key)]
      let user
      for (const rpc of sessions) user = (await rpc('findOrInsertUser', [key.toPublicKey().toString()])).result.user.userId
      const { atomic, txid: t } = payment(n)
      const args = { tx: atomic.toString('hex'), outputs: [{ outputIndex: 0, protocol: 'basket insertion', insertionRemittance: { basket: 'kept', customInstructions: 'fixture', tags: ['seat'] } }], description: 'kept output', labels: ['paid'], seekPermission: false }
      await atOnce(n, sessions.map(rpc => () => rpc('internalizeAction', [{ identityKey: '' }, args])))
      assert.equal(await count('SELECT COUNT(*) AS c FROM transactions WHERE user_id = ? AND txid = ?', user, t), 1, `user ${i}: transaction rows`)
      assert.equal(await count('SELECT COUNT(*) AS c FROM outputs WHERE user_id = ? AND txid = ? AND spendable = 1', user, t), 1, `user ${i}: output rows`)
      assert.equal(await count('SELECT COUNT(*) AS c FROM outputs WHERE user_id = ?', user), 1, `user ${i}: output rows`)
      const baskets = await zero.db.prepare('SELECT name FROM output_baskets WHERE user_id = ? ORDER BY name').bind(user).all()
      assert.deepEqual(baskets.results.map(b => b.name), ['default', 'kept'], `user ${i}: baskets`)
      assert.equal(await count('SELECT COUNT(*) AS c FROM tx_labels WHERE user_id = ?', user), 1, `user ${i}: labels`)
      assert.equal(await count('SELECT COUNT(*) AS c FROM tx_labels_map m JOIN tx_labels l ON l.tx_label_id = m.tx_label_id WHERE l.user_id = ?', user), 1, `user ${i}: label map rows`)
      assert.equal(await count('SELECT COUNT(*) AS c FROM output_tags WHERE user_id = ?', user), 1, `user ${i}: tags`)
      assert.equal(await count('SELECT COUNT(*) AS c FROM output_tags_map m JOIN output_tags g ON g.output_tag_id = m.output_tag_id WHERE g.user_id = ?', user), 1, `user ${i}: tag map rows`)
    }
  })
  // A call names each output index once. One call, alone, whose `outputs` name an index twice is
  // refused where its specifications are read: `-32602` with the reference's message, every
  // table of the storage as it was, and nothing announced.
  const UNIQUE = 'The outputs parameter must be unique outputIndex values'
  const pay = (index, word) => ({ outputIndex: index, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(word).toString('base64'), senderIdentityKey: sender } })
  const insert = (index, basket) => ({ outputIndex: index, protocol: 'basket insertion', insertionRemittance: { basket, customInstructions: 'fixture', tags: ['seat'] } })
  const named = (atomic, outputs, rpc = zero.rpc) => rpc('internalizeAction', [{ identityKey: '' }, { tx: atomic.toString('hex'), outputs, description: 'named outputs', labels: ['paid'], seekPermission: false }])
  const bytes = (_, v) => v instanceof ArrayBuffer ? Buffer.from(v).toString('hex') : ArrayBuffer.isView(v) ? Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString('hex') : v
  // Every row of every table of the storage.
  const stored = async () => {
    const tables = await zero.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name").all()
    const rows = {}
    for (const { name } of tables.results) rows[name] = JSON.stringify((await zero.db.prepare(`SELECT * FROM ${name}`).all()).results, bytes)
    return rows
  }
  const refused = async (what, atomic, outputs, message = UNIQUE) => {
    const before = await stored(), posts = zeroPosts, held = await balance(zero.rpc)
    const r = await named(atomic, outputs)
    assert.deepEqual(r.error, { code: -32602, message, isError: true, name: 'WERR_INVALID_PARAMETER' }, `${what}: ${JSON.stringify(r)}`)
    assert.deepEqual(await stored(), before, `${what}: the storage is not as it was`)
    assert.equal(zeroPosts, posts, `${what}: announced`)
    assert.equal(await balance(zero.rpc), held, `${what}: the balance`)
  }
  const accepted = async (what, atomic, outputs, isMerge, satoshis) => {
    const r = await named(atomic, outputs)
    assert.ok(r.result, `${what}: ${JSON.stringify(r)}`)
    assert.deepEqual([r.result.accepted, r.result.isMerge, r.result.satoshis], [true, isMerge, satoshis], what)
  }
  const outputRows = async t => (await zero.db.prepare('SELECT o.vout, o.spendable, o.change, o.type, b.name AS basket FROM outputs o JOIN output_baskets b ON b.basket_id = o.basket_id WHERE o.txid = ? ORDER BY o.vout').bind(t).all()).results
  await check('z1 one call naming output 0 of a new transaction twice as a wallet payment: refused, no row written, nothing announced; named once it is then accepted as new', async () => {
    zeroCode = 0
    const { atomic, txid: t } = payment(4000)
    const held = await balance(zero.rpc)
    await refused('twice', atomic, [pay(0, 'one'), pay(0, 'one')])
    await refused('twice, another derivation', atomic, [pay(0, 'one'), pay(0, 'two')])
    assert.equal(await count('SELECT COUNT(*) AS c FROM transactions WHERE txid = ?', t), 0)
    await accepted('once', atomic, [pay(0, 'one')], false, 1000)
    assert.equal(await count('SELECT COUNT(*) AS c FROM transactions WHERE txid = ? AND satoshis = 1000', t), 1)
    assert.deepEqual(await outputRows(t), [{ vout: 0, spendable: 1, change: 1, type: 'P2PKH', basket: 'default' }])
    const req = await zeroReq(t); assert.equal(req.status, 'unmined'); assert.equal(req.tx_status, 'unproven')
    assert.equal(await balance(zero.rpc), held + 1000)
  })
  await check('z2 one call naming output 0 of a new transaction twice as a basket insertion, two baskets: refused, no row and no basket written; named once it is then accepted as new', async () => {
    zeroCode = 0
    const { atomic, txid: t } = payment(4010)
    await refused('twice', atomic, [insert(0, 'first shelf'), insert(0, 'second shelf')])
    assert.equal(await count("SELECT COUNT(*) AS c FROM output_baskets WHERE name IN ('first shelf', 'second shelf')"), 0)
    await accepted('once', atomic, [insert(0, 'first shelf')], false, 0)
    assert.deepEqual(await outputRows(t), [{ vout: 0, spendable: 1, change: 0, type: 'custom', basket: 'first shelf' }])
    assert.equal((await zeroReq(t)).status, 'unmined')
  })
  await check('z3 a transaction held, one call naming its output 1 twice as a wallet payment: refused, the rows as they were; named once it is then accepted as a merge', async () => {
    zeroCode = 0
    const { atomic, txid: t } = payment(4020, 0x51, 2)
    const held = await balance(zero.rpc)
    await accepted('output 0, a call alone', atomic, [pay(0, 'one')], false, 1000)
    await refused('twice', atomic, [pay(1, 'two'), pay(1, 'two')])
    assert.deepEqual((await outputRows(t)).map(o => o.vout), [0])
    await accepted('once', atomic, [pay(1, 'two')], true, 1000)
    assert.equal(await count('SELECT COUNT(*) AS c FROM transactions WHERE txid = ?', t), 1)
    assert.deepEqual((await outputRows(t)).map(o => [o.vout, o.spendable, o.basket]), [[0, 1, 'default'], [1, 1, 'default']])
    assert.equal(await balance(zero.rpc), held + 2000)
  })
  await check('z4 one call naming output 0 of a new transaction as a wallet payment and as a basket insertion: refused in either order, no row written; the wallet payment alone is then accepted as new', async () => {
    zeroCode = 0
    const { atomic, txid: t } = payment(4030)
    const held = await balance(zero.rpc)
    await refused('the payment first', atomic, [pay(0, 'one'), insert(0, 'third shelf')])
    await refused('the insertion first', atomic, [insert(0, 'third shelf'), pay(0, 'one')])
    assert.equal(await count("SELECT COUNT(*) AS c FROM output_baskets WHERE name = 'third shelf'"), 0)
    await accepted('once', atomic, [pay(0, 'one')], false, 1000)
    assert.deepEqual(await outputRows(t), [{ vout: 0, spendable: 1, change: 1, type: 'P2PKH', basket: 'default' }])
    assert.equal(await balance(zero.rpc), held + 1000)
  })
  await check('z5 an index named twice is refused whatever the storage holds and wherever it stands among the outputs; an index out of range is answered first; indexes named once are accepted', async () => {
    zeroCode = 0
    const { atomic, txid: t } = payment(4040, 0x51, 3)
    await accepted('outputs 0 and 1, each once', atomic, [pay(0, 'one'), pay(1, 'two')], false, 2000)
    await refused('an output held, twice', atomic, [pay(0, 'one'), pay(0, 'one')])
    await refused('an output held, as a payment and as an insertion', atomic, [pay(1, 'two'), insert(1, 'fourth shelf')])
    await refused('twice, another between', atomic, [pay(2, 'three'), pay(0, 'one'), insert(2, 'fourth shelf')])
    await refused('an index out of range among them', atomic, [pay(2, 'three'), pay(2, 'three'), pay(3, 'four')], 'Output index 3 is out of range (transaction has 3 outputs)')
    await accepted('output 2, once, with one held', atomic, [pay(0, 'one'), pay(2, 'three')], true, 1000)
    assert.deepEqual((await outputRows(t)).map(o => [o.vout, o.spendable, o.basket]), [[0, 1, 'default'], [1, 1, 'default'], [2, 1, 'default']])
  })
  await check('z6 the first call of a new user naming an index twice: refused, nothing announced; the one row written is the default basket a call finds or makes for its user first', async () => {
    zeroCode = 0
    const key = PrivateKey.fromRandom()
    const rpc = zero.session(key)
    const user = (await rpc('findOrInsertUser', [key.toPublicKey().toString()])).result.user.userId
    const { atomic } = payment(4050)
    const before = await stored(), posts = zeroPosts
    const r = await named(atomic, [pay(0, 'one'), pay(0, 'one')], rpc)
    assert.deepEqual(r.error, { code: -32602, message: UNIQUE, isError: true, name: 'WERR_INVALID_PARAMETER' }, JSON.stringify(r))
    const after = await stored()
    assert.deepEqual(Object.keys(after).filter(name => after[name] !== before[name]), ['output_baskets'])
    const baskets = await zero.db.prepare('SELECT name FROM output_baskets WHERE user_id = ?').bind(user).all()
    assert.deepEqual(baskets.results.map(b => b.name), ['default'])
    assert.equal(JSON.parse(after.output_baskets).length, JSON.parse(before.output_baskets).length + 1)
    assert.equal(zeroPosts, posts)
  })
} finally { await zero.mf.dispose() }

// A coin's row is marked from a checked proof of its spender, and a call takes back what it
// wrote unless its transaction is taken: two users, production's settings. The owner (B, the
// fixture's user) holds a confirmed coin; the caller (A, another identity) internalizes a
// transaction naming it. Every row of the owner and its balance are read before and after.
let markArcade = 'accept', markWoc = 'unknown', markPosts = 0
const markProofs = new Map(), markMined = new Set(), markKnown = new Set(), markSpent = new Map()
const marks = await boot({ BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'true' }, async request => {
  const url = new URL(request.url)
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  if (url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)) {
    markPosts++
    if (markArcade === 'invalid') return json({ error: 'local fixture structural refusal' }, 400)
    if (markArcade === 'policy') return json({ error: 'transaction failed validation', reason: 'local fixture policy refusal 465', status: 465, title: 'fixture' }, 400)
    return json({ txStatus: 'RECEIVED' }, 202)
  }
  if (url.host === 'arcade.test' && url.pathname === '/events') {
    const txStatus = { accept: 'SEEN_ON_NETWORK', double: 'DOUBLE_SPEND_ATTEMPTED', unverified: 'RECEIVED' }[markArcade] ?? 'RECEIVED'
    return new Response(`data: ${JSON.stringify({ txid: url.searchParams.get('callbackToken'), txStatus })}\n\n`, { headers: { 'content-type': 'text/event-stream' } })
  }
  if (url.host === 'arcade.test' && url.pathname === '/policy') return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 } } })
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
    return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
  }
  if (url.host === 'api.whatsonchain.com' && request.method === 'POST' && url.pathname.endsWith('/txs/status')) {
    const { txids } = JSON.parse(await request.text())
    if (markWoc === 'error' && !txids.some(t => markMined.has(t))) return new Response('local fixture refusal', { status: 400 })
    if (markWoc === 'other') return json(txids.map(t => ({ txid: t, error: 'local fixture lookup error' })))
    // An answer past the bound that, read whole, would say "not known".
    if (markWoc === 'over' && !txids.some(t => markMined.has(t))) return new Response(JSON.stringify(txids.map(t => ({ txid: t, error: 'unknown' }))) + ' '.repeat(1_300_000), { headers: { 'content-type': 'application/json' } })
    return json(txids.map(t => markMined.has(t) ? { txid: t, blockhash: 'cd'.repeat(32), blockheight: 900100, confirmations: 1 } : markKnown.has(t) ? { txid: t } : { txid: t, error: 'unknown' }))
  }
  const spent = url.host === 'api.whatsonchain.com' && request.method === 'GET' && url.pathname.match(/\/tx\/([0-9a-f]{64})\/(\d+)\/spent$/)
  if (spent) return markSpent.has(`${spent[1]}:${spent[2]}`) ? json({ txid: markSpent.get(`${spent[1]}:${spent[2]}`), vin: 0, status: 'unconfirmed' }) : new Response('not found', { status: 404 })
  const m = url.pathname.match(/^\/v1\/tx\/([0-9a-f]{64})$/)
  if (url.host.startsWith('arc.') && request.method === 'GET' && m && markProofs.has(m[1])) {
    const p = markProofs.get(m[1])
    return json({ txid: m[1], txStatus: 'MINED', blockHeight: p.height, blockHash: 'cd'.repeat(32), merklePath: p.hex })
  }
  return new Response('not found', { status: 404 })
})
try {
  const display = b => Buffer.from(b).reverse().toString('hex')
  const owner = (await marks.db.prepare('SELECT user_id FROM users ORDER BY user_id LIMIT 1').first()).user_id
  const ownerBasket = (await marks.db.prepare("SELECT basket_id FROM output_baskets WHERE user_id = ? AND name = 'default'").bind(owner).first()).basket_id
  const callerKey = PrivateKey.fromRandom()
  const caller = marks.session(callerKey)
  await caller('findOrInsertUser', [callerKey.toPublicKey().toString()])
  const ownerBalance = async () => (await marks.rpc('getBalance', [{ identityKey: '' }, { basket: 'default' }])).result.balance
  const ownerRows = async () => JSON.stringify([
    (await marks.db.prepare('SELECT transaction_id, status, proven_tx_id, txid FROM transactions WHERE user_id = ? ORDER BY transaction_id').bind(owner).all()).results,
    (await marks.db.prepare('SELECT output_id, spendable, spent_by, satoshis, basket_id FROM outputs WHERE user_id = ? ORDER BY output_id').bind(owner).all()).results])
  // The owner's confirmed coin at output 0 of a parent proven at 810000 + n.
  const coin = async n => {
    const parent = raw(Buffer.alloc(32, n), 0x51, n)
    roots.set(810000 + n, display(hash(parent)))
    await marks.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'owner coin', ?, ?)", owner, `coin-${n}`, txid(parent), parent)
    const tx = (await marks.db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`coin-${n}`).first()).transaction_id
    await marks.exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, change) VALUES (?, ?, ?, 0, 1000, 'storage', 'change', 'P2PKH', ?, ?, 1, 1)", owner, tx, ownerBasket, txid(parent), Buffer.from([0x51]))
    const output = (await marks.db.prepare('SELECT output_id FROM outputs WHERE transaction_id = ?').bind(tx).first()).output_id
    return { parent, height: 810000 + n, output }
  }
  const spendOf = (c, marker) => raw(hash(c.parent), 0x51, marker)
  const withParent = (c, subject) => Buffer.concat([u32(0x01010101), hash(subject), bumped(c.parent, c.height), Buffer.from([2, 1, 0]), c.parent, Buffer.from([0]), subject])
  const bare = subject => Buffer.concat([u32(0x01010101), hash(subject), u32(0xefbe0002), Buffer.from([0, 1, 0]), subject])
  const take = (atomic, n) => caller('internalizeAction', [{ identityKey: '' }, { tx: atomic.toString('hex'), outputs: [{ outputIndex: 0, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(`m${n}`).toString('base64'), senderIdentityKey: sender } }], description: 'marks', labels: [], seekPermission: false }])
  const coinRow = c => marks.db.prepare('SELECT spendable, spent_by FROM outputs WHERE output_id = ?').bind(c.output).first()
  const callerTx = t => marks.db.prepare('SELECT t.status FROM transactions t JOIN users u ON u.user_id = t.user_id WHERE t.txid = ? AND u.identity_key = ?').bind(t, callerKey.toPublicKey().toString()).first()
  const unchanged = async (label, f) => {
    const rows = await ownerRows(), balance = await ownerBalance()
    const r = await f()
    assert.equal(await ownerRows(), rows, `${label}: the owner's rows moved`)
    assert.equal(await ownerBalance(), balance, `${label}: the owner's balance moved`)
    return r
  }
  await check('mk1 a subject with neither proof nor parent, naming another user\'s coin, refused before any write as the reference refuses it; the owner\'s rows and balance as they were', async () => {
    markArcade = 'invalid'; markWoc = 'unknown'
    const c = await coin(201); const subject = spendOf(c, 202)
    const posts = markPosts
    const r = await unchanged('mk1', () => take(bare(subject), 201))
    assert.deepEqual(r.error, { code: -32602, message: 'The tx parameter must be valid AtomicBEEF', isError: true, name: 'WERR_INVALID_PARAMETER' }, JSON.stringify(r))
    assert.equal(await callerTx(txid(subject)), null); assert.equal(markPosts, posts)
  })
  for (const [label, arcadeAnswer] of [['invalid', 'invalid'], ['double-spend', 'double']]) {
    await check(`mk2 with the parent: the broadcaster's ${label} and the second source's "not known" leave the owner's rows and balance as they were; the caller's own row is failed`, async () => {
      markArcade = arcadeAnswer; markWoc = 'unknown'
      const c = await coin(arcadeAnswer === 'invalid' ? 211 : 221); const subject = spendOf(c, arcadeAnswer === 'invalid' ? 212 : 222)
      const r = await unchanged(`mk2 ${label}`, () => take(withParent(c, subject), arcadeAnswer === 'invalid' ? 211 : 221))
      assert.ok(r.error, JSON.stringify(r)); assert.match(r.error.message, REFUSED)
      assert.equal((await callerTx(txid(subject))).status, 'failed')
    })
  }
  await check('mk3 a policy refusal (465) leaves the owner\'s rows and balance as they were', async () => {
    markArcade = 'policy'; markWoc = 'unknown'
    const c = await coin(231); const subject = spendOf(c, 232)
    const r = await unchanged('mk3 policy', () => take(withParent(c, subject), 231))
    notHeldYet(r, txid(subject))
    assert.equal((await callerTx(txid(subject))).status, 'sending')
  })
  await check('mk4 no verdict under INTERNALIZE_ZERO_CONF=true leaves the owner\'s rows and balance as they were; the caller\'s payment is not credited', async () => {
    markArcade = 'unverified'; markWoc = 'unknown'
    const c = await coin(241); const subject = spendOf(c, 242)
    const r = await unchanged('mk4 transient', () => take(withParent(c, subject), 241))
    notHeldYet(r, txid(subject))
    const credit = await marks.db.prepare('SELECT spendable FROM outputs WHERE txid = ?').bind(txid(subject)).first()
    assert.equal(credit.spendable, 0)
  })
  for (const [label, woc] of [['errs', 'error'], ['answers "not known"', 'unknown']]) {
    await check(`mk5 the owner's mined payment, proven, its request purged; another user internalizes its bytes, the broadcaster refuses, the second source ${label}: the owner's rows and balance as they were`, async () => {
      markArcade = 'invalid'; markWoc = woc
      const n = woc === 'error' ? 251 : 261
      const c = await coin(n)
      // The owner's own payment T spends the coin; T is mined and proven, its change is the owner's.
      const t = spendOf(c, n + 1)
      await marks.exec('UPDATE outputs SET spendable = 0 WHERE output_id = ?', c.output)
      await marks.exec("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, 900200, 0, ?, ?, ?, ?)", txid(t), 'cd'.repeat(32), display(hash(t)), Buffer.from([0]), t)
      const proven = (await marks.db.prepare('SELECT proven_tx_id FROM proven_txs WHERE txid = ?').bind(txid(t)).first()).proven_tx_id
      await marks.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, proven_tx_id) VALUES (?, ?, 'completed', 1, 'owner payment', ?, ?, ?)", owner, `pay-${n}`, txid(t), t, proven)
      const tx = (await marks.db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`pay-${n}`).first()).transaction_id
      await marks.exec('UPDATE outputs SET spent_by = ? WHERE output_id = ?', tx, c.output)
      await marks.exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, change) VALUES (?, ?, ?, 0, 1000, 'storage', 'change', 'P2PKH', ?, ?, 1, 1)", owner, tx, ownerBasket, txid(t), Buffer.from([0x51]))
      const r = await unchanged(`mk5 ${label}`, () => take(withParent(c, t), n))
      if (woc === 'error') {
        // A refusal the second source could not answer: answered the refusal, the caller's row held, its output not credited.
        assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602); assert.match(r.error.message, REFUSED)
        assert.equal((await callerTx(txid(t))).status, 'unproven')
        const held = await marks.db.prepare('SELECT o.spendable FROM outputs o JOIN users u ON u.user_id = o.user_id WHERE o.txid = ? AND u.identity_key = ?').bind(txid(t), callerKey.toPublicKey().toString()).first()
        assert.equal(held.spendable, 0)
      }
      else { assert.ok(r.error, JSON.stringify(r)); assert.equal((await callerTx(txid(t))).status, 'failed') }
    })
  }
  await check('mk8 a refusal whose restore of the caller\'s own coin errs: the call answers the error, and the credit of the refused transaction is still taken back', async () => {
    markArcade = 'invalid'; markWoc = 'unknown'
    const me = (await marks.db.prepare('SELECT user_id FROM users WHERE identity_key = ?').bind(callerKey.toPublicKey().toString()).first()).user_id
    const myBasket = (await marks.db.prepare("SELECT basket_id FROM output_baskets WHERE user_id = ? AND name = 'default'").bind(me).first()).basket_id
    const parent = raw(Buffer.alloc(32, 281), 0x51, 281)
    roots.set(810281, display(hash(parent)))
    await marks.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, 'own-coin-281', 'completed', 0, 'caller coin', ?, ?)", me, txid(parent), parent)
    const ptx = (await marks.db.prepare("SELECT transaction_id FROM transactions WHERE reference = 'own-coin-281'").first()).transaction_id
    await marks.exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, change) VALUES (?, ?, ?, 0, 1000, 'storage', 'change', 'P2PKH', ?, ?, 1, 1)", me, ptx, myBasket, txid(parent), Buffer.from([0x51]))
    const own = { parent, height: 810281, output: (await marks.db.prepare('SELECT output_id FROM outputs WHERE transaction_id = ?').bind(ptx).first()).output_id }
    const subject = spendOf(own, 282)
    // Every statement that would make the caller's coin spendable again errs.
    await marks.exec(`CREATE TRIGGER fixture_restore_errs BEFORE UPDATE OF spendable ON outputs WHEN OLD.output_id = ${Number(own.output)} AND NEW.spendable = 1 BEGIN SELECT RAISE(ABORT, 'fixture: the restore errs'); END`)
    let r
    try { r = await unchanged('mk8', () => take(withParent(own, subject), 281)) } finally { await marks.exec('DROP TRIGGER fixture_restore_errs') }
    // The restore's storage error is the answer (the server does not echo its text).
    assert.deepEqual(r.error, { code: -32603, message: 'An internal error has occurred.', isError: true, name: 'WERR_INTERNAL' }, JSON.stringify(r))
    // The restore did not run: the caller's coin stays marked by its own call.
    assert.equal((await coinRow(own)).spendable, 0)
    // The refused transaction's credit is taken back all the same.
    assert.equal((await callerTx(txid(subject))).status, 'failed')
    const credit = await marks.db.prepare('SELECT o.spendable FROM outputs o WHERE o.txid = ? AND o.user_id = ?').bind(txid(subject), me).first()
    assert.equal(credit.spendable, 0)
    assert.equal((await marks.db.prepare('SELECT status FROM proven_tx_reqs WHERE txid = ?').bind(txid(subject)).first()).status, 'invalid')
  })
  let real
  await check('mk6a real spend of another user\'s coin: the call leaves the owner\'s coin as it was', async () => {
    markArcade = 'accept'; markWoc = 'unknown'
    const c = await coin(271); const subject = spendOf(c, 272)
    real = { c, subject }
    const r = await unchanged('real spend, at the call', () => take(withParent(c, subject), 271))
    assert.ok(r.result, JSON.stringify(r)); assert.equal(r.result.accepted, true)
  })
  await check('mk7 the same spend is marked when its checked proof is stored', async () => {
    assert.ok(real, 'no spend from mk6')
    const id = txid(real.subject), leaf = hash(real.subject), sibling = Buffer.alloc(32, 0x5b)
    const height = 900100
    const path = Buffer.concat([Buffer.from([0xfe]), u32(height), Buffer.from([1, 2, 0, 2]), leaf, Buffer.from([1, 0]), sibling])
    roots.set(height, display(hash(Buffer.concat([leaf, sibling]))))
    markProofs.set(id, { hex: path.toString('hex'), height }); markMined.add(id)
    const balance = await ownerBalance()
    const response = await marks.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', marks.base), { method: 'POST' })
    assert.equal(response.status, 200, await response.text())
    assert.ok(await marks.db.prepare('SELECT 1 FROM proven_txs WHERE txid = ?').bind(id).first(), 'the proof was not stored')
    assert.deepEqual({ ...(await coinRow(real.c)) }, { spendable: 0, spent_by: null })
    assert.equal(await ownerBalance(), balance - 1000)
  })
  // A refusal the second source cannot answer: the caller is answered the refusal, as a
  // refusal is answered, and the rows are held without credit until the proof or the failure.
  const callerId = (await marks.db.prepare('SELECT user_id FROM users WHERE identity_key = ?').bind(callerKey.toPublicKey().toString()).first()).user_id
  const callerBalance = async () => (await caller('getBalance', [{ identityKey: '' }, { basket: 'default' }])).result.balance
  const heldRows = async (t, user = callerId) => ({
    tx: (await marks.db.prepare('SELECT status FROM transactions WHERE txid = ? AND user_id = ?').bind(t, user).first())?.status,
    spendable: (await marks.db.prepare('SELECT spendable FROM outputs WHERE txid = ? AND user_id = ?').bind(t, user).first())?.spendable,
    req: (await marks.db.prepare('SELECT status FROM proven_tx_reqs WHERE txid = ?').bind(t).first())?.status,
    hold: JSON.parse((await marks.db.prepare('SELECT history FROM proven_tx_reqs WHERE txid = ?').bind(t).first())?.history ?? '{}').refusalHeld?.answer ?? null,
  })
  const refusal = r => { assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602, JSON.stringify(r)); assert.match(r.error.message, REFUSED); return r }
  let held
  await check('mk9 the broadcaster refuses and the second source errs: answered the refusal (-32602, ERR_TX_REFUSED); the row held (`unproven`), its output not offered (`spendable 0`), its request `unmined`; the owner\'s rows and balance as they were', async () => {
    markArcade = 'invalid'; markWoc = 'error'
    const c = await coin(311); const subject = spendOf(c, 312)
    const balance = await callerBalance()
    const r = refusal(await unchanged('mk9', () => take(withParent(c, subject), 311)))
    // The refusal's code and its member; the broadcaster's words stay on the request.
    assert.equal(r.error.code, -32602)
    assert.deepEqual(r.error.data, { code: 'ERR_TX_REFUSED', txid: txid(subject), refusal: 'invalidTx' })
    assert.deepEqual(await heldRows(txid(subject)), { tx: 'unproven', spendable: 0, req: 'unmined', hold: heldWords(txid(subject)) })
    assert.equal(await callerBalance(), balance)
    held = { c, subject, first: JSON.stringify(r.error), balance }
  })
  await check('mk10 the same transaction presented again while its row is held without credit, by the caller and by another user: answered as the first presentation was, nothing announced, nothing credited', async () => {
    assert.ok(held, 'no hold from mk9')
    const posts = markPosts, t = txid(held.subject)
    const again = await unchanged('mk10 again', () => take(withParent(held.c, held.subject), 311))
    assert.equal(JSON.stringify(again.error), held.first, JSON.stringify(again))
    const otherKey = PrivateKey.fromRandom(), other = marks.session(otherKey)
    const otherUser = (await other('findOrInsertUser', [otherKey.toPublicKey().toString()])).result.user.userId
    const theirs = await unchanged('mk10 another user', () => other('internalizeAction', [{ identityKey: '' }, { tx: withParent(held.c, held.subject).toString('hex'), outputs: [{ outputIndex: 0, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from('m311b').toString('base64'), senderIdentityKey: sender } }], description: 'marks', labels: [], seekPermission: false }]))
    assert.equal(JSON.stringify(theirs.error), held.first, JSON.stringify(theirs))
    assert.equal(markPosts, posts, 'a held presentation was announced')
    assert.deepEqual(await heldRows(t), { tx: 'unproven', spendable: 0, req: 'unmined', hold: heldWords(t) })
    assert.deepEqual({ ...(await heldRows(t, otherUser)), hold: null }, { tx: 'unproven', spendable: 0, req: 'unmined', hold: null })
    assert.equal((await marks.db.prepare('SELECT COUNT(*) AS c FROM transactions WHERE txid = ? AND user_id = ?').bind(t, callerId).first()).c, 1)
    assert.equal(await callerBalance(), held.balance)
    held.otherUser = otherUser
  })
  await check('mk11 the held transaction\'s checked proof is stored: its row `completed`, its output offered, the caller credited once; presented again, accepted as a merge with nothing more credited', async () => {
    assert.ok(held, 'no hold from mk9')
    const t = txid(held.subject), leaf = hash(held.subject), sibling = Buffer.alloc(32, 0x5c), height = 900300
    const path = Buffer.concat([Buffer.from([0xfe]), u32(height), Buffer.from([1, 2, 0, 2]), leaf, Buffer.from([1, 0]), sibling])
    roots.set(height, display(hash(Buffer.concat([leaf, sibling]))))
    markProofs.set(t, { hex: path.toString('hex'), height }); markMined.add(t); markWoc = 'unknown'
    const response = await marks.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', marks.base), { method: 'POST' })
    assert.equal(response.status, 200, await response.text())
    assert.deepEqual({ ...(await heldRows(t)), hold: null }, { tx: 'completed', spendable: 1, req: 'completed', hold: null })
    assert.equal(await callerBalance(), held.balance + 1000)
    const r = await take(withParent(held.c, held.subject), 311)
    assert.ok(r.result, JSON.stringify(r))
    assert.deepEqual([r.result.accepted, r.result.isMerge, r.result.satoshis], [true, true, 0])
    assert.equal(await callerBalance(), held.balance + 1000)
  })
  await check('mk12 a held transaction failed by its request\'s own road (a confirmed double spend at the monitor\'s escalation): its rows `failed`, its output never offered, the request\'s refusal recorded (by monitor, doubleSpend, spenderKnown); presented again, refused', async () => {
    markArcade = 'invalid'; markWoc = 'error'
    const c = await coin(321); const subject = spendOf(c, 322), t = txid(subject)
    refusal(await take(withParent(c, subject), 321))
    assert.deepEqual({ ...(await heldRows(t)), hold: null }, { tx: 'unproven', spendable: 0, req: 'unmined', hold: null })
    // The coin is spent on the network by another transaction the network knows.
    const spender = spendOf(c, 323)
    markKnown.add(txid(spender)); markSpent.set(`${txid(c.parent)}:0`, txid(spender))
    await marks.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'unmined')", txid(spender), spender)
    await marks.exec('UPDATE proven_tx_reqs SET attempts = 3 WHERE txid = ?', t)
    markWoc = 'unknown'
    const response = await marks.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', marks.base), { method: 'POST' })
    assert.equal(response.status, 200, await response.text())
    assert.deepEqual({ ...(await heldRows(t)), hold: null }, { tx: 'failed', spendable: 0, req: 'doubleSpend', hold: null })
    const record = JSON.parse((await marks.db.prepare('SELECT history FROM proven_tx_reqs WHERE txid = ?').bind(t).first()).history || '{}').refusal ?? {}
    assert.deepEqual([record.by, record.outcome, record.secondSource], ['monitor', 'doubleSpend', 'spenderKnown'], JSON.stringify(record))
    const r = await take(withParent(c, subject), 321)
    assert.ok(r.error, JSON.stringify(r)); assert.equal(r.result, undefined)
  })
  // The restore of the caller's own coin errs on the held arms: the call answers that error,
  // and the held transaction's outputs are demoted all the same.
  for (const [label, arcade, woc, n, tx, req] of [['a policy refusal (465)', 'policy', 'unknown', 291, 'sending', 'unsent'], ['a refusal the second source cannot answer', 'invalid', 'error', 301, 'unproven', 'unmined']]) {
    await check(`mk13 ${label} whose restore of the caller's own coin errs: the call answers the error; the transaction's output is not offered, its row \`${tx}\`, its request \`${req}\``, async () => {
      markArcade = arcade; markWoc = woc
      const myBasket = (await marks.db.prepare("SELECT basket_id FROM output_baskets WHERE user_id = ? AND name = 'default'").bind(callerId).first()).basket_id
      const parent = raw(Buffer.alloc(32, n), 0x51, n)
      roots.set(810000 + n, display(hash(parent)))
      await marks.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'caller coin', ?, ?)", callerId, `own-coin-${n}`, txid(parent), parent)
      const ptx = (await marks.db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`own-coin-${n}`).first()).transaction_id
      await marks.exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, change) VALUES (?, ?, ?, 0, 1000, 'storage', 'change', 'P2PKH', ?, ?, 1, 1)", callerId, ptx, myBasket, txid(parent), Buffer.from([0x51]))
      const own = { parent, height: 810000 + n, output: (await marks.db.prepare('SELECT output_id FROM outputs WHERE transaction_id = ?').bind(ptx).first()).output_id }
      const subject = spendOf(own, n + 1)
      await marks.exec(`CREATE TRIGGER fixture_restore_errs BEFORE UPDATE OF spendable ON outputs WHEN OLD.output_id = ${Number(own.output)} AND NEW.spendable = 1 BEGIN SELECT RAISE(ABORT, 'fixture: the restore errs'); END`)
      let r
      try { r = await unchanged(`mk13 ${arcade}`, () => take(withParent(own, subject), n)) } finally { await marks.exec('DROP TRIGGER fixture_restore_errs') }
      assert.deepEqual(r.error, { code: -32603, message: 'An internal error has occurred.', isError: true, name: 'WERR_INTERNAL' }, JSON.stringify(r))
      assert.equal((await coinRow(own)).spendable, 0)
      const rows = await heldRows(txid(subject))
      assert.deepEqual([rows.tx, rows.spendable, rows.req], [tx, 0, req])
    })
  }
  await check('mk14 the broadcaster refuses and the second source\'s answer passes the answer bound (1,294,336 bytes at the default figure): not read, so no answer; answered the refusal, the rows held without credit as in mk9; the owner\'s rows and balance as they were', async () => {
    markArcade = 'invalid'; markWoc = 'over'
    const c = await coin(331); const subject = spendOf(c, 332)
    const balance = await callerBalance()
    const r = refusal(await unchanged('mk14', () => take(withParent(c, subject), 331)))
    assert.deepEqual(await heldRows(txid(subject)), { tx: 'unproven', spendable: 0, req: 'unmined', hold: heldWords(txid(subject)) })
    assert.equal(await callerBalance(), balance)
    markWoc = 'unknown'
  })
  await check('mk15 the broadcaster refuses and the second source answers with an error other than "not known": no answer, so the refusal is answered and the rows held without credit, as in mk9', async () => {
    markArcade = 'invalid'; markWoc = 'other'
    const c = await coin(341); const subject = spendOf(c, 342)
    const balance = await callerBalance()
    let r
    try { r = refusal(await unchanged('mk15', () => take(withParent(c, subject), 341))) } finally { markWoc = 'unknown' }
    assert.deepEqual(await heldRows(txid(subject)), { tx: 'unproven', spendable: 0, req: 'unmined', hold: heldWords(txid(subject)) })
    assert.equal(await callerBalance(), balance)
  })
  await check('mk16 the broadcaster takes the caller\'s send and every update of its request after the take errs: the call answers the take; the caller\'s coin stays spent by it, its output offered', async () => {
    markArcade = 'accept'; markWoc = 'unknown'
    const myBasket = (await marks.db.prepare("SELECT basket_id FROM output_baskets WHERE user_id = ? AND name = 'default'").bind(callerId).first()).basket_id
    const n = 351, parent = raw(Buffer.alloc(32, n), 0x51, n)
    roots.set(810000 + n, display(hash(parent)))
    await marks.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'caller coin', ?, ?)", callerId, `own-coin-${n}`, txid(parent), parent)
    const ptx = (await marks.db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`own-coin-${n}`).first()).transaction_id
    await marks.exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, change) VALUES (?, ?, ?, 0, 1000, 'storage', 'change', 'P2PKH', ?, ?, 1, 1)", callerId, ptx, myBasket, txid(parent), Buffer.from([0x51]))
    const own = { parent, height: 810000 + n, output: (await marks.db.prepare('SELECT output_id FROM outputs WHERE transaction_id = ?').bind(ptx).first()).output_id }
    const subject = spendOf(own, n + 1), t = txid(subject)
    await marks.exec(`CREATE TRIGGER fixture_req_update_errs BEFORE UPDATE ON proven_tx_reqs WHEN OLD.txid = '${t}' BEGIN SELECT RAISE(ABORT, 'fixture: the store errs'); END`)
    let r
    try { r = await unchanged('mk16', () => take(withParent(own, subject), n)) } finally { await marks.exec('DROP TRIGGER fixture_req_update_errs') }
    assert.ok(r.result, JSON.stringify(r)); assert.deepEqual([r.result.accepted, r.result.isMerge, r.result.sendWithResults ?? null], [true, false, null])
    assert.equal((await coinRow(own)).spendable, 0)
    assert.deepEqual({ ...(await heldRows(t)), hold: null }, { tx: 'unproven', spendable: 1, req: 'unmined', hold: null })
  })
} finally { await marks.mf.dispose() }
// internalizeAction with a broadcast request already standing for the txid. User A (the
// fixture's user) holds the transaction first, in each state its request can stand in; user B
// then internalizes it. The fixture's settings; the broadcaster stub counts every submission.
let heldArcade = 'accept', heldPosts = 0
const heldKnown = new Set(), heldWocError = new Set()
let fresh24 = null, heldArcTakes = false
const held = await boot({ BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'true', BEEF_AT_REST_BUCKET: 'fixture-beefs', ARCADE_CALLBACK_TOKEN: 'fixture-callback' }, async request => {
  const url = new URL(request.url)
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  if (url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)) {
    heldPosts++
    if (heldArcade === 'invalid') return json({ error: 'local fixture structural refusal' }, 400)
    if (heldArcade === 'policy') return json({ error: 'transaction failed validation', reason: 'local fixture policy refusal 465', status: 465, title: 'fixture' }, 400)
    return json({ txStatus: 'RECEIVED' }, 202)
  }
  // While `heldArcTakes`, ARC takes the monitor's send of a BEEF at rest.
  if (heldArcTakes && url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    let body = null
    try { body = Buffer.from(await request.arrayBuffer()) } catch { /* the race's loser, cancelled */ }
    return json({ txid: postedTxid(body), txStatus: 'SEEN_ON_NETWORK' })
  }
  if (url.host === 'arcade.test' && url.pathname === '/events') {
    const txStatus = heldArcade === 'accept' ? 'SEEN_ON_NETWORK' : 'RECEIVED'
    return new Response(`data: ${JSON.stringify({ txid: url.searchParams.get('callbackToken'), txStatus })}\n\n`, { headers: { 'content-type': 'text/event-stream' } })
  }
  if (url.host === 'arcade.test' && url.pathname === '/policy') return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 } } })
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
    return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
  }
  if (url.host === 'api.whatsonchain.com' && request.method === 'POST' && url.pathname.endsWith('/txs/status')) {
    const { txids } = JSON.parse(await request.text())
    return json(txids.map(t => heldKnown.has(t) ? { txid: t } : heldWocError.has(t) ? { txid: t, error: 'fixture: no answer' } : { txid: t, error: 'unknown' }))
  }
  return new Response('not found', { status: 404 })
})
try {
  const userA = (await held.db.prepare('SELECT user_id FROM users ORDER BY user_id LIMIT 1').first()).user_id
  const keyB = PrivateKey.fromRandom(), rpcB = held.session(keyB)
  const userB = (await rpcB('findOrInsertUser', [keyB.toPublicKey().toString()])).result.user.userId
  // The subject of payment(n): its bytes, for user A's rows.
  const subjectOf = n => raw(hash(raw(Buffer.alloc(32, n), 0x51, n)), 0x51, n + 1)
  // User A holds the transaction of payment(n) first: its own row in `txStatus` (none when
  // null) and the broadcast request in `reqStatus`.
  const holdA = async (n, txStatus, reqStatus) => {
    const { atomic, txid: t } = payment(n), subject = subjectOf(n)
    assert.equal(txid(subject), t)
    if (txStatus) await held.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, ?, 1, 'user A', ?, ?)", userA, `held-${n}`, txStatus, t, subject)
    await held.exec('INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, ?)', t, subject, reqStatus)
    return { atomic, t }
  }
  const rowOf = async (t, user) => ({
    tx: (await held.db.prepare('SELECT status FROM transactions WHERE txid = ? AND user_id = ?').bind(t, user).first())?.status ?? null,
    spendable: (await held.db.prepare('SELECT spendable FROM outputs WHERE txid = ? AND user_id = ?').bind(t, user).first())?.spendable ?? null,
  })
  const reqOf = async t => {
    const r = await held.db.prepare('SELECT status, history FROM proven_tx_reqs WHERE txid = ?').bind(t).first()
    return { status: r.status, taken: !!JSON.parse(r.history || '{}').broadcastTaken }
  }
  // User B internalizes payment(n): its answer and the submissions its call made.
  const presentB = async (n, atomic) => {
    const before = heldPosts
    const r = await internalize(rpcB, n, atomic)
    return { r, posts: heldPosts - before }
  }
  const creditedB = (r, posts, expectPosts) => {
    assert.ok(r.result, JSON.stringify(r)); assert.equal(r.result.accepted, true); assert.equal(r.result.isMerge, false); assert.equal(r.result.satoshis, 1000)
    assert.equal(posts, expectPosts, 'submissions in B\'s call')
  }
  const refusedB = (r, posts, expectPosts, message = REFUSED) => {
    assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602, JSON.stringify(r)); assert.match(r.error.message, message)
    assert.equal(posts, expectPosts, 'submissions in B\'s call')
  }
  for (const [label, n, txStatus, reqStatus] of [
    ['not sent by A\'s choice (nosend)', 5000, 'nosend', 'nosend'],
    ['delayed (unsent)', 5010, 'sending', 'unsent'],
    ['in the middle of A\'s own send (unprocessed)', 5020, 'sending', 'unprocessed'],
    ['unknown, no take recorded', 5030, 'unproven', 'unknown'],
  ]) {
    await check(`st1 A's request stands ${label}: B's call sends the transaction itself and is credited by the broadcaster's answer; the request is unmined with the take recorded and A's row unproven`, async () => {
      heldArcade = 'accept'
      const { atomic, t } = await holdA(n, txStatus, reqStatus)
      const { r, posts } = await presentB(n, atomic)
      creditedB(r, posts, 1)
      assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 1 })
      assert.deepEqual(await reqOf(t), { status: reqStatus === 'unknown' ? 'unknown' : 'unmined', taken: true })
      assert.deepEqual(await rowOf(t, userA), { tx: 'unproven', spendable: null })
    })
  }
  await check('st2 A\'s request stands unmined with no take recorded (A\'s own call got no verdict): B\'s call sends it and is credited by the answer, the take recorded', async () => {
    heldArcade = 'unverified'
    const n = 5040, { atomic, txid: t } = payment(n)
    const first = await internalize(held.rpc, n, atomic)
    notHeldYet(first, t)
    assert.deepEqual(await rowOf(t, userA), { tx: 'unproven', spendable: 0 })
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: false })
    heldArcade = 'accept'
    const { r, posts } = await presentB(n, atomic)
    creditedB(r, posts, 1)
    assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 1 })
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
  })
  for (const [label, n, reqStatus, message] of [['refused by the network (invalid)', 5050, 'invalid', UNRECORDED], ['a double spend (doubleSpend)', 5060, 'doubleSpend', REFUSED]]) {
    await check(`st3 A's request stands ${label}: B's call is refused as a refusal by the network, nothing sent; B's row failed, its output not offered; A's row and the request as they were`, async () => {
      heldArcade = 'accept'
      const { atomic, t } = await holdA(n, 'failed', reqStatus)
      const { r, posts } = await presentB(n, atomic)
      refusedB(r, posts, 0, message)
      assert.deepEqual(await rowOf(t, userB), { tx: 'failed', spendable: 0 })
      assert.deepEqual(await reqOf(t), { status: reqStatus, taken: false })
      assert.deepEqual(await rowOf(t, userA), { tx: 'failed', spendable: null })
      const again = await presentB(n, atomic)
      assert.ok(again.r.error, JSON.stringify(again.r)); assert.equal(again.posts, 0)
    })
  }
  await check('st4 A\'s request stands proven (completed, its proof stored): B\'s call is credited from the record, nothing sent; A\'s row as it was', async () => {
    heldArcade = 'accept'
    const n = 5070
    const { atomic, t } = await holdA(n, 'completed', 'completed')
    await held.exec("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, 900500, 0, ?, ?, ?, ?)", t, 'cd'.repeat(32), 'ab'.repeat(32), Buffer.from([0]), subjectOf(n))
    const { r, posts } = await presentB(n, atomic)
    creditedB(r, posts, 0)
    assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 1 })
    assert.equal((await reqOf(t)).status, 'completed')
    assert.deepEqual(await rowOf(t, userA), { tx: 'completed', spendable: null })
  })
  await check('st5 A\'s own call was taken by the broadcaster (the take recorded): B\'s call is credited from the record, nothing sent', async () => {
    heldArcade = 'accept'
    const n = 5080, { atomic, txid: t } = payment(n)
    const first = await internalize(held.rpc, n, atomic)
    assert.ok(first.result, JSON.stringify(first))
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
    const { r, posts } = await presentB(n, atomic)
    creditedB(r, posts, 0)
    assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 1 })
    assert.deepEqual(await rowOf(t, userA), { tx: 'unproven', spendable: 1 })
  })
  await check('st6 A\'s request stands nosend and the broadcaster refuses B\'s own send (the second source does not know it): B is refused, its row failed; A\'s row and request as they were', async () => {
    heldArcade = 'invalid'
    const n = 5090
    const { atomic, t } = await holdA(n, 'nosend', 'nosend')
    const { r, posts } = await presentB(n, atomic)
    refusedB(r, posts, 1, UNRECORDED)
    assert.deepEqual(await rowOf(t, userB), { tx: 'failed', spendable: 0 })
    assert.deepEqual(await reqOf(t), { status: 'nosend', taken: false })
    assert.deepEqual(await rowOf(t, userA), { tx: 'nosend', spendable: null })
  })
  await check('st7 A\'s request stands nosend and B\'s own send gets no verdict: B is answered as for a transaction never seen, the request is queued unsent, and the monitor\'s next send takes it; A\'s row then unproven', async () => {
    heldArcade = 'unverified'
    const n = 5100
    const { atomic, t } = await holdA(n, 'nosend', 'nosend')
    const { r, posts } = await presentB(n, atomic)
    notHeldYet(r, t); assert.equal(posts, 1, 'submissions in B\'s call')
    assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 0 })
    assert.deepEqual(await reqOf(t), { status: 'unsent', taken: false })
    assert.deepEqual(await rowOf(t, userA), { tx: 'nosend', spendable: null })
    heldArcade = 'accept'
    const response = await held.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', held.base), { method: 'POST' })
    assert.equal(response.status, 200, await response.text())
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
    assert.deepEqual(await rowOf(t, userA), { tx: 'unproven', spendable: null })
  })
  await check('st11 A\'s own processAction send was taken (the take recorded): B\'s call is credited from the record, nothing sent', async () => {
    heldArcade = 'accept'
    const n = 7, s = await held.seed(n, false, 'unsigned', true)
    const sent = await held.rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: s.reference, txid: s.txid, rawTx: [...s.child], sendWith: [] }])
    assert.ok('result' in sent, JSON.stringify(sent))
    assert.deepEqual(await reqOf(s.txid), { status: 'unmined', taken: true })
    const parent = raw(Buffer.alloc(32, n), 0x51, n)
    roots.set(800000 + n, Buffer.from(hash(parent)).reverse().toString('hex'))
    const atomic = Buffer.concat([u32(0x01010101), hash(s.child), bumped(parent, 800000 + n), Buffer.from([2, 1, 0]), parent, Buffer.from([0]), s.child])
    const { r, posts } = await presentB(n, atomic)
    creditedB(r, posts, 0)
    assert.deepEqual(await rowOf(s.txid, userB), { tx: 'unproven', spendable: 1 })
    assert.equal((await rowOf(s.txid, userA)).tx, 'unproven')
  })
  let fresh
  await check('st8 a transaction never seen: B\'s call sends it and is credited by the answer, the take recorded', async () => {
    heldArcade = 'accept'
    const n = 5110, { atomic, txid: t } = payment(n)
    fresh = { n, atomic, t }
    const { r, posts } = await presentB(n, atomic)
    creditedB(r, posts, 1)
    assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 1 })
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
  })
  await check('st9 a payer that sent its transaction itself before presenting it: the broadcaster refuses the resend, the second source knows it, B is credited', async () => {
    heldArcade = 'invalid'
    const n = 5120, { atomic, txid: t } = payment(n)
    heldKnown.add(t)
    const { r, posts } = await presentB(n, atomic)
    creditedB(r, posts, 1)
    assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 1 })
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
  })
  await check('st10 the same user presenting its own payment twice: a merge, nothing sent, nothing more credited', async () => {
    assert.ok(fresh, 'no payment from st8')
    heldArcade = 'accept'
    const { r, posts } = await presentB(fresh.n, fresh.atomic)
    assert.ok(r.result, JSON.stringify(r)); assert.deepEqual([r.result.accepted, r.result.isMerge, r.result.satoshis], [true, true, 0])
    assert.equal(posts, 0)
    assert.deepEqual(await rowOf(fresh.t, userB), { tx: 'unproven', spendable: 1 })
  })
  // A payment at rest: its AtomicBEEF in the bucket, past the D1 line (4,096 bytes), so the
  // call reads it where it rests and never posts it.
  const atRestBucket = await held.mf.getR2Bucket('BEEF_AT_REST')
  const u16 = v => { const b = Buffer.alloc(2); b.writeUInt16LE(v); return b }
  // `extra` more outputs follow the first; the funding's 1,000 satoshis are shared among them.
  const largePayment = (n, extra = 0) => {
    const value = Buffer.alloc(8); value.writeUInt32LE(Math.floor(1000 / (1 + extra)))
    const funding = raw(Buffer.alloc(32, n), 0x51, n)
    const carrier = Buffer.concat([Buffer.from([0x00, 0x6a, 0x4d]), u16(5000), Buffer.alloc(5000, 0x5a)])
    const subject = Buffer.concat([u32(1), Buffer.from([1]), hash(funding), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([2 + extra]), ...Array.from({ length: 1 + extra }, () => Buffer.concat([value, Buffer.from([1, 0x51])])), Buffer.alloc(8), Buffer.from([0xfd]), u16(carrier.length), carrier, u32(n + 1)])
    roots.set(800000 + n, Buffer.from(hash(funding)).reverse().toString('hex'))
    const atomic = Buffer.concat([u32(0x01010101), hash(subject), bumped(funding, 800000 + n), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), subject])
    assert.ok(atomic.length > 4096)
    return { atomic, subject, t: txid(subject) }
  }
  const presentAtRestB = async (n, atomic, index = 0) => {
    const key = `fixture/at-rest-${n}.beef`
    const object = await atRestBucket.put(key, new Uint8Array(atomic), { customMetadata: { 'recipient-identity-key': keyB.toPublicKey().toString() } })
    const before = heldPosts
    const r = await rpcB('internalizeAction', [{ identityKey: '' }, { beefAtRest: { r2Key: key, size: atomic.length, etag: object.etag, bucket: 'fixture-beefs' }, outputs: [{ outputIndex: index, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(`s${n + index}`).toString('base64'), senderIdentityKey: sender } }], description: 'payment at rest', labels: [], seekPermission: false }])
    return { r, posts: heldPosts - before }
  }
  const leftToMonitor = (r, posts, t) => {
    notHeldYet(r, t)
    assert.equal(posts, 0, 'submissions in B\'s call')
  }
  await check('st12 a payment at rest the second source does not know, A\'s request standing nosend: nothing sent from B\'s call; B\'s output not offered; the request queued unsent for the monitor\'s send; A\'s row as it was', async () => {
    heldArcade = 'accept'
    const n = 5200, { atomic, subject, t } = largePayment(n)
    await held.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'nosend', 1, 'user A', ?, ?)", userA, `held-${n}`, t, subject)
    await held.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'nosend')", t, subject)
    const { r, posts } = await presentAtRestB(n, atomic)
    leftToMonitor(r, posts, t)
    assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 0 })
    assert.deepEqual(await reqOf(t), { status: 'unsent', taken: false })
    assert.deepEqual(await rowOf(t, userA), { tx: 'nosend', spendable: null })
  })
  await check('st13 a payment at rest never seen, the second source does not know it: nothing sent from B\'s call; B\'s output not offered; its request unsent for the monitor\'s send', async () => {
    heldArcade = 'accept'
    const n = 5205, { atomic, t } = largePayment(n)
    const { r, posts } = await presentAtRestB(n, atomic)
    leftToMonitor(r, posts, t)
    assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 0 })
    assert.deepEqual(await reqOf(t), { status: 'unsent', taken: false })
  })
  await check('st14 a payment at rest the second source knows: B is credited, nothing sent; the request unmined with the take recorded', async () => {
    heldArcade = 'accept'
    const n = 5207, { atomic, t } = largePayment(n)
    heldKnown.add(t)
    const { r, posts } = await presentAtRestB(n, atomic)
    creditedB(r, posts, 0)
    assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 1 })
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
  })
  for (const [label, n, reqStatus] of [['refused by the network (invalid)', 5210, 'invalid'], ['a double spend (doubleSpend)', 5220, 'doubleSpend']]) {
    await check(`st15 A's request stands ${label} and the second source knows the transaction: B's call is answered as for a take, nothing sent; the request unmined with the take recorded; A's row as it was`, async () => {
      heldArcade = 'accept'
      const { atomic, t } = await holdA(n, 'failed', reqStatus)
      heldKnown.add(t)
      const { r, posts } = await presentB(n, atomic)
      creditedB(r, posts, 0)
      assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 1 })
      assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
      assert.deepEqual(await rowOf(t, userA), { tx: 'failed', spendable: null })
    })
  }
  await check('st16 A reports its own send (updateTransactionStatusAfterBroadcast, success) and the second source knows the transaction: the request unmined with the take recorded', async () => {
    const s = await held.seed(8, false, 'sending')
    heldKnown.add(s.txid)
    const r = await held.rpc('updateTransactionStatusAfterBroadcast', [s.txid, true])
    assert.ok('result' in r, JSON.stringify(r))
    assert.deepEqual(await reqOf(s.txid), { status: 'unmined', taken: true })
  })
  await check('st17 the monitor re-checks a request held unfail and a refused request whose row failed, the second source knowing each: each request unmined with the take recorded; a request held unfail the second source does not know: invalid, its refusal recorded (by monitor, invalidTx, unknown)', async () => {
    heldArcade = 'accept'
    const [a, b, c] = [5270, 5280, 5277].map(n => ({ n, subject: subjectOf(n), t: txid(subjectOf(n)) }))
    await held.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'failed', 1, 'user A', ?, ?)", userA, `held-${c.n}`, c.t, c.subject)
    await held.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'unfail')", c.t, c.subject)
    await held.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'unproven', 1, 'user A', ?, ?)", userA, `held-${a.n}`, a.t, a.subject)
    await held.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'unfail')", a.t, a.subject)
    await held.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'failed', 1, 'user A', ?, ?)", userA, `held-${b.n}`, b.t, b.subject)
    await held.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status, updated_at) VALUES (?, ?, 'invalid', '2026-01-01T00:00:00Z')", b.t, b.subject)
    heldKnown.add(a.t); heldKnown.add(b.t)
    // The monitor re-checks these in the first five minutes of every ten (UTC).
    while (new Date().getUTCMinutes() % 10 >= 4) await new Promise(go => setTimeout(go, 5000))
    const response = await held.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', held.base), { method: 'POST' })
    assert.equal(response.status, 200, await response.text())
    assert.deepEqual(await reqOf(a.t), { status: 'unmined', taken: true })
    assert.deepEqual(await reqOf(b.t), { status: 'unmined', taken: true })
    const unknown = await held.db.prepare('SELECT status, history FROM proven_tx_reqs WHERE txid = ?').bind(c.t).first()
    const record = JSON.parse(unknown.history || '{}').refusal ?? {}
    assert.deepEqual([unknown.status, record.by, record.outcome, record.secondSource], ['invalid', 'monitor', 'invalidTx', 'unknown'], JSON.stringify(unknown))
  })
  await check('st18 A\'s request stands nosend and the broadcaster answers B\'s own send with a policy refusal: B\'s output not offered, its row sending; the request queued unsent with the hint; A\'s row as it was', async () => {
    heldArcade = 'policy'
    const n = 5250
    const { atomic, t } = await holdA(n, 'nosend', 'nosend')
    const { r, posts } = await presentB(n, atomic)
    notHeldYet(r, t); assert.equal(posts, 1, 'submissions in B\'s call')
    assert.deepEqual(await rowOf(t, userB), { tx: 'sending', spendable: 0 })
    assert.deepEqual(await reqOf(t), { status: 'unsent', taken: false })
    assert.match((await held.db.prepare('SELECT history FROM proven_tx_reqs WHERE txid = ?').bind(t).first()).history, /internalizeBroadcastHint/)
    assert.deepEqual(await rowOf(t, userA), { tx: 'nosend', spendable: null })
  })
  await check('st19 A\'s request stands nosend and B presents the transaction with its own checked proof: B is credited, nothing sent; the request and A\'s row as they were', async () => {
    heldArcade = 'accept'
    const n = 5260, subject = subjectOf(n), t = txid(subject), height = 900600
    roots.set(height, Buffer.from(hash(subject)).reverse().toString('hex'))
    await held.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'nosend', 1, 'user A', ?, ?)", userA, `held-${n}`, t, subject)
    await held.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'nosend')", t, subject)
    const atomic = Buffer.concat([u32(0x01010101), hash(subject), provenBeef(subject, height)])
    const { r, posts } = await presentB(n, atomic)
    creditedB(r, posts, 0)
    assert.equal((await rowOf(t, userB)).spendable, 1)
    assert.deepEqual(await reqOf(t), { status: 'nosend', taken: false })
    assert.deepEqual(await rowOf(t, userA), { tx: 'nosend', spendable: null })
  })
  await check('st20 a payment at rest the second source does not know, and its request cannot be written: B\'s call answers the error, nothing sent; B\'s output not offered', async () => {
    heldArcade = 'accept'
    const n = 5290, { atomic, t } = largePayment(n)
    await held.exec(`CREATE TRIGGER fixture_req_insert_errs BEFORE INSERT ON proven_tx_reqs WHEN NEW.txid = '${t}' BEGIN SELECT RAISE(ABORT, 'fixture: the store errs'); END`)
    let answer
    try { answer = await presentAtRestB(n, atomic) } finally { await held.exec('DROP TRIGGER fixture_req_insert_errs') }
    assert.ok(answer.r.error, JSON.stringify(answer.r)); assert.equal(answer.posts, 0, 'submissions in B\'s call')
    assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 0 })
  })
  await check('st21 B presents a payment at rest the second source does not know, then presents it again naming another output: not judged, nothing sent; neither output offered', async () => {
    heldArcade = 'accept'
    const n = 5300, { atomic, t } = largePayment(n, 1)
    const first = await presentAtRestB(n, atomic)
    leftToMonitor(first.r, first.posts, t)
    const { r, posts } = await presentAtRestB(n, atomic, 1)
    notHeldYet(r, t); assert.equal(posts, 0)
    const offered = await held.db.prepare('SELECT vout, spendable FROM outputs WHERE txid = ? AND user_id = ? ORDER BY vout').bind(t, userB).all()
    assert.deepEqual(offered.results.map(o => [o.vout, o.spendable]), [[0, 0], [1, 0]])
  })
  for (const [label, n] of [['taken by the broadcaster', 5310], ['proven (completed, its proof stored)', 5320]]) {
    await check(`st22 B presents a payment whose request is ${label}, then presents it again naming another output: a merge, nothing sent; both outputs offered`, async () => {
      heldArcade = 'accept'
      const { atomic, txid: t } = payment(n, 0x51, 2)
      if (n === 5320) {
        const subject = raw(hash(raw(Buffer.alloc(32, n), 0x51, n, 1, 2000)), 0x51, n + 1, 2)
        await held.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'completed')", t, subject)
        await held.exec("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, 900700, 0, ?, ?, ?, ?)", t, 'cd'.repeat(32), 'ab'.repeat(32), Buffer.from([0]), subject)
      }
      const first = await internalize(rpcB, n, atomic)
      assert.ok(first.result, JSON.stringify(first)); assert.equal(first.result.isMerge, false)
      const before = heldPosts
      const r = await internalize(rpcB, n, atomic, 1)
      assert.ok(r.result, JSON.stringify(r)); assert.deepEqual([r.result.accepted, r.result.isMerge], [true, true]); assert.equal(heldPosts - before, 0)
      const offered = await held.db.prepare('SELECT vout, spendable FROM outputs WHERE txid = ? AND user_id = ? ORDER BY vout').bind(t, userB).all()
      assert.deepEqual(offered.results.map(o => [o.vout, o.spendable]), [[0, 1], [1, 1]])
    })
  }
  await check('st23 A aborts its own nosend transaction and the second source answers its entry with an error: the abort is refused; A\'s row and its input as they were', async () => {
    const s = await held.seed(9, false, 'nosend')
    heldWocError.add(s.txid)
    const r = await held.rpc('abortAction', [{}, { reference: s.reference }])
    assert.ok(r.error, JSON.stringify(r)); assert.match(r.error.message, /Cannot abort/)
    assert.equal((await held.row(s)).tx_status, 'nosend')
    await held.locked(s)
  })
  // One transaction at rest, several outputs named in one call: a wallet payment, a basket
  // insertion that carries its instructions ('kept'), and one that carries none ('plain').
  const paid = (n, index) => ({ outputIndex: index, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(`s${n + index}`).toString('base64'), senderIdentityKey: sender } })
  const kept = index => ({ outputIndex: index, protocol: 'basket insertion', insertionRemittance: { basket: 'kept', customInstructions: 'fixture instructions' } })
  const plain = index => ({ outputIndex: index, protocol: 'basket insertion', insertionRemittance: { basket: 'plain' } })
  const presentAtRestNamed = async (n, atomic, outputs, label = 'first') => {
    const key = `fixture/at-rest-${n}-${label}.beef`
    const object = await atRestBucket.put(key, new Uint8Array(atomic), { customMetadata: { 'recipient-identity-key': keyB.toPublicKey().toString() } })
    const before = heldPosts
    const r = await rpcB('internalizeAction', [{ identityKey: '' }, { beefAtRest: { r2Key: key, size: atomic.length, etag: object.etag, bucket: 'fixture-beefs' }, outputs, description: 'outputs at rest', labels: [], seekPermission: false }])
    return { r, posts: heldPosts - before }
  }
  const spendableOf = async t => (await held.db.prepare('SELECT vout, spendable FROM outputs WHERE txid = ? AND user_id = ? ORDER BY vout').bind(t, userB).all()).results.map(o => [o.vout, o.spendable])
  // The outpoints of t that B's listOutputs lists in a basket.
  const listedOf = async (t, basket) => {
    const r = await rpcB('listOutputs', [{ identityKey: '' }, { basket, limit: 1000 }])
    assert.ok(r.result, JSON.stringify(r))
    return r.result.outputs.filter(o => o.outpoint.txid === t).map(o => `${t}.${o.outpoint.vout}`).sort()
  }
  const listedAll = async t => [...await listedOf(t, 'default'), ...await listedOf(t, 'kept'), ...await listedOf(t, 'plain')]
  const monitorRunHeld = async () => {
    const response = await held.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', held.base), { method: 'POST' })
    assert.equal(response.status, 200, await response.text())
  }
  await check('st24 a transaction at rest the second source does not know, named as a wallet payment, a basket insertion with instructions and one without: nothing sent; the three held, none listed', async () => {
    heldArcade = 'accept'
    const n = 5330, { atomic, t } = largePayment(n, 2)
    const { r, posts } = await presentAtRestNamed(n, atomic, [paid(n, 0), kept(1), plain(2)])
    notHeldYet(r, t); assert.equal(posts, 0)
    fresh24 = { n, atomic, t }
    assert.deepEqual(await reqOf(t), { status: 'unsent', taken: false })
    assert.deepEqual(await spendableOf(t), [[0, 0], [1, 0], [2, 0]])
    assert.deepEqual(await listedAll(t), [])
  })
  await check('st25 the monitor\'s send of the transaction of st24 is taken: the payment and the insertion with instructions listed and spendable; the insertion without instructions once the payment is presented again', async () => {
    assert.ok(fresh24, 'no transaction from st24')
    heldArcade = 'accept'; heldArcTakes = true
    try { await monitorRunHeld() } finally { heldArcTakes = false }
    const { n, atomic, t } = fresh24
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
    assert.deepEqual(await spendableOf(t), [[0, 1], [1, 1], [2, 0]])
    const { r, posts } = await presentAtRestNamed(n, atomic, [paid(n, 0), kept(1), plain(2)], 'again')
    assert.ok(r.result, JSON.stringify(r)); assert.deepEqual([r.result.accepted, r.result.isMerge], [true, true]); assert.equal(posts, 0)
    assert.deepEqual(await spendableOf(t), [[0, 1], [1, 1], [2, 1]])
    assert.deepEqual(await listedAll(t), [`${t}.0`, `${t}.1`, `${t}.2`])
  })
  await check('st26 the same three outputs at rest over A\'s request standing unmined with no take recorded: the three held, none listed; once the proof is stored and the payment presented again, all three listed and spendable', async () => {
    heldArcade = 'accept'
    const n = 5340, { atomic, subject, t } = largePayment(n, 2)
    await held.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'unproven', 1, 'user A', ?, ?)", userA, `held-${n}`, t, subject)
    await held.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'unmined')", t, subject)
    const { r, posts } = await presentAtRestNamed(n, atomic, [paid(n, 0), kept(1), plain(2)])
    notHeldYet(r, t); assert.equal(posts, 0)
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: false })
    assert.deepEqual(await spendableOf(t), [[0, 0], [1, 0], [2, 0]])
    assert.deepEqual(await listedAll(t), [])
    const leaf = hash(subject), sibling = Buffer.alloc(32, 0x5d), height = 900800
    const merklePath = Buffer.concat([Buffer.from([0xfe]), u32(height), Buffer.from([1, 2, 0, 2]), leaf, Buffer.from([1, 0]), sibling]).toString('hex')
    roots.set(height, Buffer.from(hash(Buffer.concat([leaf, sibling]))).reverse().toString('hex'))
    const response = await held.mf.dispatchFetch(new URL('/arcade/callback', held.base), { method: 'POST', headers: { authorization: 'Bearer fixture-callback', 'content-type': 'application/json' }, body: JSON.stringify({ txid: t, txStatus: 'MINED', blockHash: 'cd'.repeat(32), blockHeight: height, merklePath }) })
    assert.equal(response.status, 200, await response.text())
    assert.equal((await held.db.prepare('SELECT status FROM proven_tx_reqs WHERE txid = ?').bind(t).first()).status, 'completed')
    assert.deepEqual(await spendableOf(t), [[0, 1], [1, 1], [2, 0]])
    const again = await presentAtRestNamed(n, atomic, [paid(n, 0), kept(1), plain(2)], 'again')
    assert.ok(again.r.result, JSON.stringify(again.r)); assert.deepEqual([again.r.result.accepted, again.r.result.isMerge], [true, true])
    assert.deepEqual(await spendableOf(t), [[0, 1], [1, 1], [2, 1]])
    assert.deepEqual(await listedAll(t), [`${t}.0`, `${t}.1`, `${t}.2`])
  })
  await check('st27 the same three outputs at rest, and the request cannot be written: B\'s call answers the error, nothing sent; the three held, none listed', async () => {
    heldArcade = 'accept'
    const n = 5350, { atomic, t } = largePayment(n, 2)
    await held.exec(`CREATE TRIGGER fixture_req_insert_errs BEFORE INSERT ON proven_tx_reqs WHEN NEW.txid = '${t}' BEGIN SELECT RAISE(ABORT, 'fixture: the store errs'); END`)
    let answer
    try { answer = await presentAtRestNamed(n, atomic, [paid(n, 0), kept(1), plain(2)]) } finally { await held.exec('DROP TRIGGER fixture_req_insert_errs') }
    assert.ok(answer.r.error, JSON.stringify(answer.r)); assert.equal(answer.posts, 0, 'submissions in B\'s call')
    assert.deepEqual(await spendableOf(t), [[0, 0], [1, 0], [2, 0]])
    assert.deepEqual(await listedAll(t), [])
  })
  await check('st28 B presents a payment at rest the second source does not know, then presents it again naming a wallet payment, a basket insertion with instructions and one without: not judged, nothing sent; the four held, none listed', async () => {
    heldArcade = 'accept'
    const n = 5360, { atomic, t } = largePayment(n, 3)
    const first = await presentAtRestNamed(n, atomic, [paid(n, 0)])
    leftToMonitor(first.r, first.posts, t)
    const { r, posts } = await presentAtRestNamed(n, atomic, [paid(n, 1), kept(2), plain(3)], 'again')
    notHeldYet(r, t); assert.equal(posts, 0)
    assert.deepEqual(await spendableOf(t), [[0, 0], [1, 0], [2, 0], [3, 0]])
    assert.deepEqual(await listedAll(t), [])
  })
  // The shift-count payments (SHIFTS) through both doors, user B paid: inline, the AtomicBEEF in
  // the call; at rest, past the D1 line, in the bucket. One funding output a payment, its lock the
  // shift; the subject spends it with an empty unlock.
  const shifted = (n, lock, large) => {
    const funding = rawLock(Buffer.alloc(32, n), lock, n)
    const carrier = Buffer.concat([Buffer.from([0x00, 0x6a, 0x4d]), u16(5000), Buffer.alloc(5000, 0x5a)])
    const outs = large ? [Buffer.concat([Buffer.from('e803000000000000', 'hex'), Buffer.from([1, 0x51])]), Buffer.concat([Buffer.alloc(8), Buffer.from([0xfd]), u16(carrier.length), carrier])] : [Buffer.concat([Buffer.from('e803000000000000', 'hex'), Buffer.from([1, 0x51])])]
    const subject = Buffer.concat([u32(1), Buffer.from([1]), hash(funding), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([outs.length]), ...outs, u32(n + 1)])
    roots.set(800000 + n, Buffer.from(hash(funding)).reverse().toString('hex'))
    const atomic = Buffer.concat([u32(0x01010101), hash(subject), bumped(funding, 800000 + n), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), subject])
    assert.equal(atomic.length > 4096, large)
    return { atomic, t: txid(subject) }
  }
  for (const [i, [label, count, op, accepted]] of SHIFTS.entries()) {
    await check(`st29 inline, a payment spending ${label}: ${accepted ? 'accepted, B credited, its output spendable' : 'refused by the local script check, nothing sent, no row'}`, async () => {
      heldArcade = 'accept'
      const n = 5400 + 10 * i, { atomic, t } = shifted(n, shiftLock(count, op), false)
      const { r, posts } = await presentB(n, atomic)
      if (accepted) {
        creditedB(r, posts, 1)
        assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 1 })
      } else {
        assert.ok(r.error, JSON.stringify(r)); assert.match(JSON.stringify(r.error), /local script check/); assert.equal(posts, 0, 'submissions in B\'s call')
        assert.deepEqual(await rowOf(t, userB), { tx: null, spendable: null })
      }
    })
    await check(`st30 at rest, a payment spending ${label}: ${accepted ? 'accepted, B credited, its output spendable' : 'refused as a spend that does not run, nothing sent, no row'}`, async () => {
      heldArcade = 'accept'
      const n = 5405 + 10 * i, { atomic, t } = shifted(n, shiftLock(count, op), true)
      heldKnown.add(t)
      const { r, posts } = await presentAtRestB(n, atomic)
      if (accepted) {
        creditedB(r, posts, 0)
        assert.deepEqual(await rowOf(t, userB), { tx: 'unproven', spendable: 1 })
      } else {
        assert.ok(r.error, JSON.stringify(r)); assert.match(JSON.stringify(r.error), /input 0 of [0-9a-f]{64} does not spend/); assert.equal(posts, 0, 'submissions in B\'s call')
        assert.deepEqual(await rowOf(t, userB), { tx: null, spendable: null })
      }
    })
  }
} finally { await held.mf.dispose() }

// processAction's judgment of what it sends, at the header service's tip (tests/fixtures/mining_tip.json,
// height 950,000): a held (no-send) or delayed action is judged for finality and a coinbase's maturity
// when it is sent, not before; what the call sends is judged once, with its input BEEF, before anything
// is written; a spend the server does not judge is sent, and the network judges it.
const MINING = JSON.parse(readFileSync('tests/fixtures/mining_tip.json', 'utf8')).tip
let tipHeight = MINING.height, signerPosts = 0
const headerRoots = new Map()
const signer = await boot({ BROADCASTER: 'arc', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'false' }, async request => {
  const url = new URL(request.url)
  const json = body => new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } })
  if (request.method === 'POST' && url.pathname === '/v1/tx') { signerPosts++; return json({ txid: postedTxid(Buffer.from(await request.arrayBuffer())), txStatus: 'SEEN_ON_NETWORK' }) }
  if (url.host === 'headers.test' && url.pathname === '/findChainTipHeaderHex') return json({ status: 'success', value: { height: tipHeight, hash: MINING.hash } })
  if (url.host === 'headers.test' && url.pathname === '/getHeaders') return json({ status: 'success', value: MINING.headers })
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
    return json({ status: 'success', value: { merkleRoot: headerRoots.get(height) ?? '00'.repeat(32), height } })
  }
  return new Response('not found', { status: 404 })
})
try {
  const { db: sdb, exec: sexec, rpc: srpc } = signer
  const owner = (await sdb.prepare('SELECT user_id FROM users').first()).user_id
  const sBasket = (await sdb.prepare('SELECT basket_id FROM output_baskets WHERE user_id = ?').bind(owner).first()).basket_id
  const NOT_FINAL = 0xfffffffe
  const tx = (inputs, outputs, lockTime) => Buffer.concat([u32(1), Buffer.from([inputs.length]), ...inputs.map(i => Buffer.concat([i.prev, u32(i.vout), Buffer.from([i.script.length]), i.script, u32(i.sequence)])), Buffer.from([outputs.length]), ...outputs.map(lock => Buffer.concat([sats(1000), Buffer.from([lock.length]), lock])), u32(lockTime)])
  const TRUE = Buffer.from([0x51])
  const P2SH = Buffer.concat([Buffer.from([0xa9, 0x14]), Buffer.alloc(20, 0x77), Buffer.from([0x87])])
  // An action of the caller's spending one stored coin: `parent` (its output 0), carried in the action's
  // input BEEF with a proof at `beefHeight` (none: no input BEEF), and a stored proof at `provenHeight`.
  // `sign`: the child, signed by the caller from the parent (none: the child unlocks with nothing).
  const action = async (n, { parentLock = TRUE, parent, beefHeight = 800000 + n, inputBeef, provenHeight = null, lockTime = 0, sequence = 0xffffffff, outputs = [TRUE], sign }) => {
    parent ??= tx([{ prev: Buffer.alloc(32, n % 256), vout: n, script: Buffer.alloc(0), sequence: 0xffffffff }], [parentLock], 0)
    const child = sign ? await sign(parent) : tx([{ prev: hash(parent), vout: 0, script: Buffer.alloc(0), sequence }], outputs, lockTime)
    let provenId = null
    if (provenHeight !== null) {
      await sexec("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, ?)", txid(parent), provenHeight, '00'.repeat(32), txid(parent), Buffer.from([0]), parent)
      provenId = (await sdb.prepare('SELECT proven_tx_id FROM proven_txs WHERE txid = ?').bind(txid(parent)).first()).proven_tx_id
    }
    await sexec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, proven_tx_id) VALUES (?, ?, 'completed', 0, 'fixture', ?, ?, ?)", owner, `signer-parent-${n}`, txid(parent), parent, provenId)
    const parentId = (await sdb.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`signer-parent-${n}`).first()).transaction_id
    await sexec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, input_beef) VALUES (?, ?, 'unsigned', 1, 'fixture', ?, ?, ?)", owner, `signer-${n}`, txid(child), child, inputBeef ?? (beefHeight === null ? null : provenBeef(parent, beefHeight)))
    const childId = (await sdb.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`signer-${n}`).first()).transaction_id
    await sexec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, spent_by) VALUES (?, ?, ?, 0, 1000, 'storage', 'fixture', 'custom', ?, ?, 0, ?)", owner, parentId, sBasket, txid(parent), parentLock, childId)
    await sexec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'unprocessed')", txid(child), child)
    return { child, childId, parentId, txid: txid(child), reference: `signer-${n}` }
  }
  const processIt = (a, mode = {}) => srpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: a.reference, txid: a.txid, rawTx: [...a.child], sendWith: [], ...mode }])
  const state = async a => {
    const r = await sdb.prepare('SELECT t.status AS tx, r.status AS req, r.history FROM transactions t JOIN proven_tx_reqs r ON r.txid = t.txid WHERE t.transaction_id = ?').bind(a.childId).first()
    const o = await sdb.prepare('SELECT spendable, spent_by FROM outputs WHERE transaction_id = ?').bind(a.parentId).first()
    return { tx: r.tx, req: r.req, held: o.spendable === 0 && o.spent_by === a.childId, refusal: JSON.parse(r.history || '{}').refusal ?? null, verdict: /localScriptVerdict/.test(r.history || '') }
  }
  const refusedBeforeAnyWrite = async (a, r, before, code) => {
    assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602, JSON.stringify(r.error)); assert.equal(r.error.data.code, code, JSON.stringify(r.error))
    assert.equal(signerPosts, before, 'posted')
    assert.deepEqual(await state(a), { tx: 'unsigned', req: 'unprocessed', held: true, refusal: null, verdict: false })
  }
  const sentUnjudged = async (a, r, before) => {
    assert.ok('result' in r, JSON.stringify(r)); assert.equal(signerPosts, before + 1, 'not posted')
    assert.deepEqual(await state(a), { tx: 'unproven', req: 'unmined', held: true, refusal: null, verdict: false })
  }
  const AHEAD = MINING.height + 10
  const heldOne = await action(1, { lockTime: AHEAD, sequence: NOT_FINAL })
  await check(`s1 a no-send action with a lock time ten blocks ahead of the tip, one sequence not final: held (nosend), its input kept, nothing posted`, async () => {
    const before = signerPosts
    const r = await processIt(heldOne, { isNoSend: true })
    assert.ok('result' in r, JSON.stringify(r)); assert.equal(signerPosts, before)
    assert.deepEqual(await state(heldOne), { tx: 'nosend', req: 'nosend', held: true, refusal: null, verdict: false })
  })
  const coinbase = tx([{ prev: Buffer.alloc(32), vout: 0xffffffff, script: Buffer.from([3, 2, 0, 0]), sequence: 0xffffffff }], [TRUE], 0)
  const young = await action(2, { parent: coinbase, beefHeight: MINING.height + 1 - 50 })
  await check('s2 a no-send spend of a coinbase fifty blocks deep: held (nosend), its input kept, nothing posted', async () => {
    const before = signerPosts
    const r = await processIt(young, { isNoSend: true })
    assert.ok('result' in r, JSON.stringify(r)); assert.equal(signerPosts, before)
    assert.deepEqual(await state(young), { tx: 'nosend', req: 'nosend', held: true, refusal: null, verdict: false })
  })
  const carrier = await action(3, {})
  await check('s3 an action sending the held ones with it (sendWith) while one is not final, or spends a coinbase not matured: ERR_NOT_FINAL, ERR_IMMATURE_COINBASE; nothing written, nothing posted, the held ones still held', async () => {
    for (const [h, code, member, value] of [[heldOne, 'ERR_NOT_FINAL', 'lockTime', AHEAD], [young, 'ERR_IMMATURE_COINBASE', 'coinbaseHeight', MINING.height + 1 - 50]]) {
      const before = signerPosts
      const r = await processIt(carrier, { isSendWith: true, sendWith: [h.txid] })
      await refusedBeforeAnyWrite(carrier, r, before, code)
      assert.equal(r.error.data.txid, h.txid); assert.equal(r.error.data[member], value)
      assert.deepEqual(await state(h), { tx: 'nosend', req: 'nosend', held: true, refusal: null, verdict: false })
    }
  })
  await check('s4 the same action sent again once its lock time is passed (the server learns of a block above its tip): taken; it posts, and the held one is queued for its send', async () => {
    // A payment proven at a height above the held tip: the server learns of the header, reads the
    // tip again, and the header service now serves it as its tip.
    const funding = tx([{ prev: Buffer.alloc(32, 0x99), vout: 0, script: Buffer.alloc(0), sequence: 0xffffffff }], [TRUE], 0)
    const paid = tx([{ prev: hash(funding), vout: 0, script: Buffer.alloc(0), sequence: 0xffffffff }], [TRUE], 0)
    headerRoots.set(MINING.height + 21, Buffer.from(hash(funding)).reverse().toString('hex'))
    tipHeight = MINING.height + 21
    const atomic = Buffer.concat([u32(0x01010101), hash(paid), bumped(funding, MINING.height + 21), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), paid])
    const p = await srpc('internalizeAction', [{ identityKey: '' }, { tx: atomic.toString('hex'), outputs: [{ outputIndex: 0, protocol: 'basket insertion', insertionRemittance: { basket: 'signer' } }], description: 'a block above the tip', labels: [], seekPermission: false }])
    assert.ok('result' in p, JSON.stringify(p))
    const before = signerPosts
    const r = await processIt(carrier, { isSendWith: true, sendWith: [heldOne.txid] })
    assert.ok('result' in r, JSON.stringify(r)); assert.equal(signerPosts, before + 1)
    assert.equal((await state(carrier)).tx, 'unproven')
    assert.deepEqual(await state(heldOne), { tx: 'sending', req: 'unsent', held: true, refusal: null, verdict: false })
    tipHeight = MINING.height
  })
  await check('s5 a delayed action with a lock time ahead of the tip: taken for the monitor\'s send (sending, unsent), nothing posted', async () => {
    const later = await action(5, { lockTime: AHEAD + 100, sequence: NOT_FINAL })
    const before = signerPosts
    const r = await processIt(later, { isDelayed: true })
    assert.ok('result' in r, JSON.stringify(r)); assert.equal(signerPosts, before)
    assert.deepEqual(await state(later), { tx: 'sending', req: 'unsent', held: true, refusal: null, verdict: false })
  })
  await check('s6 a send with a lock time ahead of the tip and a P2SH output: ERR_SPEND_REFUSED, nothing written, nothing posted', async () => {
    const shaped = await action(6, { lockTime: AHEAD + 100, sequence: NOT_FINAL, outputs: [P2SH] })
    const before = signerPosts
    await refusedBeforeAnyWrite(shaped, await processIt(shaped), before, 'ERR_SPEND_REFUSED')
  })
  await check('s7 a send spending a coin its input BEEF proves at 900,000 (before Chronicle), stored with no proof, locked by OP_2 OP_2MUL OP_4 OP_EQUALVERIFY OP_1: judged at the BEEF\'s height, ERR_SPEND_REFUSED, nothing written, nothing posted', async () => {
    const era = await action(7, { parentLock: Buffer.from([0x52, 0x8d, 0x54, 0x88, 0x51]), beefHeight: 900000 })
    const before = signerPosts
    await refusedBeforeAnyWrite(era, await processIt(era), before, 'ERR_SPEND_REFUSED')
  })
  await check('s8 a send whose script fails under the node\'s word, its input BEEF in hand: ERR_SPEND_REFUSED, nothing written, nothing posted', async () => {
    const fails = await action(8, { parentLock: Buffer.from([0x00]) })
    const before = signerPosts
    await refusedBeforeAnyWrite(fails, await processIt(fails), before, 'ERR_SPEND_REFUSED')
  })
  await check('s9 a send of a coin proven before Genesis (600,000), with its input BEEF and with none: not judged, so sent; nothing marked failed or invalid, no refusal recorded', async () => {
    for (const [n, beefHeight] of [[9, 600000], [10, null]]) {
      const old = await action(n, { beefHeight, provenHeight: 600000 })
      const before = signerPosts
      await sentUnjudged(old, await processIt(old), before)
    }
  })
  await check('s10 a client\'s failed post of a spend of a coin proven before Genesis: not judged, a hint; the action keeps its status and inputs, no refusal recorded', async () => {
    const old = await action(11, { beefHeight: null, provenHeight: 600000 })
    await sexec("UPDATE transactions SET status = 'sending' WHERE transaction_id = ?", old.childId)
    const r = await srpc('updateTransactionStatusAfterBroadcast', [old.txid, false]); assert.ok('result' in r, JSON.stringify(r))
    assert.deepEqual(await state(old), { tx: 'sending', req: 'unsent', held: true, refusal: null, verdict: false })
  })
  // Where the server holds no input BEEF (here a delayed action stored with none), it ends an own
  // action only for a coin whose stored proof is at or after Genesis; for any other coin its era is
  // not known, the check gives no verdict, and the action is queued for its send as with no check.
  const FALSE = Buffer.from([0x00])
  const queued = { tx: 'sending', req: 'unsent', held: true, refusal: null, verdict: false }
  await check('s11 a delayed action with no input BEEF spending a coin with no stored proof, its script failing under the spend\'s era: no verdict, queued for its send (sending, unsent), nothing marked failed or invalid, no refusal recorded', async () => {
    const a = await action(12, { parentLock: FALSE, beefHeight: null })
    const before = signerPosts
    const r = await processIt(a, { isDelayed: true })
    assert.ok('result' in r, JSON.stringify(r)); assert.equal(signerPosts, before)
    assert.deepEqual(await state(a), queued)
  })
  await check('s12 the same delayed action when the coin has a stored proof after Genesis (800,013): ended before the send (failed, invalid), its input released, the verdict recorded', async () => {
    const a = await action(13, { parentLock: FALSE, beefHeight: null, provenHeight: 800013 })
    const before = signerPosts
    const r = await processIt(a, { isDelayed: true })
    assert.ok('result' in r, JSON.stringify(r)); assert.equal(signerPosts, before)
    assert.deepEqual({ ...(await state(a)), refusal: null }, { tx: 'failed', req: 'invalid', held: false, refusal: null, verdict: true })
    assert.equal(r.result.sendWithResults[0].status, 'failed', JSON.stringify(r))
  })
  await check('s13 a delayed pay-to-public-key-hash spend of a coin with no stored proof, no input BEEF: queued for its send (sending, unsent), no verdict', async () => {
    const key = PrivateKey.fromRandom()
    const lock = Buffer.from(new P2PKH().lock(key.toAddress()).toBinary())
    const sign = async parent => {
      const t = new Transaction()
      t.addInput({ sourceTransaction: Transaction.fromBinary([...parent]), sourceOutputIndex: 0, unlockingScriptTemplate: new P2PKH().unlock(key) })
      t.addOutput({ satoshis: 900, lockingScript: new P2PKH().lock(key.toAddress()) })
      await t.sign()
      return Buffer.from(t.toBinary())
    }
    const a = await action(14, { parentLock: lock, beefHeight: null, sign })
    const before = signerPosts
    const r = await processIt(a, { isDelayed: true })
    assert.ok('result' in r, JSON.stringify(r)); assert.equal(signerPosts, before)
    assert.deepEqual(await state(a), queued)
  })
  await check('s14 a delayed action with no input BEEF spending a coin with a stored proof before Genesis (600,000), its script failing: no verdict, queued for its send (sending, unsent)', async () => {
    const a = await action(15, { parentLock: FALSE, beefHeight: null, provenHeight: 600000 })
    const before = signerPosts
    const r = await processIt(a, { isDelayed: true })
    assert.ok('result' in r, JSON.stringify(r)); assert.equal(signerPosts, before)
    assert.deepEqual(await state(a), queued)
  })
  // OP_0 OP_IF OP_VERIF OP_ENDIF OP_1: passes for a coin before Chronicle only.
  const OLDER_ONLY = Buffer.from([0x00, 0x63, 0x65, 0x68, 0x51])
  await check('s15 a send spending an unproven coin locked by OP_0 OP_IF OP_VERIF OP_ENDIF OP_1, its input BEEF proving the coin\'s parent at 700,000 (before Chronicle): the readings differ, no verdict: sent, nothing marked failed or invalid, no refusal recorded', async () => {
    const grand = tx([{ prev: Buffer.alloc(32, 0x5a), vout: 0, script: Buffer.alloc(0), sequence: 0xffffffff }], [TRUE], 0)
    const parent = tx([{ prev: hash(grand), vout: 0, script: Buffer.alloc(0), sequence: 0xffffffff }], [OLDER_ONLY], 0)
    const inputBeef = Buffer.concat([bumped(grand, 700000), Buffer.from([2, 1, 0]), grand, Buffer.from([0]), parent])
    const a = await action(16, { parent, parentLock: OLDER_ONLY, inputBeef })
    const before = signerPosts
    const r = await processIt(a)
    console.log(`  s15: ${JSON.stringify(r.error ? r.error.data ?? r.error : 'sent').slice(0, 160)}`)
    await sentUnjudged(a, r, before)
  })
  await check('s16 the same lock on a coin its input BEEF proves at 945,000 (after Chronicle): ERR_SPEND_REFUSED, nothing written, nothing posted', async () => {
    const a = await action(17, { parentLock: OLDER_ONLY, beefHeight: 945000 })
    const before = signerPosts
    await refusedBeforeAnyWrite(a, await processIt(a), before, 'ERR_SPEND_REFUSED')
  })
  // A BEEF (V2) of `proven` ({ raw, height }: each alone in its block, its root its txid) and
  // `entries` in order (a proven one names its BUMP).
  const beefOf = entries => {
    const proven = entries.filter(e => e.height !== undefined)
    const bumps = proven.map(e => Buffer.concat([Buffer.from([0xfe]), u32(e.height), Buffer.from([1, 1, 0, 2]), hash(e.raw)]))
    const body = entries.map(e => e.height === undefined ? Buffer.concat([Buffer.from([0]), e.raw])
      : Buffer.concat([Buffer.from([1, proven.indexOf(e)]), e.raw]))
    return Buffer.concat([u32(0xefbe0002), Buffer.from([bumps.length]), ...bumps, Buffer.from([entries.length]), ...body])
  }
  // A lock that passes for a coin after Chronicle only: the send's other readings stop at its
  // first input not taken, and its answer here is the Worker's (the count of inputs run is held
  // natively by `tests/every_form.rs`
  // `a_transactions_other_readings_stop_at_its_first_input_not_taken`).
  const LATER = Buffer.from([0x00, 0x63, 0x65, 0x67, 0x51, 0x76, 0xa8, 0x75, 0x76, 0xa8, 0x75, 0x76, 0xa8, 0x75, 0x75, 0x00, 0x69, 0x68, 0x68, 0x51])
  await check('s17 a send spending two outputs of an unproven coin whose creator its input BEEF proves at 700,000, each under a lock for a coin after Chronicle only: no verdict, sent', async () => {
    const grand = { raw: tx([{ prev: Buffer.alloc(32, 0x5b), vout: 0, script: Buffer.alloc(0), sequence: 0xffffffff }], [TRUE, TRUE], 0), height: 700000 }
    const parent = tx([0, 1].map(vout => ({ prev: hash(grand.raw), vout, script: Buffer.alloc(0), sequence: 0xffffffff })), [LATER, LATER], 0)
    const sign = async p => tx([0, 1].map(vout => ({ prev: hash(p), vout, script: Buffer.alloc(0), sequence: 0xffffffff })), [TRUE], 0)
    const a = await action(18, { parent, parentLock: LATER, inputBeef: beefOf([grand, { raw: parent }]), sign })
    headerRoots.set(700000, Buffer.from(hash(grand.raw)).reverse().toString('hex'))
    const before = signerPosts
    const r = await processIt(a)
    console.log(`  s17: ${JSON.stringify(r.error ? r.error.data ?? r.error : 'sent').slice(0, 160)}`)
    await sentUnjudged(a, r, before)
  })
  // The send spends X, its input BEEF proving X at 945,000 and carrying X's parent Q, unproven,
  // over C, unproven, over G proven at 700,000, C's output under a lock the eras read
  // differently (half one: for a coin after Chronicle only; half two: before it only).
  for (const [half, lock, n] of [['one', Buffer.from([0x52, 0x8d, 0x54, 0x87]), 19], ['two', OLDER_ONLY, 20]]) {
    await check(`s18 half ${half}: a send spending a proven transaction whose input BEEF carries its unproven parent above it: no verdict, sent`, async () => {
      const g = { raw: tx([{ prev: Buffer.alloc(32, n), vout: 0, script: Buffer.alloc(0), sequence: 0xffffffff }], [TRUE], 0), height: 700000 }
      const c = { raw: tx([{ prev: hash(g.raw), vout: 0, script: Buffer.alloc(0), sequence: 0xffffffff }], [lock], 0) }
      const q = { raw: tx([{ prev: hash(c.raw), vout: 0, script: Buffer.alloc(0), sequence: 0xffffffff }], [TRUE], 0) }
      const x = { raw: tx([{ prev: hash(q.raw), vout: 0, script: Buffer.alloc(0), sequence: 0xffffffff }], [TRUE], 0), height: 945000 }
      const a = await action(n, { parent: x.raw, inputBeef: beefOf([g, c, q, x]) })
      for (const e of [g, x]) headerRoots.set(e.height, Buffer.from(hash(e.raw)).reverse().toString('hex'))
      const before = signerPosts
      const r = await processIt(a)
      console.log(`  s18 half ${half}: ${JSON.stringify(r.error ? r.error.data ?? r.error : 'sent').slice(0, 160)}`)
      await sentUnjudged(a, r, before)
    })
  }
  // A coin of the wallet's, C, whose stored input BEEF carries an unproven chain down to a proven
  // creator: G proven at `height`; A spends G's pay-to-public-key-hash output, signed by G's key or
  // (`wrongKey`) by another key, a well-formed signature by a key whose hash is not the output's,
  // which fails in every era; B spends A's output and C spends B's, each signed rightly; C pays the
  // wallet. The wallet's own spend of C is built from createAction's answer and signed rightly.
  const WALLET = PrivateKey.fromRandom()
  const payTo = k => new P2PKH().lock(k.toAddress())
  const spendOf = async (source, key, satoshis, to) => {
    const t = new Transaction()
    t.addInput({ sourceTransaction: source, sourceOutputIndex: 0, unlockingScriptTemplate: new P2PKH().unlock(key) })
    t.addOutput({ satoshis, lockingScript: payTo(to) })
    await t.sign()
    return t
  }
  const chainCoin = async (n, height, wrongKey) => {
    const [kg, ka, kb] = [PrivateKey.fromRandom(), PrivateKey.fromRandom(), PrivateKey.fromRandom()]
    const gLock = Buffer.from(payTo(kg).toBinary())
    const gRaw = Buffer.concat([u32(1), Buffer.from([1]), Buffer.alloc(32, n), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), sats(100000), Buffer.from([gLock.length]), gLock, u32(0)])
    const a = await spendOf(Transaction.fromBinary([...gRaw]), wrongKey ? PrivateKey.fromRandom() : kg, 99000, ka)
    const b = await spendOf(a, ka, 98000, kb)
    const c = await spendOf(b, kb, 97000, WALLET)
    const [aRaw, bRaw, cRaw] = [a, b, c].map(t => Buffer.from(t.toBinary()))
    headerRoots.set(height, txid(gRaw))
    await sexec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, input_beef) VALUES (?, ?, 'unproven', 0, 'fixture', ?, ?, ?)", owner, `chain-${n}`, txid(cRaw), cRaw, beefOf([{ raw: gRaw, height }, { raw: aRaw }, { raw: bRaw }, { raw: cRaw }]))
    const cId = (await sdb.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`chain-${n}`).first()).transaction_id
    await sexec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, change) VALUES (?, ?, ?, 0, 97000, 'storage', 'change', 'P2PKH', ?, ?, 1, 1)", owner, cId, sBasket, txid(cRaw), Buffer.from(payTo(WALLET).toBinary()))
    return { tx: c, txid: txid(cRaw), outpoint: `${txid(cRaw)}.0`, a: txid(aRaw) }
  }
  // createAction naming the coin alone, then the spender it asks for, signed by the wallet's key.
  const ownSpend = async coin => {
    const cr = await srpc('createAction', [{ identityKey: '' }, { description: 'an own spend', inputs: [{ outpoint: coin.outpoint, inputDescription: 'the coin' }], outputs: [{ lockingScript: payTo(PrivateKey.fromRandom()).toHex(), satoshis: 1000, outputDescription: 'a payment' }], options: { namedInputsOnly: true } }])
    assert.ok(cr.result, JSON.stringify(cr))
    const res = cr.result
    assert.deepEqual(res.inputs.map(i => `${i.sourceTxid}.${i.sourceVout}`), [coin.outpoint])
    const t = new Transaction(res.version, [], [], res.lockTime)
    t.addInput({ sourceTransaction: coin.tx, sourceOutputIndex: 0, unlockingScriptTemplate: new P2PKH().unlock(WALLET), sequence: 0xffffffff })
    for (const o of [...res.outputs].sort((x, y) => x.vout - y.vout)) t.addOutput({ satoshis: o.satoshis, lockingScript: o.lockingScript ? LockingScript.fromHex(o.lockingScript) : payTo(WALLET) })
    await t.sign()
    const child = Buffer.from(t.toBinary())
    const actionId = (await sdb.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(res.reference).first()).transaction_id
    return { reference: res.reference, txid: txid(child), child, actionId }
  }
  const asHex = (_, v) => v instanceof ArrayBuffer ? Buffer.from(v).toString('hex') : ArrayBuffer.isView(v) ? Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString('hex') : v
  const rowsOf = async (sql, ...binds) => JSON.parse(JSON.stringify((await sdb.prepare(sql).bind(...binds).all()).results, asHex))
  // What the call could write: the action's row, its outputs, the proof requests, the coin's row.
  const written = async (s, coin) => ({
    action: await rowsOf('SELECT * FROM transactions WHERE transaction_id = ?', s.actionId),
    outputs: await rowsOf('SELECT * FROM outputs WHERE transaction_id = ? ORDER BY vout', s.actionId),
    requests: await rowsOf('SELECT * FROM proven_tx_reqs ORDER BY proven_tx_req_id'),
    coin: await rowsOf('SELECT * FROM outputs WHERE txid = ? AND vout = 0', coin.txid),
  })
  const coinRow = async coin => ({ ...(await sdb.prepare('SELECT spendable, spent_by FROM outputs WHERE txid = ? AND vout = 0').bind(coin.txid).first()) })
  await check('s19 an own spend, built by createAction and signed rightly, of a coin whose stored input BEEF carries an unproven chain down to a proven creator, one transaction of which spends with a signature by a key not the coin\'s (it fails in every era): ERR_SPEND_REFUSED naming that transaction and its input, nothing written, nothing posted; abortAction then frees the coin', async () => {
    const coin = await chainCoin(0x61, 930021, true)
    const s = await ownSpend(coin)
    const before = await written(s, coin), posts = signerPosts
    assert.equal(before.action[0].status, 'unsigned')
    assert.deepEqual(await coinRow(coin), { spendable: 0, spent_by: s.actionId })
    const r = await processIt(s)
    console.log(`  s19: ${JSON.stringify(r.error ? r.error.data ?? r.error : 'sent').slice(0, 160)}`)
    assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602, JSON.stringify(r.error))
    assert.equal(r.error.data.code, 'ERR_SPEND_REFUSED', JSON.stringify(r.error))
    assert.equal(r.error.data.txid, coin.a, `the refusal names ${r.error.data.txid}, not the chain's failing transaction`)
    assert.notEqual(r.error.data.txid, s.txid); assert.notEqual(r.error.data.txid, coin.txid)
    assert.equal(r.error.data.input, 0, JSON.stringify(r.error))
    assert.equal(signerPosts, posts, 'posted')
    assert.deepEqual(await written(s, coin), before, 'a row moved')
    const a = await srpc('abortAction', [{ identityKey: '' }, { reference: s.reference }]); assert.ok(a.result, JSON.stringify(a))
    assert.deepEqual(await coinRow(coin), { spendable: 1, spent_by: null })
  })
  await check('s19 its twin, the same chain with that transaction signed by the coin\'s own key: sent as an ordinary action', async () => {
    const coin = await chainCoin(0x62, 930022, false)
    const s = await ownSpend(coin)
    const posts = signerPosts
    const r = await processIt(s)
    console.log(`  s19 twin: ${JSON.stringify(r.error ? r.error.data ?? r.error : 'sent').slice(0, 160)}`)
    assert.ok('result' in r, JSON.stringify(r)); assert.equal(signerPosts, posts + 1, 'not posted')
    assert.deepEqual(r.result.sendWithResults.map(x => [x.txid, x.status]), [[s.txid, 'unproven']])
    assert.equal((await rowsOf('SELECT status FROM transactions WHERE transaction_id = ?', s.actionId))[0].status, 'unproven')
    assert.deepEqual(await coinRow(coin), { spendable: 0, spent_by: s.actionId })
  })

  // An action that carries, with no proof, a transaction of the node's confiscation form (its first
  // output's script begins with the seven bytes): refused as a refused argument before any write, in
  // every mode; nothing reaches the broadcaster.
  const FORM = Buffer.from([0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x78])
  const NEAR = Buffer.from([0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x79])
  const plain = (prev, vout = 0) => ({ prev, vout, script: Buffer.alloc(0), sequence: 0xffffffff })
  const grand = n => tx([plain(Buffer.alloc(32, 0xd0), n)], [TRUE, TRUE], 0)
  // A parent of two outputs, the first locked by `lock`, over a proven one; the child spends the second.
  const parentOf = (n, lock) => tx([plain(hash(grand(n))), plain(hash(grand(n)), 1)], [lock, TRUE], 0)
  const childOf = parent => tx([plain(hash(parent), 1)], [TRUE], 0)
  const bundleOf = (n, ...entries) => Buffer.concat([bumped(grand(n), 700000 + n), Buffer.from([1 + entries.length, 1, 0]), grand(n), ...entries])
  const whole = raw => Buffer.concat([Buffer.from([0]), raw]), byId = raw => Buffer.concat([Buffer.from([2]), hash(raw)])
  const MODES = [{}, { isDelayed: true }, { isNoSend: true }]
  const rowsNow = async () => JSON.stringify([await rowsOf('SELECT transaction_id, txid, status, hex(raw_tx) AS raw, updated_at FROM transactions ORDER BY transaction_id'), await rowsOf('SELECT txid, status, attempts, history, updated_at FROM proven_tx_reqs ORDER BY txid'), await rowsOf('SELECT output_id, txid, spendable, spent_by FROM outputs ORDER BY output_id')])
  const refusedForForm = async (of, call) => {
    const before = await rowsNow(), posts = signerPosts
    const r = await call()
    assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602, JSON.stringify(r.error))
    assert.equal(r.error.data?.code, undefined, JSON.stringify(r.error))
    assert.ok(r.error.message.includes(`the first output of ${txid(of)} is of the node's confiscation form`), r.error.message)
    assert.equal(signerPosts, posts, 'posted'); assert.equal(await rowsNow(), before, 'a row moved')
  }
  const sentAsBefore = async a => {
    const posts = signerPosts, r = await processIt(a)
    assert.ok('result' in r, JSON.stringify(r)); assert.equal(signerPosts, posts + 1, 'not posted')
    assert.equal((await state(a)).tx, 'unproven')
  }
  await check('cf1 an action whose own transaction is of the confiscation form, with its input BEEF and with none, sent, delayed or held: refused, nothing written, nothing posted', async () => {
    for (const [n, beefHeight] of [[301, 800301], [302, null]]) {
      const a = await action(n, { beefHeight, outputs: [FORM] })
      for (const mode of MODES) await refusedForForm(a.child, () => processIt(a, mode))
    }
  })
  await check('cf2 an action whose input BEEF carries an unproven one, a parent it spends or an entry it does not: refused, nothing written, nothing posted', async () => {
    const parent = parentOf(303, FORM)
    const spends = await action(303, { parent, inputBeef: bundleOf(303, whole(parent)), sign: childOf })
    const other = parentOf(304, FORM), mine = parentOf(304, TRUE)
    const beside = await action(304, { parent: mine, inputBeef: bundleOf(304, whole(mine), whole(other)), sign: childOf })
    for (const mode of MODES) {
      await refusedForForm(parent, () => processIt(spends, mode))
      await refusedForForm(other, () => processIt(beside, mode))
    }
  })
  await check('cf3 an action whose stored parent is one with no stored proof, with no input BEEF or one that gives it by its id alone: refused, nothing written, nothing posted', async () => {
    for (const [n, inputBeef] of [[305, null], [306, bundleOf(306, byId(parentOf(306, FORM)))]]) {
      const parent = parentOf(n, FORM)
      const a = await action(n, { parent, beefHeight: null, inputBeef, sign: childOf })
      for (const mode of MODES) await refusedForForm(parent, () => processIt(a, mode))
    }
  })
  await check('cf4 an action sending a held one with it (sendWith) that is of the form, or whose input BEEF or stored parent is: refused, nothing written, nothing posted, the held one still held', async () => {
    const carrier = await action(307, {})
    const itself = await action(308, { outputs: [FORM] })
    const above = parentOf(309, FORM), stored = parentOf(310, FORM)
    const spends = await action(309, { parent: above, sign: childOf })
    await sexec('UPDATE proven_tx_reqs SET input_beef = ? WHERE txid = ?', bundleOf(309, whole(above)), spends.txid)
    const rests = await action(310, { parent: stored, sign: childOf })
    for (const [held, of] of [[itself, itself.child], [spends, above], [rests, stored]]) {
      await sexec("UPDATE transactions SET status = 'nosend' WHERE transaction_id = ?", held.childId)
      await sexec("UPDATE proven_tx_reqs SET status = 'nosend' WHERE txid = ?", held.txid)
      await refusedForForm(of, () => processIt(carrier, { isSendWith: true, sendWith: [held.txid] }))
    }
    await sentAsBefore(carrier)
  })
  await check('cf5 updateTransactionStatusAfterBroadcast, true or false, for a stored transaction of the form or one whose stored parent is, neither with a stored proof: refused, nothing written', async () => {
    const itself = await action(311, { outputs: [FORM] })
    const parent = parentOf(312, FORM), spends = await action(312, { parent, sign: childOf })
    for (const success of [true, false]) {
      for (const [a, of] of [[itself, itself.child], [spends, parent]]) {
        await refusedForForm(of, () => srpc('updateTransactionStatusAfterBroadcast', [{ identityKey: '' }, a.txid, success]))
      }
    }
  })
  await check('cf6 the form with a proof, in the input BEEF or stored, is not refused for it, and neither is an action near the form: sent as before', async () => {
    const proven = parentOf(313, FORM)
    await sentAsBefore(await action(313, { parent: proven, beefHeight: 700313, sign: childOf }))
    const kept = await action(314, { parent: parentOf(314, FORM), beefHeight: null, provenHeight: 700314, sign: childOf })
    await sentAsBefore(kept)
    const r = await srpc('updateTransactionStatusAfterBroadcast', [{ identityKey: '' }, kept.txid, true])
    assert.equal(r.error, undefined, JSON.stringify(r))
    const near = parentOf(315, NEAR)
    await sentAsBefore(await action(315, { parent: near, inputBeef: bundleOf(315, whole(near)), sign: childOf }))
    await sentAsBefore(await action(316, { outputs: [NEAR] }))
  })
} finally { await signer.mf.dispose() }
// What the test of the confiscation form cannot read it does not pass: the call ends before any write
// with the road's own answer for bytes it cannot read, and nothing reaches the broadcaster, under
// either broadcaster setting. And what a call reads of its stored parents, for its class, the test and
// the judgment: one statement for their lengths and one for their bytes, however many they are and
// whatever else the caller has stored, one more for its companions' together, and no bucket read for
// bytes a row holds. A result `true`, which runs no script, has one statement for them.
// [statements, bucket reads] of each call of cf13: in 0.8.11+p4, and now.
const READS = {
  'one parent, a result true': [[4, 0], [5, 0]], 'one parent, a result false': [[7, 0], [7, 0]],
  'one parent, an action': [[8, 1], [8, 1]],
  '250 parents, a result true': [[4, 0], [5, 0]], '250 parents, a result false': [[258, 0], [7, 0]],
  '250 parents, an action': [[260, 1], [9, 1]],
  'three parents over the row\'s bound, a result true': [[4, 0], [5, 0]], 'three parents over the row\'s bound, a result false': [[7, 2], [7, 0]],
  'three parents over the row\'s bound, an action': [[8, 3], [8, 1]],
  '250 parents that hold the marker elsewhere, a result true': [[4, 0], [5, 0]], '250 parents that hold the marker elsewhere, a result false': [[258, 0], [7, 0]],
  '250 parents that hold the marker elsewhere, an action': [[260, 1], [9, 1]],
  'one parent beside 3,000 stored, a result true': [[4, 0], [5, 0]], 'one parent beside 3,000 stored, a result false': [[7, 0], [7, 0]],
  'one parent beside 3,000 stored, an action': [[8, 1], [8, 1]],
  '1 companions': [[12, 3], [13, 3]], '30 companions': [[99, 61], [100, 61]],
  '30 companions whose parents hold the marker elsewhere': [[99, 61], [100, 61]],
}
// The most statements a call makes over those of 0.8.11+p4.
const MORE_AT_MOST = 2
const UNREADABLE = 'Failed to parse the transaction: it cannot be read to its end'
const BEEF_UNREAD = 'the transaction is too large to process'
for (const [setting, broadcaster] of [[1, 'arc'], [2, 'arcade']]) {
  let sends = 0
  const asked = [], faults = [], network = new Map(), roots = new Map()
  const w = await boot({ BROADCASTER: broadcaster, ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'false' }, async request => {
    const url = new URL(request.url), json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
    if (request.method === 'POST' && ['/v1/tx', '/tx', '/txs', '/v1/main/tx/raw', '/broadcast'].includes(url.pathname)) { sends++; return json({ status: 465, detail: 'local fixture policy refusal' }, 465) }
    if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
      const height = Number(url.searchParams.get('height'))
      return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
    }
    const of = url.pathname.match(/\/tx\/([0-9a-f]{64})(\/hex)?$/), known = of && network.get(of[1])
    if (known && of[2]) return new Response(known.raw.toString('hex'))
    if (known?.height && url.pathname.startsWith('/v1/tx/')) return json({ txid: of[1], txStatus: 'MINED', blockHeight: known.height, merklePath: bumped(known.raw, known.height).subarray(5).toString('hex') })
    return new Response('not found', { status: 404 })
  }, line => { if (line.startsWith('asked ')) asked.push(line); else if (line.startsWith('rpc fault')) faults.push(line) })
  try {
    const { db, exec, rpc, mf } = w
    const blobs = await mf.getR2Bucket('HELD_BLOBS')
    const user = (await db.prepare('SELECT user_id FROM users').first()).user_id
    const basket = (await db.prepare('SELECT basket_id FROM output_baskets WHERE user_id = ?').bind(user).first()).basket_id
    const TRUE = Buffer.from([0x51]), FORM = Buffer.from([0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x78]), NEAR = Buffer.from([0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x79])
    const varint = n => n < 0xfd ? Buffer.from([n]) : Buffer.from([0xfd, n & 0xff, n >> 8])
    // Spends `spent`, each `[txid as hashed, vout]`; its outputs, 1,000 satoshis each, are locked by `locks`.
    const tx = (spent, locks) => Buffer.concat([u32(1), varint(spent.length), ...spent.map(([prev, vout]) => Buffer.concat([prev, u32(vout), Buffer.from([0]), u32(0xffffffff)])), varint(locks.length), ...locks.map(l => Buffer.concat([sats(1000), varint(l.length), l])), u32(0)])
    let n = 0
    const coin = () => [hash(u32(++n)), n]
    const parentOf = lock => tx([coin()], [lock, TRUE])
    const longer = raw => Buffer.concat([raw, Buffer.from([0])])
    const idOf = async reference => (await db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(reference).first()).transaction_id
    // A row of the caller's under the txid `of`: its bytes in the row, in the bucket, in its request or nowhere.
    const keep = async (of, raw, { status = 'completed', at = 'row', outgoing = 0, beef = null, request = null } = {}) => {
      const reference = `kept-${++n}`
      await exec('INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, input_beef) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', user, reference, status, outgoing, 'fixture', of, at === 'row' ? raw : null, request ? null : beef)
      const id = await idOf(reference)
      if (at === 'bucket') await blobs.put(`transactions/${id}/raw_tx`, new Uint8Array(raw))
      if (at === 'request' || request) await exec('INSERT INTO proven_tx_reqs (txid, raw_tx, input_beef, status) VALUES (?, ?, ?, ?)', of, raw, beef, request ?? 'unmined')
      return { reference, id, txid: of }
    }
    const actionOf = async (child, beef = null) => {
      const reference = `action-${++n}`
      await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, input_beef) VALUES (?, ?, 'unsigned', 1, 'fixture', ?)", user, reference, beef)
      return { child, reference, txid: txid(child), id: await idOf(reference) }
    }
    const processIt = (a, mode = {}) => rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: a.reference, txid: a.txid, rawTx: [...a.child], sendWith: [], ...mode }])
    const status = (of, success) => rpc('updateTransactionStatusAfterBroadcast', [{ identityKey: '' }, of, success, { notes: [{ what: 'a note' }] }])
    const rowsNow = async () => JSON.stringify([
      ...await Promise.all(['transactions', 'proven_tx_reqs', 'outputs', 'proven_txs'].map(async t => (await db.prepare(`SELECT * FROM ${t}`).all()).results)),
      (await blobs.list()).objects.map(o => `${o.key} ${o.etag}`).sort(),
    ])
    const endsWith = async (code, words, call) => {
      const before = await rowsNow(), sent = sends
      faults.length = 0
      const r = await call()
      assert.ok(r.error, JSON.stringify(r).slice(0, 300)); assert.equal(r.error.code, code, JSON.stringify(r.error)); assert.equal(r.error.data?.code, undefined, JSON.stringify(r.error))
      // An internal error's own words are the log's.
      for (const until = Date.now() + 5000; code === -32603 && !faults.length && Date.now() < until;) await new Promise(f => setTimeout(f, 10))
      const said = code === -32603 ? faults.join() : r.error.message
      assert.ok(said.includes(words), said)
      assert.equal(sends, sent, 'posted'); assert.equal(await rowsNow(), before, 'a row moved')
    }
    const formOf = of => `the first output of ${txid(of)} is of the node's confiscation form`
    const MODES = [{}, { isDelayed: true }, { isNoSend: true }]
    const inEveryMode = async (code, words, a) => { for (const mode of MODES) await endsWith(code, words, () => processIt(a, mode)) }
    const goesOn = async (a, posted = true, mode = {}) => { const sent = sends, r = await processIt(a, mode); assert.ok('result' in r, JSON.stringify(r)); assert.equal(sends > sent, posted) }
    const given = parent => { const beef = provenBeef(parent, 800000 + ++n); roots.set(800000 + n, txid(parent)); return beef }
    const byId = parent => Buffer.concat([u32(0xefbe0002), Buffer.from([0, 1, 2]), hash(parent)])

    await check(`cf7 (setting ${setting}) an action whose own bytes are not one transaction (a byte after the lock time), of the form or not, with an input BEEF and with none, sent, delayed or held: the answer for a transaction that cannot be read, nothing written, nothing posted`, async () => {
      for (const lock of [FORM, TRUE]) for (const withBeef of [true, false]) {
        const parent = parentOf(TRUE), child = longer(tx([[hash(parent), 1]], [lock]))
        await keep(txid(parent), parent)
        await inEveryMode(-32602, UNREADABLE, await actionOf(child, withBeef ? given(parent) : null))
      }
    })
    await check(`cf8 (setting ${setting}) an action whose input BEEF cannot be read, or whose read from the bucket fails: the road's own answer, nothing written, nothing posted; read again, sent`, async () => {
      const parent = parentOf(TRUE), child = tx([[hash(parent), 1]], [TRUE]), beef = given(parent)
      await inEveryMode(-32602, BEEF_UNREAD, await actionOf(child, longer(beef)))
      await inEveryMode(-32602, BEEF_UNREAD, await actionOf(child, beef.subarray(0, beef.length - 1)))
      const away = await actionOf(child), key = `transactions/${away.id}/input_beef`
      await blobs.put(key, new Uint8Array(beef)); await blobs.put(`fails/${key}`, 'x')
      await inEveryMode(-32603, 'R2 get failed', away)
      await blobs.delete(`fails/${key}`); await goesOn(away)
    })
    await check(`cf9 (setting ${setting}) an action whose stored parent's bytes are nowhere, cannot be read, or are of the form in its request or in the bucket alone, spent or named by its input BEEF: ended before any write, nothing posted; a parent that is not is no refusal wherever its bytes are`, async () => {
      for (const beefOf of [() => null, byId]) {
        const gone = parentOf(TRUE), cut = parentOf(FORM), away = parentOf(TRUE), asRequest = parentOf(FORM), inBucket = parentOf(FORM)
        const spend = parent => actionOf(tx([[hash(parent), 1]], [TRUE]), beefOf(parent))
        const { id } = await keep(txid(gone), null, { at: 'nowhere' })
        await inEveryMode(-32603, `R2 object transactions/${id}/raw_tx not found`, await spend(gone))
        await keep(txid(cut), longer(cut)); await inEveryMode(-32602, UNREADABLE, await spend(cut))
        const read = await keep(txid(away), away, { at: 'bucket' }); await blobs.put(`fails/transactions/${read.id}/raw_tx`, 'x')
        await inEveryMode(-32603, 'the bucket is away', await spend(away))
        await keep(txid(asRequest), asRequest, { at: 'request' }); await inEveryMode(-32602, formOf(asRequest), await spend(asRequest))
        await keep(txid(inBucket), inBucket, { at: 'bucket' }); await inEveryMode(-32602, formOf(inBucket), await spend(inBucket))
        for (const at of ['row', 'request', 'bucket']) for (const lock of [TRUE, NEAR]) {
          const fine = parentOf(lock); await keep(txid(fine), fine, { at })
          // Posted, but for a parent given by its id alone under the second setting.
          await goesOn(await spend(fine), setting === 1 || beefOf !== byId)
        }
      }
    })
    await check(`cf9b (setting ${setting}) one stored parent of the form among many that hold its marker elsewhere: refused, nothing written, nothing posted; those many without it are no refusal`, async () => {
      const many = Array.from({ length: 45 }, () => tx([coin()], [TRUE, TRUE, FORM])), of = parentOf(FORM)
      for (const p of [...many, of]) await keep(txid(p), p)
      const spend = parents => actionOf(tx(parents.map(p => [hash(p), 1]), [TRUE]))
      await inEveryMode(-32602, formOf(of), await spend([...many, of]))
      await goesOn(await spend(many))
    })
    await check(`cf9c (setting ${setting}) stored parents that hold the marker elsewhere, more bytes of them than are read: ended as for a transaction too large, nothing written, nothing posted; a result posted for one that spends them likewise`, async () => {
      const large = Array.from({ length: 46 }, () => tx([coin()], [TRUE, TRUE, Buffer.concat([FORM, Buffer.alloc(20_000, 0x51)])]))
      for (const p of large) await keep(txid(p), p, { at: 'request' })
      const beef = given(parentOf(TRUE))
      // An input BEEF that does not hold them: the test alone reads them.
      const over = await actionOf(tx(large.map(p => [hash(p), 1]), [TRUE, TRUE]), beef)
      await endsWith(-32602, BEEF_UNREAD, () => processIt(over))
      // Held, it is judged by its stored parents, every one of them read.
      await goesOn(over, false, { isNoSend: true })
      const child = tx(large.map(p => [hash(p), 1]), [TRUE])
      await keep(txid(child), child)
      await endsWith(-32602, BEEF_UNREAD, () => status(txid(child), true))
      const fewer = tx(large.slice(0, 44).map(p => [hash(p), 1]), [TRUE])
      await keep(txid(fewer), fewer)
      assert.equal((await status(txid(fewer), true)).error, undefined)
    })
    await check(`cf10 (setting ${setting}) a held companion (sendWith) whose bytes, input BEEF or stored parent cannot be read: the call ended before any write, nothing posted, the companion still held`, async () => {
      const parent = parentOf(TRUE), gone = parentOf(TRUE), child = tx([[hash(parent), 1]], [TRUE])
      const carrier = await actionOf(child, given(parent))
      const held = (raw, beef = null) => keep(txid(raw), raw, { status: 'nosend', outgoing: 1, beef, request: 'nosend' })
      const { id } = await keep(txid(gone), null, { at: 'nowhere' })
      const cases = [
        [await held(longer(tx([coin()], [FORM]))), -32602, UNREADABLE],
        [await held(tx([[hash(parent), 1]], [TRUE, TRUE]), longer(given(parent))), -32602, BEEF_UNREAD],
        [await held(tx([[hash(gone), 1]], [TRUE])), -32603, `R2 object transactions/${id}/raw_tx not found`],
      ]
      const fine = await held(tx([coin()], [TRUE]))
      for (const [companion, code, words] of cases) await endsWith(code, words, () => processIt(carrier, { isSendWith: true, sendWith: [fine.txid, companion.txid] }))
      await goesOn(carrier, true, { isSendWith: true, sendWith: [fine.txid] })
      assert.equal((await db.prepare('SELECT status FROM proven_tx_reqs WHERE txid = ?').bind(fine.txid).first()).status, 'unsent')
    })
    await check(`cf11 (setting ${setting}) updateTransactionStatusAfterBroadcast, true or false, for a stored transaction whose bytes are nowhere, cannot be read, or whose stored parent's are: ended before the first note, nothing written`, async () => {
      const gone = parentOf(TRUE), cut = parentOf(FORM), away = parentOf(TRUE), lost = parentOf(TRUE), child = tx([[hash(lost), 1]], [TRUE])
      const a = await keep(txid(gone), null, { at: 'nowhere' })
      await keep(txid(cut), longer(cut))
      const b = await keep(txid(away), away, { at: 'bucket' }); await blobs.put(`fails/transactions/${b.id}/raw_tx`, 'x')
      const c = await keep(txid(lost), null, { at: 'nowhere' }); await keep(txid(child), child)
      for (const success of [true, false]) {
        await endsWith(-32603, `R2 object transactions/${a.id}/raw_tx not found`, () => status(txid(gone), success))
        await endsWith(-32602, UNREADABLE, () => status(txid(cut), success))
        await endsWith(-32603, success ? 'R2 get failed' : 'R2 ', () => status(txid(away), success))
        await endsWith(-32603, `R2 object transactions/${c.id}/raw_tx not found`, () => status(txid(child), success))
      }
    })
    await check(`cf12 (setting ${setting}) createAction over an ancestor only the network holds: of the form with no proof, with a root the header source does not confirm, or bytes that cannot be read: ended as for a missing ancestor, nothing of it stored, the coin free; of the form with its proof, or not of the form: stored and built on`, async () => {
      // A coin of the caller's whose transaction, stored with no proof, spends `ancestor` (or, `direct`, is it).
      const build = async (ancestor, direct) => {
        const raw = direct ? ancestor : tx([[hash(ancestor), 1]], [TRUE, TRUE])
        const { id } = await keep(txid(raw), raw, { status: 'unproven', at: direct ? 'nowhere' : 'row' })
        await exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, change) VALUES (?, ?, ?, 1, 90000, 'storage', 'change', 'P2PKH', ?, ?, 1, 1)", user, id, basket, txid(raw), TRUE)
        const r = await rpc('createAction', [{ identityKey: '' }, { description: 'over an ancestor', inputs: [{ outpoint: `${txid(raw)}.1`, inputDescription: 'the coin' }], outputs: [{ lockingScript: '51', satoshis: 1000, outputDescription: 'a payment' }], options: { namedInputsOnly: true } }])
        const free = await db.prepare('SELECT spendable, spent_by FROM outputs WHERE txid = ? AND vout = 1').bind(txid(raw)).first()
        const stored = await db.prepare('SELECT status FROM proven_tx_reqs WHERE txid = ?').bind(txid(ancestor)).first()
        return { r, free: free.spendable === 1 && free.spent_by === null, stored: stored?.status ?? null }
      }
      const mined = (raw, confirmed) => { const height = 700000 + ++n; if (confirmed) roots.set(height, txid(raw)); network.set(txid(raw), { raw, height }) }
      for (const direct of [false, true]) {
        const unproven = parentOf(FORM), unconfirmed = parentOf(FORM), cut = parentOf(TRUE)
        network.set(txid(unproven), { raw: unproven }); mined(unconfirmed, false); network.set(txid(cut), { raw: longer(cut) })
        for (const ancestor of [unproven, unconfirmed, cut]) {
          const sent = sends, { r, free, stored } = await build(ancestor, direct)
          assert.equal(r.error?.code, -32602, JSON.stringify(r).slice(0, 300)); assert.ok(r.error.message.includes(`inputBEEF: BEEF structure is invalid (missing_inputs=["${txid(ancestor)}"])`), r.error.message)
          assert.equal(stored, null); assert.ok(free, 'the coin is held'); assert.equal(sends, sent)
        }
        const proven = parentOf(FORM), ordinary = parentOf(TRUE), near = parentOf(NEAR)
        mined(proven, true); network.set(txid(ordinary), { raw: ordinary }); network.set(txid(near), { raw: near })
        for (const ancestor of [proven, ordinary, near]) {
          const { r, stored } = await build(ancestor, direct)
          assert.ok(r.result, JSON.stringify(r).slice(0, 300)); assert.equal(stored, 'unmined')
        }
      }
    })
    if (setting === 1) await check('cf13 what a call reads of its stored parents: whatever they and its companions are in number, whatever they hold and whatever else is stored, two statements for its own (one for a result `true`) and one for its companions\' together, and no bucket read', async () => {
      // The statements and bucket reads of `call`, once the last of them is said.
      const reads = async call => {
        asked.length = 0
        const r = await call(); assert.ok(!r.error, JSON.stringify(r).slice(0, 300))
        for (let seen = -1; seen !== asked.length;) { seen = asked.length; await new Promise(f => setTimeout(f, 150)) }
        return [asked.filter(l => l.startsWith('asked D1')).length, asked.filter(l => l.startsWith('asked R2')).length]
      }
      const MARKED = Buffer.concat([Buffer.from([0x51]), FORM])
      const parents = async (many, large, marked) => {
        const all = Array.from({ length: many }, () => tx([coin()], [TRUE, TRUE, ...(marked ? [MARKED] : []), ...(large ? [Buffer.alloc(5000, 0x51)] : [])]))
        for (const p of all) await keep(txid(p), p, { at: large ? 'request' : 'row' })
        return all
      }
      const got = {}
      const ofParents = async (name, many, large, marked) => {
        const all = await parents(many, large, marked), child = tx(all.map(p => [hash(p), 1]), [TRUE])
        const kept = await keep(txid(child), child, { status: 'sending', outgoing: 1, request: 'sending' })
        got[`${name}, a result true`] = await reads(() => status(kept.txid, true))
        got[`${name}, a result false`] = await reads(() => status(kept.txid, false))
        const again = tx(all.map(p => [hash(p), 1]), [TRUE, TRUE])
        got[`${name}, an action`] = await reads(async () => processIt(await actionOf(again), { isNoSend: true }))
      }
      const ofCompanions = async (name, many, marked) => {
        const companions = []
        for (const p of await parents(many, false, marked)) { const c = tx([[hash(p), 1]], [TRUE]); companions.push((await keep(txid(c), c, { status: 'nosend', outgoing: 1, request: 'nosend' })).txid) }
        const [own] = await parents(1, false)
        got[name] = await reads(async () => processIt(await actionOf(tx([[hash(own), 1]], [TRUE])), { isDelayed: true, isSendWith: true, sendWith: companions }))
      }
      await ofParents('one parent', 1, false)
      await ofParents('250 parents', 250, false)
      await ofParents('three parents over the row\'s bound', 3, true)
      await ofParents('250 parents that hold the marker elsewhere', 250, false, true)
      await ofCompanions('1 companions', 1)
      await ofCompanions('30 companions', 30)
      await ofCompanions('30 companions whose parents hold the marker elsewhere', 30, true)
      // Beside 3,000 other transactions of the caller's, each holding the marker.
      await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000) SELECT ?, 'other-' || i, 'completed', 0, 'fixture', lower(hex(randomblob(32))), ? FROM n", user, MARKED)
      await ofParents('one parent beside 3,000 stored', 1, false)
      console.log(`  cf13: ${JSON.stringify(got)}`)
      assert.deepEqual(got, Object.fromEntries(Object.entries(READS).map(([name, [, now]]) => [name, now])))
      for (const [name, [[before, bucket], [now, bucketNow]]] of Object.entries(READS)) assert.ok(now <= before + MORE_AT_MOST && bucketNow <= bucket, name)
    })
    await check(`cf17 (setting ${setting}) a stored transaction of the form, wherever its bytes are held, in the bucket beside another's in its request among them: a result posted for it, true or false, refused, nothing written; the same with its proof stored: noted`, async () => {
      for (const [at, request] of [['row', null], ['request', null], ['bucket', null], ['bucket', parentOf(TRUE)]]) {
        const of = parentOf(FORM)
        await keep(txid(of), of, { at, status: 'sending', outgoing: 1 })
        if (request) await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'sending')", txid(of), request)
        for (const success of [true, false]) await endsWith(-32602, formOf(of), () => status(txid(of), success))
        await exec('INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, 800000, 0, ?, ?, ?, ?)', txid(of), '00'.repeat(32), '00'.repeat(32), Buffer.from([0]), of)
        for (const success of [true, false]) assert.equal((await status(txid(of), success)).error, undefined)
      }
    })
    if (setting === 1) await check("cf14 what a posted result reads of the transaction's own bytes, by where they are held: at most one head and one read of the bucket", async () => {
      const got = {}
      for (const [held, at, request] of [['a row', 'row', null], ['the bucket and its request', 'bucket', 'sending'], ['the bucket alone', 'bucket', null], ['its request alone', 'request', null], ['nowhere', 'nowhere', null]]) {
        for (const proven of [false, true]) for (const success of [true, false]) {
          const parent = parentOf(TRUE), child = tx([[hash(parent), 1]], [TRUE])
          await keep(txid(parent), parent)
          const { id } = await keep(txid(child), child, { status: 'sending', outgoing: 1, at, request })
          if (proven) await exec('INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, 800000, 0, ?, ?, ?, ?)', txid(child), '00'.repeat(32), '00'.repeat(32), Buffer.from([0]), child)
          asked.length = 0
          const r = await status(txid(child), success)
          assert.equal(r.error?.code, held === 'nowhere' && !proven ? -32603 : undefined, `${held}: ${JSON.stringify(r)}`)
          for (let seen = -1; seen !== asked.length;) { seen = asked.length; await new Promise(f => setTimeout(f, 100)) }
          got[`${held}${proven ? ', its proof stored' : ''}, ${success}`] = asked.filter(l => l.startsWith('asked R2') && l.endsWith(`transactions/${id}/raw_tx`)).map(l => l.split(' ')[2]).join(' ')
        }
      }
      const want = {
        'a row, true': '', 'a row, false': '', 'the bucket and its request, true': '', 'the bucket and its request, false': 'head get',
        'the bucket alone, true': 'get', 'the bucket alone, false': 'head get', 'its request alone, true': '', 'its request alone, false': 'head',
        'nowhere, true': 'get', 'nowhere, false': 'head',
      }
      for (const [name, reads] of Object.entries(got)) assert.equal(reads, name.includes('its proof stored') ? '' : want[name], name)
      assert.equal(Object.keys(got).length, 20)
    })
    await check(`cf15 (setting ${setting}) stored parents that hold the marker elsewhere, 900,000 bytes of them together: read, the call taken; one byte more: ended as for a transaction too large, nothing written, nothing posted; for an action, a result true, and a result false with another parent not held`, async () => {
      // Forty-five of 20,000 bytes each; `more` bytes more in the last.
      const large = more => Array.from({ length: 45 }, (_, i) => {
        const size = 20_000 + (i === 44 ? more : 0), make = fill => tx([coin()], [TRUE, TRUE, Buffer.concat([FORM, Buffer.alloc(fill, 0x51)])])
        const first = make(19_000), raw = Buffer.from(make(19_000 + size - first.length))
        assert.equal(raw.length, size)
        return raw
      })
      for (const more of [0, 1]) {
        const parents = large(more), spends = parents.map(p => [hash(p), 1])
        assert.equal(parents.reduce((n, p) => n + p.length, 0), 900_000 + more)
        for (const p of parents) await keep(txid(p), p)
        const done = tx(spends, [TRUE]), missing = tx([...spends, coin()], [TRUE])
        for (const child of [done, missing]) await keep(txid(child), child, { status: 'sending', outgoing: 1 })
        const action = await actionOf(tx(spends, [TRUE, TRUE]), given(parentOf(TRUE)))
        const calls = [() => status(txid(done), true), () => status(txid(missing), false)]
        if (more) for (const call of [...calls, () => processIt(action)]) await endsWith(-32602, BEEF_UNREAD, call)
        else {
          for (const call of calls) { const r = await call(); assert.equal(r.error, undefined, JSON.stringify(r)) }
          const r = await processIt(action); assert.ok('result' in r, JSON.stringify(r))
        }
      }
    })
    if (setting === 1) await check('cf16 a transaction that spends 10,000 stored parents has them asked for in one statement, one that spends 10,001 in two, and the last of them is tested as the first is', async () => {
      const got = {}
      for (const many of [10_000, 10_001]) {
        // The parent of the form has the last txid of all, so it is asked for last.
        let of; do of = parentOf(FORM); while (!txid(of).startsWith('ff'))
        const others = Array.from({ length: many - 1 }, () => hash(u32(++n))).map(h => Buffer.concat([h.subarray(0, 31), Buffer.from([h[31] & 0x7f])]))
        await db.prepare("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) SELECT ?, 'many-' || value, 'completed', 0, 'fixture', value, X'00' FROM json_each(?)").bind(user, JSON.stringify(others.map(h => Buffer.from(h).reverse().toString('hex')))).run()
        for (const last of [parentOf(TRUE), of]) {
          await keep(txid(last), last)
          const child = tx([...others.map(h => [h, 0]), [hash(last), 1]], [TRUE])
          await keep(txid(child), child, { at: 'request', status: 'sending', outgoing: 1 })
          asked.length = 0
          if (last === of) { await endsWith(-32602, formOf(of), () => status(txid(child), true)); continue }
          const r = await status(txid(child), true)
          assert.equal(r.error, undefined, JSON.stringify(r).slice(0, 300))
          for (let seen = -1; seen !== asked.length;) { seen = asked.length; await new Promise(f => setTimeout(f, 150)) }
          got[many] = asked.filter(l => l.startsWith('asked D1') && l.includes('first_rows')).length
        }
      }
      assert.deepEqual(got, { 10000: 1, 10001: 2 })
    })
  } finally { await w.mf.dispose() }
}
console.log(`Tracker Worker witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
