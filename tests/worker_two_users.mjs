// Local compiled-Worker witnesses of two users of one store: what a call of one leaves of
// the other's rows and answers of them, and that each user's calls on its own rows are served.
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
const { Miniflare } = await import(process.env.MINIFLARE_MODULE)
const { AuthFetch, ProtoWallet, PrivateKey } = await import(process.env.BSV_SDK_MODULE)
const sha = b => createHash('sha256').update(b).digest()
const hash = b => sha(sha(b))
const txid = b => Buffer.from(hash(b)).reverse().toString('hex')
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b }
const sats = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }
const raw = (prev, script, marker, outputs = 1, value = 1000) => Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([outputs]), ...Array.from({ length: outputs }, () => Buffer.concat([sats(value), Buffer.from([1, script])])), u32(marker)])
// A BEEF V2 head with one bump: `parent` alone in a block at `height` (its root is its txid).
const bumped = (parent, height) => Buffer.concat([u32(0xefbe0002), Buffer.from([1, 0xfe]), u32(height), Buffer.from([1, 1, 0, 2]), hash(parent)])
const provenBeef = (parent, height) => Buffer.concat([bumped(parent, height), Buffer.from([1, 1, 0]), parent])
const boot = async (bindings, outboundService) => {
  const mf = new Miniflare({ modules: true, scriptPath: resolve('build/worker/shim.mjs'),
    modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
    compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
    bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), MONITOR_TRIGGER_KEY: 'fixture-monitor', ...bindings },
    d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS', 'BEEF_AT_REST'], outboundService })
  const base = await mf.ready
  const db = await mf.getD1Database('DB')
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
  return { mf, base, db, rpc, session, exec, user }
}
let failed = 0, ran = 0
const check = async (name, f) => { ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }
// The broadcaster stub: Arcade's verdict on its events stream, by `arcade`: accept
// (SEEN_ON_NETWORK) or unverified (RECEIVED, no verdict). ARC takes the monitor's send while
// `arcTakes`. The second source knows no transaction; `duringAsk` runs as it is asked.
let arcade = 'accept', arcTakes = false, duringAsk = null
const roots = new Map()
const w = await boot({ BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'true' }, async request => {
  const url = new URL(request.url)
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  if (url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)) return json({ txStatus: 'RECEIVED' }, 202)
  if (url.host === 'arcade.test' && url.pathname === '/events') return new Response(`data: ${JSON.stringify({ txid: url.searchParams.get('callbackToken'), txStatus: arcade === 'accept' ? 'SEEN_ON_NETWORK' : 'RECEIVED' })}\n\n`, { headers: { 'content-type': 'text/event-stream' } })
  if (url.host === 'arcade.test' && url.pathname === '/policy') return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 } } })
  if (arcTakes && url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    try { await request.arrayBuffer() } catch { /* the race's loser, cancelled */ }
    return json({ txid: '', txStatus: 'SEEN_ON_NETWORK' })
  }
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
    return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
  }
  if (url.host === 'api.whatsonchain.com' && request.method === 'POST' && url.pathname.endsWith('/txs/status')) {
    const { txids } = JSON.parse(await request.text())
    if (duringAsk) await duringAsk()
    return json(txids.map(t => ({ txid: t, error: 'unknown' })))
  }
  return new Response('not found', { status: 404 })
})
try {
  const userA = w.user, keyB = PrivateKey.fromRandom(), rpcB = w.session(keyB)
  const userB = (await rpcB('findOrInsertUser', [keyB.toPublicKey().toString()])).result.user.userId
  const sender = PrivateKey.fromRandom().toPublicKey().toString()
  const paid = (n, index) => ({ outputIndex: index, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(`s${n + index}`).toString('base64'), senderIdentityKey: sender } })
  // An AtomicBEEF of a payment made outside this store, its funding proven, and its presentation.
  const payment = (n, outputs = 1) => {
    const funding = raw(Buffer.alloc(32, n % 256), 0x51, n, 1, 1000 * outputs)
    const subject = raw(hash(funding), 0x51, n + 1, outputs)
    roots.set(800000 + n, txid(funding))
    return { atomic: Buffer.concat([u32(0x01010101), hash(subject), bumped(funding, 800000 + n), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), subject]), t: txid(subject) }
  }
  const present = (call, n, atomic, index = 0) => call('internalizeAction', [{ identityKey: '' }, { tx: atomic.toString('hex'), outputs: [paid(n, index)], description: 'a payment received', labels: [], seekPermission: false }])
  const monitorRun = async () => {
    const response = await w.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', w.base), { method: 'POST' })
    assert.equal(response.status, 200, await response.text())
  }
  const DAY = 850000
  // A coin a user takes into its own basket: output 0 of a proven transaction, any script spends it.
  const fundingOf = (n, value = 1000) => raw(Buffer.alloc(32, n % 256), 0x51, n, 1, value)
  const takeCoin = async (call, n) => {
    const f = fundingOf(n)
    roots.set(DAY + n, txid(f))
    const atomic = Buffer.concat([u32(0x01010101), hash(f), provenBeef(f, DAY + n)])
    const r = await call('internalizeAction', [{ identityKey: '' }, { tx: atomic.toString('hex'), outputs: [{ outputIndex: 0, protocol: 'basket insertion', insertionRemittance: { basket: 'kept' } }], description: 'a coin of its own', labels: [], seekPermission: false }])
    assert.ok(r.result, JSON.stringify(r))
    return `${txid(f)}.0`
  }
  // An action of a user that spends its coin alone, and the transaction the wallet signs for it.
  const signed = (inputs, outputs) => Buffer.concat([u32(1), Buffer.from([inputs.length]), ...inputs.map(i => Buffer.concat([Buffer.from(i.sourceTxid, 'hex').reverse(), u32(i.sourceVout), Buffer.from([0]), u32(0xffffffff)])), Buffer.from([outputs.length]), ...outputs.map(o => Buffer.concat([sats(o.satoshis), Buffer.from([1, 0x51])])), u32(0)])
  const actionOf = async (call, outpoint, satoshis = 500) => {
    const r = await call('createAction', [{ identityKey: '' }, { description: 'an action of its own', inputs: [{ outpoint, inputDescription: 'its coin' }], outputs: [{ lockingScript: '51', satoshis, outputDescription: 'a payment' }], options: { namedInputsOnly: true } }])
    assert.ok(r.result, JSON.stringify(r))
    const outputs = [...r.result.outputs].sort((a, b) => a.vout - b.vout)
    const tx = signed(r.result.inputs, outputs)
    return { reference: r.result.reference, tx, t: txid(tx), outputs, inputBeef: Buffer.from(r.result.inputBeef ?? []) }
  }
  const processOf = (call, reference, tx, { noSend = false, delayed = false } = {}) => call('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: noSend, isDelayed: delayed, reference, txid: txid(tx), rawTx: [...tx], sendWith: [] }])
  // The payment of `a`, whose funding is `fundingOf(n)`, handed to a payee, who takes output 0.
  const handTo = (call, n, a) => {
    const f = fundingOf(n)
    const atomic = Buffer.concat([u32(0x01010101), hash(a.tx), bumped(f, DAY + n), Buffer.from([2, 1, 0]), f, Buffer.from([0]), a.tx])
    return present(call, n, atomic)
  }
  const abortOf = (call, reference) => call('abortAction', [{}, { reference }])
  const answerOf = r => ({ swr: r.result.sendWithResults?.map(x => [x.txid, x.status]) ?? null, ndr: r.result.notDelayedResults?.map(x => [x.txid, x.status]) ?? null })
  const answered = r => ({ result: r.result, error: r.error })
  // Every transaction and output of a user under a txid, and the outputs its transaction spends.
  const heldBy = async (user, t) => ({
    transactions: (await w.db.prepare('SELECT status FROM transactions WHERE user_id = ? AND txid = ?').bind(user, t).all()).results.map(x => x.status),
    outputs: (await w.db.prepare('SELECT vout, spendable FROM outputs WHERE user_id = ? AND txid = ? ORDER BY vout').bind(user, t).all()).results.map(o => [o.vout, o.spendable]),
    inputs: (await w.db.prepare('SELECT spendable FROM outputs WHERE user_id = ? AND spent_by IN (SELECT transaction_id FROM transactions WHERE user_id = ? AND txid = ?)').bind(user, user, t).all()).results.map(o => o.spendable),
  })
  const requestOf = async t => { const r = await w.db.prepare('SELECT status, attempts, hex(input_beef) AS beef FROM proven_tx_reqs WHERE txid = ?').bind(t).first(); return r && { ...r } }
  const coinOf = async (user, n) => (await w.db.prepare('SELECT spendable FROM outputs WHERE user_id = ? AND txid = ? AND vout = 0').bind(user, txid(fundingOf(n))).first()).spendable
  await check('t1 abortAction of a transaction another user also holds is refused, and every row of both stays; a transaction its maker alone holds is aborted and its input freed', async () => {
    const n = 7001
    const a = await actionOf(rpcB, await takeCoin(rpcB, n))
    const kept = await processOf(rpcB, a.reference, a.tx, { noSend: true }); assert.ok(kept.result, JSON.stringify(kept))
    arcade = 'unverified'
    try {
      const got = await handTo(w.rpc, n, a); assert.ok(got.result, JSON.stringify(got))
      const before = [await heldBy(userA, a.t), await heldBy(userB, a.t), (await requestOf(a.t)).status]
      assert.deepEqual(before[0].outputs, [[0, 1]])
      const refused = await abortOf(rpcB, a.reference)
      await monitorRun()
      assert.deepEqual(await heldBy(userA, a.t), before[0], 'the payee\'s rows')
      assert.equal((await requestOf(a.t)).status, before[2])
      assert.equal(refused.error?.code, -32602, JSON.stringify(refused))
      assert.ok(refused.error.message.endsWith(`Cannot abort: transaction ${a.t} has been handed on and may still be sent`), refused.error.message)
      assert.deepEqual(await heldBy(userB, a.t), before[1])
      const alone = await actionOf(rpcB, await takeCoin(rpcB, n + 1))
      const held = await processOf(rpcB, alone.reference, alone.tx, { noSend: true }); assert.ok(held.result, JSON.stringify(held))
      const aborted = await abortOf(rpcB, alone.reference); assert.ok(aborted.result, JSON.stringify(aborted))
      assert.deepEqual((await heldBy(userB, alone.t)).transactions, ['failed']); assert.equal((await requestOf(alone.t)).status, 'invalid')
      assert.equal(await coinOf(userB, n + 1), 1)
    } finally { arcade = 'accept' }
  })
  await check('t2 abortAction by one holder of a transaction another user has sent is refused, and the sender\'s rows stay', async () => {
    const n = 7003
    const a = await actionOf(w.rpc, await takeCoin(w.rpc, n))
    const sent = await processOf(w.rpc, a.reference, a.tx); assert.ok(sent.result, JSON.stringify(sent))
    const before = await heldBy(userA, a.t); assert.deepEqual([before.transactions, before.inputs, (await requestOf(a.t)).status], [['unproven'], [0], 'unmined'])
    const b = await actionOf(rpcB, await takeCoin(rpcB, n)); assert.equal(b.t, a.t)
    const kept = await processOf(rpcB, b.reference, b.tx, { noSend: true }); assert.ok(kept.result, JSON.stringify(kept))
    const refused = await abortOf(rpcB, b.reference)
    await monitorRun()
    assert.deepEqual(await heldBy(userA, a.t), before); assert.equal((await requestOf(a.t)).status, 'unmined')
    assert.equal(refused.error?.code, -32602, JSON.stringify(refused))
  })
  await check('t3 abortAction is refused whole where another user comes to hold the transaction during the call', async () => {
    const n = 7004
    const a = await actionOf(rpcB, await takeCoin(rpcB, n))
    const kept = await processOf(rpcB, a.reference, a.tx, { noSend: true }); assert.ok(kept.result, JSON.stringify(kept))
    const before = await heldBy(userB, a.t)
    duringAsk = () => w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid) VALUES (?, 'holder-7004', 'unproven', 0, 'fixture', ?)", userA, a.t)
    let refused
    try { refused = await abortOf(rpcB, a.reference) } finally { duringAsk = null }
    assert.deepEqual((await heldBy(userA, a.t)).transactions, ['unproven'])
    assert.deepEqual(await heldBy(userB, a.t), before); assert.equal((await requestOf(a.t)).status, 'nosend')
    assert.equal(refused.error?.code, -32602, JSON.stringify(refused))
  })
  await check('t4 processAction takes a transaction that spends its action\'s own inputs alone: any other is refused with nothing written, and the action is then signed as it was made', async () => {
    const n = 7005
    const a = await actionOf(w.rpc, await takeCoin(w.rpc, n))
    const sent = await processOf(w.rpc, a.reference, a.tx); assert.ok(sent.result, JSON.stringify(sent))
    const before = [await heldBy(userA, a.t), await requestOf(a.t)]
    const b = await actionOf(rpcB, await takeCoin(rpcB, n + 1)); assert.notEqual(b.t, a.t)
    const refused = await processOf(rpcB, b.reference, a.tx, { noSend: true })
    assert.deepEqual((await heldBy(userB, a.t)).transactions, [], 'a row of the caller\'s under another\'s transaction')
    assert.deepEqual([await heldBy(userA, a.t), await requestOf(a.t)], before)
    assert.equal(refused.error?.code, -32602, JSON.stringify(refused)); assert.match(refused.error.message, /rawTx inputs not equal to the inputs of the action\.$/)
    // One input more, or one named twice, is another transaction too.
    const own = { sourceTxid: txid(fundingOf(n + 1)), sourceVout: 0 }
    for (const inputs of [[own, { sourceTxid: 'ab'.repeat(32), sourceVout: 0 }], [own, own], [{ ...own, sourceVout: 1 }]]) {
      const r = await processOf(rpcB, b.reference, signed(inputs, b.outputs), { noSend: true })
      assert.match(r.error?.message ?? '', /rawTx inputs not equal to the inputs of the action\.$/, JSON.stringify(r))
    }
    const taken = await processOf(rpcB, b.reference, b.tx); assert.ok(taken.result, JSON.stringify(taken))
    assert.deepEqual(answerOf(taken), { swr: [[b.t, 'unproven']], ndr: [[b.t, 'success']] })
    assert.deepEqual((await heldBy(userB, b.t)).transactions, ['unproven'])
  })
  await check('t5 processAction that holds a transaction (noSend) leaves another user\'s queued send of it queued, its request and its input BEEF as they were: the monitor sends it', async () => {
    const n = 7007
    const a = await actionOf(w.rpc, await takeCoin(w.rpc, n))
    const queued = await processOf(w.rpc, a.reference, a.tx, { delayed: true }); assert.ok(queued.result, JSON.stringify(queued))
    const before = await requestOf(a.t); assert.equal(before.status, 'unsent'); assert.ok(before.beef.length > 0)
    const b = await actionOf(rpcB, await takeCoin(rpcB, n)); assert.equal(b.t, a.t)
    await w.exec('UPDATE transactions SET input_beef = NULL WHERE reference = ?', b.reference)
    const kept = await processOf(rpcB, b.reference, b.tx, { noSend: true })
    assert.deepEqual(answered(kept).error, undefined, JSON.stringify(kept)); assert.deepEqual((await heldBy(userB, b.t)).transactions, ['nosend'])
    assert.deepEqual(await requestOf(a.t), before)
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.deepEqual((await heldBy(userA, a.t)).transactions, ['unproven']); assert.equal((await requestOf(a.t)).status, 'unmined')
  })
  await check('t6 processAction that sends a transaction another user holds unsent moves its request on, and keeps its input BEEF', async () => {
    const n = 7008
    const a = await actionOf(w.rpc, await takeCoin(w.rpc, n))
    const kept = await processOf(w.rpc, a.reference, a.tx, { noSend: true }); assert.ok(kept.result, JSON.stringify(kept))
    const { beef } = await requestOf(a.t)
    const b = await actionOf(rpcB, await takeCoin(rpcB, n))
    await w.exec('UPDATE transactions SET input_beef = NULL WHERE reference = ?', b.reference)
    const sent = await processOf(rpcB, b.reference, b.tx); assert.ok(sent.result, JSON.stringify(sent))
    assert.deepEqual(answerOf(sent), { swr: [[b.t, 'unproven']], ndr: [[b.t, 'success']] })
    assert.deepEqual([(await requestOf(a.t)).status, (await requestOf(a.t)).beef], ['unmined', beef])
  })
  await check('t6b processAction\'s own send of a transaction whose request is completed leaves it completed', async () => {
    const n = 7008
    const c = await actionOf(w.rpc, await takeCoin(w.rpc, n + 1))
    const first = await processOf(w.rpc, c.reference, c.tx); assert.ok(first.result, JSON.stringify(first))
    await w.exec("UPDATE proven_tx_reqs SET status = 'completed' WHERE txid = ?", c.t)
    const d = await actionOf(rpcB, await takeCoin(rpcB, n + 1)); assert.equal(d.t, c.t)
    const again = await processOf(rpcB, d.reference, d.tx); assert.ok(again.result, JSON.stringify(again))
    assert.equal((await requestOf(c.t)).status, 'completed')
  })
  await check('t7 processAction does not queue again a transaction another user has aborted: its request stays ended, and that user\'s coin stays its own to spend', async () => {
    const n = 7010
    const a = await actionOf(w.rpc, await takeCoin(w.rpc, n))
    const kept = await processOf(w.rpc, a.reference, a.tx, { noSend: true }); assert.ok(kept.result, JSON.stringify(kept))
    const aborted = await abortOf(w.rpc, a.reference); assert.ok(aborted.result, JSON.stringify(aborted))
    const b = await actionOf(rpcB, await takeCoin(rpcB, n))
    const queued = await processOf(rpcB, b.reference, b.tx, { delayed: true }); assert.ok(queued.result, JSON.stringify(queued))
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.equal((await requestOf(a.t)).status, 'invalid')
    assert.deepEqual((await heldBy(userA, a.t)).transactions, ['failed']); assert.equal(await coinOf(userA, n), 1)
  })
  await check('t8 relinquishCertificate by certificateId answers only of the caller\'s own certificates: 0 for any other number, 1 for its own', async () => {
    const add = async (user, serial) => { await w.exec("INSERT INTO certificates (user_id, serial_number, type, certifier, subject, revocation_outpoint, signature) VALUES (?, ?, 'dHlwZQ==', '02aa', '02bb', ?, '00')", user, serial, `${'00'.repeat(32)}.0`); return (await w.db.prepare('SELECT certificate_id FROM certificates WHERE serial_number = ?').bind(serial).first()).certificate_id }
    const theirs = await add(userA, 'c2VyaWFsLWE='), own = await add(userB, 'c2VyaWFsLWI=')
    const live = async id => (await w.db.prepare('SELECT is_deleted FROM certificates WHERE certificate_id = ?').bind(id).first()).is_deleted === 0
    const ask = async id => answered(await rpcB('relinquishCertificate', [{}, { certificateId: id }]))
    assert.deepEqual(await ask(theirs), await ask(999999)); assert.deepEqual(await ask(theirs), { result: 0, error: undefined })
    assert.equal(await live(theirs), true)
    assert.deepEqual(await ask(own), { result: 1, error: undefined }); assert.equal(await live(own), false)
  })
  await check('t9 findProvenTxReqs answers a request\'s input BEEF to the transaction\'s maker and to a holder who alone holds it, null to any other holder', async () => {
    const n = 7011
    const a = await actionOf(w.rpc, await takeCoin(w.rpc, n))
    const kept = await processOf(w.rpc, a.reference, a.tx, { noSend: true }); assert.ok(kept.result, JSON.stringify(kept))
    const ask = async call => { const r = await call('findProvenTxReqs', [{}, { txids: [a.t] }]); assert.equal(r.result?.length, 1, JSON.stringify(r)); return r.result[0] }
    const alone = await ask(w.rpc); assert.ok(alone.inputBeef.length > 0)
    const got = await handTo(rpcB, n, a); assert.ok(got.result, JSON.stringify(got))
    const theirs = await ask(rpcB)
    assert.equal(theirs.inputBeef, null); assert.deepEqual([theirs.txid, theirs.rawTx], [a.t, [...a.tx]])
    assert.deepEqual((await ask(w.rpc)).inputBeef, alone.inputBeef)
    // A payment from outside this store, one user's: answered to it.
    const m = 7012, p = payment(m); const paidB = await present(rpcB, m, p.atomic); assert.ok(paidB.result, JSON.stringify(paidB))
    const only = await rpcB('findProvenTxReqs', [{}, { txids: [p.t] }]); assert.ok(only.result[0].inputBeef.length > 0)
  })
  await check('t10 no answer carries the bytes of a transaction another user holds unsent to a caller who names its id alone', async () => {
    const n = 7013
    const a = await actionOf(w.rpc, await takeCoin(w.rpc, n))
    const kept = await processOf(w.rpc, a.reference, a.tx, { noSend: true }); assert.ok(kept.result, JSON.stringify(kept))
    const b = await actionOf(rpcB, await takeCoin(rpcB, n + 1)); assert.ok(b.outputs.length > 1, 'the action has change')
    const over = signed([{ sourceTxid: a.t, sourceVout: 0 }], b.outputs)
    const answers = [await processOf(rpcB, b.reference, over, { noSend: true })]
    const change = b.outputs.findIndex(o => o.purpose === 'change'); assert.ok(change >= 0, JSON.stringify(b.outputs))
    answers.push(await rpcB('createAction', [{ identityKey: '' }, { description: 'the next action', inputs: [{ outpoint: `${txid(over)}.${change}`, inputDescription: 'its change' }], outputs: [{ lockingScript: '51', satoshis: 100, outputDescription: 'a payment' }], options: { namedInputsOnly: true } }]))
    answers.push(await rpcB('getBeefForTxid', [{}, { txid: txid(over) }]), await rpcB('getBeefForTxid', [{}, { txid: a.t }]))
    const carries = r => { let found = false; JSON.stringify(r, (_, v) => { if (Array.isArray(v) && v.every(x => Number.isInteger(x))) found ||= Buffer.from(v).includes(a.tx); else if (typeof v === 'string') found ||= v.includes(a.tx.toString('hex')); return v }); return found }
    assert.deepEqual(answers.map(carries), [false, false, false, false])
    assert.deepEqual((await heldBy(userB, txid(over))).transactions, [])
  })
  await check('t11 a payment with no broadcast request, presented again and taken: the caller\'s own outputs are offered, another holder\'s rows stay', async () => {
    const n = 7015, { atomic, t } = payment(n, 2)
    await w.exec(`CREATE TRIGGER fixture_req_insert_errs BEFORE INSERT ON proven_tx_reqs WHEN NEW.txid = '${t}' BEGIN SELECT RAISE(ABORT, 'fixture: the store errs'); END`)
    arcade = 'unverified'
    try {
      for (const r of [await present(w.rpc, n, atomic, 1), await present(rpcB, n, atomic)]) assert.ok(r.error, JSON.stringify(r))
    } finally { arcade = 'accept'; await w.exec('DROP TRIGGER fixture_req_insert_errs') }
    assert.equal(await requestOf(t), null)
    const outputs = async user => (await heldBy(user, t)).outputs
    assert.deepEqual([await outputs(userA), await outputs(userB)], [[[1, 0]], [[0, 0]]])
    // The other holder gives its output up: it is in no basket.
    await w.exec('UPDATE outputs SET basket_id = NULL WHERE user_id = ? AND txid = ?', userA, t)
    const again = await present(rpcB, n, atomic); assert.ok(again.result, JSON.stringify(again))
    assert.equal((await requestOf(t)).status, 'unmined')
    assert.deepEqual([await outputs(userA), await outputs(userB)], [[[1, 0]], [[0, 1]]])
  })
} finally { await w.mf.dispose() }
console.log(`Two users' Worker witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
