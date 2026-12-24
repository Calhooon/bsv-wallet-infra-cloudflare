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
// (SEEN_ON_NETWORK) or unverified (RECEIVED, no verdict); or its answer to the submission:
// invalid (a structural refusal) or policy (a policy refusal, 465). ARC takes the monitor's
// send while `arcTakes`. The second source knows no transaction, and gives no answer while
// `silent`; at a monitor pass it knows what it is asked (`known`), so no proof is fetched;
// `duringAsk` runs as it is asked.
let arcade = 'accept', arcTakes = false, silent = false, known = false, duringAsk = null
const roots = new Map()
const w = await boot({ BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'true' }, async request => {
  const url = new URL(request.url)
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  const submitted = url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)
  if (submitted && arcade === 'invalid') return json({ error: 'local fixture structural refusal' }, 400)
  if (submitted && arcade === 'policy') return json({ error: 'transaction failed validation', reason: 'local fixture policy refusal 465', status: 465, title: 'fixture' }, 400)
  if (submitted) return json({ txStatus: 'RECEIVED' }, 202)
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
    if (silent) return new Response('fixture: no answer', { status: 500 })
    return json(txids.map(t => known ? { txid: t } : { txid: t, error: 'unknown' }))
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
    known = true
    try {
      const response = await w.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', w.base), { method: 'POST' })
      assert.equal(response.status, 200, await response.text())
    } finally { known = false }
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
  // An action of a user that spends its coin `n`, signed and kept, held unsent unless `how` says.
  const heldUnsent = async (call, n, how = { noSend: true }) => {
    const a = await actionOf(call, await takeCoin(call, n))
    const r = await processOf(call, a.reference, a.tx, how); assert.ok(r.result, JSON.stringify(r))
    return a
  }
  await check('t1 abortAction of a transaction that waits on another user\'s send is refused, and every row of both stays; a transaction its maker alone holds is aborted and its input freed', async () => {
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
      assert.ok(refused.error.message.endsWith(`Cannot abort: transaction ${a.t} has been sent or may still be sent`), refused.error.message)
      // What the refusal says, the caller's own read of the request says too.
      assert.equal((await rpcB('findProvenTxReqs', [{}, { txids: [a.t] }])).result[0].status, 'unsent')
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
    assert.deepEqual((await heldBy(userB, a.t)).transactions, [], 'the caller\'s rows')
    assert.deepEqual([await heldBy(userA, a.t), await requestOf(a.t)], before)
    assert.equal(refused.error?.code, -32602, JSON.stringify(refused)); assert.match(refused.error.message, /rawTx inputs not equal to the inputs of the action\.$/)
    // One input more, or one named twice, is another transaction too.
    const own = { sourceTxid: txid(fundingOf(n + 1)), sourceVout: 0 }
    for (const inputs of [[own, { sourceTxid: 'ab'.repeat(32), sourceVout: 0 }], [own, own], [{ ...own, sourceVout: 1 }]]) {
      const r = await processOf(rpcB, b.reference, signed(inputs, b.outputs), { noSend: true })
      assert.match(r.error?.message ?? '', /rawTx inputs not equal to the inputs of the action\.$/, JSON.stringify(r))
    }
    const withNull = signed([own, { sourceTxid: '00'.repeat(32), sourceVout: 0 }], b.outputs)
    assert.match((await processOf(rpcB, b.reference, withNull, { noSend: true })).error?.message ?? 'taken', /rawTx inputs not equal to the inputs of the action\.$/)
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
  await check('t7 processAction of a transaction whose request has ended here is refused with nothing written, however it is to be sent; the action can then be aborted, and each user\'s coin stays its own to spend', async () => {
    const n = 7010
    const a = await heldUnsent(w.rpc, n)
    const aborted = await abortOf(w.rpc, a.reference); assert.ok(aborted.result, JSON.stringify(aborted))
    const b = await actionOf(rpcB, await takeCoin(rpcB, n)); assert.equal(b.t, a.t)
    const rowOf = async () => (await w.db.prepare('SELECT status, txid FROM transactions WHERE reference = ?').bind(b.reference).first())
    const outputsOf = async () => (await w.db.prepare('SELECT vout, txid, spendable FROM outputs WHERE transaction_id = (SELECT transaction_id FROM transactions WHERE reference = ?) ORDER BY vout').bind(b.reference).all()).results.map(o => ({ ...o }))
    const before = [{ ...await rowOf() }, await outputsOf(), await requestOf(a.t)]
    assert.deepEqual([before[0], before[2].status], [{ status: 'unsigned', txid: null }, 'invalid'])
    for (const how of [{ delayed: true }, { noSend: true }, {}]) {
      const r = await processOf(rpcB, b.reference, b.tx, how)
      assert.equal(r.error?.code, -32602, JSON.stringify(r)); assert.match(r.error.message, /has been ended here; abort the action or sign another transaction$/)
      assert.deepEqual([{ ...await rowOf() }, await outputsOf(), await requestOf(a.t)], before)
    }
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.equal((await requestOf(a.t)).status, 'invalid')
    assert.deepEqual((await heldBy(userA, a.t)).transactions, ['failed']); assert.equal(await coinOf(userA, n), 1)
    const freed = await abortOf(rpcB, b.reference); assert.ok(freed.result, JSON.stringify(freed)); assert.equal(await coinOf(userB, n), 1)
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
  await check('t9 findProvenTxReqs answers a request\'s input BEEF to the user whose call stored it, null to any other holder', async () => {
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
  await check('t10 the BEEF a caller is answered holds its own transactions and what they rest on', async () => {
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
  await check('t12 abortAction is taken where another user\'s payment of the transaction is held on the broadcaster\'s refusal: the caller\'s inputs are freed, the other\'s rows and the request stay', async () => {
    const n = 7017
    const a = await heldUnsent(rpcB, n)
    arcade = 'invalid'; silent = true
    try {
      const got = await handTo(w.rpc, n, a); assert.ok(got.error, JSON.stringify(got))
      const before = [await heldBy(userA, a.t), await requestOf(a.t)]
      assert.deepEqual([before[0], before[1].status], [{ transactions: ['unproven'], outputs: [[0, 0]], inputs: [] }, 'nosend'])
      const aborted = await abortOf(rpcB, a.reference); assert.ok(aborted.result, JSON.stringify(aborted))
      assert.deepEqual([await heldBy(userA, a.t), await requestOf(a.t)], before)
      assert.deepEqual((await heldBy(userB, a.t)).transactions, ['failed']); assert.equal(await coinOf(userB, n), 1)
    } finally { arcade = 'accept'; silent = false }
  })
  await check('t13 a transaction two users hold unsent: each aborts its own, the other\'s rows stay, and the request ends with the last', async () => {
    const n = 7018
    const a = await heldUnsent(w.rpc, n), b = await heldUnsent(rpcB, n); assert.equal(a.t, b.t)
    const before = [await heldBy(userB, a.t), (await requestOf(a.t)).status]; assert.deepEqual([before[0].transactions, before[1]], [['nosend'], 'nosend'])
    const first = await abortOf(w.rpc, a.reference); assert.ok(first.result, JSON.stringify(first))
    assert.deepEqual((await heldBy(userA, a.t)).transactions, ['failed']); assert.equal(await coinOf(userA, n), 1)
    await monitorRun()
    assert.deepEqual([await heldBy(userB, a.t), (await requestOf(a.t)).status], before)
    const last = await abortOf(rpcB, b.reference); assert.ok(last.result, JSON.stringify(last))
    assert.equal((await requestOf(a.t)).status, 'invalid'); assert.equal(await coinOf(userB, n), 1)
  })
  await check('t14 abortAction is taken where another user\'s send of the transaction waits on the broadcaster\'s refusal, on its policy or not, first or last: the other\'s rows and its queued send stay', async () => {
    const n = 7019
    const a = await heldUnsent(rpcB, n)
    arcade = 'policy'
    try {
      const got = await handTo(w.rpc, n, a); assert.ok(got.result, JSON.stringify(got))
      const before = [await heldBy(userA, a.t), await requestOf(a.t)]
      assert.deepEqual([before[0], before[1].status], [{ transactions: ['sending'], outputs: [[0, 0]], inputs: [] }, 'unsent'])
      const aborted = await abortOf(rpcB, a.reference); assert.ok(aborted.result, JSON.stringify(aborted))
      assert.deepEqual([await heldBy(userA, a.t), await requestOf(a.t)], before); assert.equal(await coinOf(userB, n), 1)
      // Accepted first, on no verdict, then refused at the monitor's send.
      const m = n + 1, c = await heldUnsent(rpcB, m)
      arcade = 'unverified'
      const credited = await handTo(w.rpc, m, c); assert.ok(credited.result, JSON.stringify(credited))
      const waits = await abortOf(rpcB, c.reference); assert.equal(waits.error?.code, -32602, JSON.stringify(waits))
      arcade = 'invalid'; await monitorRun()
      const stands = [await heldBy(userA, c.t), await requestOf(c.t)]; assert.equal(stands[1].status, 'unsent')
      const taken = await abortOf(rpcB, c.reference); assert.ok(taken.result, JSON.stringify(taken))
      assert.deepEqual([await heldBy(userA, c.t), await requestOf(c.t)], stands); assert.equal(await coinOf(userB, m), 1)
      const seen = await w.rpc('findProvenTxReqs', [{}, { txids: [c.t] }]); assert.doesNotMatch(JSON.stringify(seen.result[0].history), /sendRefused/)
    } finally { arcade = 'accept' }
  })
  await check('t15 abortAction of the caller\'s own queued send of a transaction another user holds unsent takes the send back: the monitor sends nothing, the other\'s rows stay', async () => {
    const n = 7021
    const b = await heldUnsent(rpcB, n), a = await heldUnsent(w.rpc, n); assert.equal(a.t, b.t)
    const c = await actionOf(w.rpc, await takeCoin(w.rpc, n + 1))
    const with_ = await w.rpc('processAction', [{}, { isNewTx: true, isSendWith: true, isNoSend: false, isDelayed: false, reference: c.reference, txid: c.t, rawTx: [...c.tx], sendWith: [a.t] }]); assert.ok(with_.result, JSON.stringify(with_))
    assert.deepEqual([(await heldBy(userA, a.t)).transactions, (await requestOf(a.t)).status], [['sending'], 'unsent'])
    const theirs = await heldBy(userB, a.t)
    const aborted = await abortOf(w.rpc, a.reference); assert.ok(aborted.result, JSON.stringify(aborted))
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.deepEqual([await heldBy(userB, a.t), (await requestOf(a.t)).status], [theirs, 'nosend']); assert.equal(await coinOf(userA, n), 1)
  })
  await check('t16 internalizeAction, with no proof, of a transaction the caller and another user each hold unsent queues its send: the monitor sends it, and it is in flight for both', async () => {
    const n = 7023
    const a = await heldUnsent(w.rpc, n), b = await heldUnsent(rpcB, n); assert.equal(a.t, b.t)
    const got = await handTo(rpcB, n, b); assert.ok(got.result, JSON.stringify(got))
    assert.equal((await requestOf(a.t)).status, 'unsent')
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.deepEqual([(await requestOf(a.t)).status, (await heldBy(userA, a.t)).transactions, (await heldBy(userB, a.t)).transactions], ['unmined', ['unproven'], ['unproven']])
    assert.match((await w.db.prepare('SELECT history FROM proven_tx_reqs WHERE txid = ?').bind(a.t).first()).history, /broadcastTaken/)
    // One its caller alone holds is in flight at the presentation, as its holder says.
    const alone = await heldUnsent(rpcB, n + 1)
    const own = await handTo(rpcB, n + 1, alone); assert.ok(own.result, JSON.stringify(own)); assert.equal((await requestOf(alone.t)).status, 'unmined')
  })
  await check('t17 createAction\'s input BEEF for a coin of a transaction another user made carries what the transaction rests on and nothing else its maker stored', async () => {
    const n = 7025
    const a = await heldUnsent(w.rpc, n)
    // The maker's stored BEEF, with a proven transaction the payment does not rest on.
    const f = fundingOf(n), other = fundingOf(n + 1); roots.set(DAY + n + 1, txid(other))
    const wide = Buffer.concat([u32(0xefbe0002), Buffer.from([2]), bumped(f, DAY + n).subarray(5), bumped(other, DAY + n + 1).subarray(5), Buffer.from([2, 1, 0]), f, Buffer.from([1, 1]), other])
    await w.exec('UPDATE proven_tx_reqs SET input_beef = ? WHERE txid = ?', wide, a.t)
    const spend = async call => {
      const r = await call('createAction', [{ identityKey: '' }, { description: 'a spend of the payment', inputs: [{ outpoint: `${a.t}.0`, inputDescription: 'the payment' }], outputs: [{ lockingScript: '51', satoshis: 100, outputDescription: 'a payment' }], options: { namedInputsOnly: true } }])
      assert.ok(r.result, JSON.stringify(r)); return Buffer.from(r.result.inputBeef)
    }
    // Each holder's own rows: the payee keeps the BEEF it presented; a second maker keeps none in its row.
    const payee = await handTo(rpcB, n, a); assert.ok(payee.result, JSON.stringify(payee))
    const got = await spend(rpcB)
    assert.deepEqual([got.includes(a.tx), got.includes(f), got.includes(other)], [true, true, false])
    const keyC = PrivateKey.fromRandom(), rpcC = w.session(keyC)
    const userC = (await rpcC('findOrInsertUser', [keyC.toPublicKey().toString()])).result.user.userId
    const c = await actionOf(rpcC, await takeCoin(rpcC, n)); assert.equal(c.t, a.t)
    const held = await processOf(rpcC, c.reference, c.tx, { noSend: true }); assert.ok(held.result, JSON.stringify(held))
    const change = c.outputs.findIndex(o => o.purpose === 'change'); assert.ok(change >= 0)
    const r = await rpcC('createAction', [{ identityKey: '' }, { description: 'a spend of its change', inputs: [{ outpoint: `${c.t}.${change}`, inputDescription: 'its change' }], outputs: [{ lockingScript: '51', satoshis: 100, outputDescription: 'a payment' }], options: { namedInputsOnly: true } }])
    assert.ok(r.result, JSON.stringify(r)); assert.ok(userC)
    const third = Buffer.from(r.result.inputBeef)
    assert.deepEqual([third.includes(c.tx), third.includes(f), third.includes(other)], [true, true, false])
  })
  await check('t18 findProvenTxReqs answers a payee the input BEEF its own call stored, the same before and after another user holds the transaction', async () => {
    const n = 7027, { atomic, t } = payment(n, 2)
    const ask = async call => { const r = await call('findProvenTxReqs', [{}, { txids: [t] }]); assert.equal(r.result?.length, 1, JSON.stringify(r)); return r.result[0] }
    const got = await present(rpcB, n, atomic); assert.ok(got.result, JSON.stringify(got))
    const before = await ask(rpcB); assert.ok(before.inputBeef.length > 0)
    const other = await present(w.rpc, n, atomic, 1); assert.ok(other.result, JSON.stringify(other))
    assert.deepEqual(await ask(rpcB), before); assert.equal((await ask(w.rpc)).inputBeef, null)
    // A request that names no call's transaction (stored '{}') is its first holder's.
    await w.exec("UPDATE proven_tx_reqs SET notify = '{}' WHERE txid = ?", t)
    assert.deepEqual([(await ask(rpcB)).inputBeef, (await ask(w.rpc)).inputBeef], [before.inputBeef, null])
  })
  await check('t19 updateTransactionStatusAfterBroadcast counts no attempt on a request another user also waits on', async () => {
    const n = 7029
    const a = await actionOf(w.rpc, await takeCoin(w.rpc, n))
    const queued = await processOf(w.rpc, a.reference, a.tx, { delayed: true }); assert.ok(queued.result, JSON.stringify(queued))
    const b = await heldUnsent(rpcB, n); assert.equal(b.t, a.t)
    const before = await requestOf(a.t); assert.equal(before.status, 'unsent')
    const said = call => call('updateTransactionStatusAfterBroadcast', [a.t, false])
    const r = await said(rpcB); assert.ok(!r.error, JSON.stringify(r))
    assert.deepEqual(await requestOf(a.t), before)
    const own = await actionOf(rpcB, await takeCoin(rpcB, n + 1))
    const sent = await processOf(rpcB, own.reference, own.tx, { delayed: true }); assert.ok(sent.result, JSON.stringify(sent))
    const { attempts } = await requestOf(own.t)
    const alone = await rpcB('updateTransactionStatusAfterBroadcast', [own.t, false]); assert.ok(!alone.error, JSON.stringify(alone))
    assert.equal((await requestOf(own.t)).attempts, attempts + 1)
  })
  await check('t20 a user\'s delayed send goes out at the monitor\'s next pass, however many another user queued before it', async () => {
    const n = 7100
    arcTakes = true
    try {
      await monitorRun(); await monitorRun()
      const many = []
      for (let i = 0; i < 101; i++) {
        const a = await actionOf(w.rpc, await takeCoin(w.rpc, n + i))
        const r = await processOf(w.rpc, a.reference, a.tx, { delayed: true }); assert.ok(r.result, JSON.stringify(r)); many.push(a.t)
      }
      const b = await actionOf(rpcB, await takeCoin(rpcB, n + 200))
      const r = await processOf(rpcB, b.reference, b.tx, { delayed: true }); assert.ok(r.result, JSON.stringify(r))
      assert.doesNotMatch(JSON.stringify((await w.rpc('findProvenTxReqs', [{}, { txids: [many[100]] }])).result[0]), /queuedBehind/)
      await monitorRun()
      const waiting = (await Promise.all(many.map(requestOf))).filter(q => q.status === 'unsent').length
      assert.deepEqual([(await requestOf(b.t)).status, waiting], ['unmined', 2])
      await monitorRun()
      assert.deepEqual((await Promise.all(many.map(requestOf))).filter(q => q.status !== 'unmined'), [])
    } finally { arcTakes = false }
  })
} finally { await w.mf.dispose() }
console.log(`Two users' Worker witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
