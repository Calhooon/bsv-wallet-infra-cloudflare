// Local compiled-Worker witnesses of two users of one store: what a call of one leaves of
// the other's rows and answers of them, and that each user's calls on its own rows are served.
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'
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
// A transaction in `mined` is in a block with its proof; `spends` names a coin's other spender.
let arcade = 'accept', arcTakes = false, silent = false, known = false, duringAsk = null
const roots = new Map(), mined = new Map(), spends = new Map(), knownAlone = new Set(), posts = []
// How many submissions to a broadcaster carried a spend of `outpoint` (36 bytes).
const postsOf = outpoint => posts.filter(b => b.includes(outpoint) || b.toString().includes(outpoint.toString('hex'))).length
const w = await boot({ BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'true' }, async request => {
  const url = new URL(request.url)
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  const submitted = url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)
  if (submitted) posts.push(Buffer.from(await request.arrayBuffer()))
  if (submitted && arcade === 'invalid') return json({ error: 'local fixture structural refusal' }, 400)
  if (submitted && arcade === 'policy') return json({ error: 'transaction failed validation', reason: 'local fixture policy refusal 465', status: 465, title: 'fixture' }, 400)
  if (submitted) return json({ txStatus: 'RECEIVED' }, 202)
  if (url.host === 'arcade.test' && url.pathname === '/events') return new Response(`data: ${JSON.stringify({ txid: url.searchParams.get('callbackToken'), txStatus: arcade === 'accept' ? 'SEEN_ON_NETWORK' : 'RECEIVED' })}\n\n`, { headers: { 'content-type': 'text/event-stream' } })
  if (url.host === 'arcade.test' && url.pathname === '/policy') return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 } } })
  if (arcTakes && url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    try { posts.push(Buffer.from(await request.arrayBuffer())) } catch { /* the race's loser, cancelled */ }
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
    return json(txids.map(t => mined.has(t) ? { txid: t, blockhash: 'cd'.repeat(32), blockheight: mined.get(t).height, confirmations: 1 } : (knownAlone.size ? knownAlone.has(t) : known) ? { txid: t } : { txid: t, error: 'unknown' }))
  }
  const spent = url.pathname.match(/\/tx\/([0-9a-f]{64})\/(\d+)\/spent$/)
  if (spent && spends.has(`${spent[1]}.${spent[2]}`)) return json({ txid: spends.get(`${spent[1]}.${spent[2]}`), vin: 0, status: 'confirmed' })
  const asked = url.host.startsWith('arc.') && request.method === 'GET' && url.pathname.match(/^\/v1\/tx\/([0-9a-f]{64})$/)
  if (asked && mined.has(asked[1])) return json({ txid: asked[1], txStatus: 'MINED', blockHeight: mined.get(asked[1]).height, blockHash: 'cd'.repeat(32), merklePath: mined.get(asked[1]).path })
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
  // An abort refused because the transaction was sent: the words a maker is answered where the
  // network knows the transaction, whoever has its bytes.
  const SENT = t => `Cannot abort: transaction ${t} is already known on the network`
  const abortOf = (call, reference) => call('abortAction', [{}, { reference }])
  // The transaction is mined: in a block of two at `height`, with its proof.
  const mine = (tx, height) => {
    const sibling = Buffer.alloc(32, 0x5b)
    roots.set(height, Buffer.from(hash(Buffer.concat([hash(tx), sibling]))).reverse().toString('hex'))
    mined.set(txid(tx), { height, path: Buffer.concat([Buffer.from([0xfe]), u32(height), Buffer.from([1, 2, 0, 2]), hash(tx), Buffer.from([1, 0]), sibling]).toString('hex') })
  }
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
  await check('t1 abortAction of a transaction whose bytes a payee has is refused in the words of a sent transaction\'s, and every row of both stays; a transaction its maker alone holds is aborted and its input freed', async () => {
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
      // The words of a maker's own transaction, held by nobody else, that the network knows.
      const own = await heldUnsent(rpcB, 7390)
      known = true
      let sent
      try { sent = await abortOf(rpcB, own.reference) } finally { known = false }
      assert.ok(sent.error.message.endsWith(SENT(own.t)), sent.error.message)
      assert.deepEqual({ ...refused.error, message: refused.error.message.replaceAll(a.t, 'T') }, { ...sent.error, message: sent.error.message.replaceAll(own.t, 'T') })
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
  await check('t7 processAction signs and sends a transaction whatever another user did with its own row of it: the other\'s row stays, and at the take its coin reads spent', async () => {
    let n = 7300
    for (const how of [{ delayed: true }, { noSend: true }, {}]) {
      const a = await heldUnsent(w.rpc, ++n)
      const aborted = await abortOf(w.rpc, a.reference); assert.ok(aborted.result, JSON.stringify(aborted))
      assert.equal((await requestOf(a.t)).status, 'invalid'); assert.equal(await coinOf(userA, n), 1)
      const b = await actionOf(rpcB, await takeCoin(rpcB, n)); assert.equal(b.t, a.t)
      const r = await processOf(rpcB, b.reference, b.tx, how); assert.ok(r.result, JSON.stringify(r))
      const held = how.noSend
      if (!held) {
        arcTakes = true
        try { await monitorRun() } finally { arcTakes = false }
      }
      assert.deepEqual([(await heldBy(userB, b.t)).transactions, (await requestOf(b.t)).status], held ? [['nosend'], 'nosend'] : [['unproven'], 'unmined'])
      assert.deepEqual((await heldBy(userA, a.t)).transactions, ['failed']); assert.equal(await coinOf(userA, n), held ? 1 : 0)
    }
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
  await check('t12 abortAction is refused where another user\'s payment of the transaction is held on the broadcaster\'s refusal: every row of both, the input and the request stay', async () => {
    const n = 7017
    const a = await heldUnsent(rpcB, n)
    arcade = 'invalid'; silent = true
    try {
      const got = await handTo(w.rpc, n, a); assert.ok(got.error, JSON.stringify(got))
      const before = [await heldBy(userA, a.t), await heldBy(userB, a.t), await requestOf(a.t)]
      assert.deepEqual([before[0], before[2].status], [{ transactions: ['unproven'], outputs: [[0, 0]], inputs: [] }, 'nosend'])
      const refused = await abortOf(rpcB, a.reference); assert.equal(refused.error?.code, -32602, JSON.stringify(refused)); assert.ok(refused.error.message.endsWith(SENT(a.t)))
      assert.deepEqual([await heldBy(userA, a.t), await heldBy(userB, a.t), await requestOf(a.t)], before); assert.equal(await coinOf(userB, n), 0)
    } finally { arcade = 'accept'; silent = false }
  })
  await check('t13 a transaction two users each made and hold unsent: each one\'s abort is refused in the words of a sent transaction\'s while the other\'s row stands, and every row, input and the request stay; its proof completes it for both', async () => {
    const n = 7018
    const a = await heldUnsent(w.rpc, n), b = await heldUnsent(rpcB, n); assert.equal(a.t, b.t)
    const rows = async () => [await heldBy(userA, a.t), await heldBy(userB, a.t), await requestOf(a.t), await coinOf(userA, n), await coinOf(userB, n)]
    const before = await rows(); assert.deepEqual([before[0].transactions, before[1].transactions, before[2].status, before[3], before[4]], [['nosend'], ['nosend'], 'nosend', 0, 0])
    for (const [call, x] of [[w.rpc, a], [rpcB, b], [w.rpc, a]]) {
      const refused = await abortOf(call, x.reference)
      assert.equal(refused.error?.code, -32602, JSON.stringify(refused)); assert.ok(refused.error.message.endsWith(SENT(a.t)), refused.error.message)
      await monitorRun()
      assert.deepEqual(await rows(), before)
    }
    // Its proof completes it for both.
    mine(a.tx, DAY + 900030)
    await monitorRun()
    assert.deepEqual([(await heldBy(userA, a.t)).transactions, (await heldBy(userB, a.t)).transactions, (await requestOf(a.t)).status], [['completed'], ['completed'], 'completed'])
  })
  await check('t14 abortAction is refused after a broadcaster\'s refusal of another user\'s send as before it: a later pass sends the transaction, once, and the maker\'s input stays spent by it', async () => {
    const n = 7019
    const a = await heldUnsent(rpcB, n), c = await heldUnsent(rpcB, n + 1)
    const refusedWhole = async x => {
      const rows = async () => [await heldBy(userA, x.t), await heldBy(userB, x.t), await requestOf(x.t)]
      const before = await rows(), r = await abortOf(rpcB, x.reference)
      assert.equal(r.error?.code, -32602, JSON.stringify(r)); assert.ok(r.error.message.endsWith(SENT(x.t)), r.error.message)
      assert.deepEqual(await rows(), before)
    }
    try {
      arcade = 'policy'
      const got = await handTo(w.rpc, n, a); assert.ok(got.result, JSON.stringify(got))
      assert.deepEqual([await heldBy(userA, a.t), (await requestOf(a.t)).status], [{ transactions: ['sending'], outputs: [[0, 0]], inputs: [] }, 'unsent'])
      arcade = 'unverified'
      const credited = await handTo(w.rpc, n + 1, c); assert.ok(credited.result, JSON.stringify(credited))
      await refusedWhole(a); await refusedWhole(c)
      arcade = 'invalid'; await monitorRun()
      await refusedWhole(a); await refusedWhole(c)
    } finally { arcade = 'accept' }
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    for (const x of [a, c]) assert.deepEqual([(await requestOf(x.t)).status, (await heldBy(userB, x.t)).transactions, (await heldBy(userB, x.t)).inputs], ['unmined', ['unproven'], [0]])
    assert.deepEqual([await coinOf(userB, n), await coinOf(userB, n + 1)], [0, 0])
  })
  await check('t15 abortAction of the caller\'s own queued send of a transaction another user holds unsent is refused whole: the send stays queued, the monitor sends it, and it is in flight for both', async () => {
    const n = 7021
    const b = await heldUnsent(rpcB, n), a = await heldUnsent(w.rpc, n); assert.equal(a.t, b.t)
    const c = await actionOf(w.rpc, await takeCoin(w.rpc, n + 1))
    const with_ = await w.rpc('processAction', [{}, { isNewTx: true, isSendWith: true, isNoSend: false, isDelayed: false, reference: c.reference, txid: c.t, rawTx: [...c.tx], sendWith: [a.t] }]); assert.ok(with_.result, JSON.stringify(with_))
    const before = [await heldBy(userA, a.t), await heldBy(userB, a.t), (await requestOf(a.t)).status]
    assert.deepEqual([before[0].transactions, before[2]], [['sending'], 'unsent'])
    const refused = await abortOf(w.rpc, a.reference)
    assert.equal(refused.error?.code, -32602, JSON.stringify(refused)); assert.ok(refused.error.message.endsWith(SENT(a.t)), refused.error.message)
    assert.deepEqual([await heldBy(userA, a.t), await heldBy(userB, a.t), (await requestOf(a.t)).status], before)
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.deepEqual([(await heldBy(userA, a.t)).transactions, (await heldBy(userB, a.t)).transactions, (await requestOf(a.t)).status], [['unproven'], ['unproven'], 'unmined'])
    assert.deepEqual([await coinOf(userA, n), await coinOf(userB, n)], [0, 0])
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
      assert.doesNotMatch(JSON.stringify((await w.rpc('findProvenTxReqs', [{}, { txids: [many[100]] }])).result[0]), /queuedAt/)
      await monitorRun()
      const waiting = (await Promise.all(many.map(requestOf))).filter(q => q.status === 'unsent').length
      assert.deepEqual([(await requestOf(b.t)).status, waiting], ['unmined', 2])
      await monitorRun()
      assert.deepEqual((await Promise.all(many.map(requestOf))).filter(q => q.status !== 'unmined'), [])
    } finally { arcTakes = false }
  })
  // ---------------------------------------------------------------------------------------
  // The table: the states of a transaction T that its maker A and another user B hold (or A
  // alone), the calls that touch it, and after each call the rules below.
  // ---------------------------------------------------------------------------------------
  // A row of T: `made` (its user signed it, and T spends that user's own coin) or `got` (its user
  // was paid by it), and the row's status. `held`: written on a refusal, nothing credited.
  const made = status => ({ kind: 'made', status }), got = (status, held = false) => ({ kind: 'got', status, held })
  const show = r => r ? `${r.kind} ${r.status}${r.held ? ' held' : ''}` : 'none'
  const live = r => !!r && !['failed', 'unsigned'].includes(r.status)
  const states = []
  // `refused`: the kind of answer the broadcaster last refused a send with.
  const state = (a, request, b, refused = 'none') => states.push({ n: states.length + 1, a, b, request, refused })
  for (const b of [null, made('nosend'), made('failed'), got('failed'), got('unproven', true)]) state(made('nosend'), 'nosend', b)
  for (const b of [made('nosend'), got('unproven', true)]) state(made('failed'), 'nosend', b)
  for (const refused of ['none', 'verdict', 'possible']) {
    for (const a of ['sending', 'unproven', 'nosend', 'failed']) {
      for (const b of [null, got('unproven'), got('sending'), got('unproven', true), got('failed'), made('nosend'), made('sending'), made('unproven'), made('failed')]) {
        const waits = r => !!r && ['sending', 'unproven'].includes(r.status) && !r.held
        if (!waits(made(a)) && !waits(b)) continue
        if (b?.kind === 'got' && b.status === 'sending' && refused === 'none') continue
        state(made(a), 'unsent', b, refused)
      }
    }
    for (const [a, b] of [['unproven', null], ['unproven', got('unproven')], ['unproven', made('unproven')], ['unproven', made('nosend')], ['unproven', made('failed')], ['unproven', got('failed')], ['unproven', got('unproven', true)], ['nosend', got('unproven')], ['nosend', made('unproven')], ['failed', got('unproven')], ['failed', made('unproven')]]) state(made(a), 'unmined', b, refused)
  }
  for (const b of [null, made('nosend'), got('failed')]) state(made('sending'), 'unprocessed', b)
  for (const b of [null, made('failed'), got('failed')]) state(made('failed'), 'invalid', b)
  for (const b of [null, got('failed')]) state(made('failed'), 'doubleSpend', b, 'verdict')
  for (const b of [null, got('completed'), made('completed')]) state(made('completed'), 'completed', b)
  // A's action not signed yet, B holding T already.
  for (const [request, b, refused] of [[null, null], ['nosend', made('nosend')], ['unsent', made('sending')], ['unsent', got('unproven')], ['unsent', got('sending'), 'possible'], ['unmined', got('unproven')], ['unmined', made('unproven')], ['invalid', made('failed')], ['invalid', got('failed')], ['unprocessed', made('sending')]]) state(made('unsigned'), request, b, refused)

  const basketOf = async (user, name) => (await w.db.prepare('SELECT basket_id FROM output_baskets WHERE user_id = ? AND name = ?').bind(user, name).first())?.basket_id
  const users = { A: { id: userA, call: w.rpc }, B: { id: userB, call: rpcB } }
  let planted = 0
  const bytes = b => new Uint8Array(b)
  // One instance of a state: T and its rows, written as the calls of these users would leave them.
  const plant = async s => {
    const k = ++planted, n = 100000 + k, base = 1000000 + k * 10
    const f = raw(Buffer.concat([u32(k), Buffer.alloc(28, 0x77)]), 0x51, n, 1, 1000)
    roots.set(DAY + n, txid(f))
    const tx = signed([{ sourceTxid: txid(f), sourceVout: 0 }], [{ satoshis: 500 }, { satoshis: 400 }]), t = txid(tx)
    const beef = provenBeef(f, DAY + n)
    const q = [], add = (sql, ...args) => q.push(w.db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? bytes(a) : a)))
    const rows = {}
    for (const [who, r] of [['A', s.a], ['B', s.b]]) {
      if (!r) continue
      const u = users[who], at = base + (who === 'A' ? 0 : 5), unsigned = r.status === 'unsigned', failed = r.status === 'failed'
      rows[who] = { id: at, reference: `table-${k}-${who}` }
      if (r.kind === 'made') {
        add("INSERT INTO transactions (transaction_id, user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, ?, 'completed', 0, 'the coin', ?, ?)", at + 1, u.id, `coin-${k}-${who}`, txid(f), f)
      }
      add('INSERT INTO transactions (transaction_id, user_id, reference, status, is_outgoing, satoshis, description, txid, raw_tx, input_beef) VALUES (?, ?, ?, ?, ?, 500, ?, ?, ?, ?)', at, u.id, rows[who].reference, r.status, r.kind === 'made' ? 1 : 0, 'the table', unsigned ? null : t, unsigned ? null : tx, r.kind === 'got' || unsigned ? beef : null)
      if (r.kind === 'made') {
        add("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, script_length, spendable, spent_by) VALUES (?, ?, ?, 0, 1000, 'you', '', 'custom', ?, ?, 1, ?, ?)", u.id, at + 1, u.kept, txid(f), Buffer.from([0x51]), failed ? 1 : 0, failed ? null : at)
        add("INSERT INTO outputs (user_id, transaction_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, script_length, spendable, change) VALUES (?, ?, 0, 500, 'you', '', 'custom', ?, ?, 1, 0, 0)", u.id, at, unsigned ? null : t, Buffer.from([0x51]))
        add("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, script_length, derivation_prefix, derivation_suffix, spendable, change) VALUES (?, ?, ?, 1, 400, 'storage', 'change', 'P2PKH', ?, ?, ?, 'cA==', 'cw==', ?, 1)", u.id, at, u.basket, unsigned ? null : t, unsigned ? null : Buffer.from([0x51]), unsigned ? 0 : 1, unsigned ? 0 : 1)
      } else {
        add("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, script_length, derivation_prefix, derivation_suffix, sender_identity_key, spendable, change) VALUES (?, ?, ?, 0, 500, 'storage', 'receive', 'P2PKH', ?, ?, 1, 'cHJlZml4', ?, ?, ?, 1)", u.id, at, u.basket, t, Buffer.from([0x51]), Buffer.from(`s${n}`).toString('base64'), sender, failed || r.held || r.status === 'sending' ? 0 : 1)
      }
    }
    if (s.request) {
      const outcome = { verdict: 'doubleSpend', possible: 'policyRefusal' }[s.refused]
      const history = { notes: outcome ? [{ when: 'then', what: 'monitorBroadcastHint', outcome }] : [], ...(s.b?.held && { refusalHeld: { when: 'then', answer: `Transaction ${t} rejected by network (double-spend): fixture` } }), ...(s.request === 'unmined' && { broadcastTaken: { when: 'then', by: 'monitor' } }) }
      let proof = null
      if (s.request === 'completed') {
        proof = base
        add("INSERT INTO proven_txs (proven_tx_id, txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, ?, 0, 'cd', 'cd', ?, ?)", proof, t, DAY + n, Buffer.from([0]), tx)
        add('UPDATE transactions SET proven_tx_id = ? WHERE txid = ?', proof, t)
      }
      const first = !s.a || s.a.status === 'unsigned' ? rows.B.id : rows.A.id
      add('INSERT INTO proven_tx_reqs (txid, status, attempts, history, notify, raw_tx, input_beef, proven_tx_id) VALUES (?, ?, 1, ?, ?, ?, ?, ?)', t, s.request, JSON.stringify(history), JSON.stringify({ transactionIds: [first] }), tx, beef, proof)
    }
    await w.db.batch(q)
    const atomic = Buffer.concat([u32(0x01010101), hash(tx), bumped(f, DAY + n), Buffer.from([2, 1, 0]), f, Buffer.from([0]), tx])
    return { s, n, t, tx, f, atomic, rows }
  }
  // What stands of T: each user's row of it, that row's outputs, the user's own coin, the request.
  const look = async i => {
    const one = (sql, ...args) => w.db.prepare(sql).bind(...args)
    const q = []
    for (const who of ['A', 'B']) {
      const u = users[who].id
      q.push(one('SELECT status FROM transactions WHERE user_id = ? AND (txid = ? OR reference = ?) ORDER BY transaction_id', u, i.t, i.rows[who]?.reference ?? ''))
      q.push(one('SELECT o.vout, o.spendable FROM outputs o JOIN transactions t ON t.transaction_id = o.transaction_id WHERE o.user_id = ? AND (t.txid = ? OR t.reference = ?) ORDER BY o.output_id', u, i.t, i.rows[who]?.reference ?? ''))
      q.push(one('SELECT spendable, spent_by IS NOT NULL AS spent FROM outputs WHERE user_id = ? AND txid = ? AND vout = 0', u, txid(i.f)))
    }
    q.push(one('SELECT status, attempts, history FROM proven_tx_reqs WHERE txid = ?', i.t))
    const r = (await w.db.batch(q)).map(x => x.results)
    const user = at => ({ row: r[at].map(x => x.status).join('+') || null, outputs: r[at + 1].map(o => `${o.vout}:${o.spendable}`).join(' '), coin: r[at + 2].length ? (r[at + 2][0].spendable ? 'free' : 'held') : null })
    return { A: user(0), B: user(3), request: r[6][0] ? { ...r[6][0] } : null }
  }
  const from = async (settings, f) => {
    const stood = [arcade, arcTakes, silent];
    [arcade, arcTakes, silent] = [settings.arcade ?? 'accept', settings.arcTakes ?? false, settings.silent ?? false]
    try { return await f() } finally { [arcade, arcTakes, silent] = stood }
  }
  // An action of its own that `who` sends later, T named beside it.
  const sendBeside = async (i, who) => {
    const u = users[who], m = i.n + 500000, id = 9000000 + i.n * 2 + (who === 'A' ? 0 : 1)
    const f = raw(Buffer.concat([u32(id), Buffer.alloc(28, 0x78)]), 0x51, m, 1, 1000); roots.set(DAY + m, txid(f))
    const tx = signed([{ sourceTxid: txid(f), sourceVout: 0 }], [{ satoshis: 500 }])
    await w.exec('INSERT INTO transactions (transaction_id, user_id, reference, status, is_outgoing, description, input_beef) VALUES (?, ?, ?, ?, 1, ?, ?)', id * 10, u.id, `beside-${id}`, 'unsigned', 'beside', provenBeef(f, DAY + m))
    await w.exec("INSERT INTO transactions (transaction_id, user_id, reference, status, is_outgoing, description, txid) VALUES (?, ?, ?, 'completed', 0, 'the coin', ?)", id * 10 + 1, u.id, `beside-coin-${id}`, txid(f))
    await w.exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, script_length, spendable, spent_by) VALUES (?, ?, ?, 0, 1000, 'you', '', 'custom', ?, ?, 1, 0, ?)", u.id, id * 10 + 1, u.kept, txid(f), Buffer.from([0x51]), id * 10)
    await w.exec("INSERT INTO outputs (user_id, transaction_id, vout, satoshis, provided_by, purpose, type, locking_script, script_length, spendable) VALUES (?, ?, 0, 500, 'you', '', 'custom', ?, 1, 0)", u.id, id * 10, Buffer.from([0x51]))
    const r = await u.call('processAction', [{}, { isNewTx: true, isSendWith: true, isNoSend: false, isDelayed: true, reference: `beside-${id}`, txid: txid(tx), rawTx: [...tx], sendWith: [i.t] }])
    await w.exec("UPDATE proven_tx_reqs SET status = 'nosend' WHERE txid = ?", txid(tx))
    return r
  }
  const row = (s, who) => who === 'A' ? s.a : s.b
  const signs = s => s.a.status === 'unsigned'
  const calls = []
  for (const who of ['A', 'B']) {
    calls.push({ name: `${who} aborts`, who, kind: 'abort', on: s => row(s, who)?.kind === 'made', run: i => abortOf(users[who].call, i.rows[who].reference) })
    calls.push({ name: `${who} sends it beside another`, who, kind: 'queue', on: s => !!row(s, who) && row(s, who).status !== 'unsigned', run: i => sendBeside(i, who) })
    calls.push({ name: `${who} says its post failed`, who, kind: 'say', on: s => !!row(s, who) && row(s, who).status !== 'unsigned', run: i => users[who].call('updateTransactionStatusAfterBroadcast', [i.t, false]) })
  }
  for (const [name, how, settings, word] of [['holds', { noSend: true }, {}], ['queues', { delayed: true }, {}], ['sends: taken', {}, {}, 'taken'], ['sends: a verdict', {}, { arcade: 'invalid' }, 'refused'], ['sends: a policy', {}, { arcade: 'policy' }, 'refused'], ['sends: no answer', {}, { arcade: 'unverified' }]]) {
    calls.push({ name: `A signs and ${name}`, who: 'A', kind: 'sign', word, settings, on: signs, run: i => processOf(w.rpc, i.rows.A.reference, i.tx, how) })
  }
  for (const [name, settings, word] of [['taken', {}, 'taken'], ['a verdict', { arcade: 'invalid' }, 'refused'], ['a verdict, no second word', { arcade: 'invalid', silent: true }, 'refused'], ['a policy', { arcade: 'policy' }, 'refused'], ['no answer', { arcade: 'unverified' }]]) {
    calls.push({ name: `B presents it: ${name}`, who: 'B', kind: 'present', word, settings, on: () => true, run: i => present(rpcB, i.n, i.atomic) })
  }
  calls.push({ name: 'A presents it', who: 'A', kind: 'present', settings: { arcade: 'unverified' }, on: s => !signs(s), run: i => present(w.rpc, i.n, i.atomic) })
  // The monitor's passes, each over many states at once.
  const passes = [['taken', { arcTakes: true }, 'taken'], ['a verdict', { arcade: 'invalid' }, 'refused'], ['a policy', { arcade: 'policy' }, 'refused'], ['no answer', { arcade: 'unverified' }]].map(([name, settings, word]) => ({ name: `the monitor sends: ${name}`, who: null, kind: 'pass', word, settings }))

  // Two calls at once, where the statements of one can run between the statements of the other:
  // a maker's abort beside a presentation, beside the other maker's abort, and beside the other
  // maker's signing. Each in three orders: both started together; the second whole while the
  // first waits on the second source; the first whole while the second does.
  const called = name => calls.find(c => c.name === name)
  const abortable = (s, who) => row(s, who)?.kind === 'made' && s.refused === 'none' && (row(s, who).status === 'nosend' ? s.request === 'nosend' : row(s, who).status === 'sending' && s.request === 'unsent')
  const pairs = [
    ...calls.filter(c => c.who === 'B' && c.kind === 'present').map(c => ({ calls: [called('A aborts'), c], on: s => abortable(s, 'A') })),
    { calls: [called('A aborts'), called('B aborts')], on: s => abortable(s, 'A') && s.b?.kind === 'made' },
    ...['A signs and holds', 'A signs and sends: taken'].map(name => ({ calls: [called('B aborts'), called(name)], on: s => signs(s) && abortable(s, 'B') })),
  ]
  const ORDERS = ['at once', 'the second as the first asks', 'the first as the second asks']
  const atOnce = async (i, [first, second], order) => {
    if (order === 'at once') return Promise.all([first.run(i), second.run(i)])
    const [outer, inner] = order === 'the second as the first asks' ? [first, second] : [second, first]
    let within
    duringAsk = async () => { duringAsk = null; within = await inner.run(i) }
    let around
    try { around = await outer.run(i) } finally { duringAsk = null }
    // The outer call asked nothing of the second source: the two ran one after the other.
    within ??= await inner.run(i)
    return outer === first ? [around, within] : [within, around]
  }
  const judgePair = (i, p, before, after, answers) => {
    const broke = [], s = i.s
    const stands = x => !!x.row && !/(failed|unsigned)$/.test(x.row)
    const taken = /broadcastTaken/.test(after.request?.history ?? '')
    p.calls.forEach((c, at) => {
      const u = c.who, other = u === 'A' ? 'B' : 'A', answer = answers[at], beside = p.calls[1 - at]
      if (c.kind !== 'abort' || !abortable(s, u)) return
      if (/ended here|sent or may still be sent|another|holder|receiver/.test(answer?.error?.message ?? '')) broke.push('the words tell of another')
      const granted = !!answer?.result, is = after[u]
      // An abort is taken whole or refused whole, whatever ran beside it.
      if (granted && !(is.row === 'failed' && (is.coin === 'free' || taken))) broke.push(`${u}'s abort half taken`)
      if (!granted && (is.row === 'failed' || is.coin !== 'held')) broke.push(`${u}'s refused abort wrote`)
      // It is taken only where no other user's row of the transaction stands: none stood before
      // the two calls, and a payee's row written beside it has ended.
      if (granted && (stands(before[other]) || (beside.kind === 'present' && stands(after[other])))) broke.push(`${u}'s abort taken while another holds it`)
    })
    // No coin reads free while the store sends, or was told the network has, its spender.
    for (const u of ['A', 'B']) if (after[u].coin === 'free' && ['unsent', 'sending', 'unprocessed', 'unmined'].includes(after.request?.status)) broke.push(`${u}'s coin free, its transaction still sent`)
    return broke
  }

  const WAITING = ['nosend', 'unsent', 'sending', 'unprocessed']
  const same = (x, y) => JSON.stringify(x) === JSON.stringify(y)
  // The rules a call broke, by name.
  const judge = (i, c, before, after, answer) => {
    const broke = [], s = i.s, other = c.who === 'A' ? 'B' : 'A', message = answer?.error?.message ?? ''
    const takes = q => /broadcastTaken/.test(q?.history ?? ''), taken = c.word === 'taken' && !takes(before.request) && takes(after.request)
    const ended = ['invalid', 'doubleSpend'].includes(before.request?.status)
    const abortTaken = c.kind === 'abort' && !!answer?.result
    for (const u of ['A', 'B']) {
      const was = before[u], is = after[u], own = c.who === u
      // A coin is freed by its user's own abort alone (no evidence in this table).
      if (was.coin === 'held' && is.coin === 'free' && !(own && abortTaken)) broke.push(`${u}'s coin freed`)
      // A coin the store itself is sending T for, or was told the network has it for, is not free by this call.
      if (is.coin === 'free' && ['unsent', 'sending', 'unprocessed', 'unmined'].includes(after.request?.status)) {
        if (own && abortTaken && row(s, u).status !== 'unsigned') broke.push(`${u}'s coin free, its transaction still sent`)
        else if (own && WAITING.concat('invalid', 'doubleSpend').includes(before.request?.status) && !['unsent', 'sending', 'unprocessed'].includes(before.request.status)) broke.push(`${u} sends it, its coin free`)
        else if (taken) broke.push(`${u}'s coin free after the take`)
      }
      // An action ends by its user's own abort, or its user's own refused payment.
      if (is.row !== was.row && is.row?.endsWith('failed') && !(own && (abortTaken || c.kind === 'present'))) broke.push(`${u}'s row ended`)
      if (!own && c.who && !same(was, is)) {
        // At a take alone: a row that waits is in flight, a coin its user had freed reads spent.
        const inFlight = taken && ['sending', 'nosend'].includes(was.row) && is.row === 'unproven' && was.coin === is.coin && was.outputs === is.outputs
        const spent = taken && was.coin === 'free' && is.coin === 'held' && was.row === is.row && was.outputs === is.outputs
        if (!inFlight && !spent) broke.push(`${u}'s rows moved`)
      }
      if (c.word === 'refused' && c.who !== u && !same(was, is)) broke.push(`${u}'s rows moved on a refusal`)
      if (c.kind === 'pass' && !taken && !ended && !same(was, is)) broke.push(`${u}'s rows moved at a pass that was not taken`)
      if (c.kind === 'pass' && taken && live(row(s, u)) && is.row !== 'unproven') broke.push(`${u}'s live row not in flight after the take`)
    }
    if (c.kind === 'abort') {
      const x = row(s, c.who), y = row(s, other), unsent = ['unsent', 'nosend'].includes(s.request)
      const abortable = ['unsigned', 'nosend'].includes(x.status) || (x.status === 'sending' && unsent)
      // Another user's row of the transaction that has not ended holds it, whatever its kind.
      const kept = live(y) && x.status !== 'unsigned'
      if (abortable && kept) {
        if (abortTaken) broke.push('the abort taken while another holds it')
        else if (!(answer.error.code === -32602 && message.endsWith(SENT(i.t)))) broke.push('the refusal is not a sent transaction\'s')
      } else if (abortable && !abortTaken) broke.push('the abort refused, nobody else holding it')
      else if (!abortable && abortTaken) broke.push('the abort taken of a row not abortable')
      if (!abortTaken && !same(before, after)) broke.push('a refused abort wrote')
      if (abortTaken && x.status !== 'unsigned') {
        if (after[c.who].row !== 'failed' || after[c.who].coin !== 'free') broke.push('the abort half taken')
        if (after.request.status !== 'invalid') broke.push(`the request reads ${after.request.status} after the abort`)
      }
      if (abortTaken && x.status === 'unsigned' && !same(before.request, after.request)) broke.push('the request moved')
    }
    // A call of its own user's live action goes on, whatever another user did with its own.
    if (c.kind === 'sign') {
      if (!answer.result) broke.push('the action not signed, by another\'s word')
      else if (!c.word && c.name !== 'A signs and holds' && !['unsent', 'unmined'].includes(after.request.status)) broke.push('the queued send not queued')
    }
    if (['say', 'sign'].includes(c.kind) && live(row(s, other)) && before.request.attempts !== after.request.attempts) broke.push('an attempt counted on a shared request')
    // A held or queued call of one user never takes back the send another waits on.
    if (c.who && c.kind !== 'abort' && ['unsent', 'unmined', 'completed'].includes(before.request?.status) && after.request.status === 'nosend') broke.push('the shared send taken back')
    if (/ended here|sent or may still be sent|another|holder|receiver/.test(message)) broke.push('the words tell of another')
    return broke
  }
  // The baskets the planted rows name, and nothing left waiting for the monitor.
  const readyTable = async () => {
    for (const u of Object.values(users)) {
      if (!await basketOf(u.id, 'kept')) await takeCoin(u.call, 7900 + u.id)
      await present(u.call, 7950 + u.id, payment(7950 + u.id).atomic)
      Object.assign(u, { kept: await basketOf(u.id, 'kept'), basket: await basketOf(u.id, 'default') })
    }
    await w.exec("UPDATE proven_tx_reqs SET status = 'nosend' WHERE status IN ('unsent', 'sending', 'unmined')")
  }
  const tableOf = async () => {
    const table = []
    const record = (i, c, before, after, answer) => {
      const clean = x => JSON.parse(JSON.stringify(x ?? null).replaceAll(i.t, 'T').replace(/"when":"[^"]*"/g, '"when":""'))
      const error = answer?.error && { code: answer.error.code, message: answer.error.message }
      table.push({ state: i.s.n, a: show(i.s.a), b: show(i.s.b), request: i.s.request, refused: i.s.refused, call: c.name, broke: judge(i, c, before, after, answer), before: clean(before), after: clean(after), answer: clean(error ?? (c.kind === 'queue' ? answer?.result?.sendWithResults?.[1] : answer?.result)) })
    }
    for (const s of states) {
      for (const c of calls) {
        if (!c.on(s)) continue
        const i = await plant(s), before = await look(i), answer = await from(c.settings ?? {}, () => c.run(i))
        record(i, c, before, await look(i), answer)
        await w.exec("UPDATE proven_tx_reqs SET status = 'nosend' WHERE txid = ?", i.t)
      }
    }
    for (const s of states) {
      for (const p of pairs) {
        if (!p.on(s)) continue
        for (const order of ORDERS) {
          const i = await plant(s), before = await look(i)
          const answers = await from(p.calls[1].settings ?? {}, () => atOnce(i, p.calls, order)), after = await look(i)
          const clean = x => JSON.parse(JSON.stringify(x ?? null).replaceAll(i.t, 'T').replace(/"when":"[^"]*"/g, '"when":""'))
          table.push({ state: s.n, a: show(s.a), b: show(s.b), request: s.request, refused: s.refused, call: `${p.calls[0].name} | ${p.calls[1].name} | ${order}`, broke: judgePair(i, p, before, after, answers), before: clean(before), after: clean(after), answer: clean(answers.map(r => r?.error ? { code: r.error.code, message: r.error.message } : r?.result)) })
          await w.exec("UPDATE proven_tx_reqs SET status = 'nosend' WHERE txid = ?", i.t)
        }
      }
    }
    for (const c of passes) {
      const on = states.filter(s => s.request)
      for (let at = 0; at < on.length; at += 40) {
        const some = []
        for (const s of on.slice(at, at + 40)) { const i = await plant(s); some.push([i, await look(i)]) }
        await from(c.settings, monitorRun)
        for (const [i, before] of some) record(i, c, before, await look(i))
        await w.exec("UPDATE proven_tx_reqs SET status = 'nosend' WHERE status IN ('unsent', 'sending', 'unmined')")
      }
    }
    return table
  }
  await check('t21 a request that waits comes up in its turn, however many others are queued after it', async () => {
    await readyTable()
    const waits = []
    for (let i = 0; i < 3; i++) { const x = await plant({ n: 0, a: made('nosend'), b: null, request: 'nosend', refused: 'none' }); const r = await sendBeside(x, 'A'); assert.ok(r.result, JSON.stringify(r)); waits.push(x.t) }
    // Ten minutes pass, and a hundred more are queued.
    await w.exec("UPDATE proven_tx_reqs SET created_at = strftime('%Y-%m-%dT%H:%M:%SZ', created_at, '-10 minutes'), history = CASE WHEN json_type(history, '$.queuedAt') IS NULL THEN history ELSE json_set(history, '$.queuedAt', json_extract(history, '$.queuedAt') - 600) END WHERE txid IN (?, ?, ?)", ...waits)
    for (let i = 0; i < 100; i++) await plant({ n: 0, a: made('sending'), b: null, request: 'unsent', refused: 'none' })
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.deepEqual((await Promise.all(waits.map(requestOf))).map(q => q.status), ['unmined', 'unmined', 'unmined'])
    await readyTable()
  })
  await check('t22 a user\'s queued requests are counted whoever else holds them', async () => {
    const waits = []
    for (let i = 0; i < 3; i++) { const x = await plant({ n: 0, a: made('nosend'), b: made('nosend'), request: 'nosend', refused: 'none' }); await sendBeside(x, 'A'); waits.push(x.t) }
    // Ninety-nine of others, each queued a second later.
    const then = new Date(Date.now() + 1000).toISOString()
    for (let i = 0; i < 99; i++) { const x = await plant({ n: 0, a: null, b: made('sending'), request: 'unsent', refused: 'none' }); await w.exec('UPDATE proven_tx_reqs SET created_at = ? WHERE txid = ?', then, x.t) }
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.deepEqual((await Promise.all(waits.map(requestOf))).map(q => q.status), ['unmined', 'unsent', 'unsent'])
    await readyTable()
  })
  await check('t23 a transaction whose abort was refused ends on evidence: its proof completes every holder\'s row; another transaction that spent its input ends every holder\'s row, and the maker\'s other input is offered again', async () => {
    const proven = await plant({ n: 0, a: made('nosend'), b: got('unproven'), request: 'unmined', refused: 'verdict' })
    const refused = await abortOf(w.rpc, proven.rows.A.reference); assert.ok(refused.error?.message.endsWith(SENT(proven.t)), JSON.stringify(refused))
    const height = DAY + 900001, sibling = Buffer.alloc(32, 0x5a)
    roots.set(height, Buffer.from(hash(Buffer.concat([hash(proven.tx), sibling]))).reverse().toString('hex'))
    mined.set(proven.t, { height, path: Buffer.concat([Buffer.from([0xfe]), u32(height), Buffer.from([1, 2, 0, 2]), hash(proven.tx), Buffer.from([1, 0]), sibling]).toString('hex') })
    const lost = await plant({ n: 0, a: made('nosend'), b: got('unproven'), request: 'unmined', refused: 'verdict' })
    const kept = await abortOf(w.rpc, lost.rows.A.reference); assert.ok(kept.error?.message.endsWith(SENT(lost.t)), JSON.stringify(kept))
    // A second input of the maker's action, a coin nobody else spends.
    const other = await takeCoin(w.rpc, 7400); await w.exec('UPDATE outputs SET spendable = 0, spent_by = ? WHERE user_id = ? AND txid = ?', lost.rows.A.id, userA, other.split('.')[0])
    await w.exec('UPDATE proven_tx_reqs SET attempts = 3 WHERE txid = ?', lost.t)
    const rival = 'ee'.repeat(32); spends.set(`${txid(lost.f)}.0`, rival); knownAlone.add(rival)
    try { await monitorRun() } finally { knownAlone.clear(); spends.clear() }
    const [p, l] = [await look(proven), await look(lost)]
    assert.deepEqual([p.A.row, p.B.row, p.request.status, p.A.coin], ['completed', 'completed', 'completed', 'held'])
    assert.deepEqual([l.A.row, l.B.row, l.request.status, await coinOf(userA, 7400)], ['failed', 'failed', 'doubleSpend', 1])
  })
  await check('t23b a transaction whose maker\'s abort is refused while its broadcast request waits ends by its own proof, which completes every holder\'s row; until it is mined a pass asks of no input\'s spender and ends nothing of it', async () => {
    const held = []
    for (const s of [{ a: made('nosend'), b: got('unproven', true), request: 'nosend' }, { a: made('sending'), b: got('sending'), request: 'unsent', refused: 'possible' }, { a: made('sending'), b: got('unproven'), request: 'unprocessed' }]) held.push(await plant({ n: 0, refused: 'none', ...s }))
    for (const i of held) { const r = await abortOf(w.rpc, i.rows.A.reference); assert.equal(r.error?.code, -32602, JSON.stringify(r)) }
    const rows = async () => (await Promise.all(held.map(look))).map(l => [l.A.row, l.A.coin, l.B.row, l.request.status])
    const attempts = async () => (await Promise.all(held.map(look))).filter(l => l.request.status !== 'unsent').map(l => l.request.attempts)
    // Not mined, each with three attempts and an input another transaction the network knows spent.
    const rival = 'ee'.repeat(32)
    for (const i of held) { await w.exec('UPDATE proven_tx_reqs SET attempts = 3 WHERE txid = ?', i.t); spends.set(`${txid(i.f)}.0`, rival) }
    const before = [await rows(), await attempts()]
    knownAlone.add(rival)
    try { await from({ arcade: 'policy' }, monitorRun); await from({ arcade: 'policy' }, monitorRun) } finally { knownAlone.clear(); spends.clear() }
    assert.deepEqual([await rows(), await attempts()], before)
    // Mined: its own proof, by its id.
    held.forEach((i, k) => mine(i.tx, DAY + 900010 + k))
    await from({ arcade: 'policy' }, monitorRun)
    assert.deepEqual(await rows(), held.map(() => ['completed', 'held', 'completed', 'completed']))
    await readyTable()
  })
  await check('t24 the states of a transaction two users hold, after each call that touches it and after two calls at once: a word moves its own user\'s rows, a broadcaster\'s refusal ends nothing and frees nothing, a maker\'s abort is refused whole while another user\'s row stands, no coin reads free by another\'s call', async () => {
    await readyTable()
    const table = await tableOf(), broke = table.filter(x => x.broke.length)
    console.log(`the table: ${states.length} states, ${calls.length + passes.length} calls, ${pairs.length} pairs of calls in ${ORDERS.length} orders, ${table.length} rows`)
    if (process.env.TABLE_OUT) writeFileSync(process.env.TABLE_OUT, table.map(x => JSON.stringify(x)).join('\n') + '\n')
    assert.deepEqual(broke.map(x => `${x.state} (${x.a}; ${x.b}; ${x.request}; ${x.refused}) ${x.call}: ${x.broke.join('; ')}`), [])
  })
  await check('t25 after a maker\'s abort is refused while a payee holds the transaction, the store goes on sending it and the maker\'s input stays spent by it', async () => {
    let n = 7500
    for (const [settings, sentAgain] of [[{ arcade: 'policy' }, true], [{ arcade: 'invalid', silent: true }, false], [{ arcade: 'unverified' }, false]]) {
      n += 2
      const a = await heldUnsent(rpcB, n), spend = Buffer.concat([hash(fundingOf(n)), u32(0)])
      await from(settings, () => handTo(w.rpc, n, a))
      assert.deepEqual((await heldBy(userA, a.t)).transactions.length, 1, 'the payee\'s row')
      const rows = async () => [(await heldBy(userB, a.t)).transactions, await coinOf(userB, n)]
      const refusedWhole = async () => {
        const before = [await heldBy(userA, a.t), await heldBy(userB, a.t), await requestOf(a.t)], r = await abortOf(rpcB, a.reference)
        assert.equal(r.error?.code, -32602, JSON.stringify(r)); assert.ok(r.error.message.endsWith(SENT(a.t)), r.error.message)
        assert.deepEqual([await heldBy(userA, a.t), await heldBy(userB, a.t), await requestOf(a.t)], before)
      }
      await refusedWhole()
      const before = postsOf(spend)
      // A pass and the payee's presenting it again, neither taken.
      await from({ arcade: 'unverified' }, monitorRun)
      await from({ arcade: 'unverified' }, () => handTo(w.rpc, n, a))
      await from({ arcade: 'unverified' }, monitorRun)
      if (sentAgain) assert.ok(postsOf(spend) > before, `${settings.arcade}: sent again`)
      assert.deepEqual(await rows(), [['nosend'], 0])
      await refusedWhole()
      // The take: the maker's action is in flight, its input spent by it.
      await from({ arcTakes: true }, monitorRun)
      if (sentAgain) assert.deepEqual([await rows(), (await requestOf(a.t)).status], [[['unproven'], 0], 'unmined'])
      assert.equal(await coinOf(userB, n), 0)
    }
  })
} finally { await w.mf.dispose() }
console.log(`Two users' Worker witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
