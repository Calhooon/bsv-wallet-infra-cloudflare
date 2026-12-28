// Local compiled-Worker witnesses of what the server says and what it writes:
// a createAction that names its inputs only, processAction's answer after its own send,
// the failed actions a caller can list, the members of a refusal's data, the record of
// a refusal, a payment presented again, the ARC hosts asked, and the amounts of a
// transaction given to be processed.
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
import { postedTxid } from './support/posted_txid.mjs'
import { notJudged as notHeldYet, refusedAs, storeOf, storeUncredited } from './support/received_payment.mjs'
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
const boot = async (bindings, outboundService, options = {}) => {
  const mf = new Miniflare({ modules: true, scriptPath: resolve('build/worker/shim.mjs'),
    modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
    compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
    bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), MONITOR_TRIGGER_KEY: 'fixture-monitor', ...bindings },
    d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS', 'BEEF_AT_REST'], outboundService, ...options })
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
  await exec("INSERT INTO output_baskets (user_id, name) VALUES (?, 'default')", user)
  const basket = (await db.prepare('SELECT basket_id FROM output_baskets WHERE user_id = ?').bind(user).first()).basket_id
  const seed = async (n, invalid = false, status = 'unsigned', beef = null) => {
    const parent = raw(Buffer.alloc(32, n), invalid ? 0x00 : 0x51, n)
    const child = raw(hash(parent), 0x51, n + 100)
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'fixture', ?, ?)", user, `parent-${n}`, txid(parent), parent)
    const parentId = (await db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`parent-${n}`).first()).transaction_id
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, input_beef) VALUES (?, ?, ?, 1, 'fixture', ?, ?, ?)", user, `child-${n}`, status, txid(child), child, beef && provenBeef(parent, 800000 + n))
    const childId = (await db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`child-${n}`).first()).transaction_id
    await exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, spent_by) VALUES (?, ?, ?, 0, 1000, 'storage', 'fixture', 'custom', ?, ?, 0, ?)", user, parentId, basket, txid(parent), Buffer.from([invalid ? 0x00 : 0x51]), childId)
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
const check = async (name, f) => { ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }
// The broadcaster stub: Arcade's answer to a submission and its verdict on the events
// stream, by `arcade`: accept (SEEN_ON_NETWORK), unverified (RECEIVED, no verdict),
// invalid (a 400 structural refusal), double (DOUBLE_SPEND_ATTEMPTED), echo (a 400
// structural refusal whose body carries the request's URL and headers). The second source
// knows the txids in `known`; ARC takes the monitor's send while `arcTakes`. While
// `arcPages`, any other ARC host answers every route 410 with a page of words, and
// arc.gorillapool.io takes a send after a short wait. `arcHosts` lists the ARC hosts asked.
// `atRestSends` counts ARC's posts while `atRestCall`, a call for a payment at rest: ARC then answers
// by `arcade` too, a node's word at accept and none at any other.
let arcade = 'accept', posts = 0, arcTakes = false, arcPages = false, atRestCall = false, atRestSends = 0
const arcHosts = []
const known = new Set()
const roots = new Map()
const w = await boot({ BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'true', BEEF_AT_REST_BUCKET: 'fixture-beefs', ARCADE_CALLBACK_TOKEN: 'fixture-callback' }, async request => {
  const url = new URL(request.url)
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  if (url.host.startsWith('arc.')) arcHosts.push(url.host)
  if (arcPages && url.host.startsWith('arc.') && url.host !== 'arc.gorillapool.io') return new Response('a page: double spend txn-mempool-conflict txn-already-known mandatory-script-verify-flag-failed', { status: 410 })
  if (arcPages && url.host === 'arc.gorillapool.io' && url.pathname === '/v1/tx' && request.method === 'POST') {
    let body = null
    try { body = Buffer.from(await request.arrayBuffer()) } catch { /* cancelled */ }
    await new Promise(go => setTimeout(go, 300))
    return json({ txid: postedTxid(body), txStatus: 'SEEN_ON_NETWORK' })
  }
  if (url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)) {
    posts++
    if (arcade === 'invalid') return json({ error: 'local fixture structural refusal' }, 400)
    if (arcade === 'echo') return json({ error: 'local fixture structural refusal', request: { url: `${request.url}?callbackToken=fixture-callback`, headers: { ...Object.fromEntries(request.headers), authorization: 'Bearer fixture-bearer' } } }, 400)
    return json({ txStatus: 'RECEIVED' }, 202)
  }
  if (atRestCall && url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    atRestSends++
    return json({ txid: postedTxid(Buffer.from(await request.arrayBuffer())), txStatus: arcade === 'accept' ? 'SEEN_ON_NETWORK' : 'ANNOUNCED_TO_NETWORK' })
  }
  if (arcTakes && url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    let body = null
    try { body = Buffer.from(await request.arrayBuffer()) } catch { /* the race's loser, cancelled */ }
    return json({ txid: postedTxid(body), txStatus: 'SEEN_ON_NETWORK' })
  }
  if (url.host === 'arcade.test' && url.pathname === '/events') {
    const txStatus = { accept: 'SEEN_ON_NETWORK', double: 'DOUBLE_SPEND_ATTEMPTED' }[arcade] ?? 'RECEIVED'
    return new Response(`data: ${JSON.stringify({ txid: url.searchParams.get('callbackToken'), txStatus })}\n\n`, { headers: { 'content-type': 'text/event-stream' } })
  }
  if (url.host === 'arcade.test' && url.pathname === '/policy') return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 } } })
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
    return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
  }
  if (url.host === 'api.whatsonchain.com' && request.method === 'POST' && url.pathname.endsWith('/txs/status')) {
    const { txids } = JSON.parse(await request.text())
    return json(txids.map(t => known.has(t) ? { txid: t } : { txid: t, error: 'unknown' }))
  }
  return new Response('not found', { status: 404 })
})
try {
  const userA = (await w.db.prepare('SELECT user_id FROM users ORDER BY user_id LIMIT 1').first()).user_id
  // createAction with options.namedInputsOnly: the server adds no input of its own.
  const basketA = (await w.db.prepare("SELECT basket_id FROM output_baskets WHERE user_id = ? AND name = 'default'").bind(userA).first()).basket_id
  const p2pkh = n => Buffer.concat([Buffer.from([0x76, 0xa9, 0x14]), Buffer.alloc(20, n % 256), Buffer.from([0x88, 0xac])])
  // A coin of A's: a completed transaction's output in A's default basket, spendable.
  const coinA = async (n, satoshis) => {
    const parent = raw(Buffer.alloc(32, n % 256), 0x51, n)
    await w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'coin', ?, ?)", userA, `coin-${n}`, txid(parent), parent)
    const id = (await w.db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(`coin-${n}`).first()).transaction_id
    await w.exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, change) VALUES (?, ?, ?, 0, ?, 'storage', 'change', 'P2PKH', ?, ?, 1, 1)", userA, id, basketA, satoshis, txid(parent), p2pkh(n))
    return { outpoint: `${txid(parent)}.0`, txid: txid(parent) }
  }
  const coinRowA = async c => ({ ...(await w.db.prepare('SELECT spendable, spent_by FROM outputs WHERE txid = ? AND vout = 0 AND user_id = ?').bind(c.txid, userA).first()) })
  const actionsA = async () => (await w.db.prepare('SELECT COUNT(*) AS n FROM transactions WHERE user_id = ?').bind(userA).first()).n
  const createA = (named, satoshis, options) => w.rpc('createAction', [{ identityKey: '' }, { description: 'a refund of a payment', inputs: named.map(c => ({ outpoint: c.outpoint, inputDescription: 'the payment' })), outputs: [{ lockingScript: p2pkh(7).toString('hex'), satoshis, outputDescription: 'the refund' }], options }])
  const abortA = async r => { const a = await w.rpc('abortAction', [{ identityKey: '' }, { reference: r.result.reference }]); assert.ok(a.result, JSON.stringify(a)) }
  const sourcesOf = r => r.result.inputs.map(i => `${i.sourceTxid}.${i.sourceVout}`)
  // A coin the server selects, with the flag off, when the named one does not cover the outputs and the fee.
  const spare = await coinA(6001, 50000)
  await check('n1 createAction names a coin that does not cover the outputs and the fee, with options.namedInputsOnly: refused -32602; nothing locked or written', async () => {
    const named = await coinA(6002, 1000)
    const before = await actionsA()
    const r = await createA([named], 1000, { namedInputsOnly: true })
    assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602, JSON.stringify(r)); assert.match(r.error.message, /namedInputsOnly/)
    assert.deepEqual(await coinRowA(named), { spendable: 1, spent_by: null })
    assert.deepEqual(await coinRowA(spare), { spendable: 1, spent_by: null })
    assert.equal(await actionsA(), before, 'a transactions row was written')
  })
  await check('n2 the same with an amount the named coin covers: the transaction has the named input alone', async () => {
    const named = await coinA(6003, 1000)
    const r = await createA([named], 800, { namedInputsOnly: true })
    assert.ok(r.result, JSON.stringify(r)); assert.deepEqual(sourcesOf(r), [named.outpoint])
    await abortA(r)
  })
  await check('n3 options.namedInputsOnly with no named input: refused -32602, nothing written; a flag that is not a boolean: refused', async () => {
    const before = await actionsA()
    const r = await createA([], 800, { namedInputsOnly: true })
    assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602, JSON.stringify(r)); assert.match(r.error.message, /namedInputsOnly/)
    assert.equal(await actionsA(), before, 'a transactions row was written')
    const named = await coinA(6004, 1000)
    const s = await createA([named], 800, { namedInputsOnly: 'yes' })
    assert.ok(s.error, JSON.stringify(s)); assert.equal(s.error.code, -32602, JSON.stringify(s)); assert.match(s.error.message, /namedInputsOnly/)
    assert.deepEqual(await coinRowA(named), { spendable: 1, spent_by: null })
  })
  await check('n4 the flag absent or false: a named coin that does not cover is joined by a coin the server selects', async () => {
    for (const [n, options] of [[6005, undefined], [6006, { namedInputsOnly: false }]]) {
      const named = await coinA(n, 1000)
      await coinA(n + 100, 50000)
      const r = await createA([named], 1000, options)
      assert.ok(r.result, JSON.stringify(r)); assert.equal(r.result.inputs.length, 2); assert.equal(sourcesOf(r)[0], named.outpoint)
      await abortA(r)
    }
  })
  await check('n5 createAction names one of the wallet\'s own change outputs: taken, the named coin its one input and locked; the abort frees it (docs/DIVERGENCES.md row 18)', async () => {
    const named = await coinA(6007, 1000)
    const row = await w.db.prepare('SELECT change, purpose, provided_by FROM outputs WHERE txid = ? AND vout = 0 AND user_id = ?').bind(named.txid, userA).first()
    assert.deepEqual({ ...row }, { change: 1, purpose: 'change', provided_by: 'storage' })
    const r = await createA([named], 800, { namedInputsOnly: true })
    assert.ok(r.result, JSON.stringify(r)); assert.deepEqual(sourcesOf(r), [named.outpoint])
    assert.equal((await coinRowA(named)).spendable, 0)
    await abortA(r)
    assert.deepEqual(await coinRowA(named), { spendable: 1, spent_by: null })
  })
  // processAction's answer after its own send says what the broadcaster answered in the call.
  const processW = s => w.rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: s.reference, txid: s.txid, rawTx: [...s.child], sendWith: [] }])
  const answerOf = r => ({ swr: (r.r ?? r).result.sendWithResults?.map(x => [x.txid, x.status]) ?? null, ndr: (r.r ?? r).result.notDelayedResults?.map(x => [x.txid, x.status]) ?? null })
  for (const [n, mode, swr, ndr, txStatus] of [
    [6101, 'accept', 'unproven', 'success', 'unproven'],
    [6102, 'invalid', 'sending', 'invalidTx', 'sending'],
    [6103, 'double', 'sending', 'doubleSpend', 'sending'],
    [6104, 'unverified', 'sending', 'serviceError', 'sending'],
  ]) {
    await check(`p1 processAction whose own send the broadcaster answers ${mode}: sendWithResults ${swr}, notDelayedResults ${ndr}; the row ${txStatus}`, async () => {
      arcade = mode
      try {
        const s = await w.seed(n, false, 'unsigned', true)
        const before = posts
        const r = await processW(s)
        assert.ok(r.result, JSON.stringify(r)); assert.ok(posts > before, 'nothing sent')
        assert.deepEqual(answerOf(r), { swr: [[s.txid, swr]], ndr: [[s.txid, ndr]] })
        assert.equal((await w.row(s)).tx_status, txStatus)
      } finally { arcade = 'accept' }
    })
  }
  await check('p2 processAction that sends nothing in the call (isDelayed): sendWithResults sending, no notDelayedResults', async () => {
    const s = await w.seed(6105, false, 'unsigned', true)
    const before = posts
    const r = await w.rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: true, reference: s.reference, txid: s.txid, rawTx: [...s.child], sendWith: [] }])
    assert.ok(r.result, JSON.stringify(r)); assert.equal(posts, before)
    assert.deepEqual(answerOf(r), { swr: [[s.txid, 'sending']], ndr: null })
  })
  await check('p3 processAction naming a sendWith companion, its own send taken: sendWithResults unproven for it and sending for the companion, no notDelayedResults; refused: notDelayedResults names the refusal', async () => {
    const processWith = (s, c) => w.rpc('processAction', [{}, { isNewTx: true, isSendWith: true, isNoSend: false, isDelayed: false, reference: s.reference, txid: s.txid, rawTx: [...s.child], sendWith: [c.txid] }])
    const s = await w.seed(6106, false, 'unsigned', true), c = await w.seed(6107, false, 'nosend')
    await w.exec("UPDATE proven_tx_reqs SET status = 'nosend' WHERE txid = ?", c.txid)
    const r = await processWith(s, c)
    assert.ok(r.result, JSON.stringify(r))
    assert.deepEqual(answerOf(r), { swr: [[s.txid, 'unproven'], [c.txid, 'sending']], ndr: null })
    assert.equal((await w.row(c)).req_status, 'unsent')
    arcade = 'invalid'
    try {
      const s2 = await w.seed(6108, false, 'unsigned', true), c2 = await w.seed(6109, false, 'nosend')
      const r2 = await processWith(s2, c2)
      assert.ok(r2.result, JSON.stringify(r2))
      assert.deepEqual(answerOf(r2), { swr: [[s2.txid, 'sending'], [c2.txid, 'sending']], ndr: [[s2.txid, 'invalidTx']] })
    } finally { arcade = 'accept' }
  })
  // listActions lists failed actions under the reference's special-operation label.
  const FAILED_ACTIONS_LABEL_ID = '97d4eb1e49215e3374cc2c1939a7c43a55e95c7427bf2d45ed63e3b4e0c88153'
  const listA = labels => w.rpc('listActions', [{ identityKey: '' }, { labels, limit: 1000 }])
  const described = (r, d) => { assert.ok(r.result, JSON.stringify(r)); return r.result.actions.filter(a => a.description === d) }
  await check('l1 a failed action is listed under the failed-actions label (status failed), with an ordinary label beside it as a filter; the default list and an ordinary label do not list it', async () => {
    const named = await coinA(6201, 1000)
    const d = 'a failed refund 6201'
    const r = await w.rpc('createAction', [{ identityKey: '' }, { description: d, labels: ['refund-6201'], inputs: [{ outpoint: named.outpoint, inputDescription: 'the payment' }], outputs: [{ lockingScript: p2pkh(7).toString('hex'), satoshis: 800, outputDescription: 'the refund' }], options: { namedInputsOnly: true } }])
    assert.ok(r.result, JSON.stringify(r)); await abortA(r)
    assert.equal((await w.db.prepare('SELECT status FROM transactions WHERE reference = ?').bind(r.result.reference).first()).status, 'failed')
    assert.deepEqual(described(await listA([FAILED_ACTIONS_LABEL_ID]), d).map(a => a.status), ['failed'])
    assert.deepEqual(described(await listA([FAILED_ACTIONS_LABEL_ID, 'refund-6201']), d).map(a => a.status), ['failed'])
    assert.deepEqual(described(await listA([FAILED_ACTIONS_LABEL_ID, 'another-label']), d), [])
    const all = await listA([FAILED_ACTIONS_LABEL_ID]); assert.ok(all.result.actions.every(a => a.status === 'failed'), JSON.stringify(all.result.actions.map(a => a.status)))
    assert.deepEqual(described(await listA([]), d), [])
    assert.deepEqual(described(await listA(['refund-6201']), d), [])
    const unfail = await listA([FAILED_ACTIONS_LABEL_ID, 'unfail'])
    assert.ok(unfail.error, JSON.stringify(unfail)); assert.equal(unfail.error.code, -32602); assert.match(unfail.error.message, /unfail/)
  })
  // A named input that cannot be used: -32602, and a stable member in the error's data.
  const unavailable = (r, outpoint, reason) => {
    assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602, JSON.stringify(r))
    assert.match(r.error.message, /^createAction: explicit input [0-9a-f]{64}\.\d+ is unavailable/)
    assert.doesNotMatch(r.error.message, /transaction_id|\d{2,} *\)/, r.error.message)
    assert.deepEqual(r.error.data, { code: 'ERR_INPUT_UNAVAILABLE', outpoint, reason })
  }
  await check('u1 a named input locked by another action not yet signed: data.reason heldByAction; the text names no row id', async () => {
    const c = await coinA(6301, 1000)
    const first = await createA([c], 800, { namedInputsOnly: true }); assert.ok(first.result, JSON.stringify(first))
    unavailable(await createA([c], 800), c.outpoint, 'heldByAction')
    await abortA(first)
  })
  await check('u2 a named input spent by a signed action: data.reason spent', async () => {
    const c = await coinA(6302, 1000)
    const first = await createA([c], 800, { namedInputsOnly: true }); assert.ok(first.result, JSON.stringify(first))
    await w.exec("UPDATE transactions SET status = 'unproven' WHERE reference = ?", first.result.reference)
    unavailable(await createA([c], 800), c.outpoint, 'spent')
    const gone = await coinA(6303, 1000)
    await w.exec('UPDATE outputs SET spendable = 0 WHERE txid = ?', gone.txid)
    unavailable(await createA([gone], 800), gone.outpoint, 'spent')
  })
  await check('u3 a named input this user does not hold: data.reason unknown', async () => {
    const outpoint = `${'ab'.repeat(32)}.0`
    unavailable(await createA([{ outpoint }], 800), outpoint, 'unknown')
  })
  await check('u4 a named input whose transaction failed or was refused: data.reason sourceFailed', async () => {
    const failed = await coinA(6304, 1000)
    await w.exec("UPDATE transactions SET status = 'failed' WHERE txid = ?", failed.txid)
    await w.exec('UPDATE outputs SET spendable = 0 WHERE txid = ?', failed.txid)
    unavailable(await createA([failed], 800), failed.outpoint, 'sourceFailed')
    const refused = await coinA(6305, 1000)
    await w.exec("UPDATE transactions SET status = 'unproven' WHERE txid = ?", refused.txid)
    await w.exec('UPDATE outputs SET spendable = 0 WHERE txid = ?', refused.txid)
    await w.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, x'00', 'invalid')", refused.txid)
    unavailable(await createA([refused], 800), refused.outpoint, 'sourceFailed')
  })
  await check('u5 a named input whose transaction waits on its send (held until the send is taken or the proof stored): data.reason sourcePending', async () => {
    const c = await coinA(6306, 1000)
    await w.exec("UPDATE transactions SET status = 'unproven' WHERE txid = ?", c.txid)
    await w.exec('UPDATE outputs SET spendable = 0 WHERE txid = ?', c.txid)
    await w.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, x'00', 'unsent')", c.txid)
    unavailable(await createA([c], 800), c.outpoint, 'sourcePending')
  })
  await check('u6 a named input held with no broadcast request, its transaction not completed: data.reason sourcePending', async () => {
    const c = await coinA(6307, 1000)
    await w.exec("UPDATE transactions SET status = 'unproven' WHERE txid = ?", c.txid)
    await w.exec('UPDATE outputs SET spendable = 0 WHERE txid = ?', c.txid)
    unavailable(await createA([c], 800), c.outpoint, 'sourcePending')
  })
  // Why a request was refused is kept under its history's `refusal` key.
  const sender = PrivateKey.fromRandom().toPublicKey().toString()
  const keyB = PrivateKey.fromRandom(), rpcB = w.session(keyB)
  await rpcB('findOrInsertUser', [keyB.toPublicKey().toString()])
  const userB = (await w.db.prepare('SELECT user_id FROM users WHERE identity_key = ?').bind(keyB.toPublicKey().toString()).first()).user_id
  const blobsW = await w.mf.getR2Bucket('BLOBS')
  const storeW = () => storeOf(w.db, blobsW)
  // A payment to B the store holds without credit, `outputs` its held outputs.
  const storeB = (p, outputs, more) => storeUncredited({ db: w.db, blobs: blobsW, user: userB, payment: p, outputs, ...more })
  // An AtomicBEEF of a fresh subject, its funding proven at 800000 + n and holding what its
  // outputs pay; B internalizes output `index`.
  const payment = (n, outputs = 1) => {
    const funding = raw(Buffer.alloc(32, n % 256), 0x51, n, 1, 1000 * outputs)
    const subject = raw(hash(funding), 0x51, n + 1, outputs)
    roots.set(800000 + n, Buffer.from(hash(funding)).reverse().toString('hex'))
    const atomic = Buffer.concat([u32(0x01010101), hash(subject), bumped(funding, 800000 + n), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), subject])
    return { atomic, subject, t: txid(subject) }
  }
  const paid = (n, index) => ({ outputIndex: index, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(`s${n + index}`).toString('base64'), senderIdentityKey: sender } })
  const internalizeB = (n, atomic, index = 0) => rpcB('internalizeAction', [{ identityKey: '' }, { tx: atomic.toString('hex'), outputs: [paid(n, index)], description: 'a payment', labels: [], seekPermission: false }])
  // ERR_TX_REFUSED's messages (word for word in tests/refusal_messages.rs).
  const REFUSED = /^Transaction [0-9a-f]{64} was refused at this time\. /
  const ABORTED = /^The sending of transaction [0-9a-f]{64} was ended here before the network was known to take it\. /
  const UNRECORDED = /^Transaction [0-9a-f]{64} is not taken at this time, and this answer carries no reason\. /
  const refusalOf = async t => {
    const r = await w.db.prepare('SELECT status, history FROM proven_tx_reqs WHERE txid = ?').bind(t).first()
    const h = JSON.parse(r.history || '{}').refusal ?? null
    return { status: r.status, refusal: h && { by: h.by, outcome: h.outcome, detail: h.detail, secondSource: h.secondSource, when: typeof h.when } }
  }
  const monitorRun = async () => {
    const response = await w.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', w.base), { method: 'POST' })
    assert.equal(response.status, 200, await response.text())
  }
  for (const [n, mode, outcome, status, detail] of [[6401, 'invalid', 'invalidTx', 'invalid', /structural refusal/], [6402, 'double', 'doubleSpend', 'invalid', /DOUBLE_SPEND_ATTEMPTED/]]) {
    await check(`r1 a payment the store holds without credit and with no request, internalizeAction's own send of it refused (${mode}) and the second source does not know it: the request records the refusal (by internalizeAction, ${outcome}, the broadcaster's words, the second source's unknown)`, async () => {
      arcade = mode
      try {
        const p = payment(n), { atomic, t } = p
        await storeB(p, [paid(n, 0)], { request: null })
        const r = await internalizeB(n, atomic)
        assert.ok(r.error, JSON.stringify(r)); assert.match(r.error.message, REFUSED)
        const got = await refusalOf(t)
        assert.equal(got.status, status); assert.ok(got.refusal, 'no refusal recorded')
        assert.deepEqual({ ...got.refusal, detail: null }, { by: 'internalizeAction', outcome, detail: null, secondSource: 'unknown', when: 'string' })
        assert.match(got.refusal.detail, detail); assert.ok(got.refusal.detail.length <= 512)
      } finally { arcade = 'accept' }
    })
  }
  await check('r2 an abort by the transaction\'s maker: the request records the refusal (by abortAction, aborted)', async () => {
    const s = await w.seed(6403, false, 'nosend')
    const r = await w.rpc('abortAction', [{}, { reference: s.reference }]); assert.ok(r.result, JSON.stringify(r))
    assert.deepEqual(await refusalOf(s.txid), { status: 'invalid', refusal: { by: 'abortAction', outcome: 'aborted', detail: null, secondSource: null, when: 'string' } })
  })
  await check('r3 a local script refusal in processAction: the request records the refusal (by processAction, invalidTx, the verdict\'s words)', async () => {
    const s = await w.seed(6404, true)
    // A stored proof of the parent (after Chronicle): with no input BEEF the server judges only a coin whose proof it holds.
    const parent = raw(Buffer.alloc(32, 6404 % 256), 0x00, 6404)
    await w.exec("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, 950000, 0, ?, ?, ?, ?)", txid(parent), '00'.repeat(32), txid(parent), Buffer.from([0]), parent)
    await processW(s)
    const got = await refusalOf(s.txid)
    assert.equal(got.status, 'invalid'); assert.ok(got.refusal, 'no refusal recorded')
    assert.equal(got.refusal.by, 'processAction'); assert.equal(got.refusal.outcome, 'invalidTx'); assert.equal(typeof got.refusal.detail, 'string')
  })
  // (The monitor's other marks, its double spend's and its unfail pass's, are read in
  // tests/worker_tracker_rule.mjs, mk12 and st17, whose stubs give the spent-status answers.)
  await check('r4 the monitor marks a request invalid whose bytes are not its txid: the request records the refusal (by monitor, invalidTx)', async () => {
    const bad = 'cd'.repeat(32)
    await w.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'unmined')", bad, raw(Buffer.alloc(32, 7), 0x51, 6405))
    await monitorRun()
    const a = await refusalOf(bad)
    assert.equal(a.status, 'invalid'); assert.ok(a.refusal, 'no refusal recorded'); assert.deepEqual([a.refusal.by, a.refusal.outcome], ['monitor', 'invalidTx'])
  })
  await check('r5 a broadcaster refusal whose words carry a URL with its query and the request\'s headers: the record keeps the status word and the short reason alone; the error\'s text carries no more, and its data the refusal\'s member and whether the payment was handed on, alone', async () => {
    arcade = 'echo'
    try {
      const n = 6406, p = payment(n), { atomic, t } = p
      await storeB(p, [paid(n, 0)], { request: null })
      const r = await internalizeB(n, atomic)
      assert.ok(r.error, JSON.stringify(r))
      assert.deepEqual(r.error.data, { code: 'ERR_TX_REFUSED', txid: t, refusal: 'invalidTx', handedToBroadcaster: true })
      const got = await refusalOf(t)
      assert.ok(got.refusal, 'no refusal recorded'); assert.match(got.refusal.detail, /structural refusal/)
      for (const text of [got.refusal.detail, r.error.message]) {
        assert.doesNotMatch(text, /fixture-callback|fixture-bearer|callbackToken|authorization|\?/i, text)
      }
    } finally { arcade = 'accept' }
  })
  await check('r6 findProvenTxReqs returns a request\'s history without its notes and without its refusal record, to each user who holds the transaction; the take\'s record stays', async () => {
    const s = await w.seed(6407, false, 'nosend')
    const r = await w.rpc('abortAction', [{}, { reference: s.reference }]); assert.ok(r.result, JSON.stringify(r))
    const taken = { when: '2026-01-01T00:00:00.000Z', by: 'fixture' }
    await w.exec("UPDATE proven_tx_reqs SET history = json_set(history, '$.notes', json(?), '$.broadcastTaken', json(?)) WHERE txid = ?", JSON.stringify([{ when: '2026-01-01T00:00:00.000Z', what: 'fixtureNote', words: ['a broadcaster text'] }]), JSON.stringify(taken), s.txid)
    const stored = JSON.parse((await w.row(s)).history)
    assert.ok(stored.notes && stored.refusal, 'the fixture holds a note and a refusal record')
    const userOfB = (await w.db.prepare('SELECT user_id FROM users WHERE identity_key = ?').bind(keyB.toPublicKey().toString()).first()).user_id
    await w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid) VALUES (?, 'holder-6407', 'completed', 0, 'fixture', ?)", userOfB, s.txid)
    for (const [who, call] of [['the second holder', rpcB], ['the maker', w.rpc]]) {
      const found = await call('findProvenTxReqs', [{}, { txids: [s.txid] }])
      assert.ok(found.result, JSON.stringify(found)); assert.equal(found.result.length, 1, who)
      const history = JSON.parse(found.result[0].history)
      assert.equal(history.notes, undefined, `${who}: ${found.result[0].history}`)
      assert.equal(history.refusal, undefined, `${who}: ${found.result[0].history}`)
      assert.deepEqual(history.broadcastTaken, taken, who)
    }
  })
  await check('r7 findProvenTxReqs answers each holder of a transaction its own transaction ids in notify', async () => {
    const s = await w.seed(6408, false, 'unsigned', true)
    await w.exec('DELETE FROM proven_tx_reqs WHERE txid = ?', s.txid)
    const sent = await processW(s); assert.ok(sent.result, JSON.stringify(sent))
    const stored = await w.db.prepare('SELECT notify FROM proven_tx_reqs WHERE txid = ?').bind(s.txid).first()
    assert.equal(stored.notify, JSON.stringify({ transactionIds: [s.childId] }))
    await w.exec("UPDATE proven_tx_reqs SET history = json_set(history, '$.refusalHeld', json(?)) WHERE txid = ?", JSON.stringify({ answer: 'a text' }), s.txid)
    const userOfB = (await w.db.prepare('SELECT user_id FROM users WHERE identity_key = ?').bind(keyB.toPublicKey().toString()).first()).user_id
    await w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid) VALUES (?, 'holder-6408', 'completed', 0, 'fixture', ?)", userOfB, s.txid)
    const idOfB = (await w.db.prepare("SELECT transaction_id FROM transactions WHERE reference = 'holder-6408'").first()).transaction_id
    for (const [who, call, own] of [['the maker', w.rpc, s.childId], ['the second holder', rpcB, idOfB]]) {
      const found = await call('findProvenTxReqs', [{}, { txids: [s.txid], status: ['unmined', 'unsent', 'sending', 'unprocessed'], since: '2000-01-01T00:00:00Z', paged: { limit: 5, offset: 0 } }])
      assert.ok(found.result, JSON.stringify(found)); assert.equal(found.result.length, 1, who)
      assert.equal(found.result[0].notify, JSON.stringify({ transactionIds: [own] }), who)
      assert.equal(JSON.parse(found.result[0].history).refusalHeld, undefined, who)
      assert.deepEqual(found.result[0].rawTx, [...s.child], who)
    }
  })
  await check('r8 getBeefForTxid answers an unproven transaction to its holders alone, null to any other user; a proven one to every user', async () => {
    const userOfB = (await w.db.prepare('SELECT user_id FROM users WHERE identity_key = ?').bind(keyB.toPublicKey().toString()).first()).user_id
    const s = await w.seed(6409, false, 'nosend')
    const ask = async (call, t) => { const r = await call('getBeefForTxid', [{}, { txid: t }]); assert.equal(r.error, undefined, JSON.stringify(r)); return r.result }
    const own = { txid: s.txid, rawTx: s.child.toString('hex'), merklePath: null, proven: false }
    assert.deepEqual(await ask(w.rpc, s.txid), own)
    assert.equal(await ask(rpcB, s.txid), null, 'a user who does not hold it')
    await w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid) VALUES (?, 'holder-6409', 'completed', 0, 'fixture', ?)", userOfB, s.txid)
    assert.deepEqual(await ask(rpcB, s.txid), own)
    // A request alone, with no user's transaction beside it.
    const alone = raw(Buffer.alloc(32, 9), 0x51, 6410)
    await w.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'nosend')", txid(alone), alone)
    assert.equal(await ask(rpcB, txid(alone)), null, 'a request alone')
    const mined = raw(Buffer.alloc(32, 9), 0x51, 6411)
    await w.exec("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, 950000, 0, ?, ?, ?, ?)", txid(mined), '00'.repeat(32), txid(mined), Buffer.from([1, 2, 3]), mined)
    for (const call of [w.rpc, rpcB]) assert.deepEqual(await ask(call, txid(mined)), { txid: txid(mined), rawTx: mined.toString('hex'), merklePath: '010203', proven: true })
  })
  await check('r9 reviewStatus writes nothing and answers 0, for the user whose rows wait and for any other; the operator\'s monitor run settles them', async () => {
    const s = await w.seed(6412, false, 'sending')
    await w.exec("UPDATE proven_tx_reqs SET status = 'invalid' WHERE txid = ?", s.txid)
    for (const [who, call] of [['another user', rpcB], ['the holder', w.rpc]]) {
      const r = await call('reviewStatus', [{}, {}])
      assert.deepEqual(r.result, { status_synced: 0 }, `${who}: ${JSON.stringify(r)}`)
      assert.equal((await w.row(s)).tx_status, 'sending', who); await w.locked(s)
    }
    await monitorRun()
    assert.equal((await w.row(s)).tx_status, 'failed')
    assert.equal((await w.db.prepare("SELECT o.spendable FROM outputs o JOIN transactions t ON t.transaction_id = o.transaction_id WHERE t.reference = 'parent-6412'").first()).spendable, 1)
  })
  await check('r10 the monitor fails a transaction only while its request reads refused where the row is written: of two such, one whose request the store sets in flight as the other is written keeps its status, its input held and its own output', async () => {
    const [a, b] = [await w.seed(6413, false, 'sending'), await w.seed(6414, false, 'sending')]
    for (const s of [a, b]) {
      await w.exec("UPDATE proven_tx_reqs SET status = 'invalid' WHERE txid = ?", s.txid)
      await w.exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, spendable) SELECT user_id, transaction_id, (SELECT basket_id FROM output_baskets b WHERE b.user_id = t.user_id LIMIT 1), 0, 1000, 'storage', 'fixture', 'custom', txid, 1 FROM transactions t WHERE transaction_id = ?", s.childId)
    }
    await w.exec(`CREATE TRIGGER fixture_in_flight AFTER UPDATE OF status ON transactions WHEN NEW.status = 'failed' AND NEW.txid IN ('${a.txid}', '${b.txid}') BEGIN UPDATE proven_tx_reqs SET status = 'unmined' WHERE txid IN ('${a.txid}', '${b.txid}') AND txid != NEW.txid AND (SELECT t.status FROM transactions t WHERE t.txid = proven_tx_reqs.txid) = 'sending'; END`)
    let run
    try { const response = await w.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', w.base), { method: 'POST' }); run = await response.json() } finally { await w.exec('DROP TRIGGER fixture_in_flight') }
    const own = async s => (await w.db.prepare('SELECT spendable FROM outputs WHERE transaction_id = ?').bind(s.childId).first()).spendable
    const input = async s => (await w.db.prepare('SELECT o.spendable, o.spent_by FROM outputs o JOIN transactions t ON t.transaction_id = o.transaction_id WHERE t.reference = ?').bind(s.reference.replace('child', 'parent')).first())
    const rows = []
    for (const s of [a, b]) rows.push({ status: (await w.row(s)).tx_status, own: await own(s), input: (await input(s)).spendable, held: (await input(s)).spent_by === s.childId })
    rows.sort((x, y) => x.status.localeCompare(y.status))
    assert.deepEqual(rows, [{ status: 'failed', own: 0, input: 1, held: false }, { status: 'sending', own: 1, input: 0, held: true }])
    assert.equal(run.status_synced, 1)
  })
  // A refused transaction answers one member, on its first and on its second presentation.
  const refusedWith = (r, t, refusal, how) => { refusedAs(r, t, refusal, how); return r.error.message }
  for (const [n, mode, refusal] of [[6501, 'invalid', 'invalidTx'], [6502, 'double', 'doubleSpend']]) {
    await check(`v1 a payment the network refuses (${mode}): both presentations carry data.refusal ${refusal} and one message, and nothing of it is stored; one the store holds without credit: its rows stand, the transaction failed, its output not offered, its request invalid, and the second presentation (its own row failed) carries the same member and message`, async () => {
      arcade = mode
      try {
        const p = payment(n), { atomic, t } = p, before = await storeW()
        const first = refusedWith(await internalizeB(n, atomic), t, refusal)
        assert.match(first, REFUSED)
        assert.deepEqual(await storeW(), before)
        assert.equal(refusedWith(await internalizeB(n, atomic), t, refusal), first)
        assert.deepEqual(await storeW(), before)
        await storeB(p, [paid(n, 0)], { request: null })
        const onRecord = refusedWith(await internalizeB(n, atomic), t, refusal, { stored: true })
        const rows = async () => (await w.db.prepare('SELECT x.status, o.spendable, r.status AS request FROM transactions x JOIN outputs o ON o.transaction_id = x.transaction_id JOIN proven_tx_reqs r ON r.txid = x.txid WHERE x.txid = ?').bind(t).all()).results
        assert.deepEqual(await rows(), [{ status: 'failed', spendable: 0, request: 'invalid' }])
        assert.equal(refusedWith(await internalizeB(n, atomic), t, refusal, { stored: true, handed: false }), onRecord)
        assert.deepEqual(await rows(), [{ status: 'failed', spendable: 0, request: 'invalid' }])
      } finally { arcade = 'accept' }
    })
  }
  await check('v2 a payment whose maker aborted it: data.refusal aborted and its message on both presentations, nothing stored', async () => {
    const n = 6503, { atomic, subject, t } = payment(n)
    await w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'nosend', 1, 'user A', ?, ?)", userA, `held-${n}`, t, subject)
    await w.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'nosend')", t, subject)
    const a = await w.rpc('abortAction', [{}, { reference: `held-${n}` }]); assert.ok(a.result, JSON.stringify(a))
    const before = await storeW()
    for (let k = 0; k < 2; k++) assert.match(refusedWith(await internalizeB(n, atomic), t, 'aborted', { handed: false }), ABORTED)
    assert.deepEqual(await storeW(), before)
  })
  for (const [n, status, refusal, message] of [[6504, 'invalid', 'unrecorded', UNRECORDED], [6505, 'doubleSpend', 'doubleSpend', REFUSED]]) {
    await check(`v3 a request marked ${status} with no record of why: data.refusal ${refusal} and its message on both presentations, nothing stored`, async () => {
      const { atomic, subject, t } = payment(n)
      await w.exec('INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, ?)', t, subject, status)
      const before = await storeW()
      for (let k = 0; k < 2; k++) assert.match(refusedWith(await internalizeB(n, atomic), t, refusal, { handed: false }), message)
      assert.deepEqual(await storeW(), before)
    })
  }
  // Payments presented at rest (past the D1 line), the second source not knowing them.
  const atRestBucket = await w.mf.getR2Bucket('BEEF_AT_REST')
  const u16 = v => { const b = Buffer.alloc(2); b.writeUInt16LE(v); return b }
  // `extra` more outputs follow the first; the funding's 1,000 satoshis are shared among them.
  const largePayment = (n, extra = 0) => {
    const value = Buffer.alloc(8); value.writeUInt32LE(Math.floor(1000 / (1 + extra)))
    const funding = raw(Buffer.alloc(32, n % 256), 0x51, n)
    const carrier = Buffer.concat([Buffer.from([0x00, 0x6a, 0x4d]), u16(5000), Buffer.alloc(5000, 0x5a)])
    const subject = Buffer.concat([u32(1), Buffer.from([1]), hash(funding), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([2 + extra]), ...Array.from({ length: 1 + extra }, () => Buffer.concat([value, Buffer.from([1, 0x51])])), Buffer.alloc(8), Buffer.from([0xfd]), u16(carrier.length), carrier, u32(n + 1)])
    roots.set(800000 + n, Buffer.from(hash(funding)).reverse().toString('hex'))
    const atomic = Buffer.concat([u32(0x01010101), hash(subject), bumped(funding, 800000 + n), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), subject])
    assert.ok(atomic.length > 4096)
    return { atomic, subject, t: txid(subject) }
  }
  const kept = index => ({ outputIndex: index, protocol: 'basket insertion', insertionRemittance: { basket: 'kept', customInstructions: 'fixture instructions' } })
  const plain = index => ({ outputIndex: index, protocol: 'basket insertion', insertionRemittance: { basket: 'plain' } })
  // `posts`: the posts of its body to ARC, the road of a payment at rest under either setting; none
  // goes to Arcade.
  const presentAtRest = async (n, atomic, outputs, label = 'first') => {
    const key = `fixture/at-rest-${n}-${label}.beef`
    const object = await atRestBucket.put(key, new Uint8Array(atomic), { customMetadata: { 'recipient-identity-key': keyB.toPublicKey().toString() } })
    const before = atRestSends, toArcade = posts
    atRestCall = true
    let r
    try { r = await rpcB('internalizeAction', [{ identityKey: '' }, { beefAtRest: { r2Key: key, size: atomic.length, etag: object.etag, bucket: 'fixture-beefs' }, outputs, description: 'outputs at rest', labels: [], seekPermission: false }]) } finally { atRestCall = false }
    assert.equal(posts, toArcade, 'a payment at rest went to Arcade')
    return { r, posts: atRestSends - before }
  }
  const rowsOf = async t => (await w.db.prepare('SELECT vout, spendable, change, custom_instructions IS NOT NULL AS kept FROM outputs WHERE txid = ? AND user_id = ? ORDER BY vout').bind(t, userB).all()).results.map(o => [o.vout, o.spendable, o.change, o.kept])
  // `f` while the broadcaster takes the payment and gives no word that a node holds it.
  const unheld = async f => { arcade = 'unverified'; try { return await f() } finally { arcade = 'accept' } }
  await check('h1 a payment at rest the store holds without credit, presented naming a wallet payment, a basket insertion with instructions and one without: with no word, not judged, every stored row as it was; taken, each new row is written held by its INSERT, then offered, the call a first credit', async () => {
    const n = 6601, p = largePayment(n, 3), { atomic, t } = p, three = [paid(n, 1), kept(2), plain(3)]
    await storeB(p, [paid(n, 0)], { request: 'unsent' })
    const before = await storeW()
    const first = await unheld(() => presentAtRest(n, atomic, three))
    notHeldYet(first.r, t, { stored: true }); assert.equal(first.posts, 1)
    assert.deepEqual(await storeW(), before)
    await w.exec('CREATE TABLE IF NOT EXISTS fixture_inserted (txid TEXT, vout INTEGER, spendable INTEGER)')
    await w.exec(`CREATE TRIGGER fixture_insert_seen AFTER INSERT ON outputs WHEN NEW.txid = '${t}' BEGIN INSERT INTO fixture_inserted VALUES (NEW.txid, NEW.vout, NEW.spendable); END`)
    let r
    try { r = await presentAtRest(n, atomic, three, 'again') } finally { await w.exec('DROP TRIGGER fixture_insert_seen') }
    assert.ok(r.r.result, JSON.stringify(r.r)); assert.deepEqual([r.r.result.accepted, r.r.result.isMerge, r.r.result.satoshis], [true, false, 250])
    const seen = (await w.db.prepare('SELECT vout, spendable FROM fixture_inserted WHERE txid = ? ORDER BY vout').bind(t).all()).results.map(o => [o.vout, o.spendable])
    assert.deepEqual(seen, [[1, 0], [2, 0], [3, 0]])
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 1], [1, 1], [2, 1], [3, 1]])
  })
  await check('h2 a held payment at rest presented again by its user as a basket insertion without instructions: not judged and not re-classed, kept a wallet payment, and offered at the monitor\'s take', async () => {
    const n = 6602, p = largePayment(n), { atomic, t } = p
    await storeB(p, [paid(n, 0)], { request: 'unsent' })
    assert.deepEqual(await rowsOf(t), [[0, 0, 1, 0]])
    const again = await unheld(() => presentAtRest(n, atomic, [plain(0)], 'again'))
    notHeldYet(again.r, t, { stored: true })
    assert.deepEqual(await rowsOf(t), [[0, 0, 1, 0]])
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.deepEqual(await rowsOf(t), [[0, 1, 1, 0]])
  })
  await check('h3 a held payment at rest presented again as a basket insertion with instructions: with no word, not judged, every stored row as it was; taken, re-classed and offered, the call a first credit', async () => {
    const n = 6603, p = largePayment(n), { atomic, t } = p
    await storeB(p, [paid(n, 0)], { request: 'unsent' })
    const before = await storeW()
    const again = await unheld(() => presentAtRest(n, atomic, [kept(0)], 'again'))
    notHeldYet(again.r, t, { stored: true })
    assert.deepEqual(await storeW(), before)
    assert.deepEqual(await rowsOf(t), [[0, 0, 1, 0]])
    const { r } = await presentAtRest(n, atomic, [kept(0)], 'taken')
    assert.ok(r.result, JSON.stringify(r)); assert.deepEqual([r.result.accepted, r.result.isMerge, r.result.satoshis], [true, false, 0])
    assert.deepEqual(await rowsOf(t), [[0, 1, 0, 1]])
  })
  // A payment the store holds without credit and with no broadcast request: the call a node's word
  // reaches writes one, as a first presentation does; no other call does.
  const reqOf = async t => {
    const r = await w.db.prepare('SELECT status, history FROM proven_tx_reqs WHERE txid = ?').bind(t).first()
    return r ? { status: r.status, taken: !!JSON.parse(r.history || '{}').broadcastTaken } : null
  }
  await check('x1 a payment at rest the store holds with no broadcast request, presented again: with no word, not judged, every stored row as it was, no request written, by the call or by the monitor\'s run; taken, credited as a first presentation, its request unmined with the take recorded', async () => {
    const n = 6701, p = largePayment(n), { atomic, t } = p
    await storeB(p, [paid(n, 0)], { request: null })
    assert.equal(await reqOf(t), null)
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 0]])
    const before = await storeW()
    const again = await unheld(() => presentAtRest(n, atomic, [paid(n, 0)], 'again'))
    notHeldYet(again.r, t, { stored: true }); assert.equal(again.posts, 1)
    assert.deepEqual(await storeW(), before)
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.equal(await reqOf(t), null)
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 0]])
    const { r, posts: sent } = await presentAtRest(n, atomic, [paid(n, 0)], 'taken')
    assert.ok(r.result, JSON.stringify(r)); assert.deepEqual([r.result.accepted, r.result.isMerge, r.result.satoshis], [true, false, 1000]); assert.equal(sent, 1)
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 1]])
  })
  await check('x2 a payment with no broadcast request whose send gets no verdict, presented again when the broadcaster takes it: sent in the call, the request unmined with the take recorded, the output offered', async () => {
    const n = 6702, p = payment(n), { atomic, t } = p
    await storeB(p, [paid(n, 0)], { request: null })
    const first = await unheld(() => internalizeB(n, atomic))
    assert.ok(first.error, JSON.stringify(first)); assert.equal(await reqOf(t), null)
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 0]])
    const before = posts
    const again = await internalizeB(n, atomic)
    assert.ok(again.result, JSON.stringify(again)); assert.deepEqual([again.result.accepted, again.result.isMerge, again.result.satoshis], [true, false, 1000])
    assert.equal(posts - before, 1, 'submissions in the call')
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 1]])
  })
  await check('x3 a payment at rest the store holds without credit, its request standing unsent, presented again naming another output: sent in the call; with no word, not judged, every stored row and the request as they were', async () => {
    const n = 6703, p = largePayment(n, 1), { atomic, t } = p
    await storeB(p, [paid(n, 0)], { request: 'unsent' })
    const before = await storeW()
    const again = await unheld(() => presentAtRest(n, atomic, [paid(n, 1)], 'again'))
    notHeldYet(again.r, t, { stored: true }); assert.equal(again.posts, 1)
    assert.deepEqual(await storeW(), before)
    assert.deepEqual(await reqOf(t), { status: 'unsent', taken: false })
  })
  await check('x4 a payment the store holds with no broadcast request presented again, naming another output, while the broadcaster gives no answer: not judged, every stored row as it was, no request written; taken when presented again, both outputs offered, the request standing with the take', async () => {
    const n = 6704, p = payment(n, 2), { atomic, t } = p
    await storeB(p, [paid(n, 0)], { request: null })
    const before = await storeW()
    notHeldYet(await unheld(() => internalizeB(n, atomic, 1)), t, { stored: true })
    assert.deepEqual(await storeW(), before)
    assert.equal(await reqOf(t), null)
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 0]])
    const again = await internalizeB(n, atomic, 1)
    assert.ok(again.result, JSON.stringify(again)); assert.deepEqual([again.result.accepted, again.result.isMerge, again.result.satoshis], [true, false, 1000])
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 1], [1, 1]])
  })
  await check('a1 the monitor\'s send of a payment at rest asks arc.gorillapool.io alone, and it alone decides; a page that is not an ARC answer is no answer, whatever its words', async () => {
    const n = 6801, p = largePayment(n), { atomic, t } = p
    await storeB(p, [paid(n, 0)], { request: 'unsent' })
    const first = await unheld(() => presentAtRest(n, atomic, [paid(n, 0)])); notHeldYet(first.r, t, { stored: true })
    assert.deepEqual(await reqOf(t), { status: 'unsent', taken: false })
    arcHosts.length = 0; arcPages = true
    try { await monitorRun() } finally { arcPages = false }
    assert.deepEqual([...new Set(arcHosts)], ['arc.gorillapool.io'])
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 1]])
  })
  // A signed transaction's amounts, read from its own bytes, in every mode of sending.
  const SUPPLY = 2100000000000000
  const MODES = [['an ordinary send', {}, 'unproven'], ['a no-send', { isNoSend: true }, 'nosend'], ['a delayed send', { isDelayed: true }, 'sending']]
  const processAs = (s, signed, mode) => w.rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: s.reference, txid: txid(signed), rawTx: [...signed], sendWith: [], ...mode }])
  const bucket = await w.mf.getR2Bucket('BLOBS')
  // Every row of every table, and the bucket's objects.
  const everything = async () => {
    const tables = (await w.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' ORDER BY name").all()).results.map(t => t.name)
    assert.ok(tables.length >= 15, tables.join())
    const held = {}
    for (const t of tables) held[t] = JSON.stringify((await w.db.prepare(`SELECT * FROM ${t}`).all()).results)
    const { objects, truncated } = await bucket.list()
    assert.ok(!truncated)
    return { ...held, objects: objects.map(o => `${o.key} ${o.etag}`) }
  }
  let nth = 6110
  for (const [mode, flags, txStatus] of MODES) {
    await check(`v1 processAction as ${mode} of a signed transaction with one output over the supply, or whose outputs together pass it: refused, nothing stored, nothing sent`, async () => {
      const EACH = `rawTx output satoshis must be at most ${SUPPLY}`
      for (const beef of [true, null]) {
        const s = await w.seed(++nth, false, 'unsigned', beef)
        const prev = s.child.subarray(5, 37)
        for (const [outputs, value, message] of [[1, SUPPLY + 1, EACH], [1, 2n ** 64n - 1n, EACH], [2, SUPPLY, `the total of ${EACH}`], [3, 1e15, `the total of ${EACH}`]]) {
          const before = await everything(), sent = posts
          const r = await processAs(s, raw(prev, 0x51, nth, outputs, value), flags)
          assert.deepEqual(r.error, { code: -32602, message, isError: true, name: 'WERR_INVALID_PARAMETER' }, JSON.stringify(r).slice(0, 300))
          assert.equal(posts, sent, 'sent')
          assert.deepEqual(await everything(), before)
        }
      }
    })
    await check(`v2 processAction as ${mode} of a signed transaction of ordinary amounts: served; the row ${txStatus}`, async () => {
      const s = await w.seed(++nth, false, 'unsigned', true), sent = posts
      const r = await processAs(s, s.child, flags)
      assert.ok(r.result, JSON.stringify(r)); assert.equal(posts > sent, txStatus === 'unproven')
      assert.equal((await w.row(s)).tx_status, txStatus)
    })
  }
  // END
} finally { await w.mf.dispose() }
// A payment is credited only when the network is known to hold it, whatever INTERNALIZE_ZERO_CONF
// is set to. `said`: the broadcaster's answer (seen, accepted with no seen word, a policy refusal,
// down); `holds`: the txids the second source knows, `mined`: those it says are mined, `asks`: those it
// was asked of; `source`: whether it answers at all; `arcSays`:
// ARC's status for a send (null: no answer), `arcNames`: the txid in that answer (null: the posted
// payment's own); `arcadeSeen`: the txids Arcade names as seen, on its events stream in that order and
// in its record of each (null: its stream answers for the submitted one by `said`); `rawSays`: the explorer's answer to a raw send, its
// HTTP status and its text (null: no answer).
for (const setting of ['true', 'false']) {
  let said = 'accepted', source = true, sends = 0, arcSays = null, arcNames = null, arcadeSeen = null, rawSays = null, raws = 0
  const holds = new Set(), mined = new Set(), asks = []
  const q = await boot({ BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: setting, BEEF_AT_REST_BUCKET: 'fixture-beefs' }, async request => {
    const url = new URL(request.url)
    const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
    if (url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)) {
      sends++
      if (said === 'policy') return json({ error: 'transaction failed validation', reason: 'local fixture policy refusal 465', status: 465, title: 'fixture' }, 400)
      if (said === 'down') return json({ error: 'local fixture outage' }, 503)
      return json({ txStatus: 'RECEIVED' }, 202)
    }
    if (arcadeSeen && url.host === 'arcade.test' && url.pathname === '/events') return new Response(arcadeSeen.map(t => `data: ${JSON.stringify({ txid: t, txStatus: 'SEEN_ON_NETWORK' })}\n\n`).join(''), { headers: { 'content-type': 'text/event-stream' } })
    if (arcadeSeen && url.host === 'arcade.test' && arcadeSeen.includes(url.pathname.replace('/tx/', ''))) return json({ txid: url.pathname.replace('/tx/', ''), txStatus: 'SEEN_ON_NETWORK' })
    if (url.host === 'arcade.test' && url.pathname === '/events') return new Response(`data: ${JSON.stringify({ txid: url.searchParams.get('callbackToken'), txStatus: said === 'seen' ? 'SEEN_ON_NETWORK' : 'ACCEPTED_BY_NETWORK' })}\n\n`, { headers: { 'content-type': 'text/event-stream' } })
    if (url.host === 'arcade.test' && url.pathname === '/policy') return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 } } })
    if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
      const height = Number(url.searchParams.get('height'))
      return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
    }
    if (arcSays && url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
      let body = null
      try { body = Buffer.from(await request.arrayBuffer()) } catch { /* cancelled */ }
      return json({ txid: arcNames ?? postedTxid(body), txStatus: arcSays })
    }
    if (rawSays && url.host === 'api.whatsonchain.com' && request.method === 'POST' && url.pathname.endsWith('/tx/raw')) {
      raws++
      return new Response(rawSays[1], { status: rawSays[0] })
    }
    if (url.host === 'api.whatsonchain.com' && request.method === 'POST' && url.pathname.endsWith('/txs/status')) {
      const { txids } = JSON.parse(await request.text())
      asks.push(...txids)
      if (!source) return new Response('local fixture refusal', { status: 400 })
      return json(txids.map(t => mined.has(t) ? { txid: t, confirmations: 3 } : holds.has(t) ? { txid: t } : { txid: t, error: 'unknown' }))
    }
    return new Response('not found', { status: 404 })
  })
  try {
    const key = PrivateKey.fromRandom(), rpc = q.session(key)
    const user = (await rpc('findOrInsertUser', [key.toPublicKey().toString()])).result.user.userId
    const from = PrivateKey.fromRandom().toPublicKey().toString()
    const bucket = await q.mf.getR2Bucket('BEEF_AT_REST'), blobs = await q.mf.getR2Bucket('BLOBS')
    const pay = (n, index = 0) => ({ outputIndex: index, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(`q${n + index}`).toString('base64'), senderIdentityKey: from } })
    const shelf = index => ({ outputIndex: index, protocol: 'basket insertion', insertionRemittance: { basket: 'shelf' } })
    // A payment of `outputs` outputs over a funding proven at 800000 + n (`between`: over an
    // ancestor with no proof, `ancestor` its txid, that spends the funding); `large` puts it past the
    // D1 line, so that it rests in the bucket.
    const make = (n, outputs = 1, large = false, between = false) => {
      const funding = raw(Buffer.alloc(32, n % 256), 0x51, n, 1, 1000 * outputs)
      const ancestor = between ? raw(hash(funding), 0x51, n + 2, 1, 1000 * outputs) : null, spent = ancestor ?? funding
      const carrier = Buffer.concat([Buffer.from([0x00, 0x6a, 0x4d, 0x88, 0x13]), Buffer.alloc(5000, 0x5a)])
      const length = Buffer.alloc(3); length[0] = 0xfd; length.writeUInt16LE(carrier.length, 1)
      const subject = large
        ? Buffer.concat([u32(1), Buffer.from([1]), hash(spent), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([outputs + 1]), ...Array.from({ length: outputs }, () => Buffer.concat([sats(1000), Buffer.from([1, 0x51])])), sats(0), length, carrier, u32(n + 1)])
        : raw(hash(spent), 0x51, n + 1, outputs)
      roots.set(800000 + n, Buffer.from(hash(funding)).reverse().toString('hex'))
      return { n, subject, t: txid(subject), ancestor: ancestor && txid(ancestor), atomic: Buffer.concat([u32(0x01010101), hash(subject), bumped(funding, 800000 + n), Buffer.from([ancestor ? 3 : 2, 1, 0]), funding, ...(ancestor ? [Buffer.from([0]), ancestor] : []), Buffer.from([0]), subject]) }
    }
    const call = async (args, outputs) => {
      const before = sends
      const r = await rpc('internalizeAction', [{ identityKey: '' }, { ...args, outputs, description: 'a payment', labels: [], seekPermission: false }])
      return { r, sent: sends - before }
    }
    const inline = (p, outputs = [pay(p.n)], atomic = p.atomic) => call({ tx: atomic.toString('hex') }, outputs)
    const rest = async (p, outputs = [pay(p.n)]) => {
      const r2Key = `fixture/q-${p.n}.beef`
      const object = await bucket.put(r2Key, new Uint8Array(p.atomic), { customMetadata: { 'recipient-identity-key': key.toPublicKey().toString() } })
      return call({ beefAtRest: { r2Key, size: p.atomic.length, etag: object.etag, bucket: 'fixture-beefs' } }, outputs)
    }
    const balance = async () => (await rpc('getBalance', [{ identityKey: '' }, { basket: 'default' }])).result.balance
    const spendable = async t => (await q.db.prepare('SELECT spendable FROM outputs WHERE txid = ? AND user_id = ? ORDER BY vout').bind(t, user).all()).results.map(o => o.spendable)
    const rows = async t => [(await q.db.prepare('SELECT COUNT(*) AS n FROM transactions WHERE txid = ?').bind(t).first()).n, (await q.db.prepare('SELECT COUNT(*) AS n FROM proven_tx_reqs WHERE txid = ?').bind(t).first()).n]
    // Presented while the network does not hold it: answered not judged, nothing credited, every
    // table's rows and the bucket's objects as they were.
    const heldBack = async (p, present) => {
      const before = await balance(), kept = await storeOf(q.db, blobs)
      const { r } = await present(p)
      notHeldYet(r, p.t)
      assert.deepEqual(await storeOf(q.db, blobs), kept)
      assert.deepEqual(await spendable(p.t), []); assert.equal(await balance(), before); assert.deepEqual(await rows(p.t), [0, 0])
    }
    // A payment the store holds without credit, its request `request`; and its presentation while
    // the network does not hold it: answered not judged, nothing credited.
    const stored = (p, request = 'unmined') => storeUncredited({ db: q.db, blobs, user, payment: p, outputs: [pay(p.n)], request })
    const onRecord = async (p, present) => {
      const before = await balance()
      const { r } = await present(p)
      notHeldYet(r, p.t, { stored: true })
      assert.deepEqual([...new Set(await spendable(p.t))], [0]); assert.equal(await balance(), before); assert.deepEqual(await rows(p.t), [1, 1])
    }
    // The whole answer of a payment credited in its first call.
    const honest = (t, satoshis = 1000) => ({ accepted: true, isMerge: false, txid: t, satoshis, sendWithResults: null, notDelayedResults: null })
    // Presented once the network holds it, one call after another: credited `value`, and once; the
    // presentation that credits it answers as an honest first one, the next as a merge.
    const credited = async (p, present, value = 1000) => {
      const before = await balance()
      for (const i of [0, 1]) {
        const { r } = await present(p)
        assert.ok(r.result, `presentation ${i}: ${JSON.stringify(r)}`)
        if (i === 0) assert.deepEqual(r.result, honest(p.t, value), JSON.stringify(r))
        else assert.deepEqual([r.result.accepted, r.result.isMerge, r.result.txid, r.result.satoshis], [true, true, p.t, 0], JSON.stringify(r))
        assert.deepEqual([...new Set(await spendable(p.t))], [1]); assert.equal(await balance(), before + value, `presentation ${i}`); assert.deepEqual(await rows(p.t), [1, 1])
      }
    }
    const on = `INTERNALIZE_ZERO_CONF=${setting}`
    const first = make(7000)
    await check(`q1 ${on}: a payment the broadcaster accepts with no seen word is answered ERR_NOT_JUDGED; nothing of it is stored, the balance is unchanged`, async () => { said = 'accepted'; await heldBack(first, inline) })
    await check(`q2 ${on}: the same payment presented again while the network does not hold it: the same answer, nothing credited, nothing stored`, async () => { said = 'accepted'; await heldBack(first, inline); await heldBack(first, inline) })
    await check(`q3 ${on}: the same payment presented again once the broadcast is seen: credited once`, async () => { said = 'seen'; await credited(first, inline) })
    await check(`q4 ${on}: a payment held back, presented again once a network source knows it, the broadcaster still without a seen word: credited once`, async () => {
      const p = make(7010); said = 'accepted'
      await heldBack(p, inline); holds.add(p.t); await credited(p, inline)
    })
    for (const [i, [label, answer]] of [['a policy refusal', 'policy'], ['no answer from the broadcaster', 'down']].entries()) {
      await check(`q5 ${on}: ${label} is not the network's word: ERR_NOT_JUDGED, nothing credited, the same presented again; credited once when seen`, async () => {
        const p = make(7020 + 10 * i); said = answer
        await heldBack(p, inline); await heldBack(p, inline); said = 'seen'; await credited(p, inline)
      })
    }
    await check(`q6 ${on}: a payment at rest, sent in the call: with no seen word ERR_NOT_JUDGED, nothing stored, the same presented again; credited once when a network source knows it; one seen at its first call is credited in it`, async () => {
      const p = make(7040, 1, true), toArcade = sends; said = 'seen'
      try {
        arcSays = 'ANNOUNCED_TO_NETWORK'
        await heldBack(p, rest); await heldBack(p, rest); holds.add(p.t); await credited(p, rest)
        const now = make(7045, 1, true); arcSays = 'SEEN_ON_NETWORK'
        await credited(now, rest)
      } finally { arcSays = null }
      assert.equal(sends, toArcade, 'a payment at rest went to Arcade')
    })
    await check(`q7 ${on}: a payment no network source answers for: ERR_NOT_JUDGED, nothing credited; credited once when seen`, async () => {
      const p = make(7050); said = 'accepted'; source = false
      try { await heldBack(p, inline) } finally { source = true }
      said = 'seen'; await credited(p, inline)
    })
    await check(`q8 ${on}: a wallet payment and a basket insertion without instructions in one payment: both held back, both credited once when seen`, async () => {
      const p = make(7060, 2), both = x => inline(x, [pay(x.n), shelf(1)]); said = 'accepted'
      await heldBack(p, both); await heldBack(p, both); said = 'seen'; await credited(p, both)
    })
    await check(`q9 ${on}: a payment held back, presented again with its own proof: credited once; a payment seen at once is credited in its first call`, async () => {
      const p = make(7070), height = 900900; said = 'accepted'
      await heldBack(p, inline)
      roots.set(height, Buffer.from(hash(p.subject)).reverse().toString('hex'))
      const proven = Buffer.concat([u32(0x01010101), hash(p.subject), provenBeef(p.subject, height)])
      await credited(p, x => inline(x, [pay(x.n)], proven))
      const now = make(7080), before = await balance(); said = 'seen'
      const { r, sent } = await inline(now)
      assert.deepEqual(r.result, honest(now.t), JSON.stringify(r)); assert.equal(sent, 1)
      assert.deepEqual(await spendable(now.t), [1]); assert.equal(await balance(), before + 1000)
    })
    const requestOf = async t => {
      const r = await q.db.prepare('SELECT status, history FROM proven_tx_reqs WHERE txid = ?').bind(t).first()
      return { status: r.status, taken: JSON.parse(r.history || '{}').broadcastTaken?.by ?? null }
    }
    const pass = async () => {
      const response = await q.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', q.base), { method: 'POST' })
      assert.equal(response.status, 200, await response.text())
    }
    const waiting = async t => { assert.deepEqual(await requestOf(t), { status: 'unsent', taken: null }); assert.deepEqual([...new Set(await spendable(t))], [0]) }
    await check(`q10 ${on}: a payment whose only word is ARC's STORED is answered ERR_NOT_JUDGED, nothing spendable, the same presented again; credited once at SEEN_ON_NETWORK`, async () => {
      const p = make(7090); said = 'down'; arcSays = 'STORED'
      try { await heldBack(p, inline); await heldBack(p, inline); arcSays = 'SEEN_ON_NETWORK'; await credited(p, inline) } finally { arcSays = null }
    })
    await check(`q11 ${on}: the monitor's send of a held payment answered STORED by ARC: no take, its output held; answered SEEN_ON_NETWORK: the take, its output offered`, async () => {
      const p = make(7100, 1, true); said = 'accepted'
      await stored(p, 'unsent'); await onRecord(p, rest)
      try {
        arcSays = 'STORED'; await pass(); await waiting(p.t)
        arcSays = 'SEEN_ON_NETWORK'; await pass()
      } finally { arcSays = null }
      assert.deepEqual(await requestOf(p.t), { status: 'unmined', taken: 'monitor' }); assert.deepEqual(await spendable(p.t), [1])
    })
    await check(`q12 ${on}: the monitor's send answered by the explorer's raw route alone, a 200, a conflict, a transaction it has already: no take, the output held; once the network source knows it: the take, credited once`, async () => {
      const p = make(7110), before = await balance(); said = 'accepted'
      await stored(p); await onRecord(p, inline)
      // A request with no ancestry kept is sent raw.
      await q.exec("UPDATE proven_tx_reqs SET status = 'unsent', input_beef = NULL WHERE txid = ?", p.t)
      said = 'down'
      try {
        for (const answer of [[200, `"${p.t}"`], [400, '258: txn-mempool-conflict'], [400, 'Transaction already in the mempool']]) {
          const asked = raws
          rawSays = answer; await pass(); assert.equal(raws, asked + 1, 'the raw route was not asked'); await waiting(p.t)
        }
        rawSays = [200, `"${p.t}"`]; holds.add(p.t); await pass()
      } finally { rawSays = null }
      assert.deepEqual(await requestOf(p.t), { status: 'unmined', taken: 'monitor' }); assert.deepEqual(await spendable(p.t), [1]); assert.equal(await balance(), before + 1000)
    })
    await check(`q13 ${on}: processAction's send answered by the explorer's raw route alone: no take, answered as a send not yet taken; its conflict: doubleSpend; once the network source knows the transaction: the take`, async () => {
      said = 'down'
      const send = async (n, answer, known = false) => {
        const s = await q.seed(n); if (known) holds.add(s.txid)
        const asked = raws
        rawSays = answer(s)
        let r
        try { r = await q.rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: s.reference, txid: s.txid, rawTx: [...s.child], sendWith: [] }]) } finally { rawSays = null }
        assert.ok(r.result, JSON.stringify(r)); assert.equal(raws, asked + 1, 'the raw route was not asked')
        return [r.result.sendWithResults[0].status, r.result.notDelayedResults[0].status, (await q.row(s)).tx_status, (await requestOf(s.txid)).taken]
      }
      assert.deepEqual(await send(31, s => [200, `"${s.txid}"`]), ['sending', 'serviceError', 'sending', null])
      assert.deepEqual(await send(32, () => [400, '258: txn-mempool-conflict']), ['sending', 'doubleSpend', 'sending', null])
      assert.deepEqual(await send(33, s => [200, `"${s.txid}"`], true), ['unproven', 'success', 'unproven', 'processAction'])
    })
    await check(`q14 ${on}: a payment presented with no output named, twice: ERR_NOT_JUDGED each time, the network asked each time, nothing stored; accepted once it is seen`, async () => {
      const p = make(7120), none = x => inline(x, []); said = 'accepted'
      const before = await storeOf(q.db, blobs)
      for (const i of [0, 1]) { const { r, sent } = await none(p); notHeldYet(r, p.t); assert.equal(sent, 1, `presentation ${i}`) }
      assert.deepEqual(await storeOf(q.db, blobs), before); assert.deepEqual(await rows(p.t), [0, 0])
      said = 'seen'
      const { r } = await none(p); assert.ok(r.result, JSON.stringify(r)); assert.equal(r.result.accepted, true)
      assert.deepEqual(await rows(p.t), [1, 1])
    })
    await check(`q15 ${on}: a held output its owner relinquished, its payment presented again: ERR_NOT_JUDGED each time, nothing spendable; credited once when seen`, async () => {
      const p = make(7130); said = 'accepted'
      await stored(p); await onRecord(p, inline)
      const gone = await rpc('relinquishOutput', [{ identityKey: '' }, { basket: 'default', output: `${p.t}.0` }])
      assert.equal(gone.result, 1, JSON.stringify(gone))
      await onRecord(p, inline); await onRecord(p, inline); said = 'seen'; await credited(p, inline)
    })
    await check(`q16 ${on}: a payment held back, presented by two calls at once when it is seen: both accepted, credited once, at most one answered as a first credit`, async () => {
      const p = make(7140), before = await balance(); said = 'accepted'
      await heldBack(p, inline); said = 'seen'
      const answers = (await Promise.all([inline(p), inline(p)])).map(a => a.r.result)
      assert.ok(answers.every(Boolean), JSON.stringify(answers))
      assert.deepEqual(answers.map(a => a.accepted), [true, true]); assert.ok(answers.filter(a => !a.isMerge).length <= 1, JSON.stringify(answers))
      assert.deepEqual(await spendable(p.t), [1]); assert.equal(await balance(), before + 1000); assert.deepEqual(await rows(p.t), [1, 1])
    })
    // The second source's own words for `t` while `f` runs: the times it is asked of it.
    const askedOf = async (t, f) => { const n = asks.filter(a => a === t).length; await f(); return asks.filter(a => a === t).length - n }
    const takeOf = async t => JSON.parse((await q.db.prepare('SELECT history FROM proven_tx_reqs WHERE txid = ?').bind(t).first()).history).broadcastTaken
    for (const [i, [label, answer, arc, rawAnswer]] of [['no word inside the wait', 'accepted', null, null], ['a status of receipt', 'down', 'STORED', null], ['inputs missing', 'down', null, [400, 'Missing inputs']]].entries()) {
      await check(`q17 ${on}: the monitor's send answered with ${label}: the second source is asked once; unknown or no answer: nothing moves; mined: the take, the output offered, once`, async () => {
        const p = make(7150 + 10 * i), before = await balance(); said = 'accepted'
        await stored(p); await onRecord(p, inline)
        await q.exec(`UPDATE proven_tx_reqs SET status = 'unsent'${rawAnswer ? ', input_beef = NULL' : ''} WHERE txid = ?`, p.t)
        said = answer; arcSays = arc; rawSays = rawAnswer
        try {
          assert.equal(await askedOf(p.t, pass), 1); await waiting(p.t)
          if (i === 0) { source = false; try { assert.equal(await askedOf(p.t, pass), 1) } finally { source = true } await waiting(p.t) }
          assert.equal(await balance(), before)
          mined.add(p.t); await pass()
          assert.deepEqual(await requestOf(p.t), { status: 'unmined', taken: 'monitor' }); assert.deepEqual(await spendable(p.t), [1]); assert.equal(await balance(), before + 1000)
          const take = await takeOf(p.t); await pass()
          assert.deepEqual(await takeOf(p.t), take); assert.deepEqual(await spendable(p.t), [1]); assert.equal(await balance(), before + 1000); assert.deepEqual(await rows(p.t), [1, 1])
        } finally { arcSays = null; rawSays = null }
      })
    }
    await check(`q17 ${on}: the monitor's send answered with a double spend: the second source is not asked, nothing moves`, async () => {
      const p = make(7180); said = 'accepted'
      await stored(p); await onRecord(p, inline)
      await q.exec("UPDATE proven_tx_reqs SET status = 'unsent' WHERE txid = ?", p.t)
      mined.add(p.t); said = 'down'; arcSays = 'DOUBLE_SPEND_ATTEMPTED'
      try { assert.equal(await askedOf(p.t, pass), 0) } finally { arcSays = null }
      await waiting(p.t)
    })
    await check(`q18 ${on}: processAction's send answered with an error that is no verdict: the second source is asked once; unknown or no answer: sending; mined: the take; a double spend stays one, nothing asked`, async () => {
      const send = async (n, answer, rawAnswer, word) => {
        const s = await q.seed(n); if (word === 'mined') mined.add(s.txid)
        said = answer; rawSays = rawAnswer; source = word !== 'none'
        let r
        try { const asked = await askedOf(s.txid, async () => { r = await q.rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: s.reference, txid: s.txid, rawTx: [...s.child], sendWith: [] }]) })
          assert.ok(r.result, JSON.stringify(r))
          return [r.result.sendWithResults[0].status, r.result.notDelayedResults[0].status, (await q.row(s)).tx_status, (await requestOf(s.txid)).taken, asked]
        } finally { rawSays = null; source = true }
      }
      const missing = [400, 'Missing inputs']
      assert.deepEqual(await send(34, 'accepted', null, 'unknown'), ['sending', 'serviceError', 'sending', null, 1])
      assert.deepEqual(await send(35, 'accepted', null, 'none'), ['sending', 'serviceError', 'sending', null, 1])
      assert.deepEqual(await send(36, 'accepted', null, 'mined'), ['unproven', 'success', 'unproven', 'processAction', 1])
      assert.deepEqual(await send(37, 'down', missing, 'unknown'), ['sending', 'doubleSpend', 'sending', null, 1])
      assert.deepEqual(await send(38, 'down', missing, 'mined'), ['unproven', 'success', 'unproven', 'processAction', 1])
      assert.deepEqual(await send(39, 'down', [400, '258: txn-mempool-conflict'], 'mined'), ['sending', 'doubleSpend', 'sending', null, 0])
    })
    // ARC's answer names one transaction of the bundle it is handed: `arcNames`.
    const naming = async (says, names, f) => { said = 'down'; arcSays = says; arcNames = names; try { return await f() } finally { arcSays = null; arcNames = null } }
    await check(`q19 ${on}: a node's word is taken for the payment's own transaction: a payment at rest, ARC's answer naming its ancestor: ERR_NOT_JUDGED, nothing stored; naming the payment: credited once`, async () => {
      const p = make(7240, 1, true, true)
      for (const says of ['SEEN_ON_NETWORK', 'REJECTED']) assert.equal(await askedOf(p.t, () => naming(says, p.ancestor, () => heldBack(p, rest))), 2)
      await naming('SEEN_ON_NETWORK', null, () => credited(p, rest))
    })
    for (const [i, [says, names]] of [['SEEN_ON_NETWORK', 'its ancestor'], ['MINED', 'its ancestor'], ['SEEN_ON_NETWORK', 'no transaction'], ['DOUBLE_SPEND_ATTEMPTED', 'its ancestor'], ['REJECTED', 'its ancestor']].entries()) {
      await check(`q19 ${on}: a node's word is taken for the payment's own transaction: ${says} naming ${names} is no word for the payment: the second source is asked, ERR_NOT_JUDGED, nothing credited; SEEN_ON_NETWORK naming the payment: credited once`, async () => {
        const p = make(7190 + 10 * i, 1, false, true)
        assert.ok(await askedOf(p.t, () => naming(says, names === 'its ancestor' ? p.ancestor : '', () => heldBack(p, inline))) >= 1, 'the second source was not asked')
        await naming('SEEN_ON_NETWORK', null, () => credited(p, inline))
      })
    }
    await check(`q20 ${on}: a node's word is taken for the payment's own transaction: ARC's answer names its ancestor and the second source knows the payment: credited in that call, once`, async () => {
      const p = make(7250, 1, false, true); holds.add(p.t)
      await naming('SEEN_ON_NETWORK', p.ancestor, () => credited(p, inline))
    })
    await check(`q21 ${on}: a node's word is taken for the payment's own transaction: the monitor's send of a payment at rest, answered SEEN_ON_NETWORK naming its ancestor: the second source is asked, no take, the output held; naming the payment: the take, credited once`, async () => {
      const p = make(7260, 1, true, true), before = await balance(); await stored(p, 'unsent')
      // The requests the checks above left waiting are set aside: the pass sends this one.
      await q.exec("UPDATE proven_tx_reqs SET status = 'nosend' WHERE status IN ('unsent', 'sending') AND txid != ?", p.t)
      assert.equal(await askedOf(p.t, () => naming('SEEN_ON_NETWORK', p.ancestor, pass)), 1); await waiting(p.t); assert.equal(await balance(), before)
      await naming('SEEN_ON_NETWORK', null, pass)
      assert.deepEqual(await requestOf(p.t), { status: 'unmined', taken: 'monitor' }); assert.deepEqual(await spendable(p.t), [1]); assert.equal(await balance(), before + 1000)
    })
    await check(`q22 ${on}: a node's word is taken for the action's own transaction: processAction's send answered naming another: the second source is asked once, sending; naming its own: the take`, async () => {
      const send = async (n, says, names) => {
        const parent = raw(Buffer.alloc(32, n), 0x51, n); roots.set(800000 + n, txid(parent))
        const s = await q.seed(n, false, 'unsigned', true)
        let r
        const asked = await askedOf(s.txid, () => naming(says, names && txid(parent), async () => { r = await q.rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: s.reference, txid: s.txid, rawTx: [...s.child], sendWith: [] }]) }))
        assert.ok(r.result, JSON.stringify(r))
        return [r.result.sendWithResults[0].status, r.result.notDelayedResults[0].status, (await q.row(s)).tx_status, (await requestOf(s.txid)).taken, asked]
      }
      assert.deepEqual(await send(40, 'SEEN_ON_NETWORK', 'another'), ['sending', 'serviceError', 'sending', null, 1])
      assert.deepEqual(await send(41, 'DOUBLE_SPEND_ATTEMPTED', 'another'), ['sending', 'serviceError', 'sending', null, 1])
      assert.deepEqual(await send(42, 'SEEN_ON_NETWORK', null), ['unproven', 'success', 'unproven', 'processAction', 0])
    })
    // An action whose stored bundle holds two transactions with no proof: the action's own, then
    // `other`, which stands last. `atomic`: the action's own as a payment of its output.
    const beside = async n => {
      const parent = raw(Buffer.alloc(32, n), 0x51, n), root = raw(Buffer.alloc(32, n + 100), 0x51, n), last = raw(hash(root), 0x51, n + 100)
      const s = await q.seed(n)
      roots.set(800000 + n, txid(parent)); roots.set(810000 + n, txid(root))
      const bundle = Buffer.concat([u32(0xefbe0002), Buffer.from([2]), bumped(parent, 800000 + n).subarray(5), bumped(root, 810000 + n).subarray(5), Buffer.from([4, 1, 0]), parent, Buffer.from([1, 1]), root, Buffer.from([0]), s.child, Buffer.from([0]), last])
      await q.exec('UPDATE transactions SET input_beef = ? WHERE transaction_id = ?', bundle, s.childId)
      return { ...s, n, t: s.txid, bundle, other: txid(last), atomic: Buffer.concat([u32(0x01010101), hash(s.child), bumped(parent, 800000 + n), Buffer.from([2, 1, 0]), parent, Buffer.from([0]), s.child]) }
    }
    const whileSeen = async (seen, f) => { said = 'accepted'; arcadeSeen = seen; try { return await f() } finally { arcadeSeen = null } }
    const sendOf = async (s, seen) => {
      let r
      const before = sends, asked = await askedOf(s.t, () => whileSeen(seen, async () => { r = await q.rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: s.reference, txid: s.t, rawTx: [...s.child], sendWith: [] }]) }))
      assert.ok(r.result, JSON.stringify(r)); assert.equal(sends, before + 1)
      return [r.result.sendWithResults[0].status, r.result.notDelayedResults[0].status, (await q.row(s)).tx_status, (await requestOf(s.t)).taken, asked]
    }
    await check(`q23 ${on}: the first broadcaster's word is taken for the transaction the send is for: processAction's send of a bundle whose last entry is another transaction, that one seen: the second source is asked once, sending, no take; its own seen: the take`, async () => {
      const waits = await beside(43), taken = await beside(44)
      assert.deepEqual(await sendOf(waits, [waits.other]), ['sending', 'serviceError', 'sending', null, 1])
      assert.deepEqual(await sendOf(taken, [taken.other, taken.t]), ['unproven', 'success', 'unproven', 'processAction', 0])
    })
    await check(`q24 ${on}: the first broadcaster's word is taken for the transaction the send is for: the monitor's send of such a bundle, the other seen: the second source is asked once, the request waits, no take; its own seen: the take`, async () => {
      const s = await beside(45)
      await q.exec("UPDATE proven_tx_reqs SET status = 'nosend' WHERE status IN ('unsent', 'sending')")
      await q.exec("UPDATE proven_tx_reqs SET status = 'unsent', input_beef = ? WHERE txid = ?", s.bundle, s.t)
      const before = sends
      assert.equal(await askedOf(s.t, () => whileSeen([s.other], pass)), 1); assert.equal(sends, before + 1)
      assert.deepEqual(await requestOf(s.t), { status: 'unsent', taken: null })
      await whileSeen([s.other, s.t], pass)
      assert.deepEqual(await requestOf(s.t), { status: 'unmined', taken: 'monitor' })
    })
    await check(`q25 ${on}: the first broadcaster's word is taken for the transaction the send is for: a payment of that transaction to another user, the other seen: ERR_NOT_JUDGED, nothing credited; its own seen: credited`, async () => {
      const s = await beside(46), before = await balance()
      await sendOf(s, [s.other])
      const held = await whileSeen([s.other], () => inline(s))
      notHeldYet(held.r, s.t); assert.equal(held.sent, 1, 'the call did not send it')
      assert.deepEqual(await spendable(s.t), []); assert.equal(await balance(), before)
      const { r } = await whileSeen([s.other, s.t], () => inline(s))
      assert.deepEqual(r.result, honest(s.t), JSON.stringify(r)); assert.deepEqual(await spendable(s.t), [1]); assert.equal(await balance(), before + 1000)
    })
  } finally { await q.mf.dispose() }
}
// The monitor's send inside its part of the pass, on a clock the test sets: the Worker's clock moves
// on by what an answer's `fixture-clock-ms` says, so no test waits. The second source, asked once a
// request sent and not taken, moves it 25 seconds: four sends start inside the 90, at 0, 25, 50 and 75.
// An ask in which `step` is set moves it by that much instead, once. The store answers for an object
// unless the test's `store.test` answers 503 for its key. The second source knows the txids in `held`.
{
  const clocked = `import { env } from 'cloudflare:workers'
import worker from './shim.mjs'
export * from './shim.mjs'
export default worker
const Real = Date, send = globalThis.fetch
let ahead = 0
globalThis.Date = class extends Real {
  constructor(...args) { if (args.length) super(...args); else super(Real.now() + ahead) }
  static now() { return Real.now() + ahead }
}
globalThis.fetch = async (...args) => {
  const response = await send.apply(globalThis, args)
  ahead += Number(response.headers.get('fixture-clock-ms') ?? 0)
  return response
}
const store = Object.getPrototypeOf(env.BLOBS), head = store.head
store.head = async function (key) {
  if ((await send('https://store.test/' + key)).status === 503) throw new Error('fixture: the store does not answer')
  return head.call(this, key)
}`
  const asks = [], urls = [], silent = new Set(), held = new Set()
  let ahead = 0, step = null
  const m = await boot({ BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test' }, async request => {
    const url = new URL(request.url)
    urls.push(request.url)
    const json = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } })
    if (url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)) return json({ error: 'transaction failed validation', reason: 'local fixture policy refusal 465', status: 465, title: 'fixture' }, 400)
    if (url.host === 'api.whatsonchain.com' && request.method === 'POST' && url.pathname.endsWith('/txs/status')) {
      const { txids } = JSON.parse(await request.text())
      const ms = step ?? 25000
      asks.push(...txids); ahead += ms; step = null
      return json(txids.map(t => held.has(t) ? { txid: t } : { txid: t, error: 'unknown' }), 200, { 'fixture-clock-ms': String(ms) })
    }
    if (url.host === 'store.test' && silent.has(url.pathname)) return new Response('', { status: 503 })
    return new Response('not found', { status: 404 })
  }, { script: clocked, scriptPath: resolve('build/worker/clocked.mjs') })
  try {
    const wait = async (n, attempts, created) => {
      const s = await m.seed(n, false, 'sending')
      await m.exec("UPDATE proven_tx_reqs SET status = 'unsent', attempts = ?, created_at = ?, updated_at = ? WHERE txid = ?", attempts, created, created, s.txid)
      return s.txid
    }
    const older = async (from, count) => {
      const made = []
      for (let i = 0; i < count; i++) made.push(await wait(from + i, 3, `2026-01-01T00:00:0${i}.000Z`))
      return made
    }
    // A request made now, on the Worker's clock.
    const fresh = n => wait(n, 0, new Date(Date.now() + ahead + 1000).toISOString())
    const rest = () => m.exec("UPDATE proven_tx_reqs SET status = 'nosend' WHERE status = 'unsent'")
    const request = t => m.db.prepare('SELECT status, attempts, history, updated_at FROM proven_tx_reqs WHERE txid = ?').bind(t).first()
    // The largest history the request's row holds: one byte more and the store refuses the write.
    const fill = async t => {
      let kept = 0, over = 8e6
      while (over - kept > 1) {
        const n = (kept + over) >> 1
        try { await m.exec('UPDATE proven_tx_reqs SET history = ? WHERE txid = ?', JSON.stringify({ previous: 'x'.repeat(n) }), t); kept = n } catch (e) { assert.match(String(e), /too ?big/i); over = n }
      }
      assert.ok(kept > 0 && over < 8e6, `no largest history found: ${kept}`)
    }
    const tried = async t => { const r = await m.db.prepare('SELECT status, attempts FROM proven_tx_reqs WHERE txid = ?').bind(t).first(); return [r.status, r.attempts] }
    // One pass: its own answer, and the waiting requests it sent, in order.
    const pass = async waiting => {
      asks.length = 0
      const response = await m.mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', m.base), { method: 'POST' })
      const text = await response.text(); assert.equal(response.status, 200, text)
      return { ran: JSON.parse(text), sent: asks.filter(t => waiting.includes(t)) }
    }
    await check('m1 with more waiting requests than the send\'s 90 seconds hold, the pass runs its later tasks, a proof asked for and an abandoned draft\'s coin freed, and the requests not reached are unchanged', async () => {
      const waiting = await older(1, 6)
      const sent = await m.seed(20, false, 'unproven'), draft = await m.seed(21)
      await m.exec("UPDATE proven_tx_reqs SET status = 'unmined' WHERE txid = ?", sent.txid)
      await m.exec("UPDATE transactions SET updated_at = datetime('now', '-1 hour') WHERE transaction_id = ?", draft.childId)
      const before = await Promise.all(waiting.map(request))
      const p = await pass(waiting)
      assert.deepEqual(p.sent, waiting.slice(0, 4))
      for (const t of waiting.slice(0, 4)) { const r = await request(t); assert.deepEqual([r.status, r.attempts], ['unsent', 4]) }
      assert.deepEqual(await Promise.all(waiting.slice(4).map(request)), before.slice(4))
      assert.ok(asks.includes(sent.txid), 'no proof was asked for'); assert.equal(p.ran.proofs_checked, 1, JSON.stringify(p.ran))
      assert.equal(p.ran.abandoned_failed, 1, JSON.stringify(p.ran)); assert.equal((await m.row(draft)).tx_status, 'failed')
      const coin = await m.db.prepare('SELECT o.spendable, o.spent_by FROM outputs o JOIN transactions t ON t.transaction_id = o.transaction_id WHERE t.reference = ?').bind('parent-21').first()
      assert.deepEqual(coin, { spendable: 1, spent_by: null })
      await rest()
    })
    await check('m2 over three passes of the send\'s 90 seconds, its sends go to the least-tried requests first, then the oldest made: a request new to each pass is sent first in it', async () => {
      const waiting = await older(31, 6), made = []
      const next = async i => { made.push(await fresh(41 + i)); return (await pass([...waiting, ...made])).sent }
      assert.deepEqual(await next(0), [made[0], ...waiting.slice(0, 3)])
      assert.deepEqual(await next(1), [made[1], made[0], waiting[3], waiting[4]])
      assert.deepEqual(await next(2), [made[2], made[1], made[0], waiting[5]])
      await rest()
    })
    await check('m4 a request whose stored BEEF the store does not answer for has an attempt counted, and it waits', async () => {
      const [held] = await older(96, 1), before = await request(held)
      const { id } = await m.db.prepare('SELECT proven_tx_req_id AS id FROM proven_tx_reqs WHERE txid = ?').bind(held).first()
      silent.add(`/proven_tx_reqs/${id}/input_beef`)
      const p = await pass([held]), r = await request(held)
      assert.deepEqual(p.sent, []); assert.ok(p.ran.errors.some(e => e.includes('the stored BEEF')), JSON.stringify(p.ran))
      assert.deepEqual([r.status, r.attempts], ['unsent', 4]); assert.ok(r.updated_at > before.updated_at, r.updated_at)
      await rest()
    })
    // A request tried once, made before two others tried once.
    const three = async from => {
      const made = []
      for (let i = 0; i < 3; i++) made.push(await wait(from + i, 1, `2026-01-01T00:00:0${i}.000Z`))
      return made
    }
    await check('m5 a request whose row has no room for a note does not stop those behind it: the pass says so, its attempt is counted, and it sinks behind a request tried less', async () => {
      const [full, ...behind] = await three(101)
      await fill(full)
      const p = await pass([full, ...behind])
      assert.deepEqual(p.sent, [full, ...behind]); assert.equal(p.ran.send_errors, 3, JSON.stringify(p.ran))
      assert.ok(p.ran.errors.some(e => e.startsWith(`${full}: its send not recorded`)), JSON.stringify(p.ran.errors))
      for (const t of [full, ...behind]) assert.deepEqual(await tried(t), ['unsent', 2])
      const later = await wait(104, 1, '2026-01-01T00:00:09.000Z')
      assert.deepEqual((await pass([full, ...behind, later])).sent, [later, full, ...behind])
      assert.deepEqual(await tried(full), ['unsent', 3])
      await rest()
    })
    await check('m6 a request none of whose writes is kept does not stop those behind it, and the pass says its attempt is not counted', async () => {
      const [shut, ...behind] = await three(111)
      await m.exec(`CREATE TRIGGER fixture_shut BEFORE UPDATE ON proven_tx_reqs WHEN OLD.txid = '${shut}' BEGIN SELECT RAISE(ABORT, 'fixture: shut'); END`)
      try {
        const p = await pass([shut, ...behind])
        assert.deepEqual(p.sent, [shut, ...behind]); assert.ok(p.ran.errors.some(e => e.includes('attempt not counted')), JSON.stringify(p.ran.errors))
        assert.deepEqual(await tried(shut), ['unsent', 1])
        for (const t of behind) assert.deepEqual(await tried(t), ['unsent', 2])
      } finally { await m.exec('DROP TRIGGER fixture_shut') }
      await rest()
    })
    await check('m7 a request a node holds whose row has no room for the take: the pass says so, its attempt is counted, and those behind it are sent', async () => {
      const [full, ...behind] = await three(121)
      await fill(full); held.add(full)
      const p = await pass([full, ...behind])
      assert.deepEqual(p.sent, [full, ...behind]); assert.ok(p.ran.errors.some(e => e.startsWith(`${full}: its take not recorded`)), JSON.stringify(p.ran.errors))
      for (const t of [full, ...behind]) assert.deepEqual(await tried(t), ['unsent', 2])
      await rest()
    })
    await check('m8 a pass begun in the first minute of the day whose sends take more than a minute runs the tasks of that minute: an old request is purged and a nosend one is looked for', async () => {
      const clear = () => m.exec('DELETE FROM proven_tx_reqs')
      await clear()
      // One ask moves the clock to a second past the next midnight, UTC.
      const [mover] = await older(131, 1), now = Date.now() + ahead
      step = 86400000 - now % 86400000 + 1000
      await pass([mover]); await clear()
      const begun = new Date(Date.now() + ahead)
      assert.deepEqual([begun.getUTCHours(), begun.getUTCMinutes()], [0, 0], begun.toISOString())
      const waiting = await older(141, 4), nosend = await m.seed(150)
      await m.exec("UPDATE proven_tx_reqs SET status = 'nosend' WHERE txid = ?", nosend.txid)
      await m.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status, updated_at) VALUES (?, ?, 'invalid', datetime('now', '-60 days'))", 'ab'.repeat(32), Buffer.from([0]))
      urls.length = 0
      const p = await pass(waiting)
      assert.deepEqual(p.sent, waiting); assert.ok(new Date(Date.now() + ahead).getUTCMinutes() > 0, 'the sends took less than a minute')
      assert.equal(p.ran.purged, 1, JSON.stringify(p.ran)); assert.ok(urls.some(u => u.includes(nosend.txid)), 'the nosend request was not looked for')
    })
    await check('m9 requests the network does not know, put back among the waiting ones by the pass\'s proof task, keep their attempts: a request tried once and made after them is sent first in the next pass', async () => {
      await m.exec('DELETE FROM proven_tx_reqs')
      const back = await older(161, 5), known = await m.seed(170, false, 'unproven')
      for (const t of [...back, known.txid]) await m.exec("UPDATE proven_tx_reqs SET status = 'unmined' WHERE txid = ?", t)
      held.add(known.txid)
      await pass([])
      for (const t of back) assert.deepEqual(await tried(t), ['unsent', 3])
      const mine = await wait(171, 1, new Date(Date.now() + ahead + 1000).toISOString())
      assert.deepEqual((await pass([...back, mine])).sent, [mine, ...back.slice(0, 3)])
      assert.deepEqual(await tried(mine), ['unsent', 2])
      assert.deepEqual(await Promise.all(back.map(tried)), [4, 4, 4, 3, 3].map(n => ['unsent', n]))
    })
  } finally { await m.mf.dispose() }
}
console.log(`Answer Worker witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
