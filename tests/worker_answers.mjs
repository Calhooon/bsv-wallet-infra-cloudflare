// Local compiled-Worker witnesses of what the server says and what it writes:
// a createAction that names its inputs only, processAction's answer after its own send,
// the failed actions a caller can list, the members of a refusal's data, the record of
// a refusal, a payment presented again, and the ARC hosts asked.
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
const { Miniflare } = await import(process.env.MINIFLARE_MODULE)
const { AuthFetch, ProtoWallet, PrivateKey, Beef } = await import(process.env.BSV_SDK_MODULE)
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
const only = process.env.ONLY
const check = async (name, f) => { if (only && !name.match(only)) return; ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }
// The broadcaster stub: Arcade's answer to a submission and its verdict on the events
// stream, by `arcade`: accept (SEEN_ON_NETWORK), unverified (RECEIVED, no verdict),
// invalid (a 400 structural refusal), policy (a 400 with status 465), double (DOUBLE_SPEND_ATTEMPTED), echo (a 400
// structural refusal whose body carries the request's URL and headers). The second source
// knows the txids in `known`; ARC takes the monitor's send while `arcTakes`. While
// `arcPages`, any other ARC host answers every route 410 with a page of words, and
// arc.gorillapool.io takes a send after a short wait. `arcHosts` lists the ARC hosts asked.
let arcade = 'accept', posts = 0, arcTakes = false, arcPages = false
const arcHosts = []
const known = new Set()
const roots = new Map()
// The merkle paths ARC answers, by txid: `{ blockHeight, merklePath }`.
const arcProofs = new Map()
const w = await boot({ BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'true', BEEF_AT_REST_BUCKET: 'fixture-beefs', ARCADE_CALLBACK_TOKEN: 'fixture-callback' }, async request => {
  const url = new URL(request.url)
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
  if (url.host.startsWith('arc.')) arcHosts.push(url.host)
  if (arcPages && url.host.startsWith('arc.') && url.host !== 'arc.gorillapool.io') return new Response('a page: double spend txn-mempool-conflict txn-already-known mandatory-script-verify-flag-failed', { status: 410 })
  if (arcPages && url.host === 'arc.gorillapool.io' && url.pathname === '/v1/tx' && request.method === 'POST') {
    try { await request.arrayBuffer() } catch { /* cancelled */ }
    await new Promise(go => setTimeout(go, 300))
    return json({ txid: '', txStatus: 'SEEN_ON_NETWORK' })
  }
  if (url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)) {
    posts++
    if (arcade === 'policy') return json({ error: 'transaction failed validation', reason: 'local fixture policy refusal 465', status: 465, title: 'fixture' }, 400)
    if (arcade === 'invalid') return json({ error: 'local fixture structural refusal' }, 400)
    if (arcade === 'echo') return json({ error: 'local fixture structural refusal', request: { url: `${request.url}?callbackToken=fixture-callback`, headers: { ...Object.fromEntries(request.headers), authorization: 'Bearer fixture-bearer' } } }, 400)
    return json({ txStatus: 'RECEIVED' }, 202)
  }
  const asked = url.host.startsWith('arc.') && request.method === 'GET' && url.pathname.match(/^\/v1\/tx\/([0-9a-f]{64})$/)
  if (asked && arcProofs.has(asked[1])) return json({ txid: asked[1], txStatus: 'MINED', blockHash: 'cd'.repeat(32), ...arcProofs.get(asked[1]) })
  if (arcTakes && url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    try { await request.arrayBuffer() } catch { /* the race's loser, cancelled */ }
    return json({ txid: '', txStatus: 'SEEN_ON_NETWORK' })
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
  await check('n6 createAction names coins whose scripts pass the response bound together, none alone: refused before one is read, every coin given back', async () => {
    const script = Buffer.alloc(2000000, 0x51), coins = []
    for (const n of [6021, 6022, 6023]) {
      const c = await coinA(n, 1000); coins.push(c)
      await w.exec("UPDATE outputs SET locking_script = NULL, script_length = ?, change = 0, type = 'custom' WHERE txid = ?", script.length, c.txid)
      const { output_id: id } = await w.db.prepare('SELECT output_id FROM outputs WHERE txid = ?').bind(c.txid).first()
      await (await w.mf.getR2Bucket('BLOBS')).put(`outputs/${id}/locking_script`, new Uint8Array(script))
    }
    let status = null, r = null
    try { r = await createA(coins, 800, { namedInputsOnly: true }) } catch (e) { status = e.message }
    const rows = await Promise.all(coins.map(coinRowA))
    for (const row of rows) assert.deepEqual(row, { spendable: 1, spent_by: null }, `${status ?? JSON.stringify(r).slice(0, 200)}: a coin is left locked`)
    assert.match(status ?? JSON.stringify(r.error), /413/)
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
  // An AtomicBEEF of a fresh subject, its funding proven at 800000 + n and holding what its
  // outputs pay; B internalizes output `index`.
  const payment = (n, outputs = 1) => {
    const funding = raw(Buffer.alloc(32, n % 256), 0x51, n, 1, 1000 * outputs)
    const subject = raw(hash(funding), 0x51, n + 1, outputs)
    roots.set(800000 + n, Buffer.from(hash(funding)).reverse().toString('hex'))
    const atomic = Buffer.concat([u32(0x01010101), hash(subject), bumped(funding, 800000 + n), Buffer.from([2, 1, 0]), funding, Buffer.from([0]), subject])
    return { atomic, subject, t: txid(subject) }
  }
  const internalizeB = (n, atomic, index = 0) => rpcB('internalizeAction', [{ identityKey: '' }, { tx: atomic.toString('hex'), outputs: [{ outputIndex: index, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(`s${n + index}`).toString('base64'), senderIdentityKey: sender } }], description: 'a payment', labels: [], seekPermission: false }])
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
    await check(`r1 internalizeAction's own send refused (${mode}) and the second source does not know it: the request records the refusal (by internalizeAction, ${outcome}, the broadcaster's words, the second source's unknown)`, async () => {
      arcade = mode
      try {
        const { atomic, t } = payment(n)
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
    // A stored proof of the parent (after Chronicle): with no input BEEF the server judges only a coin whose proof it holds, its root confirmed.
    const parent = raw(Buffer.alloc(32, 6404 % 256), 0x00, 6404)
    await w.exec("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, 950000, 0, ?, ?, ?, ?)", txid(parent), '00'.repeat(32), txid(parent), bumped(parent, 950000).subarray(5), parent)
    roots.set(950000, txid(parent))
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
  await check('r5 a broadcaster refusal whose words carry a URL with its query and the request\'s headers: the record keeps the status word and the short reason alone; the error\'s text carries no more, and its data the refusal\'s member alone', async () => {
    arcade = 'echo'
    try {
      const n = 6406, { atomic, t } = payment(n)
      const r = await internalizeB(n, atomic)
      assert.ok(r.error, JSON.stringify(r))
      assert.deepEqual(r.error.data, { code: 'ERR_TX_REFUSED', txid: t, refusal: 'invalidTx' })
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
  // The library's own check of a bundle, its roots asked of the header stub's.
  const headers = { currentHeight: async () => 999999, isValidRootForHeight: async (root, height) => roots.get(height) === root }
  // `tx`'s proof, stored: alone in the block at `height`.
  const storeProof = async (tx, height) => {
    roots.set(height, txid(tx))
    await w.exec('INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, ?)', txid(tx), height, '00'.repeat(32), txid(tx), bumped(tx, height).subarray(5), tx)
  }
  const parentOf = n => raw(Buffer.alloc(32, n), 0x51, n)
  const bundleOf = async answer => {
    const beef = Beef.fromString(answer.beef)
    assert.equal(await beef.verify(headers, false), true, 'the bundle does not verify')
    return beef.txs.map(t => t.txid).sort()
  }
  await check('r8 getBeefForTxid answers an unproven transaction to its holders alone, null to any other user; a proven one to every user', async () => {
    const userOfB = (await w.db.prepare('SELECT user_id FROM users WHERE identity_key = ?').bind(keyB.toPublicKey().toString()).first()).user_id
    const s = await w.seed(6409, false, 'nosend')
    const ask = async (call, t) => { const r = await call('getBeefForTxid', [{}, { txid: t }]); assert.equal(r.error, undefined, JSON.stringify(r)); return r.result }
    await storeProof(parentOf(6409), 960409)
    const own = { txid: s.txid, rawTx: s.child.toString('hex'), merklePath: null, proven: false }
    const { beef, ...answered } = await ask(w.rpc, s.txid)
    assert.deepEqual(answered, own); if (beef) own.beef = beef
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
  const beefFor = (call, t) => call('getBeefForTxid', [{}, { txid: t }])
  await check('r11 a held, unproven transaction whose parent is mined is answered with a bundle the library verifies; a stranger is answered null', async () => {
    const s = await w.seed(6421, false, 'nosend')
    await storeProof(parentOf(6421), 960421)
    const r = await beefFor(w.rpc, s.txid); assert.ok(r.result, JSON.stringify(r))
    assert.deepEqual([r.result.rawTx, r.result.merklePath, r.result.proven], [s.child.toString('hex'), null, false])
    assert.ok(r.result.beef, 'the transfer alone')
    assert.deepEqual(await bundleOf(r.result), [s.txid, txid(parentOf(6421))].sort())
    const stranger = await beefFor(rpcB, s.txid); assert.equal(stranger.error, undefined); assert.equal(stranger.result, null)
  })
  // A chain of held, unproven transactions on one mined: its last, `n` steps above the mined one.
  const chain = async (marker, n) => {
    const first = raw(Buffer.alloc(32, marker), 0x51, marker); await storeProof(first, 960000 + marker)
    let last = first; const ids = [txid(first)]
    for (let i = 1; i <= n; i++) {
      last = raw(hash(last), 0x51, marker * 100 + i); ids.push(txid(last))
      await w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'nosend', 1, 'fixture', ?, ?)", userA, `chain-${marker}-${i}`, txid(last), last)
    }
    return ids
  }
  await check('r12 the bundle goes back through unproven transactions to the mined one, eleven steps at most; past them the call is refused ERR_BEEF_UNVERIFIED', async () => {
    const ids = await chain(431, 11), r = await beefFor(w.rpc, ids.at(-1))
    assert.ok(r.result, JSON.stringify(r)); assert.deepEqual(await bundleOf(r.result), [...ids].sort())
    const deeper = (await chain(432, 12)).at(-1), refused = await beefFor(w.rpc, deeper)
    assert.ok(refused.error, 'answered past the bound'); assert.equal(refused.error.code, -32602); assert.equal(refused.error.parameter, 'txid')
    assert.deepEqual(refused.error.data, { code: 'ERR_BEEF_UNVERIFIED', txid: deeper })
  })
  await check('r13 a held, unproven transaction resting on one neither held here nor known to the network is refused ERR_BEEF_UNVERIFIED, with no bundle; a stranger is answered null', async () => {
    const lone = raw(Buffer.alloc(32, 0xc3), 0x51, 6441)
    await w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, 'lone-6441', 'nosend', 1, 'fixture', ?, ?)", userA, txid(lone), lone)
    const r = await beefFor(w.rpc, txid(lone))
    assert.ok(r.error, 'answered'); assert.equal(r.error.code, -32602)
    assert.deepEqual(r.error.data, { code: 'ERR_BEEF_UNVERIFIED', txid: txid(lone) })
    assert.equal((await beefFor(rpcB, txid(lone))).result, null)
  })
  await check('r15 a held transaction whose stored bundle carries a mined one that spent its coin, and others it does not rest on: answered with what it rests on and the mined one, nothing else', async () => {
    const parent = parentOf(6461), S = raw(hash(parent), 0x51, 6462), rival = raw(hash(parent), 0x51, 6463), other = parentOf(6464), beside = raw(hash(other), 0x51, 6465)
    const proven = [parent, rival, other], bump = (t, i) => { roots.set(966461 + i, txid(t)); return bumped(t, 966461 + i).subarray(5) }
    const stored = Buffer.concat([u32(0xefbe0002), Buffer.from([3]), ...proven.map(bump), Buffer.from([4]), ...proven.map((t, i) => Buffer.concat([Buffer.from([1, i]), t])), Buffer.from([0]), beside])
    await w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, input_beef) VALUES (?, 'contested-6462', 'nosend', 1, 'fixture', ?, ?, ?)", userA, txid(S), S, stored)
    const r = await beefFor(w.rpc, txid(S)); assert.ok(r.result, JSON.stringify(r))
    assert.deepEqual(Beef.fromString(r.result.beef).txs.map(t => t.txid).sort(), [parent, S, rival].map(txid).sort())
  })
  await check('r14 a held transaction whose bundle passes the response bound is answered 413', async () => {
    const script = Buffer.alloc(4300000, 0x51), len = Buffer.from([0xfe, 0, 0, 0, 0]); len.writeUInt32LE(script.length, 1)
    const large = Buffer.concat([u32(1), Buffer.from([1]), Buffer.alloc(32, 0xc4), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), sats(1000), len, script, u32(6451)])
    const child = raw(hash(large), 0x51, 6452)
    roots.set(966451, txid(large))
    await w.exec("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, 966451, 0, ?, ?, ?, x'')", txid(large), '00'.repeat(32), txid(large), bumped(large, 966451).subarray(5))
    const { proven_tx_id: id } = await w.db.prepare('SELECT proven_tx_id FROM proven_txs WHERE txid = ?').bind(txid(large)).first()
    await (await w.mf.getR2Bucket('BLOBS')).put(`proven_txs/${id}/raw_tx`, new Uint8Array(large))
    await w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, 'large-6452', 'nosend', 1, 'fixture', ?, ?)", userA, txid(child), child)
    await assert.rejects(beefFor(w.rpc, txid(child)), /413 !== 200/)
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
  const refusedWith = (r, t, refusal) => {
    assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602, JSON.stringify(r))
    assert.deepEqual(r.error.data, { code: 'ERR_TX_REFUSED', txid: t, refusal }, JSON.stringify(r))
    return r.error.message
  }
  for (const [n, mode, refusal] of [[6501, 'invalid', 'invalidTx'], [6502, 'double', 'doubleSpend']]) {
    await check(`v1 a payment the network refuses (${mode}): the first presentation and the second (its own row failed) carry data.refusal ${refusal} and one message; the payment's rows stand, the transaction failed, its output not offered, its request invalid`, async () => {
      arcade = mode
      try {
        const { atomic, t } = payment(n)
        const first = refusedWith(await internalizeB(n, atomic), t, refusal)
        assert.match(first, REFUSED)
        const rows = async () => (await w.db.prepare('SELECT x.status, o.spendable, r.status AS request FROM transactions x JOIN outputs o ON o.transaction_id = x.transaction_id JOIN proven_tx_reqs r ON r.txid = x.txid WHERE x.txid = ?').bind(t).all()).results
        assert.deepEqual(await rows(), [{ status: 'failed', spendable: 0, request: 'invalid' }])
        assert.equal(refusedWith(await internalizeB(n, atomic), t, refusal), first)
        assert.deepEqual(await rows(), [{ status: 'failed', spendable: 0, request: 'invalid' }])
      } finally { arcade = 'accept' }
    })
  }
  await check('v2 a payment whose maker aborted it: data.refusal aborted and its message on both presentations', async () => {
    const n = 6503, { atomic, subject, t } = payment(n)
    await w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'nosend', 1, 'user A', ?, ?)", userA, `held-${n}`, t, subject)
    await w.exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'nosend')", t, subject)
    const a = await w.rpc('abortAction', [{}, { reference: `held-${n}` }]); assert.ok(a.result, JSON.stringify(a))
    for (let k = 0; k < 2; k++) assert.match(refusedWith(await internalizeB(n, atomic), t, 'aborted'), ABORTED)
  })
  for (const [n, status, refusal, message] of [[6504, 'invalid', 'unrecorded', UNRECORDED], [6505, 'doubleSpend', 'doubleSpend', REFUSED]]) {
    await check(`v3 a request marked ${status} with no record of why: data.refusal ${refusal} and its message on both presentations`, async () => {
      const { atomic, subject, t } = payment(n)
      await w.exec('INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, ?)', t, subject, status)
      for (let k = 0; k < 2; k++) assert.match(refusedWith(await internalizeB(n, atomic), t, refusal), message)
    })
  }
  // Payments presented at rest (past the D1 line), the second source not knowing them: held.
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
  const paid = (n, index) => ({ outputIndex: index, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(`s${n + index}`).toString('base64'), senderIdentityKey: sender } })
  const kept = index => ({ outputIndex: index, protocol: 'basket insertion', insertionRemittance: { basket: 'kept', customInstructions: 'fixture instructions' } })
  const plain = index => ({ outputIndex: index, protocol: 'basket insertion', insertionRemittance: { basket: 'plain' } })
  const presentAtRest = async (n, atomic, outputs, label = 'first') => {
    const key = `fixture/at-rest-${n}-${label}.beef`
    const object = await atRestBucket.put(key, new Uint8Array(atomic), { customMetadata: { 'recipient-identity-key': keyB.toPublicKey().toString() } })
    const before = posts
    const r = await rpcB('internalizeAction', [{ identityKey: '' }, { beefAtRest: { r2Key: key, size: atomic.length, etag: object.etag, bucket: 'fixture-beefs' }, outputs, description: 'outputs at rest', labels: [], seekPermission: false }])
    return { r, posts: posts - before }
  }
  const userB = (await w.db.prepare('SELECT user_id FROM users WHERE identity_key = ?').bind(keyB.toPublicKey().toString()).first()).user_id
  const rowsOf = async t => (await w.db.prepare('SELECT vout, spendable, change, custom_instructions IS NOT NULL AS kept FROM outputs WHERE txid = ? AND user_id = ? ORDER BY vout').bind(t, userB).all()).results.map(o => [o.vout, o.spendable, o.change, o.kept])
  await check('h1 a second presentation of a held payment at rest names a wallet payment, a basket insertion with instructions and one without: each new row is written by its INSERT held where the monitor frees it (the payment, the insertion with instructions), offered where not', async () => {
    const n = 6601, { atomic, t } = largePayment(n, 3)
    const first = await presentAtRest(n, atomic, [paid(n, 0)])
    assert.ok(first.r.result, JSON.stringify(first.r)); assert.equal(first.posts, 0)
    await w.exec('CREATE TABLE IF NOT EXISTS fixture_inserted (txid TEXT, vout INTEGER, spendable INTEGER)')
    await w.exec(`CREATE TRIGGER fixture_insert_seen AFTER INSERT ON outputs WHEN NEW.txid = '${t}' BEGIN INSERT INTO fixture_inserted VALUES (NEW.txid, NEW.vout, NEW.spendable); END`)
    let r
    try { r = await presentAtRest(n, atomic, [paid(n, 1), kept(2), plain(3)], 'again') } finally { await w.exec('DROP TRIGGER fixture_insert_seen') }
    assert.ok(r.r.result, JSON.stringify(r.r)); assert.deepEqual([r.r.result.accepted, r.r.result.isMerge], [true, true])
    const seen = (await w.db.prepare('SELECT vout, spendable FROM fixture_inserted WHERE txid = ? ORDER BY vout').bind(t).all()).results.map(o => [o.vout, o.spendable])
    assert.deepEqual(seen, [[1, 0], [2, 0], [3, 1]])
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 0], [1, 0], [2, 0], [3, 1]])
  })
  await check('h2 a held payment at rest presented again by its user as a basket insertion without instructions: not re-classed (mergeResults merged false), kept a wallet payment, and offered at the monitor\'s take', async () => {
    const n = 6602, { atomic, t } = largePayment(n)
    const first = await presentAtRest(n, atomic, [paid(n, 0)])
    assert.ok(first.r.result, JSON.stringify(first.r))
    assert.deepEqual(await rowsOf(t), [[0, 0, 1, 0]])
    const again = await presentAtRest(n, atomic, [plain(0)], 'again')
    assert.ok(again.r.result, JSON.stringify(again.r)); assert.equal(again.r.result.isMerge, true)
    assert.deepEqual(again.r.result.mergeResults, [{ outputIndex: 0, merged: false }])
    assert.deepEqual(await rowsOf(t), [[0, 0, 1, 0]])
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.deepEqual(await rowsOf(t), [[0, 1, 1, 0]])
  })
  await check('h3 a held payment at rest presented again as a basket insertion with instructions: re-classed (still freed by the monitor), merged', async () => {
    const n = 6603, { atomic, t } = largePayment(n)
    await presentAtRest(n, atomic, [paid(n, 0)])
    const again = await presentAtRest(n, atomic, [kept(0)], 'again')
    assert.ok(again.r.result, JSON.stringify(again.r)); assert.deepEqual(again.r.result.mergeResults, [{ outputIndex: 0, merged: true }])
    assert.deepEqual(await rowsOf(t), [[0, 0, 0, 1]])
  })
  // A payment presented again with no broadcast request writes one, as a first presentation does.
  const reqOf = async t => {
    const r = await w.db.prepare('SELECT status, history FROM proven_tx_reqs WHERE txid = ?').bind(t).first()
    return r ? { status: r.status, taken: !!JSON.parse(r.history || '{}').broadcastTaken } : null
  }
  const reqInsertErrs = t => w.exec(`CREATE TRIGGER fixture_req_insert_errs BEFORE INSERT ON proven_tx_reqs WHEN NEW.txid = '${t}' BEGIN SELECT RAISE(ABORT, 'fixture: the store errs'); END`)
  await check('x1 a payment at rest with no broadcast request, presented again: the request stands queued unsent and the answer is a first presentation\'s (sendWithResults unproven, notDelayedResults serviceError); the monitor\'s take offers it', async () => {
    const n = 6701, { atomic, t } = largePayment(n)
    await reqInsertErrs(t)
    let first
    try { first = await presentAtRest(n, atomic, [paid(n, 0)]) } finally { await w.exec('DROP TRIGGER fixture_req_insert_errs') }
    assert.ok(first.r.error, JSON.stringify(first.r)); assert.equal(await reqOf(t), null)
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 0]])
    const again = await presentAtRest(n, atomic, [paid(n, 0)], 'again')
    assert.ok(again.r.result, JSON.stringify(again.r)); assert.equal(again.posts, 0)
    assert.deepEqual([again.r.result.accepted, again.r.result.isMerge], [true, true])
    assert.deepEqual(answerOf(again), { swr: [[t, 'unproven']], ndr: [[t, 'serviceError']] })
    assert.deepEqual(await reqOf(t), { status: 'unsent', taken: false })
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 0]])
    arcTakes = true
    try { await monitorRun() } finally { arcTakes = false }
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 1]])
  })
  await check('x2 a payment with no broadcast request whose send gets no verdict, presented again when the broadcaster takes it: sent in the call, the request unmined with the take recorded, the output offered', async () => {
    const n = 6702, { atomic, t } = payment(n)
    await reqInsertErrs(t)
    arcade = 'unverified'
    let first
    try { first = await internalizeB(n, atomic) } finally { arcade = 'accept'; await w.exec('DROP TRIGGER fixture_req_insert_errs') }
    assert.ok(first.error, JSON.stringify(first)); assert.equal(await reqOf(t), null)
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 0]])
    const before = posts
    const again = await internalizeB(n, atomic)
    assert.ok(again.result, JSON.stringify(again)); assert.deepEqual([again.result.accepted, again.result.isMerge], [true, true])
    assert.equal(posts - before, 1, 'submissions in the call')
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 1]])
  })
  await check('x3 a merge onto a row whose request stands sends nothing and writes no request', async () => {
    const n = 6703, { atomic, t } = largePayment(n, 1)
    const first = await presentAtRest(n, atomic, [paid(n, 0)]); assert.ok(first.r.result, JSON.stringify(first.r))
    const again = await presentAtRest(n, atomic, [paid(n, 1)], 'again')
    assert.ok(again.r.result, JSON.stringify(again.r)); assert.equal(again.posts, 0)
    assert.deepEqual(answerOf(again), { swr: null, ndr: null })
    assert.deepEqual(await reqOf(t), { status: 'unsent', taken: false })
  })
  await check('x4 a payment with no broadcast request presented again, naming another output, while the broadcaster gives no answer: both outputs held, the request standing, nothing taken', async () => {
    const n = 6704, { atomic, t } = payment(n, 2)
    await reqInsertErrs(t)
    arcade = 'unverified'
    let first, again
    try {
      try { first = await internalizeB(n, atomic) } finally { await w.exec('DROP TRIGGER fixture_req_insert_errs') }
      assert.ok(first.error, JSON.stringify(first)); assert.equal(await reqOf(t), null)
      assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 0]])
      again = await internalizeB(n, atomic, 1)
    } finally { arcade = 'accept' }
    assert.ok(again.result, JSON.stringify(again)); assert.equal(again.result.isMerge, true)
    const req = await reqOf(t)
    assert.ok(req, 'no request'); assert.equal(req.taken, false)
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 0], [1, 0]])
  })
  // The payment `payment(n)` makes, presented with its own proof: alone in the block at
  // 950000 + n, a BUMP of its own and no other transaction.
  const provenPayment = n => {
    const { atomic, subject, t } = payment(n), height = 950000 + n, bump = bumped(subject, height)
    return { atomic, subject, t, height, path: bump.subarray(5),
      proven: Buffer.concat([u32(0x01010101), hash(subject), bump, Buffer.from([1, 1, 0]), subject]),
      mined: () => { roots.set(height, t); arcProofs.set(t, { blockHeight: height, merklePath: bump.subarray(5).toString('hex') }) } }
  }
  const txOf = async t => ({ ...(await w.db.prepare('SELECT status, proven_tx_id IS NOT NULL AS linked FROM transactions WHERE txid = ? AND user_id = ?').bind(t, userB).first()) })
  const reqsOf = async t => (await w.db.prepare('SELECT COUNT(*) AS n FROM proven_tx_reqs WHERE txid = ?').bind(t).first()).n
  const spendableOf = async t => (await rowsOf(t)).map(([v, s]) => [v, s])
  // The rows a first presentation holds before its broadcast request is written: the
  // transaction unproven, its output held, no request for its txid.
  const unfinished = async (n, p) => {
    await reqInsertErrs(p.t); arcade = 'unverified'
    try { const first = await internalizeB(n, p.atomic); assert.ok(first.error, JSON.stringify(first)) } finally { arcade = 'accept'; await w.exec('DROP TRIGGER fixture_req_insert_errs') }
    assert.deepEqual([await txOf(p.t), await reqOf(p.t), await spendableOf(p.t)], [{ status: 'unproven', linked: 0 }, null, [[0, 0]]])
    p.mined()
  }
  await check('x5 a payment with no broadcast request, presented again with its proof: one request stands when the answer is accepted, nothing is sent, and the monitor completes the row and offers its output', async () => {
    const n = 6801, p = provenPayment(n), before = posts
    await unfinished(n, p)
    const sent = posts, again = await internalizeB(n, p.proven)
    assert.ok(again.result, JSON.stringify(again)); assert.deepEqual([again.result.accepted, again.result.isMerge], [true, true])
    assert.equal(posts, sent, 'submissions in the call'); assert.ok(sent > before)
    assert.deepEqual(await reqOf(p.t), { status: 'unmined', taken: false }); assert.equal(await reqsOf(p.t), 1)
    assert.deepEqual(await spendableOf(p.t), [[0, 0]], 'offered before the row completes')
    const third = await internalizeB(n, p.proven)
    assert.ok(third.result, JSON.stringify(third)); assert.equal(await reqsOf(p.t), 1)
    await monitorRun()
    assert.deepEqual([await txOf(p.t), (await reqOf(p.t)).status, await spendableOf(p.t)], [{ status: 'completed', linked: 1 }, 'completed', [[0, 1]]])
    assert.equal(third.result.satoshis, 0, 'credited once')
  })
  await check('x6 the same where the proof of the txid is stored: the row is completed from it in the call, its output offered, no request written', async () => {
    const n = 6802, p = provenPayment(n)
    await unfinished(n, p)
    await w.exec('INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, ?)', p.t, p.height, 'cd'.repeat(32), p.t, p.path, p.subject)
    const again = await internalizeB(n, p.proven)
    assert.ok(again.result, JSON.stringify(again)); assert.equal(again.result.accepted, true)
    assert.deepEqual([await txOf(p.t), await reqOf(p.t), await spendableOf(p.t)], [{ status: 'completed', linked: 1 }, null, [[0, 1]]])
  })
  await check('x7 the same where the request cannot be written: the answer is an error, not accepted; the next presentation finishes it', async () => {
    const n = 6803, p = provenPayment(n)
    await unfinished(n, p)
    await reqInsertErrs(p.t)
    let again
    try { again = await internalizeB(n, p.proven) } finally { await w.exec('DROP TRIGGER fixture_req_insert_errs') }
    assert.ok(again.error, JSON.stringify(again)); assert.equal(again.error.code, -32603); assert.equal(await reqOf(p.t), null)
    const next = await internalizeB(n, p.proven)
    assert.ok(next.result, JSON.stringify(next)); assert.deepEqual(await reqOf(p.t), { status: 'unmined', taken: false })
  })
  await check('x8 a merge with its proof onto a completed row, or onto one whose request stands, writes no request and moves neither row nor output', async () => {
    const n = 6804, p = provenPayment(n)
    p.mined(); arcade = 'unverified'
    try { const first = await internalizeB(n, p.atomic); assert.ok(first.result, JSON.stringify(first)) } finally { arcade = 'accept' }
    const state = async () => [await txOf(p.t), await reqOf(p.t), await reqsOf(p.t), await spendableOf(p.t)]
    const standing = await state(); assert.equal(standing[2], 1); assert.equal(standing[0].status, 'unproven')
    const again = await internalizeB(n, p.proven); assert.ok(again.result, JSON.stringify(again))
    assert.deepEqual(await state(), standing)
    await w.exec('DELETE FROM proven_tx_reqs WHERE txid = ?', p.t)
    await w.exec("UPDATE transactions SET status = 'completed' WHERE txid = ?", p.t)
    const completed = await state()
    const onto = await internalizeB(n, p.proven); assert.ok(onto.result, JSON.stringify(onto)); assert.equal(onto.result.isMerge, true)
    assert.deepEqual(await state(), completed)
  })
  // A row refused, or held on a refusal, while a merge onto it is in progress.
  for (const [n, name, moves] of [
    [6805, 'failed', t => `UPDATE outputs SET spendable = 0 WHERE txid = '${t}'; UPDATE proven_tx_reqs SET status = 'invalid' WHERE txid = '${t}'; UPDATE transactions SET status = 'failed' WHERE txid = '${t}';`],
    [6806, 'held on a refusal', t => `UPDATE outputs SET spendable = 0 WHERE txid = '${t}'; UPDATE proven_tx_reqs SET history = json_object('refusalHeld', json_object('when', 'now', 'answer', 'Transaction ${t} rejected by network (invalid tx): refused')) WHERE txid = '${t}';`],
  ]) await check(`x9 a merge onto a row that is ${name} when the call ends is answered the refusal, and the input it marked is given back`, async () => {
    const { atomic, subject, t } = payment(n), funding = raw(Buffer.alloc(32, n % 256), 0x51, n, 1, 1000)
    arcade = 'unverified'
    try { const first = await internalizeB(n, atomic); assert.ok(first.result, JSON.stringify(first)) } finally { arcade = 'accept' }
    assert.equal((await reqOf(t)).status, 'unmined')
    // The coin the payment spends is B's own.
    await w.exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'fixture', ?, ?)", userB, `funding-${n}`, txid(funding), funding)
    await w.exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, spendable, change) SELECT t.user_id, t.transaction_id, (SELECT basket_id FROM output_baskets b WHERE b.user_id = t.user_id AND b.name = 'default'), 0, 1000, 'storage', 'change', 'P2PKH', t.txid, 1, 1 FROM transactions t WHERE t.reference = ?", `funding-${n}`)
    assert.deepEqual(hash(funding), subject.subarray(5, 37))
    await w.exec(`CREATE TRIGGER fixture_refused AFTER UPDATE OF description ON transactions WHEN NEW.txid = '${t}' BEGIN ${moves(t)} END`)
    let again
    try { again = await internalizeB(n, atomic) } finally { await w.exec('DROP TRIGGER fixture_refused') }
    assert.ok(again.error, JSON.stringify(again)); assert.equal(again.error.data.code, 'ERR_TX_REFUSED', JSON.stringify(again))
    assert.deepEqual({ ...(await w.db.prepare('SELECT spendable, spent_by FROM outputs WHERE txid = ? AND user_id = ?').bind(txid(funding), userB).first()) }, { spendable: 1, spent_by: null })
  })
  // A `nosend` row of the caller's with no request for its txid: an own action cut before its
  // request was written.
  await check('x10 a payment presented again with its proof onto a row not sent and with no request, that call cut before the request is written: the next answer is accepted with the row completed or a request standing, and the output is offered in the end', async () => {
    const n = 6810, p = provenPayment(n)
    await unfinished(n, p)
    await w.exec("UPDATE transactions SET status = 'nosend' WHERE txid = ?", p.t)
    await reqInsertErrs(p.t)
    let cut
    try { cut = await internalizeB(n, p.proven) } finally { await w.exec('DROP TRIGGER fixture_req_insert_errs') }
    assert.ok(cut.error, JSON.stringify(cut)); assert.equal(await reqOf(p.t), null)
    const next = await internalizeB(n, p.proven)
    assert.ok(next.result, JSON.stringify(next)); assert.equal(next.result.accepted, true)
    assert.ok((await txOf(p.t)).linked === 1 || (await reqOf(p.t)), `accepted with ${JSON.stringify([await txOf(p.t), await reqOf(p.t), await spendableOf(p.t)])}`)
    assert.equal(await reqsOf(p.t), 1)
    await monitorRun()
    assert.deepEqual([await txOf(p.t), (await reqOf(p.t)).status, await spendableOf(p.t)], [{ status: 'completed', linked: 1 }, 'completed', [[0, 1]]])
  })
  // The call that writes the request is answered no verdict, a policy refusal, or queues it,
  // and the row and its request are failed by another call before it ends.
  for (const [n, how] of [[6811, 'no verdict'], [6812, 'a policy refusal'], [6813, 'queued']]) {
    await check(`x11 a payment with no broadcast request presented again, its send ${how}, and the row failed by another call before this one ends: answered the refusal, never accepted`, async () => {
      const queued = how === 'queued', { atomic, t } = queued ? largePayment(n) : payment(n)
      const present = async label => queued ? (await presentAtRest(n, atomic, [paid(n, 0)], label)).r : internalizeB(n, atomic)
      await reqInsertErrs(t); arcade = 'unverified'
      try { const first = await present('first'); assert.ok(first.error, JSON.stringify(first)) } finally { arcade = 'accept'; await w.exec('DROP TRIGGER fixture_req_insert_errs') }
      assert.equal(await reqOf(t), null)
      // The other call's writes, once this call has written its request and gone on.
      await w.exec(`CREATE TRIGGER fixture_failed AFTER ${{ queued: 'INSERT', 'a policy refusal': 'UPDATE OF history', 'no verdict': 'UPDATE OF input_beef' }[how]} ON proven_tx_reqs WHEN NEW.txid = '${t}' AND NEW.status <> 'invalid' BEGIN UPDATE outputs SET spendable = 0 WHERE txid = '${t}'; UPDATE transactions SET status = 'failed' WHERE txid = '${t}'; UPDATE proven_tx_reqs SET status = 'invalid' WHERE txid = '${t}'; END`)
      arcade = how === 'a policy refusal' ? 'policy' : 'unverified'
      let again
      try { again = await present('again') } finally { arcade = 'accept'; await w.exec('DROP TRIGGER fixture_failed') }
      assert.equal((await txOf(t)).status, 'failed', 'the fixture failed no row')
      assert.ok(again.error, JSON.stringify(again)); assert.equal(again.error.data.code, 'ERR_TX_REFUSED', JSON.stringify(again))
    })
  }
  await check('x12 a payment with no broadcast request presented again where its proof is stored, and the row failed by another call before this one ends: its output stays held, answered the refusal', async () => {
    const n = 6814, p = provenPayment(n)
    await unfinished(n, p)
    await w.exec('INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, ?)', p.t, p.height, 'cd'.repeat(32), p.t, p.path, p.subject)
    await w.exec(`CREATE TRIGGER fixture_failed AFTER UPDATE OF description ON transactions WHEN NEW.txid = '${p.t}' BEGIN UPDATE transactions SET status = 'failed' WHERE txid = '${p.t}'; END`)
    let again
    try { again = await internalizeB(n, p.proven) } finally { await w.exec('DROP TRIGGER fixture_failed') }
    assert.equal((await txOf(p.t)).status, 'failed'); assert.deepEqual(await spendableOf(p.t), [[0, 0]], 'the output of a failed transaction is offered')
    assert.equal(again.error?.data?.code, 'ERR_TX_REFUSED', JSON.stringify(again))
  })
  await check('a1 the monitor\'s send of a payment at rest asks arc.gorillapool.io alone, and it alone decides; a page that is not an ARC answer is no answer, whatever its words', async () => {
    const n = 6801, { atomic, t } = largePayment(n)
    const first = await presentAtRest(n, atomic, [paid(n, 0)]); assert.ok(first.r.result, JSON.stringify(first.r))
    assert.deepEqual(await reqOf(t), { status: 'unsent', taken: false })
    arcHosts.length = 0; arcPages = true
    try { await monitorRun() } finally { arcPages = false }
    assert.deepEqual([...new Set(arcHosts)], ['arc.gorillapool.io'])
    assert.deepEqual(await reqOf(t), { status: 'unmined', taken: true })
    assert.deepEqual((await rowsOf(t)).map(([v, s]) => [v, s]), [[0, 1]])
  })
  // END
} finally { await w.mf.dispose() }
console.log(`Answer Worker witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
