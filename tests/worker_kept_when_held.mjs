// What the store holds of a received payment, on the compiled Worker, fully local: the payment is
// written when a node holds it, on a mined word, or on a checked proof, and not before. Before and
// after each call every row of every table, every object of the bucket and every entry of the
// key-value store is read. A call answered not judged or refused leaves the tables and the bucket
// as they were, and in the key-value store what the session of any call leaves. The broadcaster's
// stub reads the tables too, when it is asked: nothing of the payment is there yet.
// Nothing leaves this process. No deploy.
//
// worker-build --release
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js \
// BSV_SDK_MODULE=<@bsv/sdk>/dist/esm/mod.js node tests/worker_kept_when_held.mjs
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
import { postedTxid } from './support/posted_txid.mjs'
const { Miniflare } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')
const { AuthFetch, ProtoWallet, PrivateKey } = await import(process.env.BSV_SDK_MODULE ?? '@bsv/sdk')
const KEY = 'fixture-monitor'
const sha = b => createHash('sha256').update(b).digest()
const hash = b => sha(sha(b))
const display = b => Buffer.from(b).reverse().toString('hex')
const txid = b => display(hash(b))
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b }
const sats = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }
const out = (value, script) => Buffer.concat([sats(value), script.length < 0xfd ? Buffer.from([script.length]) : Buffer.concat([Buffer.from([0xfd]), u32(script.length).subarray(0, 2)]), script])
const OP_TRUE = Buffer.from([0x51])
const raw = (prev, marker, outputs) => Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([outputs.length]), ...outputs, u32(marker)])
// A BEEF V2 head with one bump: `tx` alone in a block at `height` (its root is its txid).
const bumped = (tx, height) => Buffer.concat([u32(0xefbe0002), Buffer.from([1, 0xfe]), u32(height), Buffer.from([1, 1, 0, 2]), hash(tx)])
const roots = new Map()
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

// `said`: the broadcaster's answer (seen; accepted, with no node's word; silent, its stream open
// and empty; invalid; double; policy; down; fault, its connection broken); `turns`: the answers of
// the next calls, before `said`. `holds`: the txids the second source knows. `asked`: at each
// submission, the rows of the payments' tables. A payment at rest is submitted to ARC, which answers
// by `said` as well: a node's word, no node's word, or, at any other, no answer; while `arcWord` is
// set, its status `says`, naming the transaction `names`.
let said = 'seen', turns = [], arcWord = null, db = null
const holds = new Set(), asked = [], logs = []
let arcSends = 0
const PAYMENT_TABLES = ['transactions', 'outputs', 'output_baskets', 'proven_tx_reqs', 'tx_labels', 'output_tags']
const count = async t => (await db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).first()).n
const counts = async () => { const n = {}; for (const t of PAYMENT_TABLES) n[t] = await count(t); return n }
const mf = new Miniflare({ modules: true, scriptPath: resolve('build/worker/shim.mjs'),
  modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
  compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
  handleStructuredLogs: ({ message }) => { logs.push(String(message).trim()) },
  bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), MONITOR_TRIGGER_KEY: KEY, BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', BEEF_AT_REST_BUCKET: 'fixture-beefs' },
  d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS', 'BEEF_AT_REST'],
  outboundService: async request => {
    const url = new URL(request.url)
    if (url.host === 'arcade.test' && request.method === 'POST') {
      await request.arrayBuffer()
      asked.push(await counts())
      if (said === 'invalid') return json({ error: 'local fixture structural refusal' }, 400)
      if (said === 'policy') return json({ error: 'transaction failed validation', reason: 'local fixture policy refusal 465', status: 465, title: 'fixture' }, 400)
      if (said === 'down') return json({ error: 'local fixture outage' }, 503)
      if (said === 'fault') throw new Error('fixture: the connection is broken')
      return json({ txStatus: 'RECEIVED' }, 202)
    }
    if (url.host.startsWith('arc.') && request.method === 'POST') {
      arcSends++
      const body = Buffer.from(await request.arrayBuffer())
      asked.push(await counts())
      const txStatus = { seen: 'SEEN_ON_NETWORK', accepted: 'ANNOUNCED_TO_NETWORK' }[said]
      if (arcWord) return json({ txid: arcWord.names, txStatus: arcWord.says })
      if (txStatus) return json({ txid: postedTxid(body), txStatus })
    }
    if (url.host === 'arcade.test' && url.pathname === '/events') {
      const word = turns.shift() ?? said
      const headers = { 'content-type': 'text/event-stream' }
      if (word === 'silent') return new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(': open\n\n')) } }), { headers })
      const txStatus = { seen: 'SEEN_ON_NETWORK', double: 'DOUBLE_SPEND_ATTEMPTED' }[word] ?? 'ACCEPTED_BY_NETWORK'
      return new Response(`data: ${JSON.stringify({ txid: url.searchParams.get('callbackToken'), txStatus })}\n\n`, { headers })
    }
    if (url.host === 'arcade.test' && url.pathname === '/policy') return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 } } })
    if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
      const height = Number(url.searchParams.get('height'))
      return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
    }
    if (url.host === 'api.whatsonchain.com' && request.method === 'POST' && url.pathname.endsWith('/txs/status')) return json(JSON.parse(await request.text()).txids.map(t => holds.has(t) ? { txid: t } : { txid: t, error: 'unknown' }))
    return new Response('not found', { status: 404 })
  } })
let failed = 0, ran = 0
const check = async (name, f) => { ran++; said = 'seen'; turns = []; arcWord = null; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }
try {
  const base = await mf.ready
  db = await mf.getD1Database('DB')
  const blobs = await mf.getR2Bucket('BLOBS'), atRest = await mf.getR2Bucket('BEEF_AT_REST'), kv = await mf.getKVNamespace('AUTH_SESSIONS')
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
  const exec = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).run()
  const all = async (sql, ...args) => (await db.prepare(sql).bind(...args).all()).results.map(r => ({ ...r }))
  let id = 0
  // A caller: its key's identity and its own session.
  const caller = () => {
    const key = PrivateKey.fromRandom(), client = new AuthFetch(new ProtoWallet(key))
    const rpc = async (method, params) => {
      const response = await client.fetch(new URL('/', base).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })
      assert.equal(response.status, 200)
      return JSON.parse(await response.text())
    }
    return { identity: key.toPublicKey().toString(), rpc }
  }
  const signedIn = async () => {
    const c = caller()
    const r = await c.rpc('findOrInsertUser', [c.identity]); assert.ok(r.result, JSON.stringify(r))
    return { ...c, user: r.result.user.userId }
  }
  const entries = async () => {
    const names = []
    let cursor
    do { const page = await kv.list({ cursor }); names.push(...page.keys.map(k => k.name)); cursor = page.list_complete ? null : page.cursor } while (cursor)
    return names.sort()
  }
  // Every row of every table (but those named) and the bucket's objects.
  const store = async (...but) => {
    const tables = (await all("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' ORDER BY name")).map(t => t.name)
    assert.ok(tables.length >= 15, tables.join())
    const held = {}
    for (const t of tables.filter(t => !but.includes(t))) held[t] = JSON.stringify(await all(`SELECT * FROM ${t}`))
    const { objects, truncated } = await blobs.list(); assert.ok(!truncated)
    return { ...held, objects: objects.map(o => `${o.key} ${o.etag}`) }
  }
  const a = await signedIn(), b = await signedIn()
  await a.rpc('makeAvailable', [])
  const sender = PrivateKey.fromRandom().toPublicKey().toString()
  const BIG = Buffer.concat([Buffer.from([0x00, 0x6a, 0x4d, 0x88, 0x13]), Buffer.alloc(5000, 0x5a)])
  // A payment of `outputs` outputs over a funding proven at 800000 + n; `large`: past the D1 line;
  // `between`: over an ancestor with no proof, `ancestor` its txid, that spends the funding.
  let nth = 0
  const make = ({ outputs = 1, large = false, between = false } = {}) => {
    const n = nth += 10
    const funding = raw(Buffer.alloc(32, n % 251 + 1), n, [out(1000 * outputs, OP_TRUE)])
    const ancestor = between ? raw(hash(funding), n + 2, [out(1000 * outputs, OP_TRUE)]) : null
    const subject = raw(hash(ancestor ?? funding), n + 1, [...Array.from({ length: outputs }, () => out(1000, OP_TRUE)), ...(large ? [out(0, BIG)] : [])])
    roots.set(800000 + n, txid(funding))
    const atomic = Buffer.concat([u32(0x01010101), hash(subject), bumped(funding, 800000 + n), Buffer.from([ancestor ? 3 : 2, 1, 0]), funding, ...(ancestor ? [Buffer.from([0]), ancestor] : []), Buffer.from([0]), subject])
    return { n, subject, atomic, t: txid(subject), ancestor: ancestor && txid(ancestor) }
  }
  const pay = (p, index = 0) => ({ outputIndex: index, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(`k${p.n + index}`).toString('base64'), senderIdentityKey: sender } })
  const shelf = index => ({ outputIndex: index, protocol: 'basket insertion', insertionRemittance: { basket: 'a shelf', customInstructions: 'fixture instructions', tags: ['a tag'] } })
  const WORDS = 'a description of the call'
  const call = (who, args, outputs) => who.rpc('internalizeAction', [{ identityKey: '' }, { ...args, outputs, description: WORDS, labels: ['a label of the call'], seekPermission: false }])
  const present = (who, p, outputs = [pay(p)], atomic = p.atomic) => call(who, { tx: atomic.toString('hex') }, outputs)
  const presentAtRest = async (who, p, outputs = [pay(p)]) => {
    const r2Key = `fixture/${who.identity}/${p.n}.beef`
    const object = await atRest.put(r2Key, new Uint8Array(p.atomic), { customMetadata: { 'recipient-identity-key': who.identity } })
    return call(who, { beefAtRest: { r2Key, size: p.atomic.length, etag: object.etag, bucket: 'fixture-beefs' } }, outputs)
  }
  const balance = async who => (await who.rpc('getBalance', [{ identityKey: '' }, { basket: 'default' }])).result.balance
  const pass = async () => { const r = await mf.dispatchFetch(new URL(`/monitor/run?key=${KEY}`, base), { method: 'POST' }); const text = await r.text(); assert.equal(r.status, 200, text); return JSON.parse(text) }
  const NOT_KEPT = 'Nothing of the payment is kept here until a node holds it: present the same payment again, and do not pay a second time.'
  const notJudged = (r, t) => {
    assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602); assert.equal(r.error.parameter, 'tx')
    assert.deepEqual(r.error.data, { code: 'ERR_NOT_JUDGED', cause: 'other', txid: t, input: null, handedToBroadcaster: true })
    assert.equal(r.error.message, `Transaction ${t} is not judged: the network is not known to hold it yet. ${NOT_KEPT}`)
  }
  const refused = (r, t, refusal) => {
    assert.ok(r.error, JSON.stringify(r)); assert.equal(r.error.code, -32602)
    assert.deepEqual(r.error.data, { code: 'ERR_TX_REFUSED', txid: t, refusal, handedToBroadcaster: true })
    assert.equal(r.error.message, `Transaction ${t} was refused at this time. ${NOT_KEPT}`)
  }
  // The Worker's own line for an answer not judged or refused: one, of four members.
  const lineOf = async (t, word, from) => {
    const lines = () => logs.slice(from).filter(l => l.startsWith('internalize.uncredited'))
    for (let i = 0; i < 40 && lines().length === 0; i++) await balance(b)
    assert.equal(lines().length, 1, JSON.stringify(lines()))
    assert.match(lines()[0], new RegExp(`^internalize\\.uncredited txid=${t} word=${word} handed_on=true at=[0-9T:.+-]+Z?$`))
  }
  // What the session of a call adds to the key-value store, from a call that writes nothing else.
  const sessionAdds = async who => { const n = (await entries()).length; await balance(who); return (await entries()).length - n }
  // `f`, a call answered with nothing kept: the tables, the bucket and the key-value store after it.
  const keepsNothing = async (who, t, word, f, { but = [], session = true } = {}) => {
    const adds = session ? await sessionAdds(who) : 0
    const before = await store(...but), keys = (await entries()).length, from = logs.length, sends = asked.length
    const rows = await counts()
    const r = await f()
    assert.deepEqual(await store(...but), before)
    if (session) assert.equal((await entries()).length - keys, adds, 'the key-value store')
    assert.ok((await entries()).every(k => !k.includes(t)), 'an entry names the payment')
    assert.ok(asked.length > sends, 'the broadcaster was not asked')
    for (const seen of asked.slice(sends)) assert.deepEqual(seen, rows, 'a row was written before the broadcaster was asked')
    await lineOf(t, word, from)
    return r
  }
  const rowsOf = async (who, t) => ({
    tx: await all('SELECT status, is_outgoing, satoshis, description, raw_tx IS NOT NULL AS raw FROM transactions WHERE txid = ? AND user_id = ?', t, who.user),
    out: await all('SELECT vout, satoshis, spendable, change, spent_by FROM outputs WHERE txid = ? AND user_id = ? ORDER BY vout', t, who.user),
    req: (await all('SELECT status, history FROM proven_tx_reqs WHERE txid = ?', t)).map(r => ({ status: r.status, taken: JSON.parse(r.history).broadcastTaken?.by ?? null })),
    labels: (await all('SELECT l.label FROM tx_labels l JOIN tx_labels_map m ON m.tx_label_id = l.tx_label_id JOIN transactions t ON t.transaction_id = m.transaction_id WHERE t.txid = ? AND t.user_id = ?', t, who.user)).map(l => l.label),
  })
  const CREDITED = { tx: [{ status: 'unproven', is_outgoing: 0, satoshis: 1000, description: WORDS, raw: 1 }], out: [{ vout: 0, satoshis: 1000, spendable: 1, change: 1, spent_by: null }], req: [{ status: 'unmined', taken: 'internalizeAction' }], labels: ['a label of the call'] }
  const FIRST = t => ({ accepted: true, isMerge: false, txid: t, satoshis: 1000, sendWithResults: null, notDelayedResults: null })
  const creditedFirst = async (who, p, f) => {
    const before = await balance(who), rows = await counts(), sends = asked.length
    const r = await f()
    assert.deepEqual(r.result, FIRST(p.t), JSON.stringify(r))
    for (const seen of asked.slice(sends)) assert.deepEqual(seen, rows, 'a row was written before the broadcaster was asked')
    assert.deepEqual(await rowsOf(who, p.t), CREDITED); assert.equal(await balance(who), before + 1000)
  }
  const mergesOnce = async (who, p, f) => {
    const before = await balance(who), r = await f()
    assert.ok(r.result, JSON.stringify(r)); assert.deepEqual([r.result.accepted, r.result.isMerge, r.result.txid, r.result.satoshis], [true, true, p.t, 0])
    assert.deepEqual(await rowsOf(who, p.t), CREDITED); assert.equal(await balance(who), before)
  }
  const waiting = []
  const uncredited = make(), refusedOne = make(), quiet = make()

  await check('a, c, e: a payment no node takes is not judged, handed to the broadcaster, and nothing of it is stored; presented again once a node holds it, an ordinary first credit; presented again after that, a merge', async () => {
    const p = make()
    for (let k = 0; k < 2; k++) { said = 'accepted'; notJudged(await keepsNothing(a, p.t, 'none', () => present(a, p)), p.t) }
    said = 'seen'
    await creditedFirst(a, p, () => present(a, p))
    await mergesOnce(a, p, () => present(a, p))
    said = 'accepted'
    notJudged(await keepsNothing(a, uncredited.t, 'none', () => present(a, uncredited)), uncredited.t); waiting.push(uncredited)
  })
  await check('a: a payment with a wallet payment, and a basket insertion with a new basket and a tag: not judged, and no basket, tag or label is stored', async () => {
    const p = make({ outputs: 2 }); said = 'accepted'
    notJudged(await keepsNothing(b, p.t, 'none', () => present(b, p, [pay(p), shelf(1)])), p.t)
    said = 'seen'
    const r = await present(b, p, [pay(p), shelf(1)]); assert.deepEqual(r.result, FIRST(p.t), JSON.stringify(r))
    assert.deepEqual((await rowsOf(b, p.t)).out.map(o => o.spendable), [1, 1])
  })
  for (const [mode, refusal] of [['invalid', 'invalidTx'], ['double', 'doubleSpend']]) {
    await check(`b: a payment the network refuses (${mode}) is refused, and nothing of it is stored; presented again once a node holds it, an ordinary first credit`, async () => {
      const p = mode === 'invalid' ? refusedOne : make(); said = mode
      refused(await keepsNothing(a, p.t, refusal, () => present(a, p)), p.t, refusal)
      if (mode === 'invalid') return waiting.push(p)
      said = 'seen'
      await creditedFirst(a, p, () => present(a, p))
    })
  }
  await check('d: a payment a node holds at the first call is credited in it, its rows written after the broadcaster is asked', async () => {
    const p = make()
    await creditedFirst(a, p, () => present(a, p))
    await mergesOnce(a, p, () => present(a, p))
  })
  await check('d: a payment the second source knows, the broadcaster without a node\'s word, is credited', async () => {
    const p = make(); said = 'accepted'; holds.add(p.t)
    await creditedFirst(a, p, () => present(a, p))
  })
  for (const mode of ['down', 'fault', 'policy']) {
    await check(`g: the broadcaster's answer is ${mode}: not judged, nothing stored; presented again once a node holds it, an ordinary first credit`, async () => {
      const p = mode === 'down' ? quiet : make(); said = mode
      notJudged(await keepsNothing(a, p.t, mode === 'policy' ? 'policy' : 'none', () => present(a, p)), p.t)
      if (mode === 'down') return waiting.push(p)
      said = 'seen'
      await creditedFirst(a, p, () => present(a, p))
    })
  }
  await check('g: the broadcaster takes the payment and stays silent for the whole wait: not judged, nothing stored', async () => {
    const p = make(); said = 'silent'
    notJudged(await keepsNothing(a, p.t, 'none', () => present(a, p)), p.t); waiting.push(p)
  })
  await check('a payment at rest past the D1 line is sent in the call: with no word, not judged and nothing stored; presented again once a node holds it, an ordinary first credit, and then a merge', async () => {
    const p = make({ large: true }); assert.ok(p.atomic.length > 4096); said = 'accepted'
    notJudged(await keepsNothing(a, p.t, 'none', () => presentAtRest(a, p)), p.t)
    said = 'seen'
    const before = await balance(a), sends = asked.length
    const r = await presentAtRest(a, p); assert.deepEqual(r.result, FIRST(p.t), JSON.stringify(r)); assert.equal(asked.length, sends + 1)
    assert.equal(await balance(a), before + 1000); assert.deepEqual((await rowsOf(a, p.t)).req, CREDITED.req)
    const again = await presentAtRest(a, p); assert.deepEqual([again.result?.isMerge, again.result?.satoshis], [true, 0], JSON.stringify(again))
  })
  for (const [where, large, submit] of [['inline, the first broadcaster down', false, present], ['at rest', true, presentAtRest]]) {
    await check(`a node's word is taken for the payment's own transaction, ${where}: an answer naming its ancestor, seen or refused, is no word for it: not judged, nothing stored; one naming the payment credits it, once`, async () => {
      const p = make({ large, between: true }), before = await balance(a); said = 'down'
      for (const says of ['SEEN_ON_NETWORK', 'DOUBLE_SPEND_ATTEMPTED', 'REJECTED']) {
        arcWord = { says, names: p.ancestor }
        const sends = arcSends
        notJudged(await keepsNothing(a, p.t, 'none', () => submit(a, p)), p.t); assert.equal(arcSends, sends + 1)
      }
      arcWord = { says: 'SEEN_ON_NETWORK', names: p.t }
      const r = await submit(a, p); assert.deepEqual(r.result, FIRST(p.t), JSON.stringify(r)); assert.equal(await balance(a), before + 1000)
      const again = await submit(a, p); assert.deepEqual([again.result?.isMerge, again.result?.satoshis], [true, 0], JSON.stringify(again)); assert.equal(await balance(a), before + 1000)
      assert.deepEqual((await rowsOf(a, p.t)).req, CREDITED.req)
    })
  }
  await check('a payment at rest the second source knows is credited, the broadcaster not asked', async () => {
    const p = make({ large: true }), sends = asked.length, before = await balance(a); holds.add(p.t); said = 'accepted'
    const r = await presentAtRest(a, p); assert.deepEqual(r.result, FIRST(p.t), JSON.stringify(r))
    assert.equal(asked.length, sends); assert.equal(await balance(a), before + 1000); assert.deepEqual((await rowsOf(a, p.t)).req, CREDITED.req)
  })
  await check('b: a payment whose payer holds it here unsent, refused by the broadcaster: refused, its member read from the payer\'s request, and every row as it was', async () => {
    const p = make(); said = 'invalid'
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'nosend', 1, 'the payer', ?, ?)", b.user, `payer-${p.n}`, p.t, p.subject)
    await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'nosend')", p.t, p.subject)
    const r = await keepsNothing(a, p.t, 'invalidTx', () => present(a, p))
    assert.deepEqual(r.error?.data, { code: 'ERR_TX_REFUSED', txid: p.t, refusal: 'unrecorded', handedToBroadcaster: true }, JSON.stringify(r))
  })
  await check('f: one user presents one payment twice at once when a node holds it: both accepted, credited once, one row of each kind, at most one answered as a first credit', async () => {
    const p = make(), before = await balance(a), rows = await counts(), sends = asked.length
    const answers = (await Promise.all([present(a, p), present(a, p)])).map(r => r.result ?? r)
    assert.deepEqual(answers.map(r => r.accepted), [true, true], JSON.stringify(answers))
    assert.ok(answers.filter(r => !r.isMerge).length <= 1, JSON.stringify(answers))
    assert.deepEqual(asked[sends], rows)
    assert.deepEqual(await rowsOf(a, p.t), CREDITED); assert.equal(await balance(a), before + 1000)
  })
  await check('f: one user presents one payment twice at once and a node\'s word reaches one call only: that one credits it, the other is not judged or a merge, and nothing is left beside the one credit', async () => {
    const p = make(), before = await balance(a); said = 'accepted'; turns = ['seen', 'accepted']
    const answers = await Promise.all([present(a, p), present(a, p)])
    assert.ok(answers.some(r => r.result?.accepted), JSON.stringify(answers))
    for (const r of answers) if (r.error) notJudged(r, p.t)
    assert.deepEqual(await rowsOf(a, p.t), CREDITED); assert.equal(await balance(a), before + 1000)
  })
  await check('f: two users of the server present one payment at once when a node holds it, each paid by its own output: each credited once, one request', async () => {
    const p = make({ outputs: 2 }), before = [await balance(a), await balance(b)]
    const answers = await Promise.all([present(a, p, [pay(p, 0)]), present(b, p, [pay(p, 1)])])
    for (const r of answers) assert.deepEqual(r.result, FIRST(p.t), JSON.stringify(r))
    assert.deepEqual([await balance(a), await balance(b)], before.map(n => n + 1000))
    for (const [who, vout] of [[a, 0], [b, 1]]) assert.deepEqual(await rowsOf(who, p.t), { ...CREDITED, out: [{ ...CREDITED.out[0], vout }] })
  })
  await check('f: two users present one payment at once and no node takes it: both not judged, nothing stored', async () => {
    const p = make({ outputs: 2 }), before = await store(); said = 'accepted'
    for (const r of await Promise.all([present(a, p, [pay(p, 0)]), present(b, p, [pay(p, 1)])])) notJudged(r, p.t)
    assert.deepEqual(await store(), before); waiting.push(p)
  })
  await check('h: a transaction already mined, presented with its proof, is credited on the proof, the broadcaster not asked', async () => {
    const p = make(), height = 900000 + p.n, before = await balance(a), sends = asked.length; said = 'invalid'
    roots.set(height, p.t)
    const proven = Buffer.concat([u32(0x01010101), hash(p.subject), bumped(p.subject, height), Buffer.from([1, 1, 0]), p.subject])
    const r = await present(a, p, [pay(p)], proven); assert.deepEqual(r.result, FIRST(p.t), JSON.stringify(r))
    assert.equal(asked.length, sends); assert.equal(await balance(a), before + 1000)
    assert.deepEqual(await rowsOf(a, p.t), { ...CREDITED, tx: [{ ...CREDITED.tx[0], status: 'completed' }], req: [{ status: 'unmined', taken: null }] })
  })
  await check('i: the monitor\'s pass after payments not judged and refused sends nothing for them and stores nothing of them', async () => {
    assert.ok(waiting.length >= 4, `${waiting.length}`)
    const before = {}
    for (const p of waiting) { before[p.t] = JSON.stringify(await rowsOf(a, p.t)); assert.equal((await rowsOf(a, p.t)).req.length, 0) }
    const sends = [asked.length, arcSends]; said = 'seen'
    await pass()
    assert.deepEqual([asked.length, arcSends], sends, 'the pass sent a payment')
    for (const p of waiting) assert.equal(JSON.stringify(await rowsOf(a, p.t)), before[p.t])
  })
  await check('j: a caller\'s first call of all, a payment no node takes: its own users row is written, and nothing else', async () => {
    const p = make(), c = caller(), users = await all('SELECT * FROM users ORDER BY user_id'); said = 'accepted'
    notJudged(await keepsNothing(c, p.t, 'none', () => present(c, p), { but: ['users'], session: false }), p.t)
    const after = await all('SELECT * FROM users ORDER BY user_id')
    assert.deepEqual(after.slice(0, -1), users); assert.equal(after.at(-1).identity_key, c.identity)
  })
  // A payment the store holds without credit: its rows, its request `status`.
  const stored = async status => {
    const p = make(), at = '2026-12-01T00:00:00.000+00:00'
    const basket = (await all("SELECT basket_id FROM output_baskets WHERE user_id = ? AND name = 'default'", a.user))[0].basket_id
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, satoshis, description, txid, raw_tx, input_beef, created_at, updated_at) VALUES (?, ?, 'unproven', 0, 1000, 'held', ?, ?, ?, ?, ?)", a.user, `held-${p.n}`, p.t, p.subject, p.atomic, at, at)
    const tx = (await all('SELECT transaction_id FROM transactions WHERE txid = ?', p.t))[0].transaction_id
    await exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable, change, derivation_prefix, derivation_suffix, sender_identity_key, created_at, updated_at) VALUES (?, ?, ?, 0, 1000, 'storage', 'receive', 'P2PKH', ?, ?, 0, 1, 'cHJlZml4', ?, ?, ?, ?)", a.user, tx, basket, p.t, OP_TRUE, Buffer.from(`k${p.n}`).toString('base64'), sender, at, at)
    await exec("INSERT INTO proven_tx_reqs (txid, status, raw_tx, input_beef, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)", p.t, status, p.subject, p.atomic, at, at)
    return p
  }
  await check('a payment the store holds without credit, presented again while no node holds it: not judged, every stored row as it was, nothing added; once a node holds it, credited once as a first credit', async () => {
    const p = await stored('unmined'); said = 'accepted'
    const before = await store()
    const r = await present(a, p)
    assert.deepEqual(r.error?.data, { code: 'ERR_NOT_JUDGED', cause: 'other', txid: p.t, input: null, handedToBroadcaster: true }, JSON.stringify(r))
    assert.match(r.error.message, /The payment is on record and is not credited: /)
    assert.deepEqual(await store(), before)
    said = 'seen'
    await creditedFirst(a, p, () => present(a, p))
    await mergesOnce(a, p, () => present(a, p))
  })
  await check('a payment the store holds without credit, its request waiting: the monitor\'s send still offers it on a node\'s word', async () => {
    const p = await stored('unsent'), before = await balance(a); holds.add(p.t); said = 'accepted'
    await pass()
    const rows = await rowsOf(a, p.t)
    assert.deepEqual(rows.req, [{ status: 'unmined', taken: 'monitor' }]); assert.deepEqual(rows.out.map(o => o.spendable), [1]); assert.equal(await balance(a), before + 1000)
  })
} finally { await mf.dispose() }
console.log(`Kept-when-held Worker witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
