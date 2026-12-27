// Local compiled-Worker witness: a request whose own bytes cannot be read when it is acted
// on is left for a later pass, and the rest of its page is acted on. The bytes stored are
// longer than the store answers as hex. The send counts its try; the proof task and the
// recovery leave it as it is; none ends it, fails it or frees a coin of its. Every request
// the Worker makes is answered here; nothing leaves this process. No deploy.
//
// worker-build --release
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js node tests/worker_unread_request.mjs
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
const { Miniflare } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')
const sha = b => createHash('sha256').update(b).digest()
const hash = b => sha(sha(b))
const display = b => Buffer.from(b).reverse().toString('hex')
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b }
const HEIGHT = 900000, KEY = 'fixture-monitor', UNREADABLE = 1900000
// A two-leaf BRC-74 path: the transaction at offset 0 (flag 2), a sibling at offset 1.
const bump = (tx, height) => {
  const leaf = hash(tx), sibling = Buffer.alloc(32, 0x5a)
  return { path: Buffer.concat([Buffer.from([0xfe]), u32(height), Buffer.from([1, 2, 0, 2]), leaf, Buffer.from([1, 0]), sibling]), root: display(hash(Buffer.concat([leaf, sibling]))) }
}
const raw = (prev, marker) => Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), Buffer.from('e803000000000000', 'hex'), Buffer.from([1, 0x51]), u32(marker)])
// The transactions the broadcaster is sent, those mined, and each block's root.
const txs = new Map(), mined = new Map(), roots = new Map(), posted = []
const json = v => new Response(JSON.stringify(v), { headers: { 'content-type': 'application/json' } })
// The recovery runs in the first five of each ten minutes: the Worker's clock is moved to the second.
const ahead = (660000 - Date.now() % 600000) % 600000
const clocked = `import worker from './shim.mjs'
export * from './shim.mjs'
export default worker
const Real = Date
globalThis.Date = class extends Real {
  constructor(...args) { if (args.length) super(...args); else super(Real.now() + ${ahead}) }
  static now() { return Real.now() + ${ahead} }
}`
const mf = new Miniflare({ modules: true, script: clocked, scriptPath: resolve('build/worker/clocked.mjs'),
  modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
  compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
  bindings: { SERVER_PRIVATE_KEY: '11'.repeat(32), CHAINTRACKS_URL: 'https://headers.test', BROADCASTER: 'arc', MONITOR_TRIGGER_KEY: KEY },
  d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS'],
  outboundService: async request => {
    const url = new URL(request.url)
    if (url.host === 'headers.test' && url.pathname === '/currentHeight') return json({ status: 'success', value: HEIGHT + 100 })
    if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
      const height = Number(url.searchParams.get('height'))
      return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
    }
    if (url.host === 'api.whatsonchain.com' && url.pathname.endsWith('/txs/status')) return json((await request.json()).txids.map(txid => mined.has(txid) ? { txid, confirmations: 10 } : { txid }))
    if (url.host.startsWith('arc.') && request.method === 'POST') {
      const body = Buffer.from(await request.arrayBuffer())
      const [txid] = [...txs].find(([, tx]) => body.includes(tx)) ?? ['']
      if (!posted.includes(txid)) posted.push(txid)
      return json({ status: 200, title: 'OK', txid, txStatus: 'SEEN_ON_NETWORK' })
    }
    const proof = url.host.startsWith('arc.') && mined.get(url.pathname.split('/').pop())
    if (proof) return json({ txid: url.pathname.split('/').pop(), txStatus: 'MINED', blockHeight: proof.height, blockHash: 'cd'.repeat(32), merklePath: proof.path.toString('hex') })
    return new Response('not found', { status: 404 })
  },
})
let ran = 0, failed = 0
const check = async (name, f) => { ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }
try {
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
  const exec = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).run()
  await exec("INSERT INTO users (user_id, identity_key) VALUES (1, '02aa')")
  await exec("INSERT INTO output_baskets (basket_id, user_id, name) VALUES (1, 1, 'default')")
  // A user's transaction and its request, made `minutes` ago: the coin it spends (free where the
  // transaction is failed) and its change. Unreadable, its request's bytes are too long to answer.
  let n = 0
  const make = async ({ unreadable = false, status, action, minutes = 0, isMined = false }) => {
    const parent = raw(Buffer.alloc(32, 7), ++n), tx = raw(hash(parent), 1000 + n), txid = display(hash(tx)), height = HEIGHT + n
    txs.set(txid, tx)
    if (isMined) { const { path, root } = bump(tx, height); mined.set(txid, { path, height }); roots.set(height, root) }
    const made = new Date(Date.now() + ahead - minutes * 60000).toISOString(), free = action === 'failed'
    const own = bump(parent, HEIGHT - 1).path
    const ancestors = Buffer.concat([Buffer.from('0100beef', 'hex'), Buffer.from([1]), own, Buffer.from([1]), parent, Buffer.from([1, 0])])
    await exec("INSERT INTO transactions (transaction_id, user_id, reference, status, is_outgoing, description, txid) VALUES (?, 1, ?, 'completed', 0, 'fixture', ?)", 2 * n, `parent-${n}`, display(hash(parent)))
    await exec("INSERT INTO transactions (transaction_id, user_id, reference, status, is_outgoing, description, txid) VALUES (?, 1, ?, ?, 1, 'fixture', ?)", 2 * n + 1, `child-${n}`, action, txid)
    const output = "INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, change, txid, spendable, spent_by) VALUES (1, ?, 1, 0, 1000, 'storage', 'change', 'P2PKH', 1, ?, ?, ?)"
    await exec(output, 2 * n, display(hash(parent)), free ? 1 : 0, free ? null : 2 * n + 1)
    await exec(output, 2 * n + 1, txid, 0, null)
    await exec(`INSERT INTO proven_tx_reqs (txid, raw_tx, input_beef, status, created_at, updated_at) VALUES (?1, ${unreadable ? `zeroblob(${UNREADABLE})` : '?2'}, ?3, ?4, ?5, ?5)`, txid, unreadable ? null : tx, ancestors, status, made)
    return { txid, n }
  }
  // All that is held of it: its request, its transaction, its coin and its change.
  const held = async r => ({
    request: { ...await db.prepare('SELECT status, attempts, proven_tx_id, history, created_at, updated_at, LENGTH(raw_tx) AS size FROM proven_tx_reqs WHERE txid = ?').bind(r.txid).first() },
    transaction: { ...await db.prepare('SELECT status, proven_tx_id, updated_at FROM transactions WHERE transaction_id = ?').bind(2 * r.n + 1).first() },
    outputs: (await db.prepare('SELECT transaction_id, basket_id, spendable, spent_by, updated_at FROM outputs WHERE transaction_id IN (?, ?) ORDER BY transaction_id').bind(2 * r.n, 2 * r.n + 1).all()).results.map(o => ({ ...o })),
  })
  const status = async r => { const h = await held(r); return [h.request.status, h.transaction.status] }
  const pass = async () => {
    posted.length = 0
    const response = await mf.dispatchFetch(new URL(`/monitor/run?key=${KEY}`, base), { method: 'POST' })
    const text = await response.text()
    assert.equal(response.status, 200, text)
    return JSON.parse(text)
  }
  const clear = () => exec("UPDATE proven_tx_reqs SET status = 'nosend'")

  await check('the send: a request whose bytes are not read has its try counted, is named in the pass\'s errors and waits as it is; the rest of the page is sent', async () => {
    const unread = await make({ unreadable: true, status: 'unsent', action: 'sending', minutes: 3 })
    const rest = [await make({ status: 'unsent', action: 'sending', minutes: 2 }), await make({ status: 'unsent', action: 'sending', minutes: 1 })]
    const before = await held(unread), ran = await pass(), after = await held(unread)
    assert.deepEqual(posted, rest.map(r => r.txid)); assert.equal(ran.sent, 2, JSON.stringify(ran))
    for (const r of rest) assert.deepEqual(await status(r), ['unmined', 'unproven'])
    assert.equal(ran.errors.length, 1, JSON.stringify(ran.errors)); assert.ok(ran.errors[0].startsWith(`${unread.txid}: its request not read: `), ran.errors[0])
    assert.equal(after.request.attempts, before.request.attempts + 1)
    assert.deepEqual({ ...after, request: { ...after.request, attempts: 0, updated_at: '' } }, { ...before, request: { ...before.request, attempts: 0, updated_at: '' } })
    await clear()
  })
  await check('the proof task: a mined request whose bytes are not read is named in the pass\'s errors and left as it is; the rest of the page has its proof stored', async () => {
    const rest = await make({ status: 'unmined', action: 'unproven', minutes: 2, isMined: true })
    const unread = await make({ unreadable: true, status: 'unmined', action: 'unproven', minutes: 1, isMined: true })
    const before = await held(unread), ran = await pass()
    assert.equal(ran.proofs_found, 1, JSON.stringify(ran)); assert.deepEqual(await status(rest), ['completed', 'completed'])
    assert.equal(ran.errors.length, 1, JSON.stringify(ran.errors)); assert.ok(ran.errors[0].startsWith(`raw_tx(${unread.txid.slice(0, 8)}):`), ran.errors[0])
    assert.deepEqual(await held(unread), before)
    await clear()
  })
  await check('the recovery: requests whose bytes are not read, mined or held by the network, are named in the pass\'s errors and left as they are; the rest of each page is recovered', async () => {
    const asked = await make({ unreadable: true, status: 'unfail', action: 'failed', minutes: 200, isMined: true })
    const askedRest = await make({ status: 'unfail', action: 'failed', minutes: 190, isMined: true })
    const refusedMined = await make({ unreadable: true, status: 'invalid', action: 'failed', minutes: 180, isMined: true })
    const refusedKnown = await make({ unreadable: true, status: 'invalid', action: 'failed', minutes: 170 })
    const refusedRest = await make({ status: 'invalid', action: 'failed', minutes: 160 })
    const unread = [asked, refusedMined, refusedKnown]
    const before = await Promise.all(unread.map(held)), ran = await pass()
    assert.equal(ran.unfail_recovered, 2, JSON.stringify(ran))
    assert.deepEqual(await status(askedRest), ['completed', 'completed']); assert.deepEqual(await status(refusedRest), ['unmined', 'unproven'])
    assert.deepEqual(ran.errors.map(e => e.split(':')[0]), [`unfail(${asked.txid.slice(0, 8)})`, `auto-unfail(${refusedMined.txid.slice(0, 8)})`, `auto-unfail(${refusedKnown.txid.slice(0, 8)})`])
    assert.deepEqual(await Promise.all(unread.map(held)), before)
  })
} finally { await mf.dispose() }
console.log(`Unread request witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
