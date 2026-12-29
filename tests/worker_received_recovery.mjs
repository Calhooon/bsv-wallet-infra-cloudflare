// Local compiled-Worker witnesses of the one-time look at received rows that read `failed`,
// behind RECEIVED_RECOVERY: absent, `off` or another word, `dry` and `on`. The look follows
// the monitor's scheduled run. Every request the Worker makes is answered here; nothing
// leaves this process. No deploy.
//
// worker-build --release
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js BSV_SDK_MODULE=<sdk>/dist/esm/mod.js node tests/worker_received_recovery.mjs
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
const { Miniflare } = await import(process.env.MINIFLARE_MODULE)
const { AuthFetch, ProtoWallet, PrivateKey } = await import(process.env.BSV_SDK_MODULE)
const sha = b => createHash('sha256').update(b).digest()
const hash = b => sha(sha(b))
const display = b => Buffer.from(b).reverse().toString('hex')
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b }
const sats = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }
const LABEL = 'recovered by its proof', LONG_AGO = '2026-01-02T00:00:00.000+00:00'
const KEY = 'fixture-monitor', BLOCK = 'cd'.repeat(32)
const TIP = 900500, DEEP = 900000
// A transaction of one input (output 0 of `prev`) and one output of 1,000 satoshis to OP_TRUE.
const raw = (prev, marker) => Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), sats(1000), Buffer.from([1, 0x51]), u32(marker)])
// The same with two outputs of 1,000 satoshis.
const rawTwo = (prev, marker) => Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([2]), sats(1000), Buffer.from([1, 0x51]), sats(1000), Buffer.from([1, 0x51]), u32(marker)])
// One that spends output 0 of each of `prevs`, fewer than 253.
const rawOf = (prevs, marker) => Buffer.concat([u32(1), Buffer.from([prevs.length]), ...prevs.flatMap(prev => [prev, u32(0), Buffer.from([0]), u32(0xffffffff)]), Buffer.from([1]), sats(1000), Buffer.from([1, 0x51]), u32(marker)])
// A two-leaf BRC-74 path: the transaction at offset 0 (flag 2), a sibling at offset 1.
const bump = (tx, height) => {
  const leaf = hash(tx), sibling = Buffer.alloc(32, 0x5a)
  return { path: Buffer.concat([Buffer.from([0xfe]), u32(height), Buffer.from([1, 2, 0, 2]), leaf, Buffer.from([1, 0]), sibling]), root: display(hash(Buffer.concat([leaf, sibling]))) }
}
// Minute 11 of an hour: inside the five minutes of every ten in which the recovery runs,
// outside the hourly tasks.
const CLOCKED = `import Base from './shim.mjs'
export * from './shim.mjs'
const Real = Date
const start = Real.now()
const shift = start - (start % 3600000) + 11 * 60000 - start
globalThis.Date = class extends Real {
  constructor(...a) { if (a.length) super(...a); else super(Real.now() + shift) }
  static now() { return Real.now() + shift }
}
export default Base`
const json = (v, status = 200) => new Response(JSON.stringify(v), { status, headers: { 'content-type': 'application/json' } })

// One Worker over its own store, with the setting `recovery` (undefined: absent), and the
// network it asks: `net` says what each source answers.
const boot = async recovery => {
  const net = { headers: true, tip: true, mined: new Map(), roots: new Map(), said: new Map(), spent: new Map(), proofsAsked: 0, spentAsked: 0, statusAsked: 0, explorerHeaders: 0, outside: [] }
  const logs = []
  const options = recovery => ({ modules: true, script: CLOCKED, scriptPath: resolve('build/worker/received-recovery-entry.mjs'),
    modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
    compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
    bindings: { SERVER_PRIVATE_KEY: '11'.repeat(32), CHAINTRACKS_URL: 'https://headers.test', BROADCASTER: 'arc', MONITOR_TRIGGER_KEY: KEY, INTERNALIZE_ZERO_CONF: 'true', ...(recovery === undefined ? {} : { RECEIVED_RECOVERY: recovery }) },
    d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS'],
    outboundService: async request => {
      const url = new URL(request.url), height = Number(url.searchParams.get('height') ?? url.pathname.split('/').pop())
      if (url.host !== 'headers.test') net.outside.push(url.host + url.pathname)
      if (url.host === 'headers.test') {
        if (url.pathname === '/currentHeight') return json({ status: 'success', value: TIP })
        if (url.pathname === '/findChainTipHeaderHex') return net.tip ? json({ status: 'success', value: { height: TIP, hash: '00'.repeat(32) } }) : json({}, 503)
        if (url.pathname === '/getHeaders') return net.tip ? json({ status: 'success', value: '00'.repeat(880) }) : json({}, 503)
        if (url.pathname === '/findHeaderHexForHeight') return net.headers ? json({ status: 'success', value: { merkleRoot: net.roots.get(height) ?? '00'.repeat(32), height } }) : json({}, 503)
      }
      if (url.host === 'api.whatsonchain.com') {
        // The explorer carries every root, whatever the header service answers.
        if (url.pathname.includes('/block/height/')) { net.explorerHeaders++; return json({ height, merkleroot: net.explorer?.get(height) ?? net.roots.get(height) }) }
        if (url.pathname.endsWith('/txs/status')) {
          net.statusAsked++
          const { txids } = await request.json()
          return json(txids.map(txid => {
            const said = net.said.get(txid) ?? (net.mined.has(txid) ? 'mined' : 'unknown')
            return said === 'mined' ? { txid, blockhash: BLOCK, blockheight: DEEP, confirmations: 101 } : said === 'known' ? { txid } : { txid, error: 'unknown' }
          }))
        }
        const spent = url.pathname.match(/\/tx\/([0-9a-f]{64})\/(\d+)\/spent$/)
        if (spent) { net.spentAsked++; await net.meanwhile?.(); const by = net.spent.get(spent[1]) ?? net.spent.get(`${spent[1]}.${spent[2]}`); return by === 'error' ? json({}, 403) : by ? json({ txid: by, vin: 0, status: 'confirmed' }) : json({}, 404) }
      }
      if (url.host.startsWith('arc.') && request.method === 'POST') return json({}, 503)
      const id = url.pathname.split('/').pop()
      if (url.host.startsWith('arc.') && /^[0-9a-f]{64}$/.test(id)) {
        net.proofsAsked++
        const p = net.mined.get(id)
        if (p) return json({ txid: id, txStatus: 'MINED', blockHeight: p.height, blockHash: BLOCK, merklePath: p.path.toString('hex') })
      }
      return new Response('not found', { status: 404 })
    },
    handleStructuredLogs: ({ message }) => { logs.push(String(message).trim()) },
  })
  const mf = new Miniflare(options(recovery))
  let base = await mf.ready, db = await mf.getD1Database('DB')
  // The same store under another setting.
  const setting = async value => { await mf.setOptions(options(value)); base = await mf.ready; db = await mf.getD1Database('DB') }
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
  const all = async (sql, ...args) => (await db.prepare(sql).bind(...args).all()).results
  const first = async (sql, ...args) => (await all(sql, ...args))[0]
  const user = async () => {
    const key = PrivateKey.fromRandom(), client = new AuthFetch(new ProtoWallet(key))
    const rpc = async (method, params) => {
      const r = await client.fetch(new URL('/', base).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })
      assert.equal(r.status, 200); return JSON.parse(await r.text())
    }
    const id = (await rpc('findOrInsertUser', [key.toPublicKey().toString()])).result.user.userId
    await exec("INSERT OR IGNORE INTO output_baskets (user_id, name) VALUES (?, 'default')", id)
    return { id, rpc, basket: (await first("SELECT basket_id FROM output_baskets WHERE user_id = ? AND name = 'default'", id)).basket_id }
  }
  let marker = 0
  // A payment of `to`: its row, its output, held by the write that failed the row or since it was
  // written, and, where `req` names a status, its request.
  const payment = async (to, { status = 'failed', req = null, height = DEEP, mined = true, outgoing = 0, satoshis = 1000, script = 0x51, basket = to.basket, change = 1, purpose = 'receive', of = null } = {}) => {
    const n = ++marker
    const tx = of?.tx ?? raw(Buffer.alloc(32, 1 + n % 250), n), txid = display(hash(tx))
    // One block a payment: the header service carries one root a height.
    const at = of?.height ?? height - n
    const b = bump(tx, at)
    if (!of && mined) { net.mined.set(txid, { ...b, height: at }); net.roots.set(at, b.root) }
    const row = await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, satoshis, updated_at) VALUES (?, ?, ?, ?, 'a payment', ?, ?, 1000, ?)", to.id, `ref-${n}`, status, outgoing, txid, tx, LONG_AGO)
    const output = await exec("INSERT INTO outputs (user_id, transaction_id, basket_id, spendable, change, vout, satoshis, provided_by, purpose, type, txid, locking_script, script_length, created_at, updated_at) VALUES (?, ?, ?, 0, ?, 0, ?, 'storage', ?, 'P2PKH', ?, ?, 1, ?, ?)", to.id, row.meta.last_row_id, basket, change, satoshis, purpose, txid, Buffer.from([script]), status === 'failed' ? '2026-01-01T00:00:00.000+00:00' : LONG_AGO, LONG_AGO)
    if (req) await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status, updated_at) VALUES (?, ?, ?, ?)", txid, tx, req, LONG_AGO)
    return { tx, txid, height: at, ...b, row: row.meta.last_row_id, output: output.meta.last_row_id, to }
  }
  // Its stored proof.
  const prove = async p => (await exec("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, ?)", p.txid, p.height, BLOCK, p.root, p.path, p.tx)).meta.last_row_id
  // Its request, put where the monitor's recovery reads it.
  const unfail = p => exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status, updated_at) VALUES (?, ?, 'unfail', ?)", p.txid, p.tx, LONG_AGO)
  const read = async p => ({
    tx: (await first('SELECT status FROM transactions WHERE transaction_id = ?', p.row)).status,
    linked: (await first('SELECT p.txid FROM transactions t JOIN proven_txs p USING (proven_tx_id) WHERE t.transaction_id = ?', p.row))?.txid === p.txid,
    offered: (await first('SELECT spendable FROM outputs WHERE output_id = ?', p.output)).spendable,
    labels: (await all('SELECT l.label FROM tx_labels_map m JOIN tx_labels l USING (tx_label_id) WHERE m.transaction_id = ?', p.row)).map(l => l.label),
    req: (await first('SELECT status FROM proven_tx_reqs WHERE txid = ?', p.txid))?.status ?? null,
  })
  const tables = async () => {
    const t = {}
    for (const name of ['transactions', 'outputs', 'proven_txs', 'proven_tx_reqs', 'tx_labels', 'tx_labels_map']) t[name] = await all(`SELECT * FROM ${name}`)
    return JSON.stringify(t)
  }
  // The rows not closed were looked at long ago.
  const later = () => exec("UPDATE monitor_events SET details = json_set(details, '$.when', ?) WHERE event LIKE 'received_recovery%' AND json_extract(details, '$.closed') = 0", LONG_AGO)
  const events = async kind => (await all('SELECT details FROM monitor_events WHERE event = ? ORDER BY event_id', kind)).map(e => JSON.parse(e.details))
  // The monitor's scheduled run, and the run its key asks for.
  const monitor = async () => { const r = await (await mf.getWorker()).scheduled({ cron: '*/5 * * * *' }); assert.equal(r.outcome, 'ok') }
  const keyed = async () => { const r = await mf.dispatchFetch(new URL(`/monitor/run?key=${KEY}`, base), { method: 'POST' }); const body = await r.text(); assert.equal(r.status, 200, body) }
  return { mf, setting, net, logs, exec, all, first, user, payment, prove, unfail, read, tables, events, later, monitor, keyed }
}
const RECOVERED = { tx: 'completed', linked: true, offered: 1, labels: [LABEL] }
let ran = 0, failed = 0
const check = async (name, f) => { ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }
const using = async (recovery, f) => { const w = await boot(recovery); try { await f(w) } finally { await w.mf.dispose() } }

// What a received output is signed with, written on its row: the sender's key, the prefix, the suffix.
const signedWith = { sender_identity_key: '02' + '11'.repeat(32), derivation_prefix: 'cHJlZml4', derivation_suffix: 'c3VmZml4' }
const sign = (w, output, but = {}) => w.exec('UPDATE outputs SET sender_identity_key = ?, derivation_prefix = ?, derivation_suffix = ? WHERE output_id = ?', ...Object.values({ ...signedWith, ...but }), output)
// The one-time look. A store with a control (a stored proof 100 blocks deep or more), whose
// payments hold what they are signed with.
const looked = async (recovery, f) => using(recovery, async booted => {
  const w = { ...booted, payment: async (to, options) => { const p = await booted.payment(to, options); await sign(booted, p.output); return p } }
  const a = await w.user(), b = await w.user()
  const control = await w.payment(a, { status: 'completed' })
  await w.exec('UPDATE transactions SET proven_tx_id = ? WHERE transaction_id = ?', await w.prove(control), control.row)
  await f(w, a, b, control)
})
// What a monitor run writes of itself, whatever the setting.
const OWN_EVENTS = ['chain_height', 'deep_reorg_cursor', 'monitor_run', 'proof_attempt_height']
for (const setting of [undefined, 'off', 'ON', 'yes']) {
  await check(`o1 RECEIVED_RECOVERY ${setting ?? 'absent'}, a store that holds failed received rows: a monitor run writes nothing of them and asks no outside source${['ON', 'yes'].includes(setting) ? ', one line in the log' : ''}`, () => looked(setting, async (w, a, b) => {
    const p = await w.payment(a); await w.payment(b, { of: p, outgoing: 1, purpose: 'change' }); await w.payment(b, { mined: false })
    const before = await w.tables()
    await w.monitor()
    assert.equal(await w.tables(), before); assert.deepEqual((await w.all('SELECT event FROM monitor_events ORDER BY event')).map(e => e.event), OWN_EVENTS); assert.deepEqual(w.net.outside, [])
    const said = w.logs.filter(l => l.includes('setting.malformed RECEIVED_RECOVERY')).length
    assert.equal(said, ['ON', 'yes'].includes(setting) ? 1 : 0)
  }))
}
await check('o1 on: the look follows the scheduled run; the run the monitor\'s key asks for makes none', () => looked('on', async (w, a) => {
  const p = await w.payment(a), before = await w.tables()
  await w.keyed()
  assert.equal(await w.tables(), before); assert.deepEqual(w.net.outside, []); assert.equal((await w.events('received_recovery')).length, 0)
  await w.monitor()
  assert.deepEqual(await w.read(p), { ...RECOVERED, req: null })
}))
// A row of each kind, and the verdict it ends under.
const kinds = async (w, a, b) => {
  const mined = await w.payment(a), shared = await w.payment(a), sharedToo = await w.payment(b, { of: shared })
  const unknown = await w.payment(a, { mined: false }), amount = await w.payment(a, { satoshis: 999 }), script = await w.payment(a, { script: 0x52 })
  const spent = await w.payment(a); w.net.spent.set(spent.txid, 'dd'.repeat(32))
  const gone = await w.payment(a, { basket: null })
  const forged = await w.payment(a); w.net.roots.set(forged.height, 'ee'.repeat(32))
  const shallow = await w.payment(a); { const at = TIP - 99, s = bump(shallow.tx, at); w.net.mined.set(shallow.txid, { ...s, height: at }); w.net.roots.set(at, s.root) }
  const deep = await w.payment(a, { satoshis: 1000 }); { const at = TIP - 100, d = bump(deep.tx, at); w.net.mined.set(deep.txid, { ...d, height: at }); w.net.roots.set(at, d.root) }
  // Sixty-four bytes: the length of two hashes side by side.
  const tx64 = Buffer.concat([u32(1), Buffer.from([1]), Buffer.alloc(32, 0xab), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), sats(1000), Buffer.from([4, 0x51, 0x51, 0x51, 0x51]), u32(0)])
  assert.equal(tx64.length, 64)
  const node = await w.payment(a, { of: { tx: tx64, height: 898000 } }); w.net.mined.set(node.txid, node); w.net.roots.set(898000, node.root)
  await w.exec("UPDATE outputs SET locking_script = X'51515151', script_length = 4 WHERE output_id = ?", node.output)
  return { recovered: [mined, shared, sharedToo, deep, gone], unknownToTheChain: [unknown], bytesDoNotMatch: [amount, script, node], spentElsewhere: [spent], noCheckedProof: [forged], tooShallow: [shallow] }
}
const verdictsOf = async (w, kind) => Object.fromEntries((await w.events(kind)).map(e => [e.transactionId, e.verdict]))
const expected = rows => Object.fromEntries(Object.entries(rows).flatMap(([verdict, ps]) => ps.map(p => [p.row, verdict])))
await check('o2 dry: every row under its own verdict in its own record, no other table changed; it ends, and a run after is no request', () => looked('dry', async (w, a, b) => {
  const rows = await kinds(w, a, b), before = await w.tables()
  for (let run = 0; run < 4; run++) { await w.later(); await w.monitor() }
  assert.equal(await w.tables(), before)
  assert.deepEqual(await verdictsOf(w, 'received_recovery_dry'), expected(rows))
  assert.equal((await w.events('received_recovery')).length, 0)
  const [end, ...more] = await w.events('received_recovery_dry_end')
  assert.equal(more.length, 0); assert.equal(end.verdicts.recovered, 5); assert.equal(end.after.offeredSatoshis, 4000)
  const asked = w.net.statusAsked
  await w.monitor(); assert.equal(w.net.statusAsked, asked)
}))
await check('o3 on: the proven rows completed, linked, offered and labelled, one in no basket not offered, every other row exactly as it was; a run after changes nothing; the end record\'s sums are the store\'s', () => looked('on', async (w, a, b) => {
  const rows = await kinds(w, a, b)
  const left = Object.entries(rows).filter(([v]) => v !== 'recovered').flatMap(([, ps]) => ps)
  const rowOf = p => Promise.all([w.first('SELECT * FROM transactions WHERE transaction_id = ?', p.row), w.first('SELECT * FROM outputs WHERE output_id = ?', p.output)])
  const before = JSON.stringify(await Promise.all(left.map(rowOf)))
  const held = async () => (await w.first("SELECT COALESCE(SUM(o.satoshis), 0) AS n FROM outputs o JOIN transactions t USING (transaction_id) WHERE t.status = 'failed' AND o.basket_id IS NOT NULL AND o.spendable = 0")).n
  const failedRows = async () => (await w.first("SELECT COUNT(*) AS n FROM transactions WHERE status = 'failed'")).n
  const [heldBefore, failedBefore] = [await held(), await failedRows()]
  await w.monitor()
  const [gone] = rows.recovered.slice(-1)
  for (const p of rows.recovered) assert.deepEqual(await w.read(p), { ...RECOVERED, offered: p === gone ? 0 : 1, req: null })
  const once = await w.tables()
  for (let run = 0; run < 3; run++) { await w.later(); await w.monitor() }
  assert.equal(await w.tables(), once)
  assert.equal(JSON.stringify(await Promise.all(left.map(rowOf))), before)
  assert.deepEqual(await verdictsOf(w, 'received_recovery'), expected(rows))
  const [end] = await w.events('received_recovery_end')
  assert.deepEqual(end.before, { failed: failedBefore, heldSatoshis: heldBefore, offeredSatoshis: 0 })
  assert.deepEqual(end.after, { failed: await failedRows(), heldSatoshis: await held(), offeredSatoshis: heldBefore - await held() })
  assert.equal(w.net.explorerHeaders, 0, 'an explorer was asked for a header')
}))
await check('o4 the control not answered as mined: no record, nothing written, no proof asked for', () => looked('on', async (w, a, b, control) => {
  await w.payment(a); w.net.said.set(control.txid, 'unknown')
  const before = await w.tables(), asked = w.net.proofsAsked
  await w.monitor()
  assert.equal(await w.tables(), before); assert.equal(w.net.proofsAsked, asked); assert.equal((await w.events('received_recovery')).length, 0)
}))
await check('o5 the header service down while an explorer carries the root: nothing offered; with no tip no record, with no header the row named and asked again; answering, recovered', () => looked('on', async (w, a) => {
  const p = await w.payment(a), before = await w.tables()
  w.net.headers = false; w.net.tip = false
  await w.monitor()
  assert.equal(await w.tables(), before); assert.equal((await w.events('received_recovery')).length, 0)
  w.net.tip = true
  await w.monitor()
  assert.equal(await w.tables(), before)
  const [seen] = await w.events('received_recovery')
  assert.equal(seen.verdict, 'noCheckedProof'); assert.equal(seen.closed, 0); assert.match(seen.why, /header service did not answer/)
  w.net.headers = true
  await w.later(); await w.monitor()
  assert.deepEqual(await w.read(p), { ...RECOVERED, req: null })
  const [done, ...more] = await w.events('received_recovery'); assert.equal(more.length, 0); assert.equal(done.verdict, 'recovered'); assert.equal(done.looks, 2)
}))
await check('o6 a second source that does not answer whether the coin is spent: asked three times, then closed by name, the row as it was', () => looked('on', async (w, a) => {
  const p = await w.payment(a), before = await w.tables()
  w.net.spent.set(p.txid, 'error')
  for (let run = 0; run < 4; run++) { await w.later(); await w.monitor() }
  assert.equal(await w.tables(), before)
  const [seen, ...more] = await w.events('received_recovery')
  assert.equal(more.length, 0); assert.deepEqual([seen.verdict, seen.looks, seen.closed], ['noCheckedProof', 3, 1])
  assert.equal((await w.events('received_recovery_end')).length, 1)
}))
await check('o7 a write that fails part way: the row, its output and the proof as they were, and the look counted; the next look writes them', () => looked('on', async (w, a) => {
  const p = await w.payment(a), before = await w.tables()
  await w.exec("CREATE TRIGGER stop BEFORE UPDATE OF status ON transactions BEGIN SELECT RAISE(ABORT, 'stopped'); END")
  await w.monitor()
  assert.equal(await w.tables(), before)
  const [counted, ...more] = await w.events('received_recovery')
  assert.equal(more.length, 0); assert.deepEqual([counted.verdict, counted.looks, counted.closed, counted.offeredSatoshis], ['notWritten', 1, 0, 0])
  await w.exec('DROP TRIGGER stop')
  await w.later(); await w.monitor()
  assert.deepEqual(await w.read(p), { ...RECOVERED, req: null }); assert.equal((await w.events('received_recovery')).length, 1)
}))
await check('o8 a payment whose request the re-check completes first in the same run: one credit, no record of the look', () => looked('on', async (w, a) => {
  const p = await w.payment(a, { req: 'invalid' })
  await w.monitor()
  assert.deepEqual(await w.read(p), { ...RECOVERED, labels: [], req: 'completed' })
  assert.equal((await w.events('received_recovery')).length, 0)
}))
await check('o9 more than one run\'s transactions: nineteen a run, one status call each, and every row once', () => looked('on', async (w, a) => {
  const ps = []; for (let n = 0; n < 25; n++) ps.push(await w.payment(a, { mined: n % 5 === 0 }))
  const asked = w.net.statusAsked
  await w.monitor()
  assert.equal((await w.events('received_recovery')).length, 19); assert.equal(w.net.statusAsked, asked + 1)
  await w.monitor(); await w.monitor()
  const seen = await w.events('received_recovery')
  assert.equal(new Set(seen.map(e => e.transactionId)).size, 25); assert.equal(seen.length, 25)
  for (const [n, p] of ps.entries()) assert.equal((await w.read(p)).offered, n % 5 === 0 ? 1 : 0)
  assert.equal((await w.events('received_recovery_end')).length, 1)
}))
await check('o10 off after the first run and on again: nothing written while off, then the rest, to the same end as a look never stopped', async () => {
  const look = stopped => looked('on', async (w, a) => {
    const ps = []; for (let n = 0; n < 25; n++) ps.push(await w.payment(a, { mined: n % 2 === 0 }))
    await w.monitor()
    if (stopped) {
      await w.setting('off')
      const before = await w.tables(), records = (await w.events('received_recovery')).length
      assert.equal(records, 19)
      await w.monitor()
      assert.equal(await w.tables(), before); assert.equal((await w.events('received_recovery')).length, records)
      await w.setting('on')
    }
    await w.monitor(); await w.monitor()
    const seen = await verdictsOf(w, 'received_recovery'), [end] = await w.events('received_recovery_end')
    ends.push({ rows: await Promise.all(ps.map(w.read)), verdicts: ps.map(p => seen[p.row]), after: end.after, counts: end.verdicts })
  })
  const ends = []
  await look(false); await look(true)
  assert.deepEqual(ends[1], ends[0]); assert.equal(ends[0].counts.recovered, 13)
})
// A failed row with a held output and one that already reads offered.
const twoOutputs = async (w, a, { satoshis = 1000, offered = 1 } = {}) => {
  const tx = rawTwo(Buffer.alloc(32, 0x99), 9001), height = 899500, p = await w.payment(a, { of: { tx, height } })
  w.net.mined.set(p.txid, { ...bump(tx, height), height }); w.net.roots.set(height, p.root)
  const second = await w.exec("INSERT INTO outputs (user_id, transaction_id, basket_id, spendable, change, vout, satoshis, provided_by, purpose, type, txid, locking_script, script_length, created_at, updated_at) VALUES (?, ?, ?, ?, 1, 1, ?, 'storage', 'receive', 'P2PKH', ?, X'51', 1, ?, ?)", a.id, p.row, a.basket, offered, satoshis, p.txid, LONG_AGO, LONG_AGO)
  await sign(w, second.meta.last_row_id)
  return { p, second: second.meta.last_row_id }
}
for (const [name, options, set, verdict] of [
  ['whose amount is not the transaction\'s', { satoshis: 999 }, () => {}, 'bytesDoNotMatch'],
  ['that a second source calls spent', {}, (w, p) => w.net.spent.set(`${p.txid}.1`, 'dd'.repeat(32)), 'spentElsewhere'],
]) {
  await check(`o11 a failed row with a held output, and one that already reads offered ${name}: dry names it, on leaves every column of the row and of both outputs`, () => looked('dry', async (w, a) => {
    const { p } = await twoOutputs(w, a, options); set(w, p)
    const before = await w.tables()
    await w.monitor()
    assert.deepEqual((await w.events('received_recovery_dry')).map(e => e.verdict), [verdict])
    await w.setting('on')
    for (let run = 0; run < 2; run++) await w.monitor()
    assert.equal(await w.tables(), before)
    assert.deepEqual((await w.events('received_recovery')).map(e => [e.verdict, e.closed]), [[verdict, 1]])
  }))
}
await check('o12 a failed row with a held output and one that already reads offered, both sound: dry says what on does; completed, each output offered, one credit', () => looked('dry', async (w, a) => {
  const { p, second } = await twoOutputs(w, a)
  await w.monitor(); await w.setting('on'); await w.monitor()
  const strip = ({ when, ...e }) => e
  assert.deepEqual((await w.events('received_recovery')).map(strip), (await w.events('received_recovery_dry')).map(strip))
  const [seen] = await w.events('received_recovery')
  assert.deepEqual([seen.verdict, seen.heldSatoshis, seen.offeredSatoshis, seen.offeredBeforeSatoshis], ['recovered', 1000, 1000, 1000])
  assert.deepEqual(await w.read(p), { ...RECOVERED, req: null })
  assert.equal(w.net.spentAsked, 4, 'each output is asked about in each mode')
  const once = await w.tables()
  assert.equal((await w.first('SELECT spendable FROM outputs WHERE output_id = ?', second)).spendable, 1)
  await w.monitor(); await w.monitor()
  assert.equal(await w.tables(), once)
  const [end] = await w.events('received_recovery_end')
  assert.deepEqual(end.offeredBefore, { satoshis: 1000, onCompletedRows: 1000 })
}))
await check('o13 an output written between the look and its batch: nothing of the batch written, the look counted; the next look judges what stands', () => looked('on', async (w, a) => {
  const p = await w.payment(a)
  w.net.meanwhile = async () => { w.net.meanwhile = null; await w.exec('UPDATE outputs SET satoshis = 5000 WHERE output_id = ?', p.output) }
  await w.monitor()
  assert.deepEqual(await w.read(p), { tx: 'failed', linked: false, offered: 0, labels: [], req: null })
  assert.equal((await w.all('SELECT 1 FROM proven_txs WHERE txid = ?', p.txid)).length, 0)
  assert.deepEqual((await w.events('received_recovery')).map(e => [e.verdict, e.looks, e.closed]), [['notWritten', 1, 0]])
  await w.later(); await w.monitor()
  assert.deepEqual((await w.events('received_recovery')).map(e => [e.verdict, e.looks, e.closed]), [['bytesDoNotMatch', 2, 1]])
}))
await check('o14 a write that always fails: three looks, then its row closed by name, and the look ends', () => looked('on', async (w, a) => {
  await w.payment(a)
  const before = await w.tables()
  await w.exec("CREATE TRIGGER stop BEFORE UPDATE OF status ON transactions BEGIN SELECT RAISE(ABORT, 'stopped'); END")
  for (let run = 0; run < 4; run++) { await w.later(); await w.monitor() }
  assert.equal(await w.tables(), before)
  assert.deepEqual((await w.events('received_recovery')).map(e => [e.verdict, e.looks, e.closed]), [['notWritten', 3, 1]])
  assert.equal((await w.events('received_recovery_end')).length, 1)
}))
await check('o15 a row with no answer: not asked again in the next runs, and the look does not end while it waits', () => looked('on', async (w, a) => {
  const p = await w.payment(a); w.net.spent.set(p.txid, 'error')
  for (let run = 0; run < 3; run++) await w.monitor()
  assert.deepEqual((await w.events('received_recovery')).map(e => [e.looks, e.closed]), [[1, 0]])
  assert.equal((await w.events('received_recovery_end')).length, 0)
}))
await check('o16 a row with no answer that another road completes before its next look: its record closed under that name, with what is offered now, and the end record\'s sums the store\'s', () => looked('on', async (w, a) => {
  const p = await w.payment(a); w.net.spent.set(p.txid, 'error')
  await w.monitor()
  await w.unfail(p)
  await w.monitor()
  assert.deepEqual(await w.read(p), { ...RECOVERED, labels: [], req: 'completed' })
  assert.deepEqual((await w.events('received_recovery')).map(e => [e.verdict, e.closed, e.heldSatoshis, e.offeredSatoshis]), [['noLongerFailed', 1, 1000, 1000]])
  const [end] = await w.events('received_recovery_end')
  assert.deepEqual(end.after, { failed: 0, heldSatoshis: 0, offeredSatoshis: 1000 })
}))
await check('o20 a write that fails, and another road that completes the row before its next look: its record closed under that name, with what is offered now', () => looked('on', async (w, a) => {
  const p = await w.payment(a)
  await w.exec("CREATE TRIGGER stop BEFORE UPDATE OF status ON transactions BEGIN SELECT RAISE(ABORT, 'stopped'); END")
  await w.monitor()
  assert.deepEqual((await w.events('received_recovery')).map(e => e.verdict), ['notWritten'])
  await w.exec('DROP TRIGGER stop')
  await w.unfail(p)
  await w.monitor()
  assert.equal((await w.read(p)).offered, 1)
  assert.deepEqual((await w.events('received_recovery')).map(e => [e.verdict, e.closed, e.heldSatoshis, e.offeredSatoshis]), [['noLongerFailed', 1, 1000, 1000]])
  const [end] = await w.events('received_recovery_end')
  assert.deepEqual(end.after, { failed: 0, heldSatoshis: 0, offeredSatoshis: 1000 })
}))
await check('o21 a transaction of 120 inputs whose row is written between the look and its batch: no coin it spends is marked; the next look completes it and marks them', () => looked('on', async (w, a, b) => {
  const coins = []; for (let n = 0; n < 2; n++) coins.push(await w.payment(b, { status: 'completed' }))
  for (const c of coins) await w.exec('UPDATE outputs SET spendable = 1 WHERE output_id = ?', c.output)
  const prevs = Array.from({ length: 118 }, (_, n) => Buffer.alloc(32, 100 + n))
  const tx = rawOf([hash(coins[0].tx), ...prevs, hash(coins[1].tx)], 9002), height = 899400, p = await w.payment(a, { of: { tx, height } })
  w.net.mined.set(p.txid, { ...bump(tx, height), height }); w.net.roots.set(height, p.root)
  const before = await w.tables()
  const moved = at => w.exec('UPDATE transactions SET updated_at = ? WHERE transaction_id = ?', at, p.row)
  w.net.meanwhile = async () => { w.net.meanwhile = null; await moved('2026-01-03T00:00:00.000+00:00') }
  await w.monitor()
  assert.deepEqual((await w.events('received_recovery')).map(e => e.verdict), ['notWritten'])
  await moved(LONG_AGO)
  assert.equal(await w.tables(), before)
  await w.later(); await w.monitor()
  assert.deepEqual(await w.read(p), { ...RECOVERED, req: null })
  for (const c of coins) assert.equal((await w.read(c)).offered, 0)
}))
// A payment every source would let through, whose coin another write than its own row's wrote
// last. Beside it one whose coin its own row holds.
const HAND = '2026-03-01T00:00:00.000+00:00'
const stamped = at => (w, a, b, p) => w.exec('UPDATE outputs SET updated_at = ? WHERE output_id = ?', at, p.output)
for (const [name, write] of [
  ['another write than its row\'s wrote last', stamped(HAND)],
  ['a mark a microsecond after its row\'s time wrote last', stamped(LONG_AGO.replace('.000+', '.000001+'))],
  ['a transaction proven here spends', async (w, a, b, p) => {
    const tx = raw(hash(p.tx), 9003), height = 899300, spender = await w.payment(b, { of: { tx, height }, outgoing: 1, purpose: '', change: 0, basket: null, req: 'unfail' })
    w.net.mined.set(spender.txid, { ...bump(tx, height), height }); w.net.roots.set(height, spender.root)
    await w.setting('off'); await w.monitor(); await w.setting('dry')
    assert.equal((await w.read(spender)).tx, 'completed')
  }],
]) {
  await check(`o22 a mined payment, called unspent, whose held coin ${name}: dry names it and writes nothing else, on leaves it failed and held, closed at the first look; one beside it is recovered`, () => looked('dry', async (w, a, b) => {
    const p = await w.payment(a), own = await w.payment(a)
    await write(w, a, b, p)
    const whole = async () => JSON.stringify([await w.all('SELECT * FROM transactions WHERE transaction_id = ?', p.row), await w.all('SELECT * FROM outputs WHERE transaction_id = ?', p.row)])
    const before = await w.tables(), row = await whole()
    await w.monitor()
    assert.equal(await w.tables(), before)
    await w.setting('on')
    for (let run = 0; run < 3; run++) await w.monitor()
    assert.equal(await whole(), row)
    assert.deepEqual(await w.read(p), { tx: 'failed', linked: false, offered: 0, labels: [], req: null })
    assert.deepEqual(await w.read(own), { ...RECOVERED, req: null })
    const strip = ({ when, ...e }) => e, on = (await w.events('received_recovery')).map(strip)
    assert.deepEqual(on, (await w.events('received_recovery_dry')).map(strip))
    const seen = on.find(e => e.transactionId === p.row)
    assert.deepEqual([seen.verdict, seen.why, seen.looks, seen.closed, seen.offeredSatoshis, seen.heldByAnotherWrite], ['heldByAnotherWrite', `row ${p.row} output 0`, 1, 1, 0, [p.output]])
    const [end] = await w.events('received_recovery_end')
    assert.deepEqual(end.verdicts, { heldByAnotherWrite: 1, recovered: 1 })
    assert.deepEqual([end.before, end.after], [{ failed: 2, heldSatoshis: 2000, offeredSatoshis: 0 }, { failed: 1, heldSatoshis: 1000, offeredSatoshis: 1000 }])
  }))
}
await check('o23 a row of two held outputs, one of which another write wrote last: the whole row left, neither offered', () => looked('on', async (w, a) => {
  const { p, second } = await twoOutputs(w, a, { offered: 0 })
  await w.exec('UPDATE outputs SET updated_at = ? WHERE output_id = ?', HAND, second)
  const before = await w.tables()
  await w.monitor(); await w.monitor()
  assert.equal(await w.tables(), before)
  assert.deepEqual((await w.events('received_recovery')).map(e => [e.verdict, e.why, e.closed]), [['heldByAnotherWrite', `row ${p.row} output 1`, 1]])
}))
await check('o24 a coin untouched since it was written, its row failed later: recovered', () => looked('on', async (w, a) => {
  const p = await w.payment(a)
  await w.exec('UPDATE outputs SET updated_at = created_at WHERE output_id = ?', p.output)
  await w.monitor()
  assert.deepEqual(await w.read(p), { ...RECOVERED, req: null })
}))
// A row that lacks what an output is signed with: dry names it and writes nothing else, on leaves
// every column of the row and its outputs, each record closed at its first look.
const leftUnsigned = async (w, p, why) => {
  const before = await w.tables(), named = e => [e.transactionId, e.verdict, e.why, e.looks, e.closed, e.offeredSatoshis]
  const expected = [[p.row, 'lacksSigningData', why, 1, 1, 0]]
  await w.monitor()
  assert.deepEqual((await w.events('received_recovery_dry')).map(named), expected)
  assert.equal(await w.tables(), before)
  await w.setting('on')
  await w.monitor(); await w.monitor()
  assert.deepEqual((await w.events('received_recovery')).map(named), expected)
  assert.equal(await w.tables(), before)
  const strip = ({ when, ...e }) => e
  assert.deepEqual((await w.events('received_recovery')).map(strip), (await w.events('received_recovery_dry')).map(strip))
  const [end] = await w.events('received_recovery_end')
  assert.deepEqual(end.verdicts, { lacksSigningData: 1 })
}
for (const [name, column, value] of [
  ['no derivation suffix', 'derivation_suffix', null],
  ['no derivation prefix', 'derivation_prefix', null],
  ['no sender\'s key', 'sender_identity_key', null],
  ['an empty derivation suffix', 'derivation_suffix', ''],
]) {
  await check(`o17 a mined payment, unspent, whose output holds ${name}: dry names it, on leaves it failed and held, closed at the first look`, () => looked('dry', async (w, a) => {
    const p = await w.payment(a)
    await sign(w, p.output, { [column]: value })
    await leftUnsigned(w, p, `row ${p.row} output 0 lacks ${column}`)
    assert.deepEqual(await w.read(p), { tx: 'failed', linked: false, offered: 0, labels: [], req: null })
  }))
}
for (const offered of [0, 1]) {
  await check(`o18 a row of two outputs, one that holds what it is signed with and one, ${offered ? 'already offered' : 'held'}, that does not: the whole row left`, () => looked('dry', async (w, a) => {
    const { p, second } = await twoOutputs(w, a, { offered })
    await sign(w, second, { derivation_suffix: null })
    await leftUnsigned(w, p, `row ${p.row} output 1 lacks derivation_suffix`)
    assert.equal((await w.read(p)).offered, 0)
    assert.equal((await w.first('SELECT spendable FROM outputs WHERE output_id = ?', second)).spendable, offered)
  }))
}
await check('o19 a payment that holds all it is signed with beside one that does not, in one run: the first completed and offered, the second left, and the end record tells both', () => looked('on', async (w, a) => {
  const whole = await w.payment(a), bare = await w.payment(a)
  await sign(w, bare.output, { derivation_suffix: null })
  await w.monitor()
  assert.deepEqual(await w.read(whole), { ...RECOVERED, req: null })
  assert.deepEqual(await w.read(bare), { tx: 'failed', linked: false, offered: 0, labels: [], req: null })
  await w.monitor()
  assert.deepEqual(await verdictsOf(w, 'received_recovery'), { [whole.row]: 'recovered', [bare.row]: 'lacksSigningData' })
  const [end] = await w.events('received_recovery_end')
  assert.deepEqual(end.verdicts, { recovered: 1, lacksSigningData: 1 })
  assert.deepEqual([end.before, end.after], [{ failed: 2, heldSatoshis: 2000, offeredSatoshis: 0 }, { failed: 1, heldSatoshis: 1000, offeredSatoshis: 1000 }])
}))
console.log(`Received recovery Worker witnesses: ${ran - failed} passed; ${failed} failed`)
if (failed) process.exitCode = 1
