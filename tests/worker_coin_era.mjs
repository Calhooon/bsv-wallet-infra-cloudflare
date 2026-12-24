// A coin's era, the tip's order and the tip's read, on the compiled Worker through
// internalizeAction's two doors (inline bytes and a BEEF at rest), fully local:
//  1. the tip's read is bounded and shared: a header service that holds its answer costs
//     the first payment at most the time limit, the next ones nothing; a payment that only a
//     tip settles is not judged (needsTip) meanwhile; the tip returns once the service answers;
//     one read in flight serves every payment waiting on it;
//  2. both doors judge with a tip no older than the payment's own proofs: a held tip one
//     block behind a proof the payment carries, the same bytes at both doors;
//  3. a coin whose creator the payment does not prove is judged under every era its interval
//     of heights touches: the stack's three coin-era witnesses, and a parent over coins proven
//     before Chronicle with a lock only the newer era runs (not judged; with its proof, refused);
//  4. the same payment whatever the order of its transactions on the wire, and with one of them
//     written twice: one verdict at both doors;
//  5. the other readings of a transaction are inside its work budget, and run only for a payment
//     the verifier's own pass has not refused;
//  6. a tip read begun before a newer root is checked and answering after it is not held: the
//     next honest payment at the newer height is taken;
//  7. the walk of a payment is one step a transaction and an input whatever their order: a chain
//     written every child ahead of its parent, at both doors; and a subject whose inputs are each
//     read in both eras reads its transaction once;
//  8. a transaction a BUMP carries, written without naming it, waits for its parent as the
//     library's verifier waits: the same set written in the usual order, the same verdict at both
//     doors; and a transaction written again after its coins are spent is read once;
//  9. a copy naming its proof, of a transaction whose earlier copy waits for a parent: five
//     payments, each answered at both doors as its usual form (each transaction once, where the
//     library's verifier takes it, proven where it proves it);
// 10. a transaction's other readings stop at its first input not taken: not judged at its
//     subject's input 0, at both doors, in the Worker runtime (the count of inputs run is held
//     natively by `tests/every_form.rs`
//     `a_transactions_other_readings_stop_at_its_first_input_not_taken`);
// 11. a subject over a proven transaction whose unproven parent the payment carries: not judged
//     (other) at both doors, in both halves; without it, taken;
// 12. an AtomicBEEF carrying a transaction the subject does not reach: refused at both doors,
//     as its structure inline and not judged (other) at rest, in either order of the two.
// 14. each refusal given before anything is stored (ERR_SPEND_REFUSED, ERR_NOT_FINAL,
//     ERR_IMMATURE_COINBASE and ERR_NOT_JUDGED by each cause a payment meets), at both doors:
//     every row of every table as it was;
// 15. a payment beside what it does not rest on, and one whose own do not agree: refused where
//     the fault is its own or a mined transaction spent its coin; where only a transaction it
//     does not rest on is at fault, never refused as a spend: a refusal of the structure
//     inline, not judged at rest; nothing stored;
// 16. a root the header service cannot answer, or whose height it does not hold: an internal
//     error at both doors, no verdict, every row of every table as it was, whatever else the
//     bundle carries; the same payment is taken once the service answers.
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
const u16 = n => { const b = Buffer.alloc(2); b.writeUInt16LE(n); return b }
const varint = n => n < 0xfd ? Buffer.from([n]) : n <= 0xffff ? Buffer.concat([Buffer.from([0xfd]), u16(n)]) : Buffer.concat([Buffer.from([0xfe]), u32(n)])

const CHRONICLE = 943816
const OP_TRUE = Buffer.from([0x51])
// OP_2 OP_2MUL OP_4 OP_EQUAL: runs only for a coin after Chronicle.
const NEWER_ONLY = Buffer.from([0x52, 0x8d, 0x54, 0x87])
// The time limit of the tip's read (src/node_word.rs TIP_READ_LIMIT_MS) and how long its
// silence is remembered (TIP_SILENT_MS).
const TIP_READ_LIMIT_MS = 1500
const TIP_SILENT_MS = 10000
// How long the stalled header service holds its answer.
const STALL_MS = 4000

// A transaction: inputs [prev txid (wire), vout, unlock], outputs [satoshis, lock].
const tx = (inputs, outputs, lockTime = 0, sequence = 0xffffffff) => Buffer.concat([
  u32(1), varint(inputs.length),
  ...inputs.flatMap(([prev, vout, unlock]) => [prev, u32(vout), varint(unlock.length), unlock, u32(sequence)]),
  varint(outputs.length),
  ...outputs.flatMap(([value, lock]) => [sats(value), varint(lock.length), lock]),
  u32(lockTime),
])
// An AtomicBEEF (V2) of `entries` ({ raw, height }: a proven one alone in its block at
// `height`, whose root is its txid; `idOnly`: written by its txid alone), the last the subject.
const atomic = entries => {
  const proven = entries.filter(e => e.height !== undefined)
  const bumps = proven.map(e => Buffer.concat([varint(e.height), Buffer.from([1, 1, 0, 2]), hash(e.raw)]))
  const body = entries.map(e => e.idOnly ? Buffer.concat([Buffer.from([2]), hash(e.raw)]) : e.height === undefined
    ? Buffer.concat([Buffer.from([0]), e.raw])
    : Buffer.concat([Buffer.from([1]), varint(proven.indexOf(e)), e.raw]))
  const subject = entries[entries.length - 1].raw
  return Buffer.concat([u32(0x01010101), hash(subject), u32(0xefbe0002), varint(bumps.length), ...bumps,
    varint(entries.length), ...body])
}
// An AtomicBEEF (V2) of `wire` in that order, a transaction named twice written twice, the
// subject `subject`.
// An entry `{ ..., unnamed: true }` is written without naming the BUMP that carries it.
const atomicWire = (wire, subject) => {
  const key = e => e.raw.toString('hex')
  const proven = [...new Map(wire.filter(e => e.height !== undefined).map(e => [key(e), e])).values()]
  const bumps = proven.map(e => Buffer.concat([varint(e.height), Buffer.from([1, 1, 0, 2]), hash(e.raw)]))
  const body = wire.map(e => e.height === undefined || e.unnamed
    ? Buffer.concat([Buffer.from([0]), e.raw])
    : Buffer.concat([Buffer.from([1]), varint(proven.findIndex(p => key(p) === key(e))), e.raw]))
  return Buffer.concat([u32(0x01010101), hash(subject.raw), u32(0xefbe0002), varint(bumps.length), ...bumps,
    varint(wire.length), ...body])
}
let marker = 0
// A coin from outside the BEEF, never the same twice.
const nowhere = () => { const b = Buffer.alloc(32, 0xa0); b.writeUInt32LE(++marker); return b }
// One proven transaction a height (the header client holds one root a height).
const provenAt = new Map()
const parentAt = height => {
  if (!provenAt.has(height)) provenAt.set(height, { raw: tx([[nowhere(), 0, Buffer.alloc(0)]], [[1000, OP_TRUE]]), height })
  return provenAt.get(height)
}
let below = 0
// The subject spending `prev`'s output 0, paying a value of its own (never the same twice).
const subjectOf = (prev, lockTime = 0, sequence = 0xffffffff) =>
  ({ raw: tx([[hash(prev), 0, Buffer.alloc(0)]], [[1000 - (++marker % 900), OP_TRUE]], lockTime, sequence) })
// A payment over a coin proven at `height` (`exact`), or at a height of its own below it.
const ordinary = (height, lockTime = 0, sequence = 0xffffffff, exact = false) => {
  const parent = parentAt(exact ? height : height - ++below)
  return [parent, subjectOf(parent.raw, lockTime, sequence)]
}
// A coin-era shape: a parent proven at each of `floors`, a child spending them all (proven at
// `childHeight`, or unproven), its output locked by `lock`; the subject spends it.
const chainOver = (floors, lock, childHeight) => {
  const grands = floors.map(parentAt)
  const child = { raw: tx(grands.map(g => [hash(g.raw), 0, Buffer.alloc(0)]), [[1000, lock]]), height: childHeight }
  return [...grands, child, subjectOf(child.raw)]
}

// Eleven linked headers ending at `height`: the header service's tip.
const tipAt = height => {
  let prev = Buffer.alloc(32)
  const headers = []
  for (let h = height - 10; h <= height; h++) {
    const header = Buffer.concat([u32(1), prev, hash(u32(h)), u32(1_700_000_000 + h * 600), u32(0x1d00ffff), u32(h)])
    prev = hash(header)
    headers.push(header)
  }
  return { height, hash: display(prev), headers: Buffer.concat(headers).toString('hex') }
}

// The header service: its tip (null: 404), a stall on the tip's route, the roots it carries.
let served = null
let stall = false
// How long the header service holds its tip before it answers (a slow service that answers).
let slow = 0
let tipAsks = 0
// Section 6: { tip, asked } holds the next tip read's answer at `tip` until `asked` resolves.
let tipUntilRoot = null
// The headers of the held answer, served by the range route while it is read.
let heldHeaders = null
// Called once when the tip's route is next asked.
let onTipAsk = null
// A root lookup at a height resolves the waiter registered for it.
const rootAsked = new Map()
const rootAt = new Map()
// What the service answers of a height in place of its header (section 16).
const headerAt = new Map()
const outbound = async request => {
  const url = new URL(request.url)
  if (url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    try { await request.arrayBuffer() } catch { /* cancelled */ }
    return new Response(JSON.stringify({ txid: '', txStatus: 'SEEN_ON_NETWORK' }), { headers: { 'content-type': 'application/json' } })
  }
  if (url.host === 'headers.test' && url.pathname === '/findChainTipHeaderHex') {
    tipAsks++
    if (onTipAsk) { onTipAsk(); onTipAsk = null }
    // The stub holds its answer, then answers nothing.
    if (stall) { await new Promise(r => setTimeout(r, STALL_MS)); return new Response('stalled', { status: 504 }) }
    if (!served) return new Response('not found', { status: 404 })
    if (slow) await new Promise(r => setTimeout(r, slow))
    // Section 6: the tip as it stood when the read began, answered once a newer root is asked.
    if (tipUntilRoot) { const { tip, asked } = tipUntilRoot; tipUntilRoot = null; await asked; await new Promise(r => setTimeout(r, 200)); return new Response(JSON.stringify({ status: 'success', value: { height: tip.height, hash: tip.hash } }), { headers: { 'content-type': 'application/json' } }) }
    return new Response(JSON.stringify({ status: 'success', value: { height: served.height, hash: served.hash } }), { headers: { 'content-type': 'application/json' } })
  }
  if (url.host === 'headers.test' && url.pathname === '/getHeaders') {
    if (stall || !served) return new Response('not found', { status: 404 })
    const from = Number(url.searchParams.get('height'))
    const old = heldHeaders && from >= heldHeaders.height - 10 && from <= heldHeaders.height ? heldHeaders : null
    if (old) { const count = Number(url.searchParams.get('count')); return new Response(JSON.stringify({ status: 'success', value: old.headers.slice((from - (old.height - 10)) * 160, (from - (old.height - 10) + count) * 160) }), { headers: { 'content-type': 'application/json' } }) }
    const count = Number(url.searchParams.get('count'))
    const hex = served.headers.slice((from - (served.height - 10)) * 160, (from - (served.height - 10) + count) * 160)
    return new Response(JSON.stringify({ status: 'success', value: hex }), { headers: { 'content-type': 'application/json' } })
  }
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
    if (rootAsked.has(height)) { rootAsked.get(height)(); rootAsked.delete(height) }
    if (headerAt.has(height)) return headerAt.get(height)()
    const roots = rootAt.get(height) || []
    const root = roots[roots.length - 1]
    return new Response(JSON.stringify({ status: 'success', value: { merkleRoot: root ? display(root) : '00'.repeat(32), height } }), { headers: { 'content-type': 'application/json' } })
  }
  return new Response('not found', { status: 404 })
}
// Each proof's root, registered at its height before the payment is sent.
const carry = entries => { for (const e of entries) if (e.height !== undefined) rootAt.set(e.height, [hash(e.raw)]) }

const BUCKET = 'coin-era-beefs'
const options = {
  modules: true, scriptPath: resolve('build/worker/shim.mjs'),
  modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
  compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
  bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), MONITOR_TRIGGER_KEY: 'coin-era-local', CHAINTRACKS_URL: 'https://headers.test',
    BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'false', BROADCASTER: 'arc', BEEF_AT_REST_BUCKET: BUCKET },
  d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS', 'BEEF_AT_REST'], outboundService: outbound,
}
let failed = 0, ran = 0
const check = async (name, f) => { ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }
const timed = async f => { const t = Date.now(); const v = await f(); return [v, Date.now() - t] }
const instances = []
// A Worker of its own: a fresh isolate, which holds no tip.
const boot = async () => {
  const mf = new Miniflare(options)
  instances.push(mf)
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
  const atRest = await mf.getR2Bucket('BEEF_AT_REST')
  const callerKey = PrivateKey.fromRandom()
  const caller = callerKey.toPublicKey().toString()
  const client = new AuthFetch(new ProtoWallet(callerKey))
  let id = 0
  const call = async args => {
    const body = JSON.stringify({ jsonrpc: '2.0', method: 'internalizeAction', id: ++id, params: [{ identityKey: '' },
      { ...args, outputs: [{ outputIndex: 0, protocol: 'basket insertion', insertionRemittance: { basket: 'era' } }], description: 'coin era', labels: [], seekPermission: false }] })
    const response = await client.fetch(new URL('/', base).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body })
    return { status: response.status, body: response.status === 200 ? JSON.parse(await response.text()) : null }
  }
  let k = 0
  // The payment through one door: 'taken', or its data.code with data.cause. `subject`, when
  // given, names the subject of entries written in any order.
  const door = async (form, entries, subject) => {
    carry(entries)
    const beef = subject ? atomicWire(entries, subject) : atomic(entries)
    const args = form === 'inline' ? { tx: beef.toString('hex') }
      : { beefAtRest: await (async () => { const key = `02aa/era-${k++}.beef`; const o = await atRest.put(key, new Uint8Array(beef), { customMetadata: { 'recipient-identity-key': caller } }); return { r2Key: key, size: beef.length, etag: o.etag, bucket: BUCKET } })() }
    let r
    try { r = await call(args) } catch (e) { return `turned away (${String(e.message).slice(0, 80)})` }
    if (r.status !== 200) return `HTTP ${r.status}`
    const { result, error } = r.body
    if (result) return result.accepted ? 'taken' : `not accepted ${JSON.stringify(result).slice(0, 200)}`
    return error.data ? [error.data.code, error.data.cause].filter(Boolean).join(' ') : `error ${JSON.stringify(error).slice(0, 200)}`
  }
  // How many rows each table a payment writes to holds.
  door.rows = async () => { const o = {}; for (const t of ['transactions', 'outputs', 'proven_txs', 'proven_tx_reqs', 'output_baskets']) o[t] = (await db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).first()).n; return o }
  // Every row of every table.
  door.stored = async () => {
    const tables = (await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' ORDER BY name").all()).results
    const o = {}
    for (const { name } of tables) o[name] = JSON.stringify((await db.prepare(`SELECT * FROM ${name}`).all()).results)
    return o
  }
  return door
}
try {
  let door = await boot()
  // 1. The tip's read, bounded and shared. The isolate holds no tip; the header service holds
  // its answer STALL_MS, then answers nothing.
  stall = true
  await check(`1a an ordinary payment waits at most the tip's time limit (${TIP_READ_LIMIT_MS} ms) and is taken`, async () => {
    const [v, ms] = await timed(() => door('inline', ordinary(960000)))
    console.log(`  the first ordinary payment, the header service stalled: ${v} in ${ms} ms (${tipAsks} tip asks)`)
    assert.equal(v, 'taken')
    assert.ok(ms < TIP_READ_LIMIT_MS + 1000, `${ms} ms`)
  })
  const silentAt = Date.now()
  await check('1b the next payments, twenty-four at once (the in-flight limit) at both doors, are taken at once: no read', async () => {
    const asks = tipAsks
    const [vs, ms] = await timed(() => Promise.all(Array.from({ length: 24 }, (_, i) => door(i % 2 ? 'inline' : 'at rest', ordinary(960000)))))
    const counts = vs.reduce((m, v) => (m[v] = (m[v] || 0) + 1, m), {})
    console.log(`  twenty-four at once while silent: ${JSON.stringify(counts)} in ${ms} ms, ${tipAsks - asks} tip asks`)
    assert.deepEqual(counts, { taken: 24 })
    assert.equal(tipAsks - asks, 0)
    assert.ok(ms < STALL_MS, `${ms} ms`)
  })
  await check('1c a lock-time payment meanwhile is not judged (needsTip), at both doors', async () => {
    for (const form of ['inline', 'at rest']) {
      const v = await door(form, ordinary(960000, 960001, 0xfffffffe))
      console.log(`  a lock time while silent, ${form}: ${v}`)
      assert.equal(v, 'ERR_NOT_JUDGED needsTip')
    }
  })
  // While the silence is remembered every payment is taken with no read; once it is past and
  // the header service answers again, the tip returns.
  stall = false
  served = tipAt(970000)
  await check(`1d through the remembered silence (${TIP_SILENT_MS} ms) payments ask nothing; after it the tip returns`, async () => {
    const asks = tipAsks
    let n = 0
    while (Date.now() - silentAt < TIP_SILENT_MS - 500) {
      assert.equal(await door('inline', ordinary(960000)), 'taken')
      n++
    }
    assert.equal(tipAsks - asks, 0, 'a read inside the remembered silence')
    while (Date.now() - silentAt < TIP_SILENT_MS) assert.equal(await door('inline', ordinary(960000)), 'taken'), n++
    const asksIn = tipAsks - asks
    const v = await door('at rest', ordinary(960000, 970000, 0xfffffffe))
    console.log(`  ${n} payments in the silence, ${asksIn} tip asks in it; then a lock time at the tip: ${v}, ${tipAsks - asks - asksIn} ask`)
    assert.equal(v, 'taken')
    assert.equal(tipAsks - asks, 1)
  })

  // 1e. One read in flight serves every payment waiting on it: an isolate with no tip, the
  // header service answering after 300 ms, twenty-four payments at once, each with a lock
  // time at the tip that only a tip settles; one read, every payment judged at the tip.
  {
    door = await boot()
    const H = 972000
    served = tipAt(H)
    slow = 300
    await check('1e twenty-four payments at once, no tip held: one read serves them all, each judged at the tip', async () => {
      const asks = tipAsks
      const [vs, ms] = await timed(() => Promise.all(Array.from({ length: 24 }, (_, i) => door(i % 2 ? 'inline' : 'at rest', ordinary(H - 100, H, 0xfffffffe)))))
      const counts = vs.reduce((m, v) => (m[v] = (m[v] || 0) + 1, m), {})
      console.log(`  twenty-four at once, the tip read in flight: ${JSON.stringify(counts)} in ${ms} ms, ${tipAsks - asks} tip asks`)
      assert.deepEqual(counts, { taken: 24 })
      assert.equal(tipAsks - asks, 1)
    })
    slow = 0
  }

  // 2. A held tip one block behind a proof the payment carries: the held tip at H, the header
  // service at H + 1, a parent proven at H + 1 and a lock time at H + 1. At rest first, then
  // inline: the same bytes, the same verdict.
  {
    const H = 975000
    door = await boot()
    served = tipAt(H)
    assert.equal(await door('inline', ordinary(H - 5)), 'taken')
    served = tipAt(H + 1)
    const pay = () => ordinary(H + 1, H + 1, 0xfffffffe, true)
    for (const form of ['at rest', 'inline']) {
      // Each door in an isolate of its own whose held tip is H.
      if (form === 'inline') { door = await boot(); served = tipAt(H); assert.equal(await door('inline', ordinary(H - 5)), 'taken'); served = tipAt(H + 1) }
      await check(`2 the held tip at H, a proof at H + 1, a lock time at H + 1, ${form}: taken`, async () => {
        const v = await door(form, pay())
        console.log(`  ${form}: ${v}`)
        assert.equal(v, 'taken')
      })
    }
  }

  // 3. A coin's era. The stack's witnesses by name, at both doors.
  const witness = async (name, tipHeight, shape, want, heldFirst) => {
    for (const form of ['at rest', 'inline']) {
      // A held tip lower than the last section's: an isolate of its own.
      if (heldFirst !== undefined) { door = await boot(); served = tipAt(heldFirst); assert.equal(await door('inline', ordinary(heldFirst - 5)), 'taken') }
      served = tipAt(tipHeight)
      await check(`3 ${name}, ${form}: ${want}`, async () => {
        const v = await door(form, shape())
        console.log(`  ${name}, ${form}: ${v}`)
        assert.equal(v, want)
      })
    }
  }
  // A floor between Genesis and Chronicle says nothing about Chronicle.
  await witness('coin-era-c2-genesis-only', 980000, () => chainOver([700000], NEWER_ONLY), 'ERR_NOT_JUDGED coinEraUnsettled')
  // The held tip behind a proof the payment carries, at Chronicle's height.
  await witness('coin-era-c2-tip-lag', CHRONICLE, () => chainOver([CHRONICLE], NEWER_ONLY), 'taken', CHRONICLE - 2)
  // A floor before Genesis.
  await witness('coin-era-c3-pre-genesis-floor', 980000, () => chainOver([600000], OP_TRUE), 'ERR_NOT_JUDGED beforeGenesis')
  // A parent whose every input is proven before Chronicle, carried without its proof, a lock
  // only the newer era runs: not judged; with the parent's proof at its height, refused.
  await witness('a parent over old coins, unproven, a newer-only lock', 980000, () => chainOver([900000, 905000], NEWER_ONLY), 'ERR_NOT_JUDGED coinEraUnsettled')
  await witness('the same parent with its proof', 980000, () => chainOver([900000, 905000], NEWER_ONLY, 910000), 'ERR_SPEND_REFUSED')
  // An honest chain over a coin proven after Chronicle: one reading, taken.
  await witness('an honest chain over a newer coin', 980000, () => chainOver([CHRONICLE + 5000], NEWER_ONLY), 'taken')
  // 4. The same payment whatever the order of its transactions on the wire. A parent mined
  // before Chronicle carried without its proof, over a coin proven before Chronicle, its output
  // passing only under the newer era: written with the subject ahead of its parent, and with
  // the parent ahead of its own proven parent, at both doors, as parent first.
  {
    door = await boot()
    served = tipAt(980000)
    const g = parentAt(900000)
    const p = { raw: tx([[hash(g.raw), 0, Buffer.alloc(0)]], [[1000, NEWER_ONLY]]) }
    const s = subjectOf(p.raw)
    for (const [name, wire] of [['parent first', [g, p, s]], ['the subject ahead of its parent', [g, s, p]],
      ['the parent ahead of its proven parent', [p, g, s]], ['the subject first', [s, p, g]]]) {
      for (const form of ['at rest', 'inline']) {
        await check(`4 ${name}, ${form}: not judged (coinEraUnsettled)`, async () => {
          const v = await door(form, wire, s)
          console.log(`  ${name}, ${form}: ${v}`)
          assert.equal(v, 'ERR_NOT_JUDGED coinEraUnsettled')
        })
      }
    }
    // A transaction written twice: a coin proven before Chronicle with two outputs, a child
    // spending one written twice, an unproven parent spending the other and the child, its
    // output passing only under the newer era. As the same bytes without the repeat.
    const p2 = { raw: tx([[nowhere(), 0, Buffer.alloc(0)]], [[1000, OP_TRUE], [1000, OP_TRUE]]), height: 700000 }
    const t1 = { raw: tx([[hash(p2.raw), 0, Buffer.alloc(0)]], [[1000, OP_TRUE]]) }
    const u = { raw: tx([[hash(p2.raw), 1, Buffer.alloc(0)], [hash(t1.raw), 0, Buffer.alloc(0)]], [[2000, NEWER_ONLY]]) }
    const s2 = subjectOf(u.raw)
    for (const [name, wire] of [['written once', [p2, t1, u, s2]], ['a child written twice', [p2, t1, t1, u, s2]]]) {
      for (const form of ['at rest', 'inline']) {
        await check(`4 ${name}, ${form}: not judged (coinEraUnsettled)`, async () => {
          const v = await door(form, wire, s2)
          console.log(`  ${name}, ${form}: ${v}`)
          assert.equal(v, 'ERR_NOT_JUDGED coinEraUnsettled')
        })
      }
    }
  }

  // 5. The readings inside the work budget. An input whose coin straddles Chronicle is charged the
  // sum of its runs in the two eras: 150 hashes of 3,999,900 bytes are about 0.6e9 units a run.
  {
    door = await boot()
    served = tipAt(980000)
    const heavy = hashes => Buffer.concat([Buffer.from([0x51, 0x03]), Buffer.from([0x9c, 0x08, 0x3d]), Buffer.from([0x80]),
      Buffer.concat(Array.from({ length: hashes }, () => Buffer.from([0x76, 0xa8, 0x75]))), Buffer.from([0x75, 0x51])])
    const heavyPayment = (n, lockTime = 0, sequence = 0xffffffff, hashes = 150) => {
      const g = parentAt(900000 - n - (lockTime ? 7 : 0) - hashes)
      const p = { raw: tx([[hash(g.raw), 0, Buffer.alloc(0)]], Array.from({ length: n }, () => [1000 / n | 0, heavy(hashes)])) }
      const x = { raw: tx(Array.from({ length: n }, (_, v) => [hash(p.raw), v, Buffer.alloc(0)]), [[100 + (++marker % 50), OP_TRUE]], lockTime, sequence) }
      return [g, p, x]
    }
    const [one, msOne] = await timed(() => door('at rest', heavyPayment(1)))
    const [six, msSix] = await timed(() => door('at rest', heavyPayment(6)))
    const [late, msLate] = await timed(() => door('at rest', heavyPayment(6, 990000, 0xfffffffe)))
    const [twice, msTwice] = await timed(() => door('at rest', heavyPayment(1, 0, 0xffffffff, 300)))
    console.log(`  one input of twice the hashes: ${twice} in ${msTwice} ms`)
    console.log(`  one heavy input: ${one} in ${msOne} ms; six: ${six} in ${msSix} ms; six, not final: ${late} in ${msLate} ms`)
    await check('5a an input inside the budget: taken', async () => assert.equal(one, 'taken'))
    await check('5a one input whose runs in the two eras pass the budget together: not judged', async () => assert.equal(twice, 'ERR_NOT_JUDGED workBudget'))
    await check('5b a transaction past its total: not judged, its other readings stopped with it', async () => {
      assert.equal(six, 'ERR_NOT_JUDGED workBudget')
      assert.ok(msSix < msOne * 2, `six ${msSix} ms, one ${msOne} ms`)
    })
    await check('5c a transaction not final: refused for that, no other reading run', async () => {
      assert.equal(late, 'ERR_NOT_FINAL')
      assert.ok(msLate < msOne / 2, `not final ${msLate} ms, one heavy input ${msOne} ms`)
    })
  }

  // 6. A tip read begun before a newer root is checked, answering after it. A fresh isolate,
  // the header service at H: a payment starts the tip's read, which the service holds; a payment
  // proving a block at H + 1 is checked meanwhile and taken; then the read answers H. The next
  // honest payment, a lock time at H + 1 over a coin proven at H - 100, is taken.
  {
    const H = 985000
    door = await boot()
    served = tipAt(H + 1)
    heldHeaders = tipAt(H)
    let asked
    tipUntilRoot = { tip: heldHeaders, asked: new Promise(r => { asked = r }) }
    rootAsked.set(H + 1, asked)
    // The second payment once the first has asked for the tip.
    const first = new Promise(r => { onTipAsk = r })
    const a = door('inline', ordinary(H - 50))
    await first
    const b = door('at rest', ordinary(H + 1, 0, 0xffffffff, true))
    const [va, vb] = await Promise.all([a, b])
    heldHeaders = null
    served = tipAt(H)
    await check('6 the read that answered below a height seen is not held: the next honest payment at H + 1 is taken', async () => {
      const vc = await door('inline', ordinary(H - 100, H + 1, 0xfffffffe))
      console.log(`  the payment whose read was held: ${va}; the payment proving H + 1: ${vb}; then a lock time at H + 1: ${vc}`)
      assert.equal(va, 'taken')
      assert.equal(vb, 'taken')
      assert.equal(vc, 'taken')
    })
  }

  // 7. A chain of unproven transactions over a coin proven after Chronicle, written every child
  // ahead of its parent (WALK_LINKS links), at both doors; a subject spending every output of an
  // unproven parent over a coin proven before Chronicle (WIDE_INPUTS inputs), at rest.
  {
    const links = Number(process.env.WALK_LINKS || 6000)
    const inputs = Number(process.env.WIDE_INPUTS || 4000)
    door = await boot()
    served = tipAt(990000)
    const childFirst = () => {
      const p = parentAt(960000 + (++marker % 1000))
      const chain = []
      let prev = p
      for (let i = 0; i < links; i++) { const t = { raw: tx([[hash(prev.raw), 0, Buffer.alloc(0)]], [[1000, OP_TRUE]]) }; chain.push(t); prev = t }
      return [[p, ...chain.reverse()], prev]
    }
    for (const form of ['inline', 'at rest']) {
      const [wire, subject] = childFirst()
      const [v, ms] = await timed(() => door(form, wire, subject))
      console.log(`  ${links} links written child first, ${form}: ${v} in ${ms} ms`)
      await check(`7a a chain written child first, ${form}: taken`, async () => assert.equal(v, 'taken'))
    }
    const g = parentAt(700000 + (++marker % 1000))
    const u = { raw: tx([[hash(g.raw), 0, Buffer.alloc(0)]], Array.from({ length: inputs }, () => [0, OP_TRUE])) }
    const x = { raw: tx(Array.from({ length: inputs }, (_, v) => [hash(u.raw), v, Buffer.alloc(0)]), [[0, OP_TRUE]]) }
    const [v, ms] = await timed(() => door('at rest', [g, u, x]))
    console.log(`  ${inputs} inputs read in both eras, at rest: ${v} in ${ms} ms`)
    await check('7b a subject whose every input is read in both eras, at rest: taken', async () => assert.equal(v, 'taken'))
  }

  // 8a. A transaction a BUMP carries, written without naming it, ahead of its parent: Q proven
  // before Chronicle with an output of 150,000 bytes; X spending Q, carried at the next height and
  // written with no index; U spending X, its output locked by OP_0 OP_IF OP_VERIF OP_ENDIF OP_1
  // (passes for a coin before Chronicle only); the subject spending U. Written X, U, S, then Q,
  // as written Q first with X named: not judged at both doors, the readings differ.
  {
    door = await boot()
    served = tipAt(980000)
    const OLDER_ONLY = Buffer.from([0x00, 0x63, 0x65, 0x68, 0x51])
    const filler = Buffer.concat([Buffer.from([0x00, 0x6a, 0x4e]), u32(150000), Buffer.alloc(150000)])
    const q = { raw: tx([[nowhere(), 0, Buffer.alloc(0)]], [[1000, OP_TRUE], [0, filler]]), height: 699999 }
    const x = { raw: tx([[hash(q.raw), 0, Buffer.alloc(0)]], [[1000, OP_TRUE], [0, OP_TRUE]]), height: 700000 }
    const u = { raw: tx([[hash(x.raw), 0, Buffer.alloc(0)]], [[1000, OLDER_ONLY], [0, OP_TRUE]]) }
    const s = subjectOf(u.raw)
    for (const [name, wire] of [['X, U and S ahead of Q, X unnamed', [{ ...x, unnamed: true }, u, s, q]], ['Q first, X named', [q, x, u, s]]]) {
      for (const form of ['at rest', 'inline']) {
        await check(`8a ${name}, ${form}: not judged (coinEraUnsettled)`, async () => {
          const v = await door(form, wire, s)
          console.log(`  ${name}, ${form}: ${v}`)
          assert.equal(v, 'ERR_NOT_JUDGED coinEraUnsettled')
        })
      }
    }
  }

  // 8b. A transaction written again after its coins are spent is read once: a chain over a coin
  // proven before Chronicle, written once and with its prefixes written again after it, is taken
  // at both doors, each transaction's other readings run at most once.
  {
    door = await boot()
    served = tipAt(980000)
    const weighed = Buffer.concat([Buffer.from([0x51, 0x03]), Buffer.from([0x9c, 0x08, 0x3d]), Buffer.from([0x80]),
      Buffer.concat(Array.from({ length: 40 }, () => Buffer.from([0x76, 0xa8, 0x75]))), Buffer.from([0x75, 0x51])])
    const again = repeat => {
      const p = { raw: tx([[nowhere(), 0, Buffer.alloc(0)]], [[1000, OP_TRUE], [1000, OP_TRUE]]), height: 700000 + (++marker % 1000) }
      const links = []
      let prev = hash(p.raw)
      for (let i = 0; i < 10; i++) { const t = { raw: tx([[prev, 0, Buffer.alloc(0)]], [[1000, i === 0 ? weighed : OP_TRUE]]) }; links.push(t); prev = hash(t.raw) }
      const s = subjectOf(links[9].raw)
      const wire = [p, ...links, s]
      if (repeat) for (let k = 10; k >= 2; k--) wire.push(...links.slice(0, k))
      return [wire, s]
    }
    for (const form of ['at rest', 'inline']) {
      const [w1, s1] = again(false)
      const [once, msOnce] = await timed(() => door(form, w1, s1))
      const [w2, s2] = again(true)
      const [twice, msAgain] = await timed(() => door(form, w2, s2))
      console.log(`  ${form}: written once ${once} in ${msOnce} ms; its prefixes again ${twice} in ${msAgain} ms`)
      await check(`8b a chain and its prefixes written again, ${form}: taken, each transaction read once`, async () => {
        assert.equal(once, 'taken')
        assert.equal(twice, 'taken')
        assert.ok(msAgain < msOnce * 2, `again ${msAgain} ms, once ${msOnce} ms`)
      })
    }
  }

  // 9. A copy naming its proof, of a transaction whose earlier copy waits for a parent. Each
  // payment is built afresh (its own coins and heights), written in the form and in its usual
  // form, at both doors.
  {
    door = await boot()
    served = tipAt(980000)
    const OLDER_ONLY = Buffer.from([0x00, 0x63, 0x65, 0x68, 0x51])
    const fill = n => Buffer.concat([Buffer.from([0x00, 0x6a, 0x4e]), u32(n), Buffer.alloc(n)])
    let h = 0
    // The first output 1000, any other none.
    const outs = locks => locks.map((l, k) => [k === 0 ? 1000 : 0, l])
    const root = (height, locks) => ({ raw: tx([[nowhere(), 0, Buffer.alloc(0)]], outs(locks)), height })
    const over = (prevs, locks, height) => ({ raw: tx(prevs.map(([p, v]) => [hash(p.raw), v, Buffer.alloc(0)]), outs(locks)), height })
    const un = e => ({ ...e, unnamed: true })
    const cases = {
      // P proven; Q over it, a newer-only lock; X mined after Chronicle over Q; S over X.
      '(a)': () => {
        h++
        const p = root(900000 + h, [OP_TRUE]); const q = over([[p, 0]], [NEWER_ONLY])
        const x = over([[q, 0]], [OP_TRUE], 950000 + h); const s = subjectOf(x.raw)
        return [[p, un(x), x, q, s], [p, x, q, s], s, 'taken']
      },
      // P proven; Q over it, large; X proven over Q; C over X, an older-only lock; S over C.
      '(b)': () => {
        h++
        const p = root(899000 + h, [OP_TRUE]); const q = over([[p, 0]], [OP_TRUE, fill(150000)])
        const x = over([[q, 0]], [OP_TRUE], 900000 + h); const c = over([[x, 0]], [OLDER_ONLY])
        const s = subjectOf(c.raw)
        return [[p, un(x), x, c, s, q], [p, x, c, s, q], s, 'ERR_NOT_JUDGED coinEraUnsettled']
      },
      // G proven; Q over it, a newer-only lock; the subject mined after Chronicle over Q.
      A: () => {
        h++
        const g = root(700000 + h, [OP_TRUE]); const q = over([[g, 0]], [NEWER_ONLY])
        const s = { ...subjectOf(q.raw), height: 945001 + h }
        return [[un(s), s, q, g], [s, g, q], s, 'taken']
      },
      // Q proven, large; X proven over Q; U over X, an older-only lock; S over U.
      B: () => {
        h++
        const q = root(690000 + 2 * h, [OP_TRUE, fill(70000)]); const x = over([[q, 0]], [OP_TRUE], 690001 + 2 * h)
        const u = over([[x, 0]], [OLDER_ONLY]); const s = subjectOf(u.raw)
        return [[un(x), x, u, s, q], [x, u, s, q], s, 'ERR_NOT_JUDGED coinEraUnsettled']
      },
      // Q proven; X proven over Q; Y over the same output, refused of it; U over X, a newer-only
      // lock; S over U and Y.
      C: () => {
        h++
        const q = root(680000 + 2 * h, [OP_TRUE]); const x = over([[q, 0]], [OP_TRUE], 680001 + 2 * h)
        const y = over([[q, 0]], [OP_TRUE, OP_TRUE]); const u = over([[x, 0]], [NEWER_ONLY])
        const s = { raw: tx([[hash(u.raw), 0, Buffer.alloc(0)], [hash(y.raw), 0, Buffer.alloc(0)]], [[1000 - (++marker % 900), OP_TRUE]]) }
        return [[y, un(x), x, u, s, q], [x, u, q, y, s], s, 'ERR_SPEND_REFUSED']
      },
    }
    for (const [name, make] of Object.entries(cases)) {
      for (const form of ['inline', 'at rest']) {
        const [wire, , s, expected] = make()
        const [, usual, su] = make()
        const v = await door(form, wire, s)
        const u = await door(form, usual, su)
        console.log(`  ${name}, ${form}: ${v}; its usual form: ${u}`)
        await check(`9 ${name}, ${form}: as its usual form (${expected})`, async () => {
          assert.equal(u, expected)
          assert.equal(v, u)
        })
      }
    }
  }

  // 10. A transaction's other readings stop at its first input not taken: G proven at 700,000;
  // U over it, unproven, two outputs under a lock that passes for a coin after Chronicle only;
  // the subject spending both. The answer in the Worker runtime: not judged at the subject's
  // input 0. The count of inputs run (one) is held natively by `tests/every_form.rs`
  // `a_transactions_other_readings_stop_at_its_first_input_not_taken`.
  {
    door = await boot()
    served = tipAt(980000)
    const lock = Buffer.from([0x00, 0x63, 0x65, 0x67, 0x51, 0x76, 0xa8, 0x75, 0x76, 0xa8, 0x75, 0x76, 0xa8, 0x75, 0x75, 0x00, 0x69, 0x68, 0x68, 0x51])
    for (const form of ['inline', 'at rest']) {
      const g = { raw: tx([[nowhere(), 0, Buffer.alloc(0)]], [[1000, OP_TRUE]]), height: 700000 }
      const u = { raw: tx([[hash(g.raw), 0, Buffer.alloc(0)]], [[400, lock], [400, lock]]) }
      const s = { raw: tx([[hash(u.raw), 0, Buffer.alloc(0)], [hash(u.raw), 1, Buffer.alloc(0)]], [[700 - (++marker % 300), OP_TRUE]]) }
      const v = await door(form, [g, u, s])
      console.log(`  10 ${form}: ${v}`)
      await check(`10 two inputs, the first not taken, ${form}: not judged (coinEraUnsettled)`, async () => {
        assert.equal(v, 'ERR_NOT_JUDGED coinEraUnsettled')
      })
    }
  }

  // 11. The subject spends X, proven at 945,000; the payment carries X's parent Q, unproven,
  // over C, unproven, over G proven at 700,000, C's output under a lock the eras read
  // differently. Half one: a lock passing for a coin after Chronicle only; half two: before it
  // only. The payment does not rest on Q or C: not judged (other) at both doors; without Q, C
  // and G, taken.
  {
    door = await boot()
    served = tipAt(980000)
    const OLDER_ONLY = Buffer.from([0x00, 0x63, 0x65, 0x68, 0x51])
    for (const [half, lock] of [['one', NEWER_ONLY], ['two', OLDER_ONLY]]) {
      for (const form of ['inline', 'at rest']) {
        const g = { raw: tx([[nowhere(), 0, Buffer.alloc(0)]], [[4000, OP_TRUE]]), height: 700000 }
        const c = { raw: tx([[hash(g.raw), 0, Buffer.alloc(0)]], [[3000, lock]]) }
        const q = { raw: tx([[hash(c.raw), 0, Buffer.alloc(0)]], [[2000, OP_TRUE]]) }
        const x = { raw: tx([[hash(q.raw), 0, Buffer.alloc(0)]], [[1000, OP_TRUE]]), height: 945000 + (++marker % 1000) }
        const s = subjectOf(x.raw)
        const v = await door(form, [g, c, q, x, s])
        const without = await door(form, [x, s])
        console.log(`  11 half ${half}, ${form}: ${v}; without what lies above X: ${without}`)
        await check(`11 half ${half}, ${form}: not judged (other); without what lies above the proven transaction, taken`, async () => {
          assert.equal(v, 'ERR_NOT_JUDGED other')
          assert.equal(without, 'taken')
        })
      }
    }
  }

  // 12. An AtomicBEEF carrying a transaction the subject does not reach: G proven at 700,000
  // with two outputs; P over G:0, unproven, its output passing for a coin before Chronicle only;
  // U over P, unproven; the subject over G:1. Refused at both doors: inline as its structure,
  // at rest not judged (other), the object read a second time for the payment alone.
  {
    door = await boot()
    served = tipAt(980000)
    const OLDER_ONLY = Buffer.from([0x00, 0x63, 0x65, 0x68, 0x51])
    for (const first of ['the subject last', 'the subject first']) {
      const answers = {}
      for (const form of ['inline', 'at rest']) {
        const g = { raw: tx([[nowhere(), 0, Buffer.alloc(0)]], [[1000, OP_TRUE], [1000, OP_TRUE]]), height: 700000 }
        const p = { raw: tx([[hash(g.raw), 0, Buffer.alloc(0)]], [[900, OLDER_ONLY]]) }
        const u = { raw: tx([[hash(p.raw), 0, Buffer.alloc(0)]], [[800, OP_TRUE]]) }
        const s = { raw: tx([[hash(g.raw), 1, Buffer.alloc(0)]], [[700 - (++marker % 300), OP_TRUE]]) }
        answers[form] = await door(form, first === 'the subject last' ? [g, p, u, s] : [s, g, p, u], s)
      }
      console.log(`  12 ${first}: inline: ${answers.inline}; at rest: ${answers['at rest']}`)
      await check(`12 a transaction the subject does not reach, ${first}: refused at both doors (inline its structure, at rest not judged)`, async () => {
        assert.ok(answers.inline.startsWith('error '), answers.inline)
        assert.match(answers.inline, /-32602/)
        assert.equal(answers['at rest'], 'ERR_NOT_JUDGED other')
      })
    }
  }

  // 13. A payment whose subject spends a parent given by its txid alone, whatever the unlocking
  // script: not judged at both doors where the parent's proof is carried, a payment that is not
  // whole where it is not; nothing written, also where this server stores the parent. (The
  // parent's lock is `OP_2 OP_EQUAL`.)
  {
    door = await boot()
    served = tipAt(980000)
    for (const form of ['inline', 'at rest']) {
      const parent = { raw: tx([[nowhere(), 0, Buffer.alloc(0)]], [[1000, Buffer.from([0x52, 0x87])]]), height: 960500 + (form === 'inline' ? 0 : 1) }
      await check(`13 ${form}: the parent itself, proven, is taken and stored`, async () => assert.equal(await door(form, [parent]), 'taken'))
      for (const [unlock, script] of [['a valid unlocking script', 0x52], ['an invalid one', 0x53]]) {
        for (const [proof, height] of [['its proof carried', parent.height], ['no proof', undefined]]) {
          await check(`13 ${form}: a parent given by its txid alone, ${proof}, ${unlock}: ${height ? 'not judged' : 'refused'}, nothing written`, async () => {
            const subject = { raw: tx([[hash(parent.raw), 0, Buffer.from([script])]], [[1000 - (++marker % 900), OP_TRUE]]) }
            const before = await door.rows()
            const v = await door(form, [{ raw: parent.raw, height, idOnly: true }, subject])
            if (height) assert.equal(v, 'ERR_NOT_JUDGED other')
            else assert.match(v, /^error .*-32602/)
            assert.deepEqual(await door.rows(), before)
          })
        }
      }
    }
  }

  // 14. The refusals given before anything is stored. The user and its rows of an ordinary
  // payment are there first; then each payment, inline and at rest.
  {
    door = await boot()
    served = tipAt(980000)
    assert.equal(await door('inline', ordinary(960000)), 'taken')
    const over = (lock, height = 959000 - ++below) => { const p = { raw: tx([[nowhere(), 0, Buffer.alloc(0)]], [[1000, lock]]), height }; return [p, subjectOf(p.raw)] }
    const coinbase = height => { const c = { raw: tx([[Buffer.alloc(32), 0xffffffff, Buffer.from([3, 1, 2, ++marker % 256])]], [[1000, OP_TRUE]]), height }; return [c, subjectOf(c.raw)] }
    // OP_1 <8,000,000> OP_NUM2BIN OP_DROP OP_1: one element past the memory budget.
    const wide = Buffer.from([0x51, 0x03, 0x00, 0x12, 0x7a, 0x80, 0x75, 0x51])
    const twice = Buffer.concat([Buffer.from([0x51, 0x03, 0x9c, 0x08, 0x3d, 0x80]), ...Array.from({ length: 300 }, () => Buffer.from([0x76, 0xa8, 0x75])), Buffer.from([0x75, 0x51])])
    const cases = [
      ['ERR_SPEND_REFUSED', () => over(Buffer.from([0x00]))],
      ['ERR_NOT_FINAL', () => ordinary(960000, 980001, 0xfffffffe)],
      ['ERR_IMMATURE_COINBASE', () => coinbase(979950)],
      ['ERR_NOT_JUDGED beforeGenesis', () => chainOver([600001], OP_TRUE)],
      ['ERR_NOT_JUDGED coinEraUnsettled', () => chainOver([700001], NEWER_ONLY)],
      ['ERR_NOT_JUDGED workBudget', () => chainOver([700002], twice)],
      ['ERR_NOT_JUDGED memoryBudget', () => over(wide)],
      ['ERR_NOT_JUDGED other', () => { const [parent, subject] = over(OP_TRUE); return [{ ...parent, idOnly: true }, subject] }],
      ['ERR_NOT_JUDGED needsTip', () => ordinary(960000, 960001, 0xfffffffe)],
    ]
    for (const [want, payment] of cases) {
      // A header service with no tip, met by an isolate that holds none.
      if (want.endsWith('needsTip')) { served = null; door = await boot(); assert.equal(await door('inline', ordinary(960000)), 'taken') }
      for (const form of ['inline', 'at rest']) {
        await check(`14 ${want}, ${form}: nothing is stored`, async () => {
          const before = await door.stored()
          assert.ok(before.transactions !== '[]' && Object.keys(before).length > 5, 'no rows to compare')
          assert.equal(await door(form, payment()), want)
          assert.deepEqual(await door.stored(), before)
        })
      }
    }
  }

  // 15. G proven; X spends G's output and the payment does not rest on it; the subject spends
  // G's output itself, or over A, which spends it. Then the payment's own faults: the subject
  // names an output G does not have, or spends G's output over A, which spends it, or its script
  // fails beside X; and a mined transaction spent its coin, one it does not rest on (`beside`)
  // and one it does.
  {
    door = await boot()
    served = tipAt(980000)
    assert.equal(await door('inline', ordinary(960000)), 'taken')
    const none = Buffer.alloc(0)
    const over = (spends, value) => ({ raw: tx(spends.map(([e, vout]) => [hash(e.raw), vout, none]), [[value, OP_TRUE]]) })
    const root = () => ({ raw: tx([[nowhere(), 0, none]], [[1000, OP_TRUE]]), height: 958000 - ++below })
    const unjudged = 'ERR_NOT_JUDGED other', refused = 'ERR_SPEND_REFUSED', beside = true
    const mined = e => ({ ...e, height: 958000 - ++below })
    const fails = () => ({ raw: tx([[nowhere(), 0, none]], [[1000, Buffer.from([0x00])]]), height: 958000 - ++below })
    const rows = [
      ['a stranger ahead of the subject', unjudged, () => { const g = root(), x = over([[g, 0]], 800), s = over([[g, 0]], 700); return [[g, x, s], s] }],
      ['a stranger after the subject', unjudged, () => { const g = root(), x = over([[g, 0]], 800), s = over([[g, 0]], 700); return [[g, s, x], s] }],
      ['a stranger ahead of an ancestor', unjudged, () => { const g = root(), x = over([[g, 0]], 800), a = over([[g, 0]], 900), s = over([[a, 0]], 700); return [[g, x, a, s], s] }],
      ['a stranger after an ancestor', unjudged, () => { const g = root(), x = over([[g, 0]], 800), a = over([[g, 0]], 900), s = over([[a, 0]], 700); return [[g, a, x, s], s] }],
      ['a stranger whose script fails', unjudged, () => { const g = root(), h = fails(), x = over([[h, 0]], 800), s = over([[g, 0]], 700); return [[g, h, x, s], s] }],
      ['a stranger, and the subject\'s script fails', refused, () => { const g = fails(), h = root(), x = over([[h, 0]], 800), s = over([[g, 0]], 700); return [[h, x, g, s], s] }, beside],
      ['a mined stranger spent the coin', refused, () => { const g = root(), x = mined(over([[g, 0]], 800)), s = over([[g, 0]], 700); return [[g, x, s], s] }, beside],
      ['a mined transaction it rests on spent the coin', refused, () => { const g = root(), p = mined(over([[g, 0]], 800)), s = over([[p, 0], [g, 0]], 700); return [[p, g, s], s] }],
      ['an output the parent does not have', 'ERR_SPEND_REFUSED', () => { const g = root(), s = over([[g, 5]], 700); return [[g, s], s] }],
      ['an ancestor spends the same output', 'ERR_SPEND_REFUSED', () => { const g = root(), a = over([[g, 0]], 900), s = over([[a, 0], [g, 0]], 700); return [[g, a, s], s] }],
    ]
    for (const [name, want, payment, strange = want === unjudged] of rows) {
      for (const form of ['inline', 'at rest']) {
        const [entries, subject] = payment()
        const before = await door.stored()
        const v = await door(form, entries, subject)
        console.log(`  15 ${name}, ${form}: ${v}`)
        await check(`15 ${name}, ${form}: ${strange && form === 'inline' ? 'a refusal of the structure' : want}, nothing stored`, async () => {
          if (strange && form === 'inline') assert.match(v, /^error .*-32602/)
          else assert.equal(v, want)
          assert.deepEqual(await door.stored(), before)
        })
      }
    }
  }

  // 16. A payment over G, with G's height unanswered: the payment by itself, the payment whose own
  // script fails, and the payment whose coin a mined transaction spent, one it rests on and one it
  // does not (`beside`: inline, the structure is refused first, whatever the service answers).
  {
    door = await boot()
    served = tipAt(980000)
    assert.equal(await door('inline', ordinary(960000)), 'taken')
    const none = Buffer.alloc(0)
    const over = (g, value, height) => ({ raw: tx([[hash(g.raw), 0, none]], [[value, OP_TRUE]]), height })
    const root = lock => ({ raw: tx([[nowhere(), 0, none]], [[1000, lock]]), height: 957000 - ++below })
    const json = value => new Response(JSON.stringify(value), { headers: { 'content-type': 'application/json' } })
    const silences = [
      ['the service fails', () => new Response('unavailable', { status: 503 })],
      ['no such route or height (404)', () => new Response('not found', { status: 404 })],
      ['the height is not held', () => json({ status: 'success', value: null })],
    ]
    const payments = [
      ['the payment by itself', 'taken', () => { const g = root(OP_TRUE), s = over(g, 700); return [g, [g, s], s] }],
      ['its own script fails', 'ERR_SPEND_REFUSED', () => { const g = root(Buffer.from([0x00])), s = over(g, 700); return [g, [g, s], s] }],
      ['a mined transaction it rests on spent its coin', 'ERR_SPEND_REFUSED', () => { const g = root(OP_TRUE), p = over(g, 800, 957000 - ++below), s = { raw: tx([[hash(p.raw), 0, none], [hash(g.raw), 0, none]], [[700, OP_TRUE]]) }; return [g, [p, g, s], s] }],
      ['a mined transaction beside it spent its coin', 'ERR_SPEND_REFUSED', () => { const g = root(OP_TRUE), x = over(g, 800, 957000 - ++below), s = over(g, 700); return [g, [g, x, s], s] }, true],
    ]
    for (const [silence, answer] of silences) for (const [name, then, payment, beside] of payments) for (const form of ['inline', 'at rest']) {
      const structure = beside && form === 'inline'
      await check(`16 ${silence}, ${name}, ${form}: ${structure ? 'the structure refused' : `-32603, no row written; then ${then}`}`, async () => {
        const [g, entries, subject] = payment()
        const before = await door.stored()
        assert.ok(before.transactions !== '[]', 'no rows to compare')
        headerAt.set(g.height, answer)
        const v = await door(form, entries, subject)
        console.log(`  16 ${silence}, ${name}, ${form}: ${v}`)
        assert.match(v, structure ? /^error .*-32602/ : /^error .*-32603/)
        assert.deepEqual(await door.stored(), before)
        headerAt.delete(g.height)
        const answered = await door(form, entries, subject)
        if (structure) assert.equal(answered, v)
        else assert.equal(answered, then)
        if (then === 'taken') assert.notEqual((await door.stored()).transactions, before.transactions)
        else assert.deepEqual(await door.stored(), before)
      })
    }
  }
} finally {
  for (const mf of instances) await mf.dispose()
}
console.log(`${ran - failed}/${ran} ${failed ? 'RED' : 'GREEN'}`)
if (failed) process.exit(1)
