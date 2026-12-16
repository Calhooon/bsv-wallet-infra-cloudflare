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
//     before Chronicle with a lock only the newer era runs (not judged; with its proof, refused).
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
// `height`, whose root is its txid), the last the subject.
const atomic = entries => {
  const proven = entries.filter(e => e.height !== undefined)
  const bumps = proven.map(e => Buffer.concat([varint(e.height), Buffer.from([1, 1, 0, 2]), hash(e.raw)]))
  const body = entries.map(e => e.height === undefined
    ? Buffer.concat([Buffer.from([0]), e.raw])
    : Buffer.concat([Buffer.from([1]), varint(proven.indexOf(e)), e.raw]))
  const subject = entries[entries.length - 1].raw
  return Buffer.concat([u32(0x01010101), hash(subject), u32(0xefbe0002), varint(bumps.length), ...bumps,
    varint(entries.length), ...body])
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
const rootAt = new Map()
const outbound = async request => {
  const url = new URL(request.url)
  if (url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    try { await request.arrayBuffer() } catch { /* cancelled */ }
    return new Response(JSON.stringify({ txid: '', txStatus: 'SEEN_ON_NETWORK' }), { headers: { 'content-type': 'application/json' } })
  }
  if (url.host === 'headers.test' && url.pathname === '/findChainTipHeaderHex') {
    tipAsks++
    // The stub holds its answer, then answers nothing.
    if (stall) { await new Promise(r => setTimeout(r, STALL_MS)); return new Response('stalled', { status: 504 }) }
    if (!served) return new Response('not found', { status: 404 })
    if (slow) await new Promise(r => setTimeout(r, slow))
    return new Response(JSON.stringify({ status: 'success', value: { height: served.height, hash: served.hash } }), { headers: { 'content-type': 'application/json' } })
  }
  if (url.host === 'headers.test' && url.pathname === '/getHeaders') {
    if (stall || !served) return new Response('not found', { status: 404 })
    const from = Number(url.searchParams.get('height'))
    const count = Number(url.searchParams.get('count'))
    const hex = served.headers.slice((from - (served.height - 10)) * 160, (from - (served.height - 10) + count) * 160)
    return new Response(JSON.stringify({ status: 'success', value: hex }), { headers: { 'content-type': 'application/json' } })
  }
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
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
  // The payment through one door: 'taken', or its data.code with data.cause.
  return async (form, entries) => {
    carry(entries)
    const beef = atomic(entries)
    const args = form === 'inline' ? { tx: beef.toString('hex') }
      : { beefAtRest: await (async () => { const key = `02aa/era-${k++}.beef`; const o = await atRest.put(key, new Uint8Array(beef), { customMetadata: { 'recipient-identity-key': caller } }); return { r2Key: key, size: beef.length, etag: o.etag, bucket: BUCKET } })() }
    let r
    try { r = await call(args) } catch (e) { return `turned away (${String(e.message).slice(0, 80)})` }
    if (r.status !== 200) return `HTTP ${r.status}`
    const { result, error } = r.body
    if (result) return result.accepted ? 'taken' : `not accepted ${JSON.stringify(result).slice(0, 200)}`
    return error.data ? [error.data.code, error.data.cause].filter(Boolean).join(' ') : `error ${JSON.stringify(error).slice(0, 200)}`
  }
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
} finally {
  for (const mf of instances) await mf.dispose()
}
console.log(`${ran - failed}/${ran} ${failed ? 'RED' : 'GREEN'}`)
if (failed) process.exit(1)
