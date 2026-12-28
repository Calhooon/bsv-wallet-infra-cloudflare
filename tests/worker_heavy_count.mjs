// How often one address may have this server run large scripts, on the compiled
// Worker, fully local: a call that can have it run more than 16,384 bytes of scripts
// is counted by the caller's address in one of two classes (RATE_LIMIT_MEDIUM, at most
// 102,400 bytes; RATE_LIMIT_LARGE, more). The limits are wrangler.toml's; the period
// here is the binding's 10 seconds, so a window passes inside a check.
//
// worker-build --release
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js \
// BSV_SDK_MODULE=<@bsv/sdk>/dist/esm/mod.js node tests/worker_heavy_count.mjs
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
import { postedTxid } from './support/posted_txid.mjs'

const { Miniflare } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')
const { AuthFetch, ProtoWallet, PrivateKey } = await import(process.env.BSV_SDK_MODULE ?? '@bsv/sdk')

const wrangler = readFileSync('wrangler.toml', 'utf8')
const limitOf = name => {
  const m = wrangler.match(new RegExp(`name = "${name}"[\\s\\S]*?simple = \\{ limit = (\\d+), period = (\\d+) \\}`))
  assert.ok(m, `wrangler.toml declares no ${name}`)
  return { limit: Number(m[1]), period: Number(m[2]) }
}
const MEDIUM = limitOf('RATE_LIMIT_MEDIUM'), LARGE = limitOf('RATE_LIMIT_LARGE')
assert.deepEqual([MEDIUM, LARGE], [{ limit: 30, period: 60 }, { limit: 1, period: 60 }])
const PERIOD = 10
const UNCOUNTED = 16_384, MEDIUM_MAX = 102_400, LARGEST = 614_400

// ---- transactions and payments ----------------------------------------------
const sha = b => createHash('sha256').update(b).digest()
const hash = b => sha(sha(b))
const display = h => Buffer.from(h).reverse().toString('hex')
const txidOf = raw => display(hash(raw))
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b }
const varint = n => {
  if (n < 0xfd) return Buffer.from([n])
  if (n < 0x10000) { const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(n, 1); return b }
  return Buffer.concat([Buffer.from([0xfe]), u32(n)])
}
// One input, output 0 of 1,000 satoshis locked by OP_1, and a data output of `data` bytes.
const rawTx = (prev, data) => {
  const sats = Buffer.alloc(8); sats.writeBigUInt64LE(1000n)
  const carrier = Buffer.concat([Buffer.from([0x00, 0x6a, 0x4e]), u32(data), Buffer.alloc(data, 0x5a)])
  return Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff),
    Buffer.from([2]), sats, Buffer.from([1, 0x51]), Buffer.alloc(8), varint(carrier.length), carrier, u32(0)])
}
let made = 0
const prevOf = () => hash(u32(++made))
const rootAt = new Map()
const HEIGHT = 800000
// A BEEF of `raw` alone, proven at a height of its own.
const proven = raw => {
  const height = HEIGHT + ++made
  rootAt.set(height, display(hash(raw)))
  return Buffer.concat([u32(0xefbe0002), Buffer.from([1]), varint(height), Buffer.from([1, 1, 0, 2]), hash(raw),
    Buffer.from([1, 1, 0]), raw])
}
// An AtomicBEEF of exactly `size` bytes: one proven transaction.
const payment = size => {
  const prev = prevOf()
  const make = data => { const raw = rawTx(prev, data); return Buffer.concat([u32(0x01010101), hash(raw), proven(raw)]) }
  const beef = make(size - 200 + (size - make(size - 200).length))
  assert.equal(beef.length, size)
  return beef
}

// ---- the Worker ---------------------------------------------------------------
const posts = []
const logs = []
const outbound = async request => {
  const url = new URL(request.url)
  const json = body => new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } })
  if (request.method === 'POST') posts.push(url.host + url.pathname)
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
    return json({ status: 'success', value: { merkleRoot: rootAt.get(height) ?? '00'.repeat(32), height } })
  }
  if (url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    let body = null
    try { body = Buffer.from(await request.arrayBuffer()) } catch { /* the race's loser, cancelled */ }
    return json({ txid: postedTxid(body), txStatus: 'SEEN_ON_NETWORK' })
  }
  return new Response('not found', { status: 404 })
}
const BUCKET = 'heavy-beefs'
const worker = {
  modules: true,
  scriptPath: resolve('build/worker/shim.mjs'),
  modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
  compatibilityDate: '2024-01-01',
  bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', BROADCASTER: 'arc', BEEF_AT_REST_BUCKET: BUCKET },
  d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS', 'BEEF_AT_REST'],
  outboundService: outbound,
}
const shared = { host: '127.0.0.1', port: 0, handleStructuredLogs: ({ message }) => { logs.push(String(message).trim()) } }
const RATELIMITS = {
  RATE_LIMIT_MEDIUM: { simple: { limit: MEDIUM.limit, period: PERIOD } },
  RATE_LIMIT_LARGE: { simple: { limit: LARGE.limit, period: PERIOD } },
}
const boot = async options => {
  const mf = new Miniflare({ ...shared, ...options })
  const base = await mf.ready
  const db = await mf.getD1Database('DB')
  for (const name of readdirSync('migrations').filter(n => n.endsWith('.sql')).sort()) {
    // D1.exec splits on newlines; let SQLite find the complete statements.
    const split = spawnSync('python3', ['-c', `import json, sqlite3, sys
statements, pending = [], ''
for char in sys.stdin.read():
 pending += char
 if char == ';' and sqlite3.complete_statement(pending):
  statements.append(pending); pending = ''
print(json.dumps(statements))`], { input: readFileSync('migrations/' + name, 'utf8'), encoding: 'utf8' })
    assert.equal(split.status, 0, split.stderr)
    await db.batch(JSON.parse(split.stdout).map(sql => db.prepare(sql)))
  }
  return { mf, base, db }
}
let id = 0
// A caller: an identity key at an address. `headers` are the latest answer's as they arrived.
const callerAt = (base, address, key = PrivateKey.fromRandom()) => {
  const me = { key, identity: key.toPublicKey().toString(), headers: null }
  const client = new AuthFetch(new ProtoWallet(key), undefined, undefined, undefined, {}, async (url, init = {}) => {
    const headers = new Headers(init.headers)
    headers.set('CF-Connecting-IP', address)
    const response = await fetch(url, { ...init, headers })
    me.headers = response.headers
    return response
  })
  me.call = async (method, params) => {
    const response = await client.fetch(new URL('/', base).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })
    return { status: response.status, body: JSON.parse(await response.text()) }
  }
  me.internalize = beef => me.call('internalizeAction', [{}, { ...(Buffer.isBuffer(beef) ? { tx: beef.toString('hex') } : { beefAtRest: beef }), outputs: [{ outputIndex: 0, protocol: 'basket insertion', insertionRemittance: { basket: 'heavy' } }], description: 'a payment', labels: [], seekPermission: false }])
  return me
}
const judged = r => { assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 400)); assert.ok('result' in r.body, JSON.stringify(r.body).slice(0, 400)) }
const accepted = r => { judged(r); assert.equal(r.body.result.accepted, true) }
const WAIT = { status: 'error', code: 'ERR_RATE_LIMITED', description: 'Not judged yet: wait 60 seconds and present the same payment again. This is no verdict on the payment; do not pay again.' }
const waits = (me, address, r, { limit, period }) => {
  assert.equal(r.status, 429, JSON.stringify(r.body).slice(0, 400))
  assert.deepEqual(r.body, WAIT)
  const name = `${limit}-in-1min`
  const pk = Buffer.from(sha(address).toString('hex').slice(0, 12)).toString('base64')
  assert.deepEqual(['ratelimit', 'ratelimit-policy', 'retry-after'].map(h => me.headers.get(h)),
    [`"${name}"; r=0; t=${period}`, `"${name}"; q=${limit}; w=${period}; pk=:${pk}:`, '60'])
}
// The limiter's window is aligned to its period: wait for one with `ms` left.
const sleep = ms => new Promise(r => setTimeout(r, ms))
const left = () => PERIOD * 1000 - Date.now() % (PERIOD * 1000)
const windowWith = async ms => { if (left() < ms) await sleep(left() + 50) }
const nextWindow = () => sleep(left() + 50)

let failed = 0, ran = 0
const check = async (name, f) => { ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }

const { mf, base, db } = await boot({ ...worker, ratelimits: RATELIMITS })
try {
  const blobs = await mf.getR2Bucket('BLOBS'), atRest = await mf.getR2Bucket('BEEF_AT_REST')
  const exec = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).run()
  // Every table's rows (a column of bytes by its length), and the store's keys.
  const state = async () => {
    const tables = (await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").all()).results.map(r => r.name)
    const out = { blobs: (await blobs.list()).objects.map(o => `${o.key} ${o.etag}`).sort() }
    for (const t of tables.sort()) {
      const columns = (await db.prepare(`SELECT name, type FROM pragma_table_info('${t}')`).all()).results
        .map(c => /BLOB/i.test(c.type) ? `length("${c.name}") AS "${c.name}"` : `"${c.name}"`)
      const { results } = await db.prepare(`SELECT ${columns.join(', ')} FROM "${t}"`).all()
      out[t] = `${results.length} rows, ${sha(JSON.stringify(results)).toString('hex')}`
    }
    return out
  }
  // `f` meets the wait, and nothing is written or sent by it.
  const waitsAndWritesNothing = async (me, address, limit, f) => {
    const before = await state(), sent = posts.length
    const r = await f()
    waits(me, address, r, limit)
    assert.deepEqual(await state(), before)
    assert.equal(posts.length, sent, 'something was sent')
  }
  const userOf = async me => (await me.call('findOrInsertUser', [me.identity])).body.result.user.userId
  const idOf = async reference => (await db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(reference).first()).transaction_id
  // An action to be signed: a parent of `data` bytes of data, its child, and the parent proven
  // in the action's input BEEF (`beef`) or stored as the caller's own transaction.
  const action = async (user, data, beef) => {
    const parent = rawTx(prevOf(), data), child = rawTx(hash(parent), 1), reference = `action-${++made}`
    if (!beef) await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'parent', ?, ?)", user, `parent-${reference}`, txidOf(parent), parent)
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, input_beef) VALUES (?, ?, 'unsigned', 1, 'an action', ?)", user, reference, beef ? proven(parent) : null)
    return { child, reference, txid: txidOf(child) }
  }
  const process = (me, a, more = {}) => me.call('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, reference: a.reference, txid: a.txid, rawTx: [...a.child], sendWith: [], ...more }])
  // A held transaction of the caller's, its input BEEF in its request's row or in the bucket.
  const companion = async (user, data, inBucket) => {
    const parent = rawTx(prevOf(), data), child = rawTx(hash(parent), 1), txid = txidOf(child), beef = proven(parent)
    await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'nosend', 1, 'held', ?, ?)", user, `held-${++made}`, txid, child)
    await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, input_beef, status) VALUES (?, ?, ?, 'nosend')", txid, child, inBucket ? null : beef)
    if (inBucket) {
      const req = (await db.prepare('SELECT proven_tx_req_id AS id FROM proven_tx_reqs WHERE txid = ?').bind(txid).first()).id
      await blobs.put(`proven_tx_reqs/${req}/input_beef`, new Uint8Array(beef))
    }
    return txid
  }

  await check('GET / names four limits, each bound or absent', async () => {
    const { rate_limits } = await (await fetch(new URL('/', base))).json()
    assert.deepEqual(rate_limits, { RATE_LIMIT_IP: 'absent', RATE_LIMIT_IDENTITY: 'absent', RATE_LIMIT_MEDIUM: 'bound', RATE_LIMIT_LARGE: 'bound' })
  })

  await check('a call of 16,384 bytes or less is never counted: more in a row than either limit, all judged', async () => {
    const me = callerAt(base, '198.51.100.1')
    await windowWith(8000)
    for (let i = 0; i < MEDIUM.limit + 2; i++) accepted(await me.internalize(payment(UNCOUNTED)))
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
  })

  await check('the largest payment is judged once a window for any address; the second waits; after the wait the same payment is judged', async () => {
    const me = callerAt(base, '198.51.100.2'), other = callerAt(base, '198.51.100.3')
    const second = payment(LARGEST), third = payment(LARGEST)
    await windowWith(8000)
    accepted(await me.internalize(payment(LARGEST)))
    await waitsAndWritesNothing(me, '198.51.100.2', LARGE, () => me.internalize(second))
    accepted(await other.internalize(third))
    await nextWindow()
    accepted(await me.internalize(second))
  })

  await check('a payment at rest is counted by its size: the second large one waits, and is judged after the wait', async () => {
    const me = callerAt(base, '198.51.100.4')
    const upload = async (key, beef) => {
      const object = await atRest.put(key, new Uint8Array(beef), { customMetadata: { 'recipient-identity-key': me.identity } })
      return { r2Key: key, size: beef.length, etag: object.etag, bucket: BUCKET }
    }
    const first = await upload('first', payment(LARGEST)), second = await upload('second', payment(MEDIUM_MAX + 1))
    await windowWith(6000)
    accepted(await me.internalize(first))
    await waitsAndWritesNothing(me, '198.51.100.4', LARGE, () => me.internalize(second))
    await nextWindow()
    accepted(await me.internalize(second))
  })

  await check('a caller that asks again every two seconds inside the wait is judged in the next window', async () => {
    const me = callerAt(base, '198.51.100.5')
    const again = payment(MEDIUM_MAX + 1)
    await nextWindow()
    const opened = Date.now()
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    let waited = 0, r = await me.internalize(again)
    while (r.status === 429 && Date.now() - opened < 2 * PERIOD * 1000) { waited++; await sleep(2000); r = await me.internalize(again) }
    accepted(r)
    assert.ok(waited >= 2, `waited ${waited} times`)
    assert.ok(Date.now() - opened < (PERIOD + 4) * 1000, `judged after ${Date.now() - opened} ms`)
  })

  await check('a fresh identity does not reset its address, and a wait writes no user row; an IPv6 address is its /56', async () => {
    await windowWith(6000)
    accepted(await callerAt(base, '198.51.100.6').internalize(payment(MEDIUM_MAX + 1)))
    const fresh = callerAt(base, '198.51.100.6')
    await waitsAndWritesNothing(fresh, '198.51.100.6', LARGE, () => fresh.internalize(payment(MEDIUM_MAX + 1)))
    assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM users WHERE identity_key = ?').bind(fresh.identity).first('n'), 0)
    accepted(await callerAt(base, '2001:db8:1234:5601::1').internalize(payment(MEDIUM_MAX + 1)))
    const near = callerAt(base, '2001:db8:1234:56ff::2')
    waits(near, '2001:db8:1234:5600::/56', await near.internalize(payment(MEDIUM_MAX + 1)), LARGE)
  })

  await check('thirty medium calls are judged and the thirty-first waits; a large call is still judged', async () => {
    const me = callerAt(base, '198.51.100.7')
    const payments = Array.from({ length: MEDIUM.limit + 1 }, (_, i) => payment(i % 2 ? MEDIUM_MAX : UNCOUNTED + 1))
    await windowWith(9500)
    for (const p of payments.slice(0, MEDIUM.limit)) accepted(await me.internalize(p))
    await waitsAndWritesNothing(me, '198.51.100.7', MEDIUM, () => me.internalize(payments.at(-1)))
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
  })

  await check('a large wait does not stop a medium call or a small one', async () => {
    const me = callerAt(base, '198.51.100.8')
    await windowWith(6000)
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    waits(me, '198.51.100.8', await me.internalize(payment(MEDIUM_MAX + 1)), LARGE)
    accepted(await me.internalize(payment(MEDIUM_MAX)))
    accepted(await me.internalize(payment(UNCOUNTED)))
  })

  await check('a call refused before any script runs is not counted: over the payment figure, or not a BEEF', async () => {
    const me = callerAt(base, '198.51.100.9')
    await windowWith(6000)
    const over = await me.internalize(payment(LARGEST + 1))
    assert.equal(over.body.error?.data?.code, 'ERR_PAYMENT_SIZE', JSON.stringify(over.body).slice(0, 400))
    const unread = await me.internalize(payment(MEDIUM_MAX + 2).subarray(0, MEDIUM_MAX + 1))
    assert.equal(unread.body.error?.code, -32602, JSON.stringify(unread.body).slice(0, 400))
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
  })

  await check('processAction is weighed with its stored ancestry, in its input BEEF or in the parents it spends; a wait leaves the action as it was', async () => {
    const me = callerAt(base, '198.51.100.10')
    const user = await userOf(me)
    const whole = await action(user, MEDIUM_MAX, true), local = await action(user, MEDIUM_MAX, false), small = await action(user, 1, false)
    await windowWith(6000)
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    await waitsAndWritesNothing(me, '198.51.100.10', LARGE, () => process(me, whole))
    await waitsAndWritesNothing(me, '198.51.100.10', LARGE, () => process(me, local, { isNoSend: true }))
    judged(await process(me, small, { isNoSend: true }))
    await nextWindow()
    judged(await process(me, whole))
    waits(me, '198.51.100.10', await process(me, local, { isNoSend: true }), LARGE)
    await nextWindow()
    judged(await process(me, local, { isNoSend: true }))
  })

  await check('a processAction refused by its output check is not counted', async () => {
    const me = callerAt(base, '198.51.100.15')
    const user = await userOf(me)
    // Output 0 as the action was created: its script is `script`; the signed one is OP_1.
    const created = async (a, script) => {
      await exec("INSERT INTO outputs (user_id, transaction_id, vout, satoshis, provided_by, purpose, type, locking_script, script_length) VALUES (?, ?, 0, 1000, 'you', '', 'custom', ?, 1)", user, await idOf(a.reference), Buffer.from([script]))
      return a
    }
    const local = await created(await action(user, MEDIUM_MAX, false), 0x52), whole = await created(await action(user, MEDIUM_MAX, true), 0x52)
    const small = await created(await action(user, 1, true), 0x52), held = await companion(user, MEDIUM_MAX, false)
    const passes = await created(await action(user, MEDIUM_MAX, false), 0x51), next = await created(await action(user, MEDIUM_MAX, false), 0x51)
    const refused = async (a, more) => {
      const before = await state(), sent = posts.length
      const r = await process(me, a, more)
      assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 400))
      assert.equal(r.body.error?.code, -32602, JSON.stringify(r.body).slice(0, 400))
      assert.ok(r.body.error.message.includes('rawTx output locking script for vout 0 not equal to expected output script.'), r.body.error.message)
      assert.deepEqual(await state(), before)
      assert.equal(posts.length, sent, 'something was sent')
    }
    await windowWith(8000)
    await refused(local, { isNoSend: true })
    await refused(local, { isDelayed: true })
    await refused(local)
    await refused(whole)
    await refused(small, { isSendWith: true, sendWith: [held] })
    judged(await process(me, passes, { isNoSend: true }))
    await waitsAndWritesNothing(me, '198.51.100.15', LARGE, () => process(me, next, { isNoSend: true }))
  })

  await check('sendWith is weighed whole: every companion with its input BEEF, and a name as often as it is named', async () => {
    const me = callerAt(base, '198.51.100.11')
    const user = await userOf(me)
    const a = await action(user, 1, true)
    const held = [await companion(user, 40_000, false), await companion(user, 40_000, true), await companion(user, 40_000, false)]
    await windowWith(6000)
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    await waitsAndWritesNothing(me, '198.51.100.11', LARGE, () => process(me, a, { isSendWith: true, sendWith: held }))
    await waitsAndWritesNothing(me, '198.51.100.11', LARGE, () => process(me, a, { isSendWith: true, sendWith: [held[1], held[1], held[1]] }))
    judged(await process(me, a, { isSendWith: true, sendWith: [held[1]] }))
  })

  await check('a status call is weighed by the stored transaction and the stored parents it spends; a wait writes no note', async () => {
    const me = callerAt(base, '198.51.100.12')
    const user = await userOf(me)
    // A sent transaction of the caller's; `bucket`: its bytes in the bucket, its request's row kept or not.
    const sent = async (parentData, childData, bucket = false, request = true) => {
      const parent = rawTx(prevOf(), parentData), child = rawTx(hash(parent), childData), txid = txidOf(child), reference = `sent-${++made}`
      await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'completed', 0, 'parent', ?, ?)", user, `parent-${reference}`, txidOf(parent), parent)
      await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, 'sending', 1, 'sent', ?, ?)", user, reference, txid, bucket ? null : child)
      if (bucket) await blobs.put(`transactions/${await idOf(reference)}/raw_tx`, new Uint8Array(child))
      if (request) await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'sending')", txid, child)
      return txid
    }
    const status = (txid, success) => me.call('updateTransactionStatusAfterBroadcast', [txid, success, { notes: [{ what: 'a note' }] }])
    const byParent = await sent(MEDIUM_MAX, 1), byBoth = await sent(60_000, 60_000)
    const small = await sent(1, 5_000, true), unread = await sent(1, 5_000, true, false)
    await windowWith(6000)
    accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    await waitsAndWritesNothing(me, '198.51.100.12', LARGE, () => status(byParent, false))
    await waitsAndWritesNothing(me, '198.51.100.12', LARGE, () => status(byBoth, false))
    // Its bytes in the bucket alone: what it spends is not known before the object is read.
    await waitsAndWritesNothing(me, '198.51.100.12', LARGE, () => status(unread, false))
    judged(await status(small, false))
    judged(await status(byBoth, true))
    await nextWindow()
    judged(await status(byParent, false))
    const history = (await db.prepare('SELECT history FROM proven_tx_reqs WHERE txid = ?').bind(byParent).first()).history
    assert.equal(JSON.parse(history).notes.filter(n => n.what === 'a note').length, 1)
  })
} finally { await mf.dispose() }

// The large count's binding answers every question with a fault.
await check('a limiter that faults admits', async () => {
  const faulty = await boot({ workers: [
    { name: 'main', ...worker, wrappedBindings: { RATE_LIMIT_LARGE: { scriptName: 'faulty-limiter' } } },
    { name: 'faulty-limiter', modules: true, script: "class Ratelimit { async limit() { throw new Error('the limiter is away') } }\nexport default function () { return new Ratelimit() }" },
  ] })
  try {
    const me = callerAt(faulty.base, '198.51.100.13')
    for (let i = 0; i < 2; i++) accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
    const said = () => logs.filter(l => l.startsWith('rate limit RATE_LIMIT_LARGE') && l.endsWith('admitted')).length
    const until = Date.now() + 5000
    while (said() < 2 && Date.now() < until) await sleep(50)
    assert.equal(said(), 2, 'the limiter was not asked')
  } finally { await faulty.mf.dispose() }
})

await check('a Worker without the two bindings admits', async () => {
  const bare = await boot(worker)
  try {
    const me = callerAt(bare.base, '198.51.100.14')
    for (let i = 0; i < 2; i++) accepted(await me.internalize(payment(MEDIUM_MAX + 1)))
  } finally { await bare.mf.dispose() }
})

console.log(`The count of large scripts by address: ${ran - failed} of ${ran} passed`)
if (failed) process.exitCode = 1
