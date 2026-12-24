// The header reads of one request, on the compiled Worker, fully local: every root a request
// confirms is asked in one question of the header service, each height once; a header service
// without that route is read one height at a time, each once; and nothing is asked of it past
// its first refusal. Every request the Worker makes is answered, and counted by its route, here.
//
// worker-build --release
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js \
// BSV_SDK_MODULE=<@bsv/sdk>/dist/esm/mod.js node tests/worker_header_reads.mjs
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
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b }
const sats = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }
const varint = n => n < 0xfd ? Buffer.from([n]) : Buffer.concat([Buffer.from([0xfd]), Buffer.from([n & 0xff, n >> 8])])
// A transaction spending `coins` ([bytes, vout], or none: a coin from outside), each of its
// `outputs` one byte, `lock` (OP_TRUE), of `value`, `pad` bytes of OP_0 after the second one's; `marker` makes
// it its own.
const tx = (marker, coins = [], { outputs = 2, value = 1000, pad = 0, lock = 0x51 } = {}) => {
  const spent = coins.length ? coins.map(([t, v]) => [hash(t), v]) : [[Buffer.alloc(32, 0xaa), marker]]
  return Buffer.concat([u32(1), varint(spent.length),
    ...spent.map(([h, v]) => Buffer.concat([h, u32(v), Buffer.from([0]), u32(0xffffffff)])),
    varint(outputs), ...Array.from({ length: outputs }, (_, i) => Buffer.concat([sats(value), varint(1 + (i ? pad : 0)), Buffer.from([lock]), Buffer.alloc(i ? pad : 0)])), u32(0)])
}
// The header service's roots by height; each proven transaction is alone in its block.
const roots = new Map()
let nextHeight = 800000
const heights = new Map()
const path = t => {
  if (!heights.has(txid(t))) { heights.set(txid(t), ++nextHeight); roots.set(nextHeight, txid(t)) }
  return Buffer.concat([Buffer.from([0xfe]), u32(heights.get(txid(t))), Buffer.from([1, 1, 0, 2]), hash(t)])
}
// A BEEF V2 of `entries`: [bytes, 'proven' | 'raw' | 'id' (its proof carried)], and `atomic`
// its subject.
const beef = (entries, atomic) => {
  const proven = entries.filter(([, how]) => how !== 'raw').map(([t]) => t)
  return Buffer.concat([...(atomic ? [u32(0x01010101), hash(atomic)] : []), u32(0xefbe0002),
    varint(proven.length), ...proven.map(path), varint(entries.length),
    ...entries.map(([t, how]) => how === 'id' ? Buffer.concat([Buffer.from([2]), hash(t)])
      : how === 'proven' ? Buffer.concat([Buffer.from([1]), varint(proven.indexOf(t)), t]) : Buffer.concat([Buffer.from([0]), t]))])
}
const posted = []
// What was asked for roots since the last reset, by route: the heights of each question of
// many, each single height read, and the explorer's. `route`: the header service has the
// route that takes many; `refusesFrom`: the single read, counted from 1, that it refuses,
// and every later one; `absent`: heights it holds no header at.
let asked, route, refusesFrom
const absent = new Set()
const headerService = (has, from = 0) => { asked = { many: [], one: [], explorer: [] }; route = has; refusesFrom = from }
headerService(true)
const mf = new Miniflare({ modules: true, scriptPath: resolve('build/worker/shim.mjs'),
  modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
  compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
  bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), MONITOR_TRIGGER_KEY: 'fixture-monitor', BROADCASTER: 'arc', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', INTERNALIZE_ZERO_CONF: 'true', BEEF_AT_REST_BUCKET: 'fixture-beefs' },
  d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS', 'BEEF_AT_REST'],
  outboundService: async request => {
    const url = new URL(request.url)
    const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
    if (url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
      let body
      try { body = Buffer.from(await request.arrayBuffer()) } catch { return json({}, 499) }
      if (request.headers.get('content-type')?.includes('json')) body = Buffer.from(JSON.parse(body.toString()).rawTx, 'hex')
      posted.push(body)
      return json({ txid: '', txStatus: 'SEEN_ON_NETWORK' })
    }
    if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
      const height = Number(url.searchParams.get('height'))
      asked.one.push(height)
      if (refusesFrom && asked.one.length >= refusesFrom) return json({ status: 'error', code: 'ERR_RATE' }, 429)
      return json({ status: 'success', value: absent.has(height) ? null : { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
    }
    if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeights' && route) {
      assert.equal(request.method, 'POST')
      const { heights, ...rest } = JSON.parse(await request.text())
      assert.deepEqual(rest, {}); assert.ok(heights.length >= 1 && heights.length <= 1000 && heights.every(Number.isInteger))
      asked.many.push(heights)
      const hex = h => Buffer.concat([u32(1), Buffer.alloc(32), Buffer.from(roots.get(h) ?? '00'.repeat(32), 'hex').reverse(), u32(0), u32(0), u32(0)]).toString('hex')
      return json({ status: 'success', value: [...new Set(heights)].filter(h => !absent.has(h)).map(h => ({ height: h, hex: hex(h) })) })
    }
    if (url.host === 'api.whatsonchain.com' && url.pathname.includes('/block/height/')) { asked.explorer.push(url.pathname); return new Response('unavailable', { status: 503 }) }
    return new Response('not found', { status: 404 })
  } })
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
const key = PrivateKey.fromRandom(), identity = key.toPublicKey().toString(), sender = PrivateKey.fromRandom().toPublicKey().toString()
const client = new AuthFetch(new ProtoWallet(key))
let id = 0
const ask = async (method, params) => {
  const response = await client.fetch(new URL('/', base).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })
  assert.equal(response.status, 200)
  return JSON.parse(await response.text())
}
const rpc = async (method, params) => {
  const answer = await ask(method, params)
  assert.ok(answer.result !== undefined, JSON.stringify(answer.error))
  return answer.result
}
const exec = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).run()
const one = (sql, ...args) => db.prepare(sql).bind(...args).first()
const user = (await rpc('findOrInsertUser', [identity])).user.userId
await exec("INSERT OR IGNORE INTO output_baskets (user_id, name) VALUES (?, 'default')", user)
const basket = async name => {
  await exec('INSERT OR IGNORE INTO output_baskets (user_id, name) VALUES (?, ?)', user, name)
  return (await one('SELECT basket_id FROM output_baskets WHERE user_id = ? AND name = ?', user, name)).basket_id
}
// A held transaction of the user's with its stored input BEEF, its output 0 a coin in `into`.
const hold = async (t, inputBeef, { into = 'default', status = 'unproven', value = 1000 } = {}) => {
  await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, input_beef) VALUES (?, ?, ?, 0, 'fixture', ?, ?, ?)", user, `held-${txid(t)}`, status, txid(t), t, inputBeef)
  const { transaction_id } = await one('SELECT transaction_id FROM transactions WHERE reference = ?', `held-${txid(t)}`)
  await exec("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, spendable) VALUES (?, ?, ?, 0, ?, 'storage', 'fixture', 'custom', ?, ?, 1)", user, transaction_id, await basket(into), value, txid(t), Buffer.from([0x51]))
  return transaction_id
}
const prove = t => { const p = path(t); return exec('INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, ?)', txid(t), heights.get(txid(t)), '00'.repeat(32), txid(t), p, t) }
const monitorRun = async () => {
  const response = await mf.dispatchFetch(new URL('/monitor/run?key=fixture-monitor', base), { method: 'POST' })
  assert.equal(response.status, 200, await response.text())
}
// An action of the user's not sent yet, signed: `t`, over the stored input BEEF.
const signed = async (t, inputBeef) => {
  await exec("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx, input_beef) VALUES (?, ?, 'unsigned', 1, 'fixture', NULL, NULL, ?)", user, `own-${txid(t)}`, inputBeef)
  return { reference: `own-${txid(t)}`, txid: txid(t), rawTx: [...t] }
}
const process_ = s => rpc('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, ...s, sendWith: [] }])
const pay = (body, t) => ask('internalizeAction', [{ identityKey: '' }, { ...body, outputs: [{ outputIndex: 0, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(txid(t).slice(0, 8)).toString('base64'), senderIdentityKey: sender } }], description: 'a payment', labels: [], seekPermission: false }])
const atRest = async (bytes, name) => {
  const object = await (await mf.getR2Bucket('BEEF_AT_REST')).put(`beefs/${name}`, new Uint8Array(bytes), { customMetadata: { 'recipient-identity-key': identity } })
  return { beefAtRest: { bucket: 'fixture-beefs', r2Key: `beefs/${name}`, size: bytes.length, etag: object.etag } }
}
const lastPosted = before => { assert.ok(posted.length > before, 'nothing sent'); return posted.at(-1) }

let failed = 0, ran = 0
const only = process.env.ONLY
const reads = () => `questions of many ${asked.many.length}, single reads ${asked.one.length}, explorer ${asked.explorer.length}`
const check = async (name, f) => { if (only && !name.includes(only)) return; ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}\n  asked last: ${reads()}`) } }
let marker = 1000
// `n` mined parents, each alone in a block of its own, and P, which spends them all.
const wide = (n, { lock } = {}) => {
  const parents = Array.from({ length: n }, () => tx(++marker, [], { lock }))
  return { parents, P: tx(++marker, parents.map(t => [t, 0])) }
}
// The reads of one request, three ways: with the route, one question of `n` heights; without
// it, `n` single reads, each height once; and refused at its tenth single read, ten and no more,
// the explorer asked for that one height alone. `answered` and `silent` hold the answers.
const threeWays = async (n, request, { answered, silent }) => {
  headerService(true)
  await answered(await request())
  console.log(`  with the route: ${reads()}`)
  assert.deepEqual([asked.many.map(h => h.length), asked.one.length, asked.explorer.length], [[n], 0, 0], 'with the route')
  headerService(false)
  await answered(await request())
  console.log(`  without it: ${reads()}`)
  assert.deepEqual([asked.one.length, new Set(asked.one).size, asked.explorer.length], [n, n, 0], 'without the route')
  headerService(false, 10)
  await silent(await request())
  console.log(`  refused at the tenth: ${reads()}`)
  assert.deepEqual([asked.one.length, new Set(asked.explorer).size], [10, 1], 'refused at the tenth read')
}
const N = 300
try {
  for (const [how, door] of [['in the call', async b => ({ tx: b.toString('hex') })], ['at rest', b => atRest(b, `reads-${++marker}`)]]) {
    await check(`a_payments_roots_are_one_question: ${how}`, async () => {
      await threeWays(N, async () => {
        const { parents, P } = wide(N)
        return { P, r: await pay(await door(beef([...parents.map(t => [t, 'proven']), [P, 'raw']], P)), P) }
      }, {
        answered: ({ r }) => assert.equal(r.result?.accepted, true, JSON.stringify(r).slice(0, 400)),
        silent: async ({ r, P }) => {
          assert.equal(r.error?.code, -32603, JSON.stringify(r).slice(0, 400))
          assert.equal(await one('SELECT 1 AS n FROM transactions WHERE txid = ?', txid(P)), null)
        },
      })
    })
  }
  // An own action over `N` parents the stored bundle carries without a proof; the store holds
  // each one's proof.
  const overStored = async () => {
    const G = tx(++marker, [], { outputs: N, value: 5000 })
    const parents = Array.from({ length: N }, (_, v) => tx(++marker, [[G, v]]))
    for (const t of parents) await prove(t)
    return { S: tx(++marker, parents.map(t => [t, 0])), stored: beef([[G, 'proven'], ...parents.map(t => [t, 'raw'])]) }
  }
  const carriesProofs = (bytes, n) => {
    // A BEEF V2: its version, then the count of its BUMPs.
    assert.equal(bytes.readUInt32LE(0), 0xefbe0002)
    assert.equal(bytes[4] === 0xfd ? bytes.readUInt16LE(5) : bytes[4], n, 'the proofs sent')
  }
  await check('a_sends_stored_proofs_are_one_question: processAction', async () => {
    await threeWays(N, async () => {
      const { S, stored } = await overStored(), own = await signed(S, stored), before = posted.length
      asked.one.length = 0
      await process_(own)
      return lastPosted(before)
    }, { answered: b => carriesProofs(b, N), silent: b => carriesProofs(b, 10) })
  })
  await check('a_monitor_pass_asks_one_question_a_row, one for its sweep of stored proofs, and no height twice in the pass', async () => {
    const rows = 3, each = 40
    await monitorRun() // the sends the payments above left queued
    const queue = async () => {
      const shared = tx(++marker, [], { outputs: rows * each + 1, value: 50000 })
      const heights = new Set()
      // One parent is every row's.
      const common = tx(++marker, [[shared, rows * each]], { outputs: rows })
      await prove(common)
      for (let r = 0; r < rows; r++) {
        const parents = Array.from({ length: each }, (_, v) => tx(++marker, [[shared, r * each + v]]))
        for (const t of parents) await prove(t)
        for (const t of [...parents, common]) heights.add(txid(t))
        const S = tx(++marker, [...parents.map(t => [t, 0]), [common, r]])
        await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status, input_beef) VALUES (?, ?, 'unsent', ?)", txid(S), S, beef([[shared, 'proven'], ...parents.map(t => [t, 'raw']), [common, 'raw']]))
      }
      return heights.size
    }
    const n = await queue(), before = posted.length
    headerService(true)
    await monitorRun()
    assert.equal(posted.length - before, rows)
    console.log(`  with the route: ${reads()}`)
    for (const b of posted.slice(before)) carriesProofs(b, each + 1)
    const flat = asked.many.flat()
    assert.deepEqual([asked.many.length, asked.one.length, new Set(flat).size], [rows + 1, 0, flat.length])
    assert.ok(flat.length >= n && flat.length <= n + 40, `${flat.length} heights`)
    assert.equal(await queue(), n)
    headerService(false)
    await monitorRun()
    console.log(`  without it: ${reads()}`)
    assert.equal(new Set(asked.one).size, asked.one.length, 'without the route')
    assert.ok(asked.one.length >= n && asked.one.length <= n + 40)
    await queue()
    headerService(false, 10)
    const sent = posted.length
    await monitorRun()
    console.log(`  refused at the tenth: ${reads()}`)
    assert.equal(posted.length - sent, rows, 'a header service that refuses stops no send')
    assert.deepEqual([asked.one.length, new Set(asked.explorer).size], [10, 1], 'refused at the tenth read')
  })
  await check('the_signers_read_of_stored_parents_is_one_question', async () => {
    // Every input fails over its stored parent, and the header service denies every parent's
    // proof: nothing is refused.
    await threeWays(30, async () => {
      const { parents, P } = wide(30, { lock: 0x00 })
      for (const t of parents) { await hold(t, null, { status: 'completed' }); await prove(t); roots.delete(heights.get(txid(t))) }
      const own = await signed(P, Buffer.concat([u32(0xefbe0002), varint(0), varint(parents.length), ...parents.map(t => Buffer.concat([Buffer.from([2]), hash(t)]))])), before = posted.length
      asked.one.length = 0
      await process_(own)
      return lastPosted(before)
    }, { answered: () => {}, silent: () => {} })
  })
  await check('getBeefForTxids_roots_are_one_question', async () => {
    await threeWays(N, async () => {
      const { parents, P } = wide(N)
      await hold(P, beef([...parents.map(t => [t, 'proven'])]))
      return ask('getBeefForTxid', [{}, { txid: txid(P) }])
    }, {
      answered: r => carriesProofs(Buffer.from(r.result?.beef ?? assert.fail(JSON.stringify(r).slice(0, 400)), 'hex'), N),
      silent: r => assert.equal(r.error?.code, -32603, JSON.stringify(r).slice(0, 400)),
    })
  })
  await check('an_own_action_is_refused_only_over_proofs_the_header_service_confirms', async () => {
    // The stored bundle carries the parent's proof; the store holds none.
    const own = async () => {
      const { parents: [parent], P } = wide(1, { lock: 0x00 })
      const s = await signed(P, beef([[parent, 'proven']])), before = posted.length
      return { parent, h: heights.get(txid(parent)), run: async () => { headerService(true); const r = await ask('processAction', [{}, { isNewTx: true, isSendWith: false, isNoSend: false, isDelayed: false, ...s, sendWith: [] }]); return { r, sent: posted.length - before } } }
    }
    const denied = await own(); roots.delete(denied.h)
    const d = await denied.run(); console.log(`  denied: ${reads()}`)
    assert.equal(d.sent, 1, `denied: ${JSON.stringify(d.r).slice(0, 300)}`)
    const silent = await own(); absent.add(silent.h)
    const q = await silent.run(); absent.clear()
    assert.equal(q.sent, 1, `unanswered: ${JSON.stringify(q.r).slice(0, 300)}`)
    const confirmed = await own(), c = await confirmed.run()
    assert.equal(c.sent, 0, 'sent over a proof the header service confirms'); assert.match(JSON.stringify(c.r), /ERR_SPEND_REFUSED|rror/)
    assert.deepEqual([asked.many.length + asked.one.length], [1], 'one read')
    // One not refused asks nothing.
    const parent = tx(++marker), P = tx(++marker, [[parent, 0]], { outputs: 1 }), before = posted.length, s = await signed(P, beef([[parent, 'proven']]))
    headerService(true); await process_(s)
    assert.equal(posted.length, before + 1); assert.deepEqual([asked.many.length, asked.one.length], [0, 0])
  })
  await check('a_height_the_header_service_does_not_hold_is_no_verdict', async () => {
    for (const door of [async b => ({ tx: b.toString('hex') }), b => atRest(b, `absent-${++marker}`)]) {
      const { parents, P } = wide(3), bytes = beef([...parents.map(t => [t, 'proven']), [P, 'raw']], P)
      absent.add(heights.get(txid(parents[1])))
      headerService(true)
      const r = await pay(await door(bytes), P)
      assert.equal(r.error?.code, -32603, JSON.stringify(r)); assert.deepEqual([asked.many.length, asked.one.length, new Set(asked.explorer).size], [1, 0, 1])
      absent.clear(); headerService(true)
      const again = await pay(await door(bytes), P)
      assert.equal(again.result?.accepted, true, JSON.stringify(again))
    }
  })
} finally { await mf.dispose() }
console.log(`${ran - failed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
