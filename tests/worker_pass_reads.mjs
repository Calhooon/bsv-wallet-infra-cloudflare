// Local compiled-Worker witness: one monitor pass over a full page of requests, each as
// large as the door admits (a raw transaction of 614,400 bytes, its ancestors' BEEF
// beside it). The pass sends the page in its order, reads the proof task's page of the
// same requests, stores the one proof there is, and ends with no error. Every request
// the Worker makes is answered here; nothing leaves this process. No deploy.
//
// worker-build --release
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js node tests/worker_pass_reads.mjs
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
const long = n => Buffer.concat([Buffer.from([0xfe]), u32(n)])
const LARGEST = 614400, PAGE = 100, PROOF_PAGE = 50, HEIGHT = 900001, KEY = 'fixture-monitor'
// A two-leaf BRC-74 path: the transaction at offset 0 (flag 2), a sibling at offset 1.
const bump = (tx, height) => {
  const leaf = hash(tx), sibling = Buffer.alloc(32, 0x5a)
  return { path: Buffer.concat([long(height), Buffer.from([1, 2, 0, 2]), leaf, Buffer.from([1, 0]), sibling]), root: display(hash(Buffer.concat([leaf, sibling]))) }
}
const parent = Buffer.concat([u32(1), Buffer.from([1]), Buffer.alloc(32, 7), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), Buffer.from('e803000000000000', 'hex'), Buffer.from([1, 0x51]), u32(0)])
const ancestors = Buffer.concat([Buffer.from('0100beef', 'hex'), Buffer.from([1]), bump(parent, HEIGHT - 1).path, Buffer.from([1]), parent, Buffer.from([1, 0])])
const mark = i => `pass-subject-${String(i).padStart(3, '0')};`
const subject = i => {
  const head = Buffer.concat([u32(1), Buffer.from([1]), hash(parent), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), Buffer.alloc(8)])
  const script = Buffer.alloc(LARGEST - head.length - 5 - 4)
  script.set([0x00, 0x6a, 0x4e]); script.writeUInt32LE(script.length - 7, 3); script.write(mark(i), 7)
  return Buffer.concat([head, long(script.length), script, u32(0)])
}
const txs = Array.from({ length: PAGE }, (_, i) => subject(i))
const ids = txs.map(tx => display(hash(tx)))
// Every other request has been tried once: the least tried are sent first, then the
// oldest made. The proof task then reads the least tried, the newest first.
const expected = [...ids.keys()].sort((a, b) => a % 2 - b % 2 || a - b)
const mined = ids[PAGE - 2], proof = bump(txs[PAGE - 2], HEIGHT)
const posted = [], shapes = new Set(), asked = []
const json = v => new Response(JSON.stringify(v), { headers: { 'content-type': 'application/json' } })
const mf = new Miniflare({ modules: true, scriptPath: resolve('build/worker/shim.mjs'),
  modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
  compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
  bindings: { SERVER_PRIVATE_KEY: '11'.repeat(32), CHAINTRACKS_URL: 'https://headers.test', BROADCASTER: 'arc', MONITOR_TRIGGER_KEY: KEY },
  d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS'],
  outboundService: async request => {
    const url = new URL(request.url)
    if (url.host === 'headers.test' && url.pathname === '/currentHeight') return json({ status: 'success', value: HEIGHT + 10 })
    if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
      const height = Number(url.searchParams.get('height'))
      return json({ status: 'success', value: { merkleRoot: height === HEIGHT ? proof.root : '00'.repeat(32), height } })
    }
    if (url.host === 'api.whatsonchain.com' && url.pathname.endsWith('/txs/status')) {
      const { txids } = await request.json(); asked.push(...txids)
      return json(txids.map(txid => txid === mined ? { txid, confirmations: 10 } : { txid }))
    }
    if (url.host.startsWith('arc.') && request.method === 'POST') {
      const body = Buffer.from(await request.arrayBuffer())
      const at = body.indexOf('pass-subject-'), i = Number(body.subarray(at + 13, at + 16).toString())
      if (!posted.includes(i)) posted.push(i)
      shapes.add(`${body.subarray(0, 4).toString('hex')} ${body.includes(txs[i])}`)
      return json({ status: 200, title: 'OK', txid: ids[i], txStatus: 'SEEN_ON_NETWORK' })
    }
    if (url.host.startsWith('arc.') && url.pathname === `/v1/tx/${mined}`) return json({ txid: mined, txStatus: 'MINED', blockHeight: HEIGHT, blockHash: 'cd'.repeat(32), merklePath: proof.path.toString('hex') })
    return new Response('not found', { status: 404 })
  },
})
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
  for (const [i, tx] of txs.entries()) {
    assert.equal(tx.length, LARGEST)
    const made = new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString()
    await db.prepare("INSERT INTO proven_tx_reqs (txid, raw_tx, input_beef, status, attempts, created_at, updated_at) VALUES (?, ?, ?, 'unsent', ?, ?, ?)")
      .bind(ids[i], new Uint8Array(tx), new Uint8Array(ancestors), i % 2, made, made).run()
  }
  const began = Date.now()
  const response = await mf.dispatchFetch(new URL(`/monitor/run?key=${KEY}`, base), { method: 'POST' })
  const text = await response.text()
  assert.equal(response.status, 200, text)
  const pass = JSON.parse(text)
  console.log(`  the pass took ${Date.now() - began} ms: ${text}`)
  assert.deepEqual(pass.errors, [])
  assert.equal(pass.send_errors, 0); assert.equal(pass.sent, PAGE)
  assert.deepEqual(posted, expected)
  // Each was posted as its ancestors' BEEF with the whole transaction merged in.
  assert.deepEqual([...shapes].map(s => s.split(' ')[1]), ['true'])
  assert.ok([...shapes][0].slice(4).startsWith('beef'), [...shapes][0])
  console.log('PASS one pass over a full page of the largest requests sends them in order and records no error')
  assert.deepEqual(asked, expected.slice(0, PROOF_PAGE).reverse().map(i => ids[i]))
  assert.equal(pass.proofs_checked, 1); assert.equal(pass.proofs_found, 1)
  const states = (await db.prepare('SELECT status, attempts, COUNT(*) AS n FROM proven_tx_reqs GROUP BY status, attempts ORDER BY status, attempts').all()).results
  assert.deepEqual(states.map(s => ({ ...s })), [{ status: 'completed', attempts: 1, n: 1 }, { status: 'unmined', attempts: 1, n: 49 }, { status: 'unmined', attempts: 2, n: 50 }])
  const stored = await db.prepare('SELECT txid, height, LENGTH(raw_tx) AS size FROM proven_txs').all()
  assert.deepEqual(stored.results.map(s => ({ ...s })), [{ txid: mined, height: HEIGHT, size: LARGEST }])
  console.log('PASS the same pass reads the proof page of the largest requests and stores the proof there is')
} finally { await mf.dispose() }
