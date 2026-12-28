// NL-7 and NL-7c on the compiled Worker, fully local: internalizeAction from a BEEF at
// rest in a Miniflare R2 bucket bound as BEEF_AT_REST, through the BRC-31
// door a client uses (@bsv/sdk's AuthFetch), with D1, KV and both buckets in
// Miniflare. Every request the Worker makes is answered here: the header
// service carries the chain's one root; the broadcast services know nothing.
// Nothing leaves this process. No deploy.
//
// worker-build --release   (worker-build ^0.8, the wrangler.toml [build] line)
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js \
// BSV_SDK_MODULE=<@bsv/sdk>/dist/esm/mod.js node tests/worker_beef_at_rest.mjs
import { readFileSync, readdirSync, mkdtempSync, rmSync } from 'node:fs'
import { resolve, join } from 'node:path'
import { tmpdir } from 'node:os'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
import { postedTxid } from './support/posted_txid.mjs'
import { notJudged, refusedAs, storeOf } from './support/received_payment.mjs'

const { Miniflare } = await import(process.env.MINIFLARE_MODULE ?? 'miniflare')
const { AuthFetch, ProtoWallet, PrivateKey } = await import(process.env.BSV_SDK_MODULE ?? '@bsv/sdk')

// ---------------------------------------------------------------------------
// The chain of the no-limits program (tests/support/beef_chain.rs), AtomicBEEF
// ---------------------------------------------------------------------------

const sha = b => createHash('sha256').update(b).digest()
const sha256d = b => sha(sha(b))
const display = h => Buffer.from(h).reverse().toString('hex')
const HEIGHT = 800000
const varint = n => {
  if (n < 0xfd) return Buffer.from([n])
  if (n < 0x10000) { const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(n, 1); return b }
  const b = Buffer.alloc(5); b[0] = 0xfe; b.writeUInt32LE(n, 1); return b
}
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b }
// `pad` bytes of OP_0 after the OP_1 of the first output's script (a payment of
// an exact length; at most 251).
const spend = (prev, outputs, pad = 0, value = 1000n) => {
  const parts = [u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), varint(outputs)]
  for (let i = 0; i < outputs; i++) {
    const sats = Buffer.alloc(8); sats.writeBigUInt64LE(value)
    const extra = i === 0 ? pad : 0
    parts.push(sats, Buffer.from([1 + extra, 0x51]), Buffer.alloc(extra))
  }
  parts.push(u32(0))
  return Buffer.concat(parts)
}
const funding = spend(Buffer.alloc(32, 0xaa), 2)
const fundingRoot = sha256d(funding)

/** The AtomicBEEF of the chain of `n` transactions, and its subject (its
 * script padded by `pad` bytes, paying `value` satoshis). */
const chain = (n, pad = 0, value = 1000n) => {
  const txs = [Buffer.concat([Buffer.from([1, 0]), funding])]
  let prev = fundingRoot
  let subject = funding
  for (let i = 1; i < n; i++) {
    const raw = i === n - 1 ? spend(prev, 1, pad, value) : spend(prev, 1)
    prev = sha256d(raw)
    subject = raw
    txs.push(Buffer.concat([Buffer.from([0]), raw]))
  }
  const head = Buffer.concat([
    u32(0x01010101), prev,
    u32(0xefbe0002), Buffer.from([1]), varint(HEIGHT), Buffer.from([1, 1, 0, 2]), fundingRoot,
    varint(n),
  ])
  return { beef: Buffer.concat([head, ...txs]), txid: display(prev), raw: subject }
}

// The payment budget (door::payment): at most the figure in force of a
// payment is read, 614,400 bytes (600 KiB) where the setting MAX_PAYMENT_BYTES
// names no other (it is unset here).
const CAP = 614400
const LINKS = 9908
/** The chain of `links` transactions `over` bytes past the budget (0: exactly it). */
const atBudget = (over = 0, links = LINKS, value = 1000n) => {
  const pad = CAP - chain(links).beef.length + over
  const paid = chain(links, pad, value)
  assert.equal(paid.beef.length, CAP + over)
  return paid
}
/** A proven AtomicBEEF of one transaction `over` bytes past the budget: its
 * second output a data carrier filling it (with `fill`), its root at HEIGHT + 1. */
const BIG_HEIGHT = HEIGHT + 1
const oneLarge = (over = 0, fill = 0x5a) => {
  const make = data => {
    const sats = Buffer.alloc(8); sats.writeBigUInt64LE(1000n)
    const carrier = Buffer.concat([Buffer.from([0x00, 0x6a, 0x4e]), u32(data), Buffer.alloc(data, fill)])
    const raw = Buffer.concat([
      u32(1), Buffer.from([1]), Buffer.alloc(32, 0xbb), u32(0), Buffer.from([0]), u32(0xffffffff),
      Buffer.from([2]), sats, Buffer.from([1, 0x51]), Buffer.alloc(8), varint(carrier.length), carrier, u32(0),
    ])
    const root = sha256d(raw)
    const beef = Buffer.concat([
      u32(0x01010101), root,
      u32(0xefbe0002), Buffer.from([1]), varint(BIG_HEIGHT), Buffer.from([1, 1, 0, 2]), root,
      Buffer.from([1]), Buffer.from([1, 0]), raw,
    ])
    return { beef, root, txid: display(root) }
  }
  const first = make(CAP - 200)
  const paid = make(CAP - 200 + (CAP + over - first.beef.length))
  assert.equal(paid.beef.length, CAP + over)
  return paid
}
const pinned = size => size === undefined
  ? `Not judged: this payment is more than ${CAP} bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block.`
  : `Not judged: this payment is ${size} bytes, and this host reads at most ${CAP} bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block.`
const refusalOf = size => ({
  code: -32602,
  message: pinned(size),
  data: size === undefined ? { code: 'ERR_PAYMENT_SIZE', budget: CAP } : { code: 'ERR_PAYMENT_SIZE', budget: CAP, size },
  // The reference's WalletError members, added beside the three above (0.8.0).
  isError: true,
  name: 'WERR_INVALID_PARAMETER',
  parameter: 'tx',
})

// ---------------------------------------------------------------------------
// The Worker
// ---------------------------------------------------------------------------

const BUCKET = 'bsv-messagebox-beefs'
// The roots the header service carries, by height.
const rootAt = new Map([[HEIGHT, fundingRoot]])
// The Worker's log lines (each refusal of a payment's size is counted by one).
const logs = []
const MONITOR_KEY = 'nl7c-local'
const out = []
let carry = true
// NL-7c: while `arcAnswers`, ARC takes every post (SEEN_ON_NETWORK) and each
// is recorded: the host, the content type and length, the bytes' SHA-256.
let arcAnswers = false
// While `networkKnows`, the second source knows every transaction it is asked of.
let networkKnows = false
// While `networkDenies` (and `networkKnows` is not set), it answers that it knows none of them.
let networkDenies = false
// While `arcSays` is set, ARC answers each post, recorded as above, with its HTTP status `http` (200)
// and its `body` (an empty `txid` in it stands for the posted payment's own); with `known`, the second source knows every transaction from then on.
let arcSays = null
// While `arcHold` is set, ARC reads each post whole, notes its length in `posted`, and answers with no
// node's word when `until` settles.
let arcHold = null
const posts = []
// The bodies of those posts, in the same order.
const postBodies = []
// While `arcOver` names an answer, ARC answers each post with it followed by
// 1,300,000 spaces: past the answer bound (1,294,336 bytes at the default
// figure), an answer that read whole would accept (`seen`) or refuse (`rejected`).
let arcOver = null
// While `tipServed` holds the header service's tip (`tests/fixtures/mining_tip.json`),
// its tip route and its range route answer; else both answer 404, a silent tip.
let tipServed = null
// While `arcadeSays` names a status, Arcade takes every submission (its body kept) and its event
// stream carries that status.
let arcadeSays = null
const arcadeBodies = []
const outbound = async request => {
  const url = new URL(request.url)
  out.push(url.host + url.pathname)
  if (arcadeSays && url.host === 'arcade.test' && request.method === 'POST') {
    arcadeBodies.push(Buffer.from(await request.arrayBuffer()))
    return new Response(JSON.stringify({ txStatus: 'RECEIVED' }), { status: 202, headers: { 'content-type': 'application/json' } })
  }
  if (arcadeSays && url.host === 'arcade.test' && url.pathname === '/events') {
    return new Response(`data: ${JSON.stringify({ txid: url.searchParams.get('callbackToken'), txStatus: arcadeSays })}\n\n`,
      { headers: { 'content-type': 'text/event-stream' } })
  }
  if (arcOver && url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    let body = null
    try { body = Buffer.from(await request.arrayBuffer()) } catch { /* the race's loser, cancelled */ }
    const txStatus = { seen: 'SEEN_ON_NETWORK', rejected: 'REJECTED' }[arcOver]
    return new Response(JSON.stringify({ txid: postedTxid(body), txStatus }) + ' '.repeat(1_300_000),
      { headers: { 'content-type': 'application/json' } })
  }
  if (arcHold && url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    const { posted, until } = arcHold
    const body = Buffer.from(await request.arrayBuffer())
    posted.push(body.length)
    await until
    return new Response(JSON.stringify({ txid: postedTxid(body), txStatus: 'ANNOUNCED_TO_NETWORK' }), { headers: { 'content-type': 'application/json' } })
  }
  if ((arcAnswers || arcSays) && url.host.startsWith('arc.') && url.pathname === '/v1/tx' && request.method === 'POST') {
    let bytes = null
    try { bytes = Buffer.from(await request.arrayBuffer()) } catch { /* the race's loser, cancelled */ }
    posts.push({
      host: url.host,
      type: request.headers.get('content-type'),
      length: request.headers.get('content-length'),
      bytes: bytes?.length,
      lead: bytes?.subarray(0, 4).toString('hex'),
      sha: bytes && createHash('sha256').update(bytes).digest('hex'),
    })
    postBodies.push(bytes)
    if (arcSays) {
      if (arcSays.known) networkKnows = true
      const body = arcSays.body.txid === '' ? { ...arcSays.body, txid: postedTxid(bytes) } : arcSays.body
      return new Response(JSON.stringify(body), { status: arcSays.http ?? 200, headers: { 'content-type': 'application/json' } })
    }
    return new Response(JSON.stringify({ txid: postedTxid(bytes), txStatus: 'SEEN_ON_NETWORK' }),
      { headers: { 'content-type': 'application/json' } })
  }
  if (networkKnows && url.host === 'api.whatsonchain.com' && url.pathname.endsWith('/txs/status') && request.method === 'POST') {
    return new Response(JSON.stringify(JSON.parse(await request.text()).txids.map(txid => ({ txid }))),
      { headers: { 'content-type': 'application/json' } })
  }
  if (networkDenies && url.host === 'api.whatsonchain.com' && url.pathname.endsWith('/txs/status') && request.method === 'POST') {
    return new Response(JSON.stringify(JSON.parse(await request.text()).txids.map(txid => ({ txid, error: 'unknown' }))),
      { headers: { 'content-type': 'application/json' } })
  }
  if (tipServed && url.host === 'headers.test' && url.pathname === '/findChainTipHeaderHex') {
    return new Response(JSON.stringify({ status: 'success', value: { height: tipServed.height, hash: tipServed.hash } }),
      { headers: { 'content-type': 'application/json' } })
  }
  if (tipServed && url.host === 'headers.test' && url.pathname === '/getHeaders') {
    const from = Number(url.searchParams.get('height'))
    const count = Number(url.searchParams.get('count'))
    const first = tipServed.height - 10
    const hex = tipServed.headers.slice((from - first) * 160, (from - first + count) * 160)
    return new Response(JSON.stringify({ status: 'success', value: hex }),
      { headers: { 'content-type': 'application/json' } })
  }
  if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
    const height = Number(url.searchParams.get('height'))
    const root = carry ? rootAt.get(height) : undefined
    const merkleRoot = root ? display(root) : '00'.repeat(32)
    return new Response(JSON.stringify({ status: 'success', value: { merkleRoot, height } }),
      { headers: { 'content-type': 'application/json' } })
  }
  return new Response('not found', { status: 404 })
}

// Storage on disk, so it outlives setOptions (the arcade selection, step 7).
const persist = mkdtempSync(join(tmpdir(), 'nl7c-mf-'))
const options = {
  modules: true,
  scriptPath: resolve('build/worker/shim.mjs'),
  modulesRules: [
    { type: 'ESModule', include: ['**/*.js', '**/*.mjs'] },
    { type: 'CompiledWasm', include: ['**/*.wasm'] },
  ],
  compatibilityDate: '2024-01-01',
  host: '127.0.0.1',
  port: 0,
  bindings: {
    SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(),
    CHAINTRACKS_URL: 'https://headers.test',
    BEEF_VERIFICATION: 'strict',
    INTERNALIZE_ZERO_CONF: 'false',
    BROADCASTER: 'arc',
    BEEF_AT_REST_BUCKET: BUCKET,
    MONITOR_TRIGGER_KEY: MONITOR_KEY,
  },
  d1Databases: ['DB'],
  kvNamespaces: ['AUTH_SESSIONS'],
  r2Buckets: ['BLOBS', 'BEEF_AT_REST'],
  d1Persist: join(persist, 'd1'),
  kvPersist: join(persist, 'kv'),
  r2Persist: join(persist, 'r2'),
  outboundService: outbound,
  handleStructuredLogs: ({ message }) => { logs.push(String(message).trim()) },
}
const mf = new Miniflare(options)

const lines = []
const say = line => { lines.push(line); console.log(line) }

try {
  const base = await mf.ready
  const db = await mf.getD1Database('DB')
  for (const name of readdirSync('migrations').filter(n => n.endsWith('.sql')).sort()) {
    // D1.exec splits on newlines; let SQLite find the complete statements.
    const split = spawnSync('python3', ['-c', `
import json, sqlite3, sys
statements, pending = [], ''
for char in sys.stdin.read():
    pending += char
    if char == ';' and sqlite3.complete_statement(pending):
        statements.append(pending)
        pending = ''
print(json.dumps(statements))
`], { input: readFileSync('migrations/' + name, 'utf8'), encoding: 'utf8' })
    assert.equal(split.status, 0, split.stderr)
    await db.batch(JSON.parse(split.stdout).map(sql => db.prepare(sql)))
  }
  const atRest = await mf.getR2Bucket('BEEF_AT_REST')
  const blobs = await mf.getR2Bucket('BLOBS')

  const callerKey = PrivateKey.fromRandom()
  const caller = callerKey.toPublicKey().toString()
  const another = PrivateKey.fromRandom().toPublicKey().toString()
  const client = new AuthFetch(new ProtoWallet(callerKey))
  let id = 0
  const rpc = async (method, args) => {
    const body = JSON.stringify({ jsonrpc: '2.0', method, id: ++id, params: [{ identityKey: '' }, args] })
    const response = await client.fetch(new URL('/', base).toString(), {
      method: 'POST', headers: { 'content-type': 'application/json' }, body,
    })
    const text = await response.text()
    assert.equal(response.status, 200, text)
    return JSON.parse(text)
  }
  const outputs = [{ outputIndex: 0, protocol: 'basket insertion', insertionRemittance: { basket: 'nl7' } }]
  const internalize = (beefArg, description) =>
    rpc('internalizeAction', { ...beefArg, outputs, description, labels: [], seekPermission: false })
  // The relay writes the recipient's identity key on every object it spools
  // (NL-7b); `recipient` null puts an object that names nobody.
  const upload = async (key, beef, recipient = caller) => {
    const customMetadata = recipient === null ? {} : { 'recipient-identity-key': recipient }
    // Miniflare's proxy takes a plain Uint8Array, not a Node Buffer.
    const object = await atRest.put(key, new Uint8Array(beef), { customMetadata })
    return { r2Key: key, size: beef.length, etag: object.etag, bucket: BUCKET }
  }
  const sha256 = b => createHash('sha256').update(b).digest('hex')
  const blobBytes = async key => {
    const object = await blobs.get(key)
    assert.ok(object, `no blob at ${key}`)
    return Buffer.from(await object.arrayBuffer())
  }

  // 1. The inline door is as it was: a proven payment of one transaction.
  {
    const { beef, txid } = chain(1)
    const r = await internalize({ tx: beef.toString('hex') }, 'NL-7 inline')
    assert.ok(r.result, JSON.stringify(r))
    assert.equal(r.result.accepted, true)
    assert.equal(r.result.txid, txid)
    say(`inline, 1 transaction (${beef.length} bytes): accepted ${txid}`)
  }

  // 1b. bsv-stack-lean #63 (F1): the inline door's post of an unproven
  // payment is the BEEF behind the AtomicBEEF's prefix, as bytes,
  // application/octet-stream, the form the monitor's stream posts; never the
  // prefix, which ARC at e7efc5b reads as a raw transaction and answers 400.
  {
    const { beef, txid } = chain(2)
    const want = { bytes: beef.length - 36, sha: sha256(beef.subarray(36)) }
    posts.length = 0
    arcAnswers = true
    const r = await internalize({ tx: beef.toString('hex') }, 'bb-1 inline, unproven')
    arcAnswers = false
    assert.ok(r.result, JSON.stringify(r))
    assert.equal(r.result.txid, txid)
    const whole = posts.filter(p => p.bytes !== undefined)
    assert.ok(whole.length >= 1, `inline: no post was received: ${JSON.stringify(posts)}`)
    for (const post of whole) {
      assert.equal(post.type, 'application/octet-stream', `inline: ${JSON.stringify(post)}`)
      assert.equal(post.lead, '0200beef', `inline: ${JSON.stringify(post)}`)
      assert.equal(post.bytes, want.bytes, `inline: ${JSON.stringify(post)}`)
      assert.equal(post.sha, want.sha, `inline: ${JSON.stringify(post)}`)
    }
    say(`inline, unproven (${beef.length} bytes): accepted ${txid}; posted to ${whole.map(p => p.host).join(' and ')}: application/octet-stream, leading 0200beef, byte for byte the BEEF behind the prefix (${want.bytes} bytes)`)
  }

  // 1c. The broadcaster's answer to a post is read within the answer bound:
  // past it, no answer, the road of a broadcaster that cannot be reached. An
  // answer that read whole would accept and one that would refuse are each
  // answered as an unanswered post is: not judged, handed to the broadcaster,
  // every table's rows and the bucket's objects as they were; never refused,
  // never taken as seen.
  {
    const keepsNothing = async (paid, description) => {
      const before = await storeOf(db, blobs)
      const r = await internalize({ tx: paid.beef.toString('hex') }, description)
      notJudged(r, paid.txid)
      assert.deepEqual(await storeOf(db, blobs), before, `${description}: the store is not as it was`)
      return r.error.data
    }
    await keepsNothing(chain(2, 10), 'bb-1c an unanswered post')
    for (const [answer, pad] of [['seen', 11], ['rejected', 12]]) {
      const paid = chain(2, pad)
      const logsBefore = logs.length
      arcOver = answer
      let got
      try { got = await keepsNothing(paid, `bb-1c an answer past the bound (${answer})`) } finally { arcOver = null }
      const deadline = Date.now() + 5000
      const notRead = () => logs.slice(logsBefore).filter(l => l.startsWith('provider.answer_not_read provider=arc answer=broadcast '))
      while (notRead().length < 1 && Date.now() < deadline) await new Promise(r => setTimeout(r, 50))
      assert.ok(notRead().length >= 1, `${answer}: no line names the answer not read`)
      say(`inline, ARC's answer past the bound (${answer} if read whole): ${JSON.stringify(got)}, nothing stored, as an unanswered post; "${notRead()[0]}"`)
    }
  }

  // 1d. A subject of exactly 64 bytes carried by a BUMP of its own, its
  // parent along, is taken as unproven (the library's rule,
  // GHSA-jjhc-7hvh-c3hm), at rest and inline: recorded unproven, posted, and
  // left to the monitor with a request; no proof is stored. One whose entry
  // names a BUMP that does not carry it (the parent's) is refused, as an
  // entry of any other length is (bsv-rs 0.9), and nothing is written.
  {
    const SUBJECT_HEIGHT = HEIGHT + 2
    // One input (funding:0, an empty unlock), one output of `sats` locked by
    // 51 61 61 61: 64 bytes.
    const tx64 = sats => {
      const value = Buffer.alloc(8); value.writeBigUInt64LE(BigInt(sats))
      const raw = Buffer.concat([u32(1), Buffer.from([1]), fundingRoot, u32(0), Buffer.from([0]), u32(0xffffffff),
        Buffer.from([1]), value, Buffer.from([4, 0x51, 0x61, 0x61, 0x61]), u32(0)])
      assert.equal(raw.length, 64)
      return { raw, id: sha256d(raw) }
    }
    const parentBump = Buffer.concat([varint(HEIGHT), Buffer.from([1, 1, 0, 2]), fundingRoot])
    const parentEntry = Buffer.concat([Buffer.from([1, 0]), funding])
    const beefOf = (id, bumps, entries) => Buffer.concat([
      u32(0x01010101), id, u32(0xefbe0002), varint(bumps.length), ...bumps, varint(entries.length), ...entries,
    ])
    const sibling = Buffer.alloc(32, 0x5a)
    const ownBump = (subject, height) => {
      rootAt.set(height, sha256d(Buffer.concat([subject.id, sibling])))
      return Buffer.concat([varint(height), Buffer.from([1, 2, 0, 2]), subject.id, Buffer.from([1, 0]), sibling])
    }
    const carried64 = (subject, height) => beefOf(subject.id, [parentBump, ownBump(subject, height)],
      [parentEntry, Buffer.concat([Buffer.from([1, 1]), subject.raw])])
    // The entry names the parent's BUMP, which does not carry the subject.
    {
      const subject = tx64(998)
      const txid = display(subject.id)
      const beef = beefOf(subject.id, [parentBump], [parentEntry, Buffer.concat([Buffer.from([1, 0]), subject.raw])])
      for (const [form, beefArg] of [
        ['at rest', async () => ({ beefAtRest: await upload('02aa/w82-64-false-claim.beef', beef) })],
        ['inline', async () => ({ tx: beef.toString('hex') })],
      ]) {
        const r = await internalize(await beefArg(), `64 bytes, a BUMP that does not carry it, ${form}`)
        assert.ok(r.error, `${form}: ${JSON.stringify(r).slice(0, 600)}`)
        assert.equal(r.error.code, -32602, JSON.stringify(r.error))
        if (form === 'at rest') assert.ok(r.error.message.includes('TxidNotInBump'), r.error.message)
        assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM transactions WHERE txid = ?').bind(txid).first('n'), 0)
        say(`64 bytes naming a BUMP that does not carry it, ${form}: refused -32602 "${r.error.message.slice(0, 90)}"`)
      }
    }
    const atRestSubject = tx64(1000)
    const atRestBeef = carried64(atRestSubject, SUBJECT_HEIGHT + 1)
    const inlineSubject = tx64(999)
    const inlineBeef = carried64(inlineSubject, SUBJECT_HEIGHT)
    for (const [form, subject, beefArg] of [
      ['at rest, a BUMP of its own', atRestSubject, async () => ({ beefAtRest: await upload('02aa/w82-64-at-rest.beef', atRestBeef) })],
      ['inline, a BUMP of its own', inlineSubject, async () => ({ tx: inlineBeef.toString('hex') })],
    ]) {
      const txid = display(subject.id)
      postBodies.length = 0
      arcAnswers = true
      const r = await internalize(await beefArg(), `64 bytes ${form}`)
      const carried = () => postBodies.filter(b => b && b.includes(subject.raw)).length
      const deadline = Date.now() + 5000
      while (carried() < 1 && Date.now() < deadline) await new Promise(r => setTimeout(r, 50))
      arcAnswers = false
      assert.ok(r.result && r.result.accepted, `${form}: ${JSON.stringify(r).slice(0, 600)}`)
      assert.equal(r.result.txid, txid)
      const tx = await db.prepare('SELECT status, proven_tx_id FROM transactions WHERE txid = ?').bind(txid).first()
      assert.deepEqual([tx.status, tx.proven_tx_id], ['unproven', null], `${form}: ${JSON.stringify(tx)}`)
      assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM proven_txs WHERE txid = ?').bind(txid).first('n'), 0)
      const req = await db.prepare('SELECT status FROM proven_tx_reqs WHERE txid = ?').bind(txid).first()
      assert.equal(req?.status, 'unmined', `${form}: ${JSON.stringify(req)}`)
      const output = await db.prepare('SELECT o.satoshis, b.name FROM outputs o JOIN output_baskets b ON b.basket_id = o.basket_id WHERE o.txid = ? AND o.vout = 0').bind(txid).first()
      assert.equal(output?.name, 'nl7', `${form}: ${JSON.stringify(output)}`)
      assert.ok(carried() >= 1, `${form}: the subject was not posted`)
      say(`64 bytes, ${form}: accepted ${txid}; unproven, no proof stored, the request unmined; posted ${carried()} times`)
    }
  }

  // 2 and 3. A chain at rest of exactly the payment budget (9,908 links,
  // 614,400 bytes), the largest the door admits: streamed, then posted as a
  // stream in the call. While no node holds it, not judged, every table's rows and the
  // bucket's objects as they were; presented again when the broadcaster takes
  // it, credited as a first presentation, its BEEF copied byte for byte.
  const paid = {}
  for (const [n, key] of [[LINKS, '02aa/nl7-at-budget.beef']]) {
    const { beef, txid, raw } = atBudget()
    paid[n] = { beef, txid }
    const reference = await upload(key, beef)
    const before = await storeOf(db, blobs)
    const asked = out.length
    let t0 = Date.now()
    notJudged(await internalize({ beefAtRest: reference }, `NL-7 at rest, ${n} links`), txid)
    const unheld = Date.now() - t0
    assert.deepEqual(await storeOf(db, blobs), before, 'a payment no node holds is in the store')
    assert.ok(out.slice(asked).some(u => u.startsWith('arc.') && u.endsWith('/v1/tx')), 'the payment was not sent')
    posts.length = 0
    arcAnswers = true
    t0 = Date.now()
    const r = await internalize({ beefAtRest: reference }, `NL-7 at rest, ${n} links, held by a node`)
    const ms = Date.now() - t0
    arcAnswers = false
    assert.ok(r.result, JSON.stringify(r).slice(0, 2000))
    assert.deepEqual([r.result.accepted, r.result.isMerge, r.result.txid], [true, false, txid])
    const whole = posts.filter(p => p.bytes !== undefined)
    assert.ok(whole.length >= 1, `at rest: no post was received: ${JSON.stringify(posts)}`)
    for (const post of whole) assert.deepEqual([post.type, post.bytes, post.sha], ['application/octet-stream', beef.length - 36, sha256(beef.subarray(36))])
    const tx = await db.prepare('SELECT transaction_id, status, input_beef IS NULL AS in_r2 FROM transactions WHERE txid = ?').bind(txid).first()
    assert.equal(tx.status, 'unproven')
    assert.equal(tx.in_r2, 1)
    const stored = await blobBytes(`transactions/${tx.transaction_id}/input_beef`)
    assert.equal(stored.length, beef.length)
    assert.equal(sha256(stored), sha256(beef))
    const req = await db.prepare('SELECT proven_tx_req_id, status, length(raw_tx) AS raw FROM proven_tx_reqs WHERE txid = ?').bind(txid).first()
    assert.equal(req.status, 'unmined')
    assert.equal(req.raw, raw.length)
    assert.equal(sha256(await blobBytes(`proven_tx_reqs/${req.proven_tx_req_id}/input_beef`)), sha256(beef))
    const output = await db.prepare('SELECT o.satoshis, o.spendable, b.name FROM outputs o JOIN output_baskets b ON b.basket_id = o.basket_id WHERE o.txid = ? AND o.vout = 0').bind(txid).first()
    assert.deepEqual([output.satoshis, output.spendable, output.name], [1000, 1, 'nl7'])
    say(`at rest, ${n} links (${beef.length} bytes): no node holding it, not judged in ${unheld} ms, nothing stored; held by a node, accepted ${txid} in ${ms} ms, posted whole; the BEEF copied into BLOBS twice byte for byte; the output in nl7, spendable`)
  }

  // 3b. The payment budget (door::payment): exactly the figure passes to the
  // door's own handling, inline and at rest; one byte more is refused before any of it is
  // parsed or read, by the pinned sentence and code, counted by one log line,
  // and no row is written and nothing is copied.
  {
    const counts = async () => {
      const out = {}
      for (const t of ['transactions', 'outputs', 'proven_tx_reqs', 'proven_txs']) {
        out[t] = await db.prepare(`SELECT COUNT(*) AS n FROM "${t}"`).first('n')
      }
      return out
    }
    const counted = []
    const line = size => `payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size=${size ?? 'none'} budget=${CAP} identity_key=${caller}`
    const refused = async (name, r, size) => {
      assert.deepEqual(r.error, refusalOf(size), `${name}: ${JSON.stringify(r).slice(0, 600)}`)
      assert.deepEqual(Object.keys(r).sort(), ['error', 'id', 'jsonrpc'])
      counted.push(line(size))
      say(`refused, ${name}: -32602 ${JSON.stringify(r.error.data)} "${r.error.message.slice(0, 64)}..."`)
    }
    const before = await counts()
    const blobsBefore = (await blobs.list()).objects.length
    const logsBefore = logs.length

    // Inline, one byte over: as hex (its size known) and as an array of bytes
    // (read no further than the budget, its size not known).
    const big = oneLarge(1)
    rootAt.set(BIG_HEIGHT, big.root)
    await refused(`inline, ${big.beef.length} bytes as hex`, await internalize({ tx: big.beef.toString('hex') }, 'over the budget'), CAP + 1)
    await refused(`inline, ${big.beef.length} bytes as an array`, await internalize({ tx: [...big.beef] }, 'over the budget'), undefined)

    // At rest, one byte over, and the 100,000-link payment: refused on the
    // length the reference names, which the object's head matches. Bytes that
    // are no BEEF at all, one byte over, are refused the same way: never read.
    const over = atBudget(1)
    await refused(`at rest, ${over.beef.length} bytes`, await internalize({ beefAtRest: await upload('02aa/nl7-over-budget.beef', over.beef) }, 'over the budget'), CAP + 1)
    const hundred = chain(100000)
    await refused(`at rest, the 100000-link payment (${hundred.beef.length} bytes)`, await internalize({ beefAtRest: await upload('02aa/nl7-100k.beef', hundred.beef) }, 'over the budget'), hundred.beef.length)
    const garbage = Buffer.alloc(CAP + 1, 0x5a)
    await refused('at rest, bytes that are no BEEF, one byte over', await internalize({ beefAtRest: await upload('02aa/nl7-garbage-over.beef', garbage) }, 'over the budget'), CAP + 1)

    assert.deepEqual(await counts(), before, 'a refused payment wrote a row')
    assert.equal((await blobs.list()).objects.length, blobsBefore, 'a refused payment was copied into BLOBS')
    for (const txid of [big.txid, over.txid, hundred.txid]) {
      assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM transactions WHERE txid = ?').bind(txid).first('n'), 0)
    }
    // The log lines arrive on the runtime's stream: give it a moment.
    const deadline = Date.now() + 5000
    const notJudged = () => logs.slice(logsBefore).filter(l => l.startsWith('payment.not_judged'))
    while (notJudged().length < counted.length && Date.now() < deadline) await new Promise(r => setTimeout(r, 50))
    assert.deepEqual(notJudged(), counted)
    say(`counted: ${counted.length} lines, the first "${counted[0]}"`)

    // Exactly the budget, inline: the one-transaction payment is accepted; the
    // chain of 9,908 meets the measure (its parse over the measure's budget).
    const exact = oneLarge(0)
    rootAt.set(BIG_HEIGHT, exact.root)
    const r = await internalize({ tx: exact.beef.toString('hex') }, 'exactly the budget')
    assert.ok(r.result && r.result.accepted, JSON.stringify(r).slice(0, 600))
    assert.equal(r.result.txid, exact.txid)
    const chained = await internalize({ tx: paid[LINKS].beef.toString('hex') }, 'exactly the budget, a chain')
    assert.deepEqual(chained.error, { code: -32602, message: 'the BEEF is too large to process', isError: true, name: 'WERR_INVALID_PARAMETER' }, JSON.stringify(chained).slice(0, 600))
    say(`inline, exactly ${exact.beef.length} bytes: accepted ${exact.txid}; the chain of ${LINKS} at ${paid[LINKS].beef.length} bytes meets the measure: -32602 "${chained.error.message}"`)
  }

  // 3c. The payment budget at rest, from a caller the store has never seen:
  // a reference one byte over the figure is refused before the caller's user
  // is looked up, by the pinned sentence and code, counted by one log line,
  // and no table gains a row, the users table included. A reference of
  // exactly the figure from a fresh caller is handled as before: accepted,
  // the caller's user written.
  {
    const tables = ['users', 'transactions', 'outputs', 'proven_tx_reqs', 'proven_txs']
    const counts = async () => {
      const out = {}
      for (const t of tables) out[t] = await db.prepare(`SELECT COUNT(*) AS n FROM "${t}"`).first('n')
      return out
    }
    const userRows = key => db.prepare('SELECT COUNT(*) AS n FROM users WHERE identity_key = ?').bind(key).first('n')
    const freshRpc = async (key, args) => {
      const body = JSON.stringify({ jsonrpc: '2.0', method: 'internalizeAction', id: ++id, params: [{ identityKey: '' }, args] })
      const response = await new AuthFetch(new ProtoWallet(key)).fetch(new URL('/', base).toString(), {
        method: 'POST', headers: { 'content-type': 'application/json' }, body,
      })
      const text = await response.text()
      assert.equal(response.status, 200, text)
      return JSON.parse(text)
    }

    const overKey = PrivateKey.fromRandom()
    const overCaller = overKey.toPublicKey().toString()
    const over = atBudget(1)
    const reference = await upload('02cc/nl7-fresh-over.beef', over.beef, overCaller)
    const before = await counts()
    assert.equal(await userRows(overCaller), 0)
    const logsBefore = logs.length
    const r = await freshRpc(overKey, { beefAtRest: reference, outputs, description: 'a fresh caller, over the budget', labels: [], seekPermission: false })
    assert.deepEqual(r.error, refusalOf(CAP + 1), JSON.stringify(r).slice(0, 600))
    assert.deepEqual(await counts(), before, 'a refused reference from a fresh caller wrote a row')
    assert.equal(await userRows(overCaller), 0, 'a refused reference wrote the caller\'s user')
    const expected = [`payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size=${CAP + 1} budget=${CAP} identity_key=${overCaller}`]
    const notJudged = () => logs.slice(logsBefore).filter(l => l.startsWith('payment.not_judged'))
    const deadline = Date.now() + 5000
    while (notJudged().length < expected.length && Date.now() < deadline) await new Promise(r => setTimeout(r, 50))
    assert.deepEqual(notJudged(), expected)
    say(`refused, at rest, a fresh caller, ${over.beef.length} bytes: -32602 ${JSON.stringify(r.error.data)}; counted by one line; users ${before.users} before and after, no row for the caller`)

    const exactKey = PrivateKey.fromRandom()
    const exactCaller = exactKey.toPublicKey().toString()
    const exact = oneLarge(0, 0x5b)
    rootAt.set(BIG_HEIGHT, exact.root)
    const usersBefore = (await counts()).users
    const accepted = await freshRpc(exactKey, { beefAtRest: await upload('02cc/nl7-fresh-exact.beef', exact.beef, exactCaller), outputs, description: 'a fresh caller, exactly the budget', labels: [], seekPermission: false })
    assert.ok(accepted.result && accepted.result.accepted, JSON.stringify(accepted).slice(0, 600))
    assert.equal(accepted.result.txid, exact.txid)
    assert.equal(await userRows(exactCaller), 1)
    assert.equal((await counts()).users, usersBefore + 1)
    say(`at rest, a fresh caller, exactly ${exact.beef.length} bytes: accepted ${exact.txid}; the caller's user written (users ${usersBefore} to ${usersBefore + 1})`)
  }

  // 4. A reference the object does not answer to is refused before a byte is read.
  {
    const { beef } = chain(3)
    const reference = await upload('02aa/nl7-3.beef', beef)
    for (const [name, bad, words] of [
      ['another etag', { ...reference, etag: 'not-the-upload' }, 'another upload is at'],
      ['another size', { ...reference, size: reference.size + 1 }, `is ${reference.size} bytes, the reference names ${reference.size + 1}`],
      ['another bucket', { ...reference, bucket: 'wallet-infra-blobs' }, 'is not bound here'],
      ['no object', { ...reference, r2Key: '02aa/none.beef' }, 'no object at'],
    ]) {
      const r = await internalize({ beefAtRest: bad }, 'NL-7 refused')
      assert.ok(r.error, `${name}: ${JSON.stringify(r)}`)
      assert.ok(r.error.message.includes(words), `${name}: ${r.error.message}`)
      say(`refused, ${name}: ${r.error.message}`)
    }
    const both = await internalize({ beefAtRest: reference, tx: beef.toString('hex') }, 'NL-7 both')
    assert.ok(both.error.message.includes('not both'), both.error.message)
    say(`refused, the BEEF inline and at rest: ${both.error.message}`)
  }

  // 4b. NL-7c: the reference is honoured only for the caller the object names.
  // A valid payment named for another caller, and one naming nobody, are
  // refused by reason; nothing is copied and no row is written. Bytes that
  // are not a BEEF at all, named for another, are refused for the caller,
  // never for the bytes: the body is not read.
  {
    const blobsBefore = (await blobs.list()).objects.length
    const { beef, txid } = chain(4)
    const garbage = Buffer.alloc(300, 0x5a)
    for (const [name, key, bytes, recipient] of [
      ['a payment named for another caller', '02bb/nl7c-another.beef', beef, another],
      ['a payment that names no recipient', '02bb/nl7c-nobody.beef', beef, null],
      ['bytes that are no BEEF, named for another', '02bb/nl7c-garbage.beef', garbage, another],
    ]) {
      const r = await internalize({ beefAtRest: await upload(key, bytes, recipient) }, 'NL-7c refused')
      assert.ok(r.error, `${name}: accepted ${JSON.stringify(r).slice(0, 300)}`)
      const words = recipient === null ? 'names no recipient' : 'names another recipient'
      assert.ok(r.error.message.includes(words), `${name}: ${r.error.message}`)
      assert.ok(!r.error.message.includes(another), `${name}: the refusal says whose: ${r.error.message}`)
      say(`refused, ${name}: ${r.error.message}`)
    }
    assert.equal((await blobs.list()).objects.length, blobsBefore, 'a refused reference copied into BLOBS')
    assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM transactions WHERE txid = ?').bind(txid).first('n'), 0)
    // The same payment named for the caller is accepted, the network taking it.
    arcAnswers = true
    const r = await internalize({ beefAtRest: await upload('02aa/nl7c-mine.beef', beef) }, 'NL-7c mine')
    arcAnswers = false
    assert.ok(r.result && r.result.accepted, JSON.stringify(r).slice(0, 300))
    say(`accepted, the same payment named for the caller: ${txid}`)
  }

  // 5. Invalid bytes at rest are refused at their offset, by their kind.
  {
    const { beef } = chain(5)
    const broken = Buffer.from(beef)
    broken[beef.length - (4 + 1 + 32 + 4 + 1 + 4 + 1 + 8 + 1 + 1 + 4) + 5] ^= 0xff
    const r = await internalize({ beefAtRest: await upload('02aa/nl7-broken.beef', broken) }, 'NL-7 broken')
    assert.ok(r.error, JSON.stringify(r))
    assert.ok(r.error.message.includes('refused at offset 348: InputNamesNoElement'), r.error.message)
    say(`refused, an input naming nothing: ${r.error.message.slice(0, 120)}`)
    carry = false
    const { beef: three } = chain(3)
    const unrooted = await internalize({ beefAtRest: await upload('02aa/nl7-unrooted.beef', three) }, 'NL-7 unrooted')
    carry = true
    assert.ok(unrooted.error.message.includes('refused at offset 41: RootNotCarried'), unrooted.error.message)
    say(`refused, a root the header service does not carry: ${unrooted.error.message.slice(0, 120)}`)
  }

  // 5b. The audit's repair path requires the monitor trigger key. An output is
  // planted locked by a failed transaction, the row the repair would release,
  // so "outputs unchanged" holds only if the audit did not run (#22).
  const planted = {}
  {
    const user = await db.prepare('SELECT user_id FROM users WHERE identity_key = ?').bind(caller).first('user_id')
    const failed = await db.prepare("INSERT INTO transactions (user_id, status, reference, is_outgoing, description) VALUES (?, 'failed', 'w24-planted-failed', 1, 'planted: a failed spend') RETURNING transaction_id").bind(user).first('transaction_id')
    const output = await db.prepare('SELECT output_id FROM outputs WHERE spendable = 1 AND spent_by IS NULL ORDER BY output_id LIMIT 1').first('output_id')
    assert.ok(failed && output, `planting: transaction ${failed}, output ${output}`)
    await db.prepare('UPDATE outputs SET spendable = 0, spent_by = ? WHERE output_id = ?').bind(failed, output).run()
    Object.assign(planted, { failed, output })
    const before = (await db.prepare('SELECT * FROM outputs ORDER BY output_id').all()).results
    const response = await fetch(new URL('/monitor/audit', base))
    const refusal = await response.json()
    assert.equal(response.status, 401, JSON.stringify(refusal))
    assert.deepEqual(refusal, { error: 'unauthorized — set MONITOR_TRIGGER_KEY secret and pass ?key=<value>' })
    assert.deepEqual((await db.prepare('SELECT * FROM outputs ORDER BY output_id').all()).results, before)
    say(`audit, no key: 401; outputs unchanged, output ${output} still locked by failed transaction ${failed}`)
  }

  // 5c. The trigger key admits the audit and its summary; the repair releases the planted output.
  {
    const response = await fetch(new URL(`/monitor/audit?key=${MONITOR_KEY}`, base))
    const report = await response.json()
    assert.equal(response.status, 200, JSON.stringify(report))
    assert.ok(report.summary, JSON.stringify(report))
    assert.ok(report.summary.lockedByFailed >= 1, JSON.stringify(report.summary))
    const row = await db.prepare('SELECT spendable, spent_by FROM outputs WHERE output_id = ?').bind(planted.output).first()
    assert.deepEqual([row.spendable, row.spent_by], [1, null])
    await db.prepare('DELETE FROM transactions WHERE transaction_id = ?').bind(planted.failed).run()
    say(`audit, trigger key: 200; summary lockedByFailed ${report.summary.lockedByFailed}, output ${planted.output} released`)
  }

  // 6b. One payment through both doors (every live door judges a payment's
  // scripts under the node's word of the spend's era):
  // rows 1, 3, 4, 6, 7 and 10 of tests/payment_doors_agree.rs, the same bytes
  // inline and at rest; each door's verdict is the node's word the fixture
  // carries: taken, refused (data.code ERR_SPEND_REFUSED) or not judged
  // (data.code ERR_NOT_JUDGED), told apart by the member alone.
  {
    const fixtures = JSON.parse(readFileSync('tests/fixtures/payment_doors.json', 'utf8'))
    const differ = []
    const wire = []
    // The network takes what a door takes.
    arcAnswers = true; networkKnows = true
    for (const [k, f] of fixtures.entries()) {
      rootAt.set(f.height, Buffer.from(f.root, 'hex').reverse())
      const beef = Buffer.from(f.beef, 'hex')
      const verdicts = {}
      for (const [form, beefArg] of [
        ['inline', async () => ({ tx: f.beef })],
        ['at rest', async () => ({ beefAtRest: await upload(`02aa/w13-row-${k}.beef`, beef) })],
      ]) {
        const r = await internalize(await beefArg(), `row ${f.row}, ${form}`)
        const code = r.error && r.error.data && r.error.data.code
        verdicts[form] = !r.error ? 'taken' : code === 'ERR_NOT_JUDGED' ? 'not judged' : 'refused'
        if (r.error) {
          assert.equal(r.error.code, -32602, `${form}: ${JSON.stringify(r.error).slice(0, 400)}`)
          wire.push([form, code || 'no member', r.error.data && r.error.data.cause, r.error.parameter].filter(Boolean).join(' '))
        }
      }
      rootAt.delete(f.height)
      say(`row ${f.row} (${f.rule}): inline ${verdicts.inline}, at rest ${verdicts['at rest']}, the node ${f.node}`)
      if (verdicts.inline !== f.node || verdicts['at rest'] !== f.node) differ.push(`row ${f.row}: ${JSON.stringify(verdicts)}`)
    }
    arcAnswers = false; networkKnows = false
    say(`the refusals' members: ${[...new Set(wire)].join('; ')}`)
    assert.deepEqual(differ, [], 'a door does not say the node\'s word')
    for (const w of wire) assert.match(w, /^(inline|at rest) (ERR_SPEND_REFUSED|ERR_NOT_JUDGED( \w+)?) tx$/, w)
  }

  // 6c. The mining tip (tests/payment_doors_agree.rs, `mining_fixtures`): a
  // height lock above the tip and a lock time at the tip's height, each with
  // one sequence not final, the same bytes inline and at rest. The header
  // service silent first: neither can be judged, refused as not judged
  // (`needsTip`). Then serving its tip and the eleven headers that end at
  // it: while the server remembers the silence (src/node_word.rs
  // TIP_SILENT_MS, 10,000 ms) a payment is still not judged, and once it is
  // past, the lock above the tip is refused as not final, with its lock
  // time; the lock time at the tip's height taken.
  {
    const mining = JSON.parse(readFileSync('tests/fixtures/mining_tip.json', 'utf8'))
    const differ = []
    let k = 0
    arcAnswers = true
    for (const served of [null, mining.tip]) {
      tipServed = served
      if (served) {
        const first = mining.cases.find(f => f.withTip === 'not final')
        rootAt.set(first.height, Buffer.from(first.root, 'hex').reverse())
        const from = Date.now()
        const seen = []
        for (;;) {
          const r = await internalize({ tx: first.beef }, 'mining, the silence remembered')
          const code = r.error && r.error.data && r.error.data.code
          const verdict = code === 'ERR_NOT_JUDGED' ? `not judged ${r.error.data.cause}` : code === 'ERR_NOT_FINAL' ? 'not final' : `other ${JSON.stringify(r).slice(0, 300)}`
          if (seen[seen.length - 1] !== verdict) seen.push(verdict)
          if (verdict !== 'not judged needsTip' || Date.now() - from > 10000 + 3000) break
        }
        rootAt.delete(first.height)
        say(`mining, the header service serving again: ${seen.join(', then ')} (${Date.now() - from} ms)`)
        // The silence may have begun before this section; its end is what is pinned here
        // (tests/worker_coin_era.mjs pins its length).
        assert.deepEqual(seen.slice(-1), ['not final'], 'the tip returns once the silence is past')
        assert.ok(seen.slice(0, -1).every(v => v === 'not judged needsTip'), seen.join(', '))
      }
      for (const f of mining.cases) {
        rootAt.set(f.height, Buffer.from(f.root, 'hex').reverse())
        const beef = Buffer.from(f.beef, 'hex')
        const expected = served ? f.withTip : f.withoutTip
        for (const [form, beefArg] of [
          ['inline', async () => ({ tx: f.beef })],
          ['at rest', async () => ({ beefAtRest: await upload(`02aa/mining-${k++}.beef`, beef) })],
        ]) {
          const r = await internalize(await beefArg(), `mining, ${form}`)
          const data = r.error && r.error.data
          const verdict = !r.error ? 'taken'
            : data && data.code === 'ERR_NOT_FINAL' ? 'not final'
              : data && data.code === 'ERR_NOT_JUDGED' ? 'not judged' : `other ${JSON.stringify(r.error).slice(0, 300)}`
          say(`mining, tip ${served ? served.height : 'silent'}: ${f.rule}, ${form}: ${verdict}${data ? ` (${JSON.stringify(data)})` : ''}`)
          if (verdict !== expected) differ.push(`${f.rule} ${form} tip ${served ? 'served' : 'silent'}: ${verdict}, the node ${expected}`)
          if (r.error) {
            assert.equal(r.error.code, -32602)
            assert.equal(r.error.parameter, 'tx')
          }
          if (verdict === 'not final') assert.equal(data.lockTime, f.lockTime)
          if (verdict === 'not judged') assert.equal(data.cause, 'needsTip')
        }
        rootAt.delete(f.height)
      }
    }
    tipServed = null
    arcAnswers = false
    assert.deepEqual(differ, [], 'a door does not say the node\'s word at the mining tip')
  }

  // 7. NL-7c: the monitor posts the subject at rest, which has no proof and
  // which the network does not know, as a stream: the stored AtomicBEEF's
  // BEEF behind its 36-byte prefix, application/octet-stream, its length
  // known, byte for byte; never the whole BEEF parsed, re-written and
  // hex-encoded into JSON. The row is handed back as the escalation's
  // Rebroadcast hands it (`unsent`). Under BROADCASTER arc, then arcade
  // (Arcade's /tx takes no BEEF: the stream goes to ARC).
  {
    const { beef, txid } = paid[LINKS]
    const want = { bytes: beef.length - 36, sha: sha256(beef.subarray(36)) }
    for (const broadcaster of ['arc', 'arcade']) {
      if (broadcaster === 'arcade') {
        await mf.setOptions({ ...options, bindings: { ...options.bindings, BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test' } })
      }
      const url = await mf.ready
      const d1 = await mf.getD1Database('DB')
      await d1.prepare("UPDATE proven_tx_reqs SET status = 'unsent', attempts = 0 WHERE txid = ?").bind(txid).run()
      posts.length = 0
      const before = out.length
      arcAnswers = true
      const t0 = Date.now()
      const response = await fetch(new URL(`/monitor/run?key=${MONITOR_KEY}`, url), { method: 'POST' })
      const ms = Date.now() - t0
      arcAnswers = false
      const run = await response.json()
      assert.equal(response.status, 200, JSON.stringify(run))
      const whole = posts.filter(p => p.bytes !== undefined)
      assert.ok(whole.length >= 1, `${broadcaster}: no post was received: ${JSON.stringify(posts)}`)
      for (const post of whole) {
        assert.equal(post.type, 'application/octet-stream', `${broadcaster}: ${JSON.stringify(post)}`)
        assert.equal(post.bytes, want.bytes, `${broadcaster}: ${JSON.stringify(post)}`)
        assert.equal(post.sha, want.sha, `${broadcaster}: ${JSON.stringify(post)}`)
        assert.equal(post.length, String(want.bytes), `${broadcaster}: ${JSON.stringify(post)}`)
      }
      assert.ok(run.sent >= 1, JSON.stringify(run).slice(0, 600))
      const req = await d1.prepare('SELECT status FROM proven_tx_reqs WHERE txid = ?').bind(txid).first()
      assert.equal(req.status, 'unmined')
      const arcade = out.slice(before).filter(u => u.startsWith('arcade.test/tx'))
      assert.deepEqual(arcade, [], `${broadcaster}: the BEEF went to Arcade's /tx`)
      say(`monitor, ${broadcaster}: the ${LINKS}-link subject at rest posted as a stream in ${ms} ms to ${whole.map(p => p.host).join(' and ')}: application/octet-stream, content-length ${want.bytes}, byte for byte the BEEF behind the prefix; the row unmined`)
    }
  }

  // 7b. Under BROADCASTER arcade, a payment at rest of exactly the budget: posted in the call as a
  // stream, the road the monitor's send of one takes, and never to Arcade, which here would name
  // every payment seen. While no node holds it, not judged and nothing stored; seen, credited as a
  // first presentation.
  const url = await mf.ready
  const d1 = await mf.getD1Database('DB'), store = await mf.getR2Bucket('BLOBS'), rest = await mf.getR2Bucket('BEEF_AT_REST')
  const door = new AuthFetch(new ProtoWallet(callerKey))
  const bodyOf = (reference, description) => JSON.stringify({ jsonrpc: '2.0', method: 'internalizeAction', id: ++id, params: [{ identityKey: '' }, { beefAtRest: reference, outputs, description, labels: [], seekPermission: false }] })
  const presentAtRest = async (reference, description) => {
    const response = await door.fetch(new URL('/', url).toString(), {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: bodyOf(reference, description),
    })
    const text = await response.text()
    assert.equal(response.status, 200, text)
    return JSON.parse(text)
  }
  const spool = async (r2Key, beef) => {
    const object = await rest.put(r2Key, new Uint8Array(beef), { customMetadata: { 'recipient-identity-key': caller } })
    return { r2Key, size: beef.length, etag: object.etag, bucket: BUCKET }
  }
  const spendableOf = async txid => (await d1.prepare('SELECT spendable FROM outputs WHERE txid = ?').bind(txid).all()).results.map(o => o.spendable)
  const first = (r, txid) => {
    assert.ok(r.result, JSON.stringify(r).slice(0, 2000))
    assert.deepEqual([r.result.accepted, r.result.isMerge, r.result.txid], [true, false, txid])
  }
  const merged = (r, txid) => {
    assert.ok(r.result, JSON.stringify(r).slice(0, 2000))
    assert.deepEqual([r.result.accepted, r.result.isMerge, r.result.txid, r.result.satoshis], [true, true, txid, 0])
  }
  const toArcade = from => out.slice(from).filter(u => u.startsWith('arcade.test/'))
  networkDenies = true
  {
    const { beef, txid } = atBudget(0, LINKS - 1)
    const reference = await spool('02aa/nl7-at-budget-arcade.beef', beef)
    const present = async txStatus => {
      arcadeSays = 'SEEN_ON_NETWORK'; arcSays = { body: { txid: '', txStatus } }
      try { return await presentAtRest(reference, 'at rest, exactly the budget') } finally { arcadeSays = null; arcSays = null }
    }
    const before = await storeOf(d1, store), asked = out.length
    posts.length = 0; arcadeBodies.length = 0
    let t0 = Date.now()
    notJudged(await present('ANNOUNCED_TO_NETWORK'), txid)
    const unheld = Date.now() - t0
    assert.deepEqual(await storeOf(d1, store), before, 'a payment no node holds is in the store')
    assert.equal(posts.length, 1)
    t0 = Date.now()
    const r = await present('SEEN_ON_NETWORK')
    const ms = Date.now() - t0
    first(r, txid)
    assert.equal(posts.length, 2)
    for (const post of posts) assert.deepEqual([post.type, post.length, post.bytes, post.sha], ['application/octet-stream', String(beef.length - 36), beef.length - 36, sha256(beef.subarray(36))])
    assert.deepEqual([arcadeBodies.length, toArcade(asked)], [0, []], 'a payment at rest went to Arcade')
    assert.deepEqual(await spendableOf(txid), [1])
    say(`at rest, arcade, ${LINKS - 1} links (${beef.length} bytes): not judged in ${unheld} ms, nothing stored; seen, accepted in ${ms} ms; posted each time as a stream of ${posts[0].bytes} bytes, nothing to Arcade`)
  }

  // 7c. The words that credit a payment at rest in the call that posts it: ARC's answer that a node
  // holds it, or the second source's word where ARC's answer is no verdict. Any other answer leaves
  // the store as it was: not judged, or refused where the second source does not know it. Where ARC
  // answers a verdict and the second source knows the payment, its next presentation is credited on
  // the second source's word, nothing posted.
  {
    const seen = txStatus => ({ body: { txid: '', txStatus } })
    const refusal = (status, detail) => ({ http: status, body: { status, title: 'fixture', detail } })
    // The transaction each payment below spends, in its bundle without a proof.
    const ANCESTOR = chain(79).txid
    let k = 0
    for (const [label, answer, expected] of [
      ...['SEEN_ON_NETWORK', 'SEEN_MULTIPLE_NODES', 'MINED', 'IMMUTABLE'].map(w => [w, seen(w), 'credited']),
      // Already known words are a take only where the status does not say otherwise.
      ['a transaction already known', { body: { txid: '', extraInfo: 'txn-already-known' } }, 'credited'],
      ['a transaction already known, seen', { body: { txid: '', txStatus: 'SEEN_ON_NETWORK', extraInfo: 'txn-already-known' } }, 'credited'],
      ['its orphan word', seen('SEEN_IN_ORPHAN_MEMPOOL'), 'not judged'],
      ...['RECEIVED', 'SEEN_IN_ORPHAN_MEMPOOL', 'REJECTED'].flatMap(w => {
        const said = { body: { txid: '', txStatus: w, extraInfo: 'txn-already-known' } }
        return [[`already known beside ${w}`, said, 'not judged'], [`already known beside ${w}, the second source then knowing it`, { ...said, known: true }, 'credited']]
      }),
      ['no node\'s word, the second source then knowing it', { ...seen('STORED'), known: true }, 'credited'],
      ['its inputs missing, the second source then knowing it', { ...refusal(461, 'Missing inputs'), known: true }, 'credited'],
      ...['RECEIVED', 'STORED', 'ANNOUNCED_TO_NETWORK', 'ACCEPTED_BY_NETWORK'].map(w => [w, seen(w), 'not judged']),
      ['a policy refusal', refusal(465, 'local fixture policy refusal'), 'not judged'],
      ['a page', { http: 503, body: 'SEEN_ON_NETWORK' }, 'not judged'],
      // A node's word is taken for the payment's own transaction: an answer that names another of the
      // bundle, or a take that names none, is no word, and the second source is asked.
      ...['SEEN_ON_NETWORK', 'MINED', 'DOUBLE_SPEND_ATTEMPTED', 'REJECTED'].map(w => [`${w} naming its ancestor`, { body: { txid: ANCESTOR, txStatus: w } }, 'not judged']),
      ['SEEN_ON_NETWORK naming no transaction', { body: { txStatus: 'SEEN_ON_NETWORK' } }, 'not judged'],
      ['a transaction already known, naming none', refusal(461, 'txn-already-known'), 'not judged'],
      ['SEEN_ON_NETWORK naming its ancestor, the second source then knowing it', { body: { txid: ANCESTOR, txStatus: 'SEEN_ON_NETWORK' }, known: true }, 'credited'],
      ['a rejection naming its ancestor, the second source then knowing it', { body: { txid: ANCESTOR, txStatus: 'REJECTED' }, known: true }, 'credited'],
      ['a double spend', seen('DOUBLE_SPEND_ATTEMPTED'), 'doubleSpend'],
      ['a rejection', seen('REJECTED'), 'invalidTx'],
      ['a double spend, the second source then knowing it', { ...seen('DOUBLE_SPEND_ATTEMPTED'), known: true }, 'credited next'],
      ['a rejection, the second source then knowing it', { ...seen('REJECTED'), known: true }, 'credited next'],
    ]) {
      const { beef, txid } = chain(80, ++k)
      assert.ok(beef.length > 4096, `${beef.length}`)
      const reference = await spool(`02aa/words-${k}.beef`, beef)
      const before = await storeOf(d1, store), asked = out.length
      posts.length = 0
      arcadeSays = 'SEEN_ON_NETWORK'; arcSays = answer
      try {
        const r = await presentAtRest(reference, `at rest, ${label}`)
        assert.equal(posts.length, 1, label)
        if (label.startsWith('already known beside')) {
          const after = out.slice(out.findLastIndex(u => u.startsWith('arc.') && u.endsWith('/v1/tx')) + 1)
          assert.equal(after.filter(u => u.endsWith('/txs/status')).length, 1, `${label}: the second source is asked once`)
        }
        if (expected === 'credited') first(r, txid)
        else {
          if (expected.startsWith('credited') || expected === 'not judged') notJudged(r, txid)
          else refusedAs(r, txid, expected)
          assert.deepEqual(await storeOf(d1, store), before, `${label}: the store is not as it was`)
        }
        if (expected === 'credited next') {
          first(await presentAtRest(reference, `at rest, ${label}, again`), txid)
          assert.equal(posts.length, 1, label)
        }
        if (expected.startsWith('credited')) assert.deepEqual(await spendableOf(txid), [1], label)
      } finally { arcadeSays = null; arcSays = null; networkKnows = false }
      assert.deepEqual(toArcade(asked), [], label)
      say(`at rest, ARC answers ${label}: ${expected}`)
    }
  }

  // 7d. Twenty-four payments at rest of exactly the budget at once, as many as the server serves in
  // one isolate, ARC holding each post for its full wait and no node holding any: each is answered
  // not judged and handed to the broadcaster, and one call more at that instant the busy answer.
  // Every table and the bucket are as they were. One of them presented again once a node holds it is
  // credited once.
  {
    const AT_ONCE = 24, WAIT_MS = 15000
    const each = []
    for (let i = 0; i < AT_ONCE; i++) {
      const paid = atBudget(0, LINKS, 999n - BigInt(i))
      each.push({ ...paid, reference: await spool(`02aa/at-once-${i}.beef`, paid.beef) })
    }
    assert.equal(new Set(each.map(p => p.txid)).size, AT_ONCE)
    const before = await storeOf(d1, store), asked = out.length
    let release
    arcHold = { posted: [], until: new Promise(r => { release = r }) }
    let answers, busy, held, sizes
    const t0 = Date.now()
    try {
      const pending = Promise.all(each.map((p, i) => presentAtRest(p.reference, `at once, ${i}`)))
      // Awaited below; a call that fails early is reported there.
      pending.catch(() => {})
      const deadline = Date.now() + 90000
      while (arcHold.posted.length < AT_ONCE && Date.now() < deadline) await new Promise(r => setTimeout(r, 50))
      held = arcHold.posted.length; sizes = [...new Set(arcHold.posted)]
      const response = await fetch(new URL('/', url), { method: 'POST', headers: { 'content-type': 'application/json' }, body: bodyOf(each[0].reference, 'at once, one more') })
      busy = { status: response.status, retryAfter: response.headers.get('retry-after'), code: (await response.json()).code }
      await new Promise(r => setTimeout(r, WAIT_MS))
      release()
      answers = await pending
    } finally { release(); arcHold = null }
    const ms = Date.now() - t0
    assert.equal(held, AT_ONCE, `posts held at once: ${held}`)
    assert.deepEqual(sizes, [CAP - 36])
    assert.deepEqual(busy, { status: 503, retryAfter: '1', code: 'ERR_SERVER_BUSY' })
    for (const [i, r] of answers.entries()) notJudged(r, each[i].txid)
    assert.deepEqual(await storeOf(d1, store), before, 'a payment no node holds is in the store')
    assert.deepEqual(toArcade(asked), [])
    const one = each[7]
    arcSays = { body: { txid: '', txStatus: 'SEEN_ON_NETWORK' } }
    posts.length = 0
    try {
      first(await presentAtRest(one.reference, 'at once, held by a node'), one.txid)
      assert.deepEqual([posts.length, posts[0].sha], [1, sha256(one.beef.subarray(36))])
      assert.deepEqual(await spendableOf(one.txid), [1])
      merged(await presentAtRest(one.reference, 'at once, held by a node, again'), one.txid)
      assert.deepEqual([posts.length, await spendableOf(one.txid)], [1, [1]])
    } finally { arcSays = null }
    say(`at rest, ${AT_ONCE} payments of ${CAP} bytes at once, ARC holding each ${WAIT_MS} ms: ${answers.length} answered not judged in ${ms} ms, one call more 503 ${busy.code}, nothing stored; one of them held by a node, credited once`)
  }
  networkDenies = false

  // 6. The requests the Worker made: the header service and the status lookups.
  const hosts = [...new Set(out.map(u => u.split('/')[0]))].sort()
  say(`outbound hosts answered here: ${hosts.join(', ')}`)
  console.log('Local compiled Worker GREEN (NL-7, NL-7c): internalizeAction takes a BEEF at rest in R2, streamed, held to its reference and to the caller the object names, refused at the offset and the kind; the monitor posts it as a stream')
} finally {
  await mf.dispose()
  rmSync(persist, { recursive: true, force: true })
}
