// listOutputs and createAction on the compiled Worker, asked in each shape a client sends:
// the reference's validated arguments (`includeLockingScripts`, `includeTransactions`,
// `knownTxids`; outpoints as objects) and bsv-rs 0.8's (`include`; outpoints as text). The
// same request is given the same answer in both, the transactions under the name and in the
// form each client reads. Locking scripts are whole whatever their length; `noSendChange`,
// `unlockingScriptLength` and `inputDescription` are read as the reference's storage reads
// them (ts-stack 57c5f13).
//
// worker-build --release
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js \
// BSV_SDK_MODULE=<@bsv/sdk>/dist/esm/mod.js node tests/worker_wire_shapes.mjs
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
const u64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }
const raw = (prev, marker) => Buffer.concat([u32(1), Buffer.from([1]), prev, u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), u64(1000), Buffer.from([1, 0x51]), u32(marker)])
const p2pkh = n => Buffer.concat([Buffer.from([0x76, 0xa9, 0x14]), Buffer.alloc(20, n % 256), Buffer.from([0x88, 0xac])])
const HEIGHT = 900001
const roots = new Map()

const mf = new Miniflare({ modules: true, scriptPath: resolve('build/worker/shim.mjs'),
  modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
  compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
  bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), MONITOR_TRIGGER_KEY: 'fixture-monitor', BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', ARCADE_CALLBACK_TOKEN: 'fixture-callback' },
  d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS', 'BEEF_AT_REST'],
  outboundService: async request => {
    const url = new URL(request.url)
    if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
      const height = Number(url.searchParams.get('height'))
      return new Response(JSON.stringify({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } }), { headers: { 'content-type': 'application/json' } })
    }
    return new Response('not found', { status: 404 })
  } })
const base = await mf.ready
const db = await mf.getD1Database('DB')
const blobs = await mf.getR2Bucket('BLOBS')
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
let id = 0
const session = async () => {
  const key = PrivateKey.fromRandom()
  const client = new AuthFetch(new ProtoWallet(key))
  const call = async (method, params) => {
    const response = await client.fetch(new URL('/', base).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })
    return { status: response.status, ...JSON.parse(await response.text()) }
  }
  const user = (await call('findOrInsertUser', [key.toPublicKey().toString()])).result.user.userId
  return { user, rpc: (method, args) => call(method, [{ identityKey: '' }, args]) }
}
const first = (sql, ...args) => db.prepare(sql).bind(...args).first()
const run = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).run()
const basketOf = async (user, name) => {
  await run('INSERT OR IGNORE INTO output_baskets (user_id, name) VALUES (?, ?)', user, name)
  return (await first('SELECT basket_id FROM output_baskets WHERE user_id = ? AND name = ?', user, name)).basket_id
}
// A coin of `user`: the one output of a transaction, its row as this server keeps the change of
// one of its own actions, but for the columns of `as`; a script over 4,096 bytes in the bucket.
let marker = 5000
const coin = async (user, satoshis, { basket = 'default', status = 'completed', script, prev, ...as } = {}) => {
  const n = ++marker
  const tx = raw(prev ?? Buffer.alloc(32, 7), n)
  const id = txid(tx)
  script ??= p2pkh(n)
  await run("INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid, raw_tx) VALUES (?, ?, ?, 1, 'coin', ?, ?)", user, `coin-${n}`, status, id, tx)
  const t = (await first('SELECT transaction_id FROM transactions WHERE reference = ?', `coin-${n}`)).transaction_id
  const row = { user_id: user, transaction_id: t, basket_id: await basketOf(user, basket), vout: 0, satoshis, provided_by: 'storage', purpose: 'change', type: 'P2PKH', txid: id, locking_script: script.length > 4096 ? null : script, script_length: script.length, spendable: 1, change: 1, derivation_prefix: 'cHJlZml4', derivation_suffix: 'c3VmZml4', ...as }
  await run(`INSERT INTO outputs (${Object.keys(row).join(', ')}) VALUES (${Object.keys(row).map(() => '?').join(', ')})`, ...Object.values(row))
  const { output_id } = await first('SELECT output_id FROM outputs WHERE transaction_id = ?', t)
  const blob = `outputs/${output_id}/locking_script`
  if (script.length > 4096) await blobs.put(blob, new Uint8Array(script))
  return { txid: id, tx, output_id, blob, script, text: `${id}.0`, object: { txid: id, vout: 0 } }
}
const prove = async (c, height) => {
  roots.set(height, c.txid)
  const path = Buffer.concat([Buffer.from([0xfe]), u32(height), Buffer.from([1, 1, 0, 2]), hash(c.tx)])
  await run("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, ?)", c.txid, height, '00'.repeat(32), c.txid, path, c.tx)
}
let failed = 0, ran = 0
// The actions a check leaves open are aborted after it, whatever it found.
const open = new Map()
const check = async (name, f) => { ran++; try { const said = await f(); console.log(`PASS ${name}${said ? `: ${said}` : ''}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${String(e.message).slice(0, 700)}`) } finally { for (const [reference, s] of open) await s.rpc('abortAction', { reference }); open.clear() } }
const ok = r => { assert.ok(r.result, `refused: ${JSON.stringify(r).slice(0, 300)}`); assert.equal(r.status, 200); return r.result }
const refused = r => { assert.ok(r.error, `answered: ${JSON.stringify(r).slice(0, 300)}`); assert.equal(r.error.code, -32602, JSON.stringify(r)); assert.equal(r.error.name, 'WERR_INVALID_PARAMETER'); return r.error }
const hexOf = b => b.toString('hex').toUpperCase()

// ---- listOutputs -------------------------------------------------------------------------
const L = await session()
const older = await coin(L.user, 1000, { basket: 'list' })
await prove(older, HEIGHT)
const newer = await coin(L.user, 2000, { basket: 'list', status: 'unproven', prev: hash(older.tx) })
const list = async (args, basket = 'list') => ok(await L.rpc('listOutputs', { basket, ...args }))

await check('listOutputs reads includeLockingScripts beside include: the same answer', async () => {
  const text = await list({ include: 'locking scripts' })
  assert.deepEqual(text.outputs.map(o => o.lockingScript), [hexOf(older.script), hexOf(newer.script)])
  assert.deepEqual(await list({ includeLockingScripts: true, includeTransactions: false, knownTxids: [], seekPermission: true }), text)
  assert.deepEqual(await list({ include: 'locking scripts', includeLockingScripts: false }), text)
})
await check('listOutputs with includeTransactions answers BEEF, an array of byte numbers, once', async () => {
  const r = await list({ includeLockingScripts: false, includeTransactions: true, knownTxids: [] })
  assert.ok(Array.isArray(r.BEEF), `members ${Object.keys(r)}`); assert.equal('beef' in r, false)
  const beef = Beef.fromBinary(r.BEEF)
  assert.deepEqual(beef.txs.map(t => t.txid).sort(), [older.txid, newer.txid].sort())
  assert.ok(beef.isValid(false)); assert.equal(r.outputs[0].lockingScript, undefined)
})
await check('listOutputs with include "entire transactions" alone answers BEEF, byte numbers, and beef, one hex text: one bundle, the bytes the boolean is answered', async () => {
  const r = await list({ include: 'entire transactions' })
  assert.ok(Array.isArray(r.BEEF), `members ${Object.keys(r)}`); assert.equal(typeof r.beef, 'string')
  assert.deepEqual([...Buffer.from(r.beef, 'hex')], r.BEEF)
  assert.deepEqual(r.BEEF, (await list({ includeTransactions: true })).BEEF)
  assert.deepEqual(Beef.fromBinary(r.BEEF).txs.map(t => t.txid).sort(), [older.txid, newer.txid].sort())
})
await check('a page whose bundle passes the response bound in the form asked for is refused whole (413, -32005), no member dropped; the boolean, half as long, is answered', async () => {
  // A mined transaction of 1,500,000 bytes, its output listed alone.
  const large = Buffer.concat([u32(1), Buffer.from([1]), Buffer.alloc(32, 7), u32(9), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), Buffer.from('e803000000000000', 'hex'), Buffer.from([0xfe]), u32(1500000), Buffer.alloc(1500000, 0xff), u32(0)])
  const c = await coin(L.user, 1000, { basket: 'large' })
  roots.set(HEIGHT + 77, txid(large))
  const path = Buffer.concat([Buffer.from([0xfe]), u32(HEIGHT + 77), Buffer.from([1, 1, 0, 2]), hash(large)])
  await run("INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (?, ?, 0, ?, ?, ?, x'')", txid(large), HEIGHT + 77, '00'.repeat(32), txid(large), path)
  await blobs.put(`proven_txs/${(await first('SELECT proven_tx_id FROM proven_txs WHERE txid = ?', txid(large))).proven_tx_id}/raw_tx`, new Uint8Array(large))
  await run('UPDATE outputs SET txid = ? WHERE output_id = ?', txid(large), c.output_id)
  await run('UPDATE transactions SET txid = ?, raw_tx = NULL WHERE txid = ?', txid(large), c.txid)
  assert.equal((await list({ includeTransactions: true }, 'large')).BEEF.length > 1500000, true)
  const r = await L.rpc('listOutputs', { basket: 'large', include: 'entire transactions' })
  assert.equal(r.status, 413); assert.equal(r.error?.code, -32005); assert.equal(r.result, undefined)
  assert.equal((await list({}, 'large')).outputs.length, 1)
})
await check('listOutputs with both includeTransactions and include is answered as the reference\'s; the two switches together answer both', async () => {
  const both = await list({ include: 'entire transactions', includeTransactions: true })
  assert.ok(Array.isArray(both.BEEF)); assert.equal('beef' in both, false)
  const all = await list({ includeLockingScripts: true, includeTransactions: true })
  assert.ok(Array.isArray(all.BEEF)); assert.deepEqual(all.outputs.map(o => o.lockingScript), [hexOf(older.script), hexOf(newer.script)])
})
await check('listOutputs reads knownTxids: an ancestor the caller knows is in the BEEF by its id alone, a listed transaction whole; an empty list changes nothing', async () => {
  // The page of the newer output alone: the older is its ancestor.
  const page = { includeTransactions: true, limit: 1, offset: -1 }
  const whole = await list(page)
  assert.deepEqual((await list({ ...page, knownTxids: [] })).BEEF, whole.BEEF)
  const known = Beef.fromBinary((await list({ ...page, knownTxids: [older.txid, newer.txid] })).BEEF)
  assert.equal(known.txs.length, 2)
  assert.ok(known.findTxid(older.txid).isTxidOnly); assert.equal(known.findTxid(newer.txid).isTxidOnly, false)
  assert.equal(known.bumps.length, 0)
})
await check('listOutputs refuses by name an include of another word and a knownTxids member that is no transaction id', async () => {
  assert.match(refused(await L.rpc('listOutputs', { basket: 'list', include: 'scripts' })).message, /include/)
  assert.match(refused(await L.rpc('listOutputs', { basket: 'list', knownTxids: [older.txid, 'abc'] })).message, /knownTxids\[1\]/)
})

// ---- a locking script is whole whatever its length ---------------------------------------
const long = await coin(L.user, 3000, { basket: 'long', script: Buffer.alloc(5000, 0x51) })
const short = await coin(L.user, 3001, { basket: 'long' })
await run('INSERT INTO output_tags (user_id, tag) VALUES (?, ?)', L.user, 'long')
await run('INSERT INTO output_tags_map (output_id, output_tag_id) SELECT ?, output_tag_id FROM output_tags WHERE tag = ?', long.output_id, 'long')
await check('listOutputs answers a 5,000-byte locking script whole, in both shapes, with a tag filter and without', async () => {
  for (const ask of [{ include: 'locking scripts' }, { includeLockingScripts: true }]) {
    const r = await list(ask, 'long')
    assert.deepEqual(r.outputs.map(o => o.lockingScript?.length), [10000, 50])
    assert.deepEqual(r.outputs.map(o => o.lockingScript), [hexOf(long.script), hexOf(short.script)])
    assert.deepEqual((await list({ ...ask, tags: ['long'] }, 'long')).outputs.map(o => o.lockingScript), [hexOf(long.script)])
  }
})
await check('listActions answers a 5,000-byte locking script whole', async () => {
  const r = ok(await L.rpc('listActions', { labels: [], includeOutputs: true, includeOutputLockingScripts: true, limit: 100 }))
  const of = c => r.actions.find(a => a.txid === c.txid).outputs[0].lockingScript
  assert.equal(of(long)?.length, 10000); assert.equal(of(long), hexOf(long.script)); assert.equal(of(short), hexOf(short.script))
})
await check('createAction answers a named input\'s 5,000-byte sourceLockingScript whole', async () => {
  const r = ok(await L.rpc('createAction', { description: 'spend a long one', inputs: [{ outpoint: long.text, inputDescription: 'a long one' }], outputs: [{ lockingScript: p2pkh(1).toString('hex'), satoshis: 100, outputDescription: 'a payment' }] }))
  try { assert.equal(r.inputs[0].sourceLockingScript.length, 10000); assert.equal(r.inputs[0].sourceLockingScript, hexOf(long.script)) } finally { ok(await L.rpc('abortAction', { reference: r.reference })) }
})
await check('a script the bucket does not hold is the server\'s error for the whole call, by name, in each listing', async () => {
  await blobs.delete(long.blob)
  try {
    for (const [method, args] of [['listOutputs', { basket: 'long', include: 'locking scripts' }], ['listOutputs', { basket: 'long', includeLockingScripts: true }], ['listActions', { labels: [], includeOutputs: true, includeOutputLockingScripts: true, limit: 100 }]]) {
      const r = await L.rpc(method, args)
      assert.ok(r.error, `${method} answered`); assert.equal(r.error.code, -32603); assert.equal(r.error.name, 'WERR_INTERNAL')
    }
    assert.equal(ok(await L.rpc('listOutputs', { basket: 'long' })).outputs.length, 2)
  } finally { await blobs.put(long.blob, new Uint8Array(long.script)) }
})
await check('locking scripts past the response bound are answered 413 -32005, their objects not read', async () => {
  // Three rows that record two million bytes each, their objects not there: a read would be an error.
  for (let i = 0; i < 3; i++) await blobs.delete((await coin(L.user, 1, { basket: 'huge', script: Buffer.alloc(2_000_000, 0x51) })).blob)
  const r = await L.rpc('listOutputs', { basket: 'huge', includeLockingScripts: true })
  assert.equal(r.status, 413, JSON.stringify(r).slice(0, 200)); assert.equal(r.error.code, -32005)
})

// ---- createAction ------------------------------------------------------------------------
const act = async (s, satoshis, options, inputs = []) => {
  const r = await s.rpc('createAction', { description: 'an action held', inputs, outputs: [{ lockingScript: p2pkh(1).toString('hex'), satoshis, outputDescription: 'a payment' }], options })
  if (r.result) open.set(r.result.reference, s)
  return r
}
const spent = r => r.inputs.map(i => `${i.sourceTxid}.${i.sourceVout}`)
const abort = async (s, r) => { ok(await s.rpc('abortAction', { reference: r.reference })); open.delete(r.reference) }
const free = async c => ({ ...(await first('SELECT spendable, spent_by FROM outputs WHERE output_id = ?', c.output_id)) })
const actions = async s => (await first('SELECT COUNT(*) AS n FROM transactions WHERE user_id = ?', s.user)).n
// The fee of one named input and a payment and a change of 25 script bytes each, at 101 a thousand.
const feeOf = (...unlocks) => Math.ceil((4 + 1 + 1 + 4 + unlocks.reduce((sum, n) => sum + 40 + (n < 253 ? 1 : 3) + n, 0) + 2 * 34) * 101 / 1000)
const changeOf = r => r.outputs.find(o => o.purpose === 'change').satoshis

const N = await session()
const held = await coin(N.user, 5000, { status: 'nosend' })
const heldToo = await coin(N.user, 4000, { status: 'nosend' })
const best = await coin(N.user, 1100)
const large = await coin(N.user, 900000)
for (const form of ['object', 'text']) {
  await check(`createAction with noSend spends the coin noSendChange names (${form}) before any other of the basket`, async () => {
    const r = ok(await act(N, 1000, { noSend: true, noSendChange: [held[form]] }))
    assert.deepEqual(spent(r), [held.text])
    assert.equal(r.inputs[0].unlockingScriptLength, 106); assert.equal(changeOf(r), 5000 - 1000 - feeOf(106))
    await abort(N, r); assert.deepEqual(await free(held), { spendable: 1, spent_by: null })
  })
  await check(`createAction with noSend takes the coins noSendChange names (${form}) as they are needed, the last named first, then the server's own`, async () => {
    const named = [held[form], heldToo[form]]
    for (const [satoshis, want] of [[1000, [heldToo]], [8000, [heldToo, held]], [20000, [heldToo, held, large]]]) {
      const r = ok(await act(N, satoshis, { noSend: true, noSendChange: named }))
      try { assert.deepEqual(spent(r), want.map(c => c.text)) } finally { await abort(N, r) }
    }
  })
}
await check('createAction without noSend does not read noSendChange, as the reference does not', async () => {
  const r = ok(await act(N, 1000, { noSendChange: [held.object] }))
  assert.deepEqual(spent(r), [best.text]); await abort(N, r)
})
await check('createAction with noSend spends a payment the wallet took in, named in noSendChange', async () => {
  const c = await coin(N.user, 7000, { purpose: 'receive', sender_identity_key: '02' + '11'.repeat(32) })
  const r = ok(await act(N, 1000, { noSend: true, noSendChange: [c.object] }))
  assert.deepEqual(spent(r), [c.text]); await abort(N, r)
})
const O = await session()
const notChange = {
  'no output': async () => ({ text: `${'ab'.repeat(32)}.0`, object: { txid: 'ab'.repeat(32), vout: 0 } }),
  'another user\'s': () => coin(O.user, 5000),
  'not change': () => coin(N.user, 5000, { change: 0 }),
  'not provided by the storage': () => coin(N.user, 5000, { provided_by: 'you' }),
  'of another purpose': () => coin(N.user, 5000, { purpose: 'send' }),
  'of another type': () => coin(N.user, 5000, { type: 'custom' }),
  'without its derivation prefix': () => coin(N.user, 5000, { derivation_prefix: null }),
  'without its derivation suffix': () => coin(N.user, 5000, { derivation_suffix: '' }),
  'of another basket': () => coin(N.user, 5000, { basket: 'other' }),
  'of no value': () => coin(N.user, 0),
  'not spendable': () => coin(N.user, 5000, { spendable: 0 }),
  'of a failed action': () => coin(N.user, 5000, { status: 'failed' }),
}
for (const [what, make] of Object.entries(notChange)) {
  await check(`createAction refuses by name a noSendChange coin that is ${what}: nothing written or locked`, async () => {
    const c = await make()
    const was = c.output_id && await free(c), n = await actions(N)
    for (const form of ['object', 'text']) {
      const e = refused(await act(N, 1000, { noSend: true, noSendChange: [held[form], c[form]] }))
      assert.equal(e.message, 'The noSendChange outpoint parameter must be wallet-managed BRC-29 change')
      assert.equal(e.parameter, 'noSendChange outpoint')
      assert.deepEqual(e.data, { code: 'ERR_NO_SEND_CHANGE', outpoint: c.text, reason: 'notManagedChange' })
    }
    assert.equal(await actions(N), n); assert.deepEqual(await free(held), { spendable: 1, spent_by: null })
    if (was) assert.deepEqual(await free(c), was)
  })
}
await check('createAction refuses by name a coin named twice in noSendChange, or there and in inputs', async () => {
  const n = await actions(N)
  for (const r of [await act(N, 1000, { noSend: true, noSendChange: [held.object, held.text] }), await act(N, 1000, { noSend: true, noSendChange: [held.object] }, [{ outpoint: held.object, inputDescription: 'the same coin' }])]) {
    const e = refused(r)
    assert.equal(e.message, 'The noSendChange outpoint parameter must be unique. Duplicates are not allowed.')
    assert.deepEqual(e.data, { code: 'ERR_NO_SEND_CHANGE', outpoint: held.text, reason: 'duplicate' })
  }
  assert.equal(await actions(N), n); assert.deepEqual(await free(held), { spendable: 1, spent_by: null })
})
// Two actions and one coin of noSendChange.
await check('of two createAction calls that name one coin in noSendChange, one spends it and the other is refused by name', async () => {
  const c = await coin(N.user, 6000, { status: 'nosend' })
  const both = await Promise.all([act(N, 1000, { noSend: true, noSendChange: [c.object] }), act(N, 1000, { noSend: true, noSendChange: [c.object] })])
  const [won, lost] = [both.filter(r => r.result), both.filter(r => r.error)]
  assert.deepEqual([won.length, lost.length], [1, 1], JSON.stringify(both).slice(0, 300))
  assert.deepEqual(spent(won[0].result), [c.text])
  const e = refused(lost[0]); assert.equal(e.data.code, 'ERR_NO_SEND_CHANGE'); assert.equal(e.data.outpoint, c.text)
  const { transaction_id: winner } = await first('SELECT transaction_id FROM transactions WHERE reference = ?', won[0].result.reference)
  assert.deepEqual(await free(c), { spendable: 0, spent_by: winner })
  return `the other: ${e.data.reason}`
})
await check('a coin of noSendChange another action takes once this one has begun is refused as taken: the other keeps it, and this action holds nothing', async () => {
  const c = await coin(N.user, 6100, { status: 'nosend' })
  const other = ok(await act(N, 1000, { noSend: true, noSendChange: [held.object] }))
  const { transaction_id: id } = await first('SELECT transaction_id FROM transactions WHERE reference = ?', other.reference)
  // The other action takes the coin as this one's record is written.
  await run(`CREATE TRIGGER fixture_taken AFTER INSERT ON transactions WHEN NEW.user_id = ${N.user} BEGIN UPDATE outputs SET spendable = 0, spent_by = ${id} WHERE output_id = ${c.output_id}; END`)
  let r
  try { r = await act(N, 1000, { noSend: true, noSendChange: [c.object] }) } finally { await run('DROP TRIGGER fixture_taken') }
  const e = refused(r)
  assert.equal(e.message, 'The noSendChange outpoint parameter must be outputs that remain spendable during action planning')
  assert.deepEqual([e.parameter, e.data], ['noSendChange outpoint', { code: 'ERR_NO_SEND_CHANGE', outpoint: c.text, reason: 'taken' }])
  assert.deepEqual(await free(c), { spendable: 0, spent_by: id })
  assert.equal((await first("SELECT COUNT(*) AS n FROM outputs o JOIN transactions t ON t.transaction_id = o.spent_by WHERE t.user_id = ? AND t.transaction_id > ?", N.user, id)).n, 0)
})

const U = await session()
const named = await coin(U.user, 50000)
const input = more => [{ outpoint: named.object, inputDescription: 'the coin named', ...more }]
await check('createAction counts and answers a named input\'s unlockingScriptLength: 1,000; 0; 106 where none is given', async () => {
  for (const [more, length] of [[{ unlockingScriptLength: 1000 }, 1000], [{ unlockingScriptLength: 107 }, 107], [{ unlockingScriptLength: 0 }, 0], [{}, 106], [{ unlockingScriptLength: null }, 106], [{ unlockingScript: '51'.repeat(300), unlockingScriptLength: 300 }, 300]]) {
    const r = ok(await act(U, 1000, undefined, input(more)))
    try { assert.equal(changeOf(r), 50000 - 1000 - feeOf(length), `length ${length}`); assert.equal(r.inputs[0].unlockingScriptLength, length) } finally { await abort(U, r) }
  }
  return `fee ${feeOf(1000)} for 1,000, ${feeOf(106)} for 106`
})
await check('createAction with namedInputsOnly holds a named input\'s unlockingScriptLength in the fee it must cover', async () => {
  const satoshis = 50000 - feeOf(1000)
  await abort(U, ok(await act(U, satoshis, { namedInputsOnly: true }, input({ unlockingScriptLength: 1000 }))))
  const n = await actions(U)
  assert.match(refused(await act(U, satoshis + 1, { namedInputsOnly: true }, input({ unlockingScriptLength: 1000 }))).message, /namedInputsOnly/)
  assert.equal(await actions(U), n)
})
await check('createAction refuses by name an unlockingScriptLength that is no integer from 0, or not the length of the unlockingScript beside it', async () => {
  const n = await actions(U)
  for (const more of [{ unlockingScriptLength: -1 }, { unlockingScriptLength: 1.5 }, { unlockingScriptLength: '107' }, { unlockingScriptLength: 2 ** 32 }, { unlockingScript: '5151', unlockingScriptLength: 3 }]) {
    assert.match(refused(await act(U, 1000, undefined, input(more))).message, /inputs\[0\]\.unlockingScriptLength/, JSON.stringify(more))
  }
  assert.equal(await actions(U), n)
})
await check('createAction keeps a named input\'s inputDescription and answers it as spendingDescription; an abort clears it', async () => {
  const kept = async () => (await first('SELECT spending_description AS d FROM outputs WHERE output_id = ?', named.output_id)).d
  const r = ok(await act(U, 1000, undefined, input()))
  assert.equal(r.inputs[0].spendingDescription, 'the coin named'); assert.equal(await kept(), 'the coin named')
  await abort(U, r); assert.equal(await kept(), null)
})

await mf.dispose()
console.log(`${ran - failed}/${ran} passed`)
if (failed) process.exit(1)
