// The bundles this server writes, on the compiled Worker, fully local: each carries what its
// subject rests on, every line to its first proven transaction, each direct input's parent by
// its bytes, and a transaction the store holds a proof for with that proof; nothing more.
// A row a writer. Every request the Worker makes is answered here.
//
// worker-build --release
// MINIFLARE_MODULE=<miniflare>/dist/src/index.js \
// BSV_SDK_MODULE=<@bsv/sdk>/dist/esm/mod.js node tests/worker_rests_on.mjs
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
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b }
const sats = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }
const varint = n => n < 0xfd ? Buffer.from([n]) : Buffer.concat([Buffer.from([0xfd]), Buffer.from([n & 0xff, n >> 8])])
// A transaction spending `coins` ([bytes, vout], or none: a coin from outside), each of its
// `outputs` an OP_TRUE of `value`, `pad` bytes of OP_0 after the second one's; `marker` makes
// it its own.
const tx = (marker, coins = [], { outputs = 2, value = 1000, pad = 0 } = {}) => {
  const spent = coins.length ? coins.map(([t, v]) => [hash(t), v]) : [[Buffer.alloc(32, 0xaa), marker]]
  return Buffer.concat([u32(1), varint(spent.length),
    ...spent.map(([h, v]) => Buffer.concat([h, u32(v), Buffer.from([0]), u32(0xffffffff)])),
    varint(outputs), ...Array.from({ length: outputs }, (_, i) => Buffer.concat([sats(value), varint(1 + (i ? pad : 0)), Buffer.from([0x51]), Buffer.alloc(i ? pad : 0)])), u32(0)])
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
// What a bundle carries: each entry as `<txid>:<how>`, sorted; and that the library takes it.
const headers = { currentHeight: async () => 999999, isValidRootForHeight: async (root, height) => roots.get(height) === root }
const names = new Map()
const named = (name, t) => { names.set(txid(t), name); return t }
const carries = async bytes => {
  const b = Beef.fromBinary([...bytes])
  assert.equal(await b.verify(headers, false), true, 'the bundle does not verify')
  return b.txs.map(t => `${names.get(t.txid) ?? t.txid}:${t.isTxidOnly ? 'id' : t.bumpIndex === undefined ? 'raw' : 'proven'}`).sort()
}

const posted = []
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
      return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
    }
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
const rpc = async (method, params) => {
  const response = await client.fetch(new URL('/', base).toString(), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) })
  assert.equal(response.status, 200)
  const answer = JSON.parse(await response.text())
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
const createNaming = coins => rpc('createAction', [{ identityKey: '' }, { description: 'an action', inputs: coins.map(t => ({ outpoint: `${txid(t)}.0`, inputDescription: 'a coin' })), outputs: [{ lockingScript: '51', satoshis: 700, outputDescription: 'an output' }], options: { namedInputsOnly: true } }])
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
const pay = (body, t) => rpc('internalizeAction', [{ identityKey: '' }, { ...body, outputs: [{ outputIndex: 0, protocol: 'wallet payment', paymentRemittance: { derivationPrefix: 'cHJlZml4', derivationSuffix: Buffer.from(txid(t).slice(0, 8)).toString('base64'), senderIdentityKey: sender } }], description: 'a payment', labels: [], seekPermission: false }])
const atRest = async (bytes, name) => {
  const object = await (await mf.getR2Bucket('BEEF_AT_REST')).put(`beefs/${name}`, new Uint8Array(bytes), { customMetadata: { 'recipient-identity-key': identity } })
  return { beefAtRest: { bucket: 'fixture-beefs', r2Key: `beefs/${name}`, size: bytes.length, etag: object.etag } }
}
// The input BEEF a row keeps, in D1 or in the bucket.
const kept = async (table, column, t) => {
  const row = await one(`SELECT ${column} AS id, input_beef FROM ${table} WHERE txid = ?`, txid(t))
  if (row.input_beef?.length) return Buffer.from(row.input_beef)
  const object = await (await mf.getR2Bucket('BLOBS')).get(`${table}/${row.id}/input_beef`)
  return Buffer.from(await object.arrayBuffer())
}
const keptOf = async t => ({ transactions: await kept('transactions', 'transaction_id', t), proven_tx_reqs: await kept('proven_tx_reqs', 'proven_tx_req_id', t) })
// A bundle's bytes in hex, less the 36 of an AtomicBEEF's prefix.
const plain = b => (b.subarray(0, 4).equals(u32(0x01010101)) ? b.subarray(36) : b).toString('hex')
const lastPosted = before => { assert.ok(posted.length > before, 'nothing sent'); return posted.at(-1) }

let failed = 0, ran = 0
const only = process.env.ONLY
const check = async (name, f) => { if (only && !name.includes(only)) return; ran++; try { await f(); console.log(`PASS ${name}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e.message}`) } }
// A held payment P over the mined G, and what no line of P needs: A, mined, which G spends;
// Z, unmined, over G's other output. `pad` bytes in each.
let marker = 0
const family = (pad = 0) => {
  const m = ++marker * 10
  const A = named(`A`, tx(m, [], { pad, value: 16000 })), G = named(`G`, tx(m, [[A, 0]], { pad, value: 4000 })), Z = named(`Z`, tx(m, [[G, 1]], { pad })), P = named(`P`, tx(m, [[G, 0]], { pad }))
  return { A, G, Z, P, more: beef([[A, 'proven'], [G, 'proven'], [Z, 'raw']]) }
}
try {
  const writes = 'a_bundle_this_server_writes_carries_only_what_its_subjects_rest_on'
  await check(`${writes}: createAction's answer and its row`, async () => {
    const { P, more } = family(); await hold(P, more)
    const r = await createNaming([P])
    assert.deepEqual(await carries(r.inputBeef), ['G:proven', 'P:raw'])
    const row = await one('SELECT input_beef FROM transactions WHERE reference = ?', r.reference)
    assert.deepEqual(await carries(row.input_beef), ['G:proven', 'P:raw'])
  })
  await check(`${writes}: getBeefForTxid`, async () => {
    const { P, more } = family(); await hold(P, more)
    const r = await rpc('getBeefForTxid', [{}, { txid: txid(P) }])
    assert.deepEqual(await carries(Buffer.from(r.beef, 'hex')), ['G:proven', 'P:raw'])
  })
  await check(`${writes}: listOutputs, entire transactions; and with knownTxids`, async () => {
    const { P, G, more } = family(); await hold(P, more, { into: 'listed' })
    const list = extra => rpc('listOutputs', [{ identityKey: '' }, { basket: 'listed', tags: [], tagQueryMode: 'any', include: 'entire transactions', includeTransactions: true, limit: 10, offset: 0, seekPermission: false, knownTxids: [], ...extra }])
    assert.deepEqual(await carries((await list({})).BEEF), ['G:proven', 'P:raw'])
    const short = Beef.fromBinary((await list({ knownTxids: [txid(G)] })).BEEF)
    assert.deepEqual(short.txs.map(t => [names.get(t.txid), t.isTxidOnly]).sort(), [['G', true], ['P', false]])
  })
  await check(`${writes}: processAction's send`, async () => {
    const { P, A, G, Z } = family(), S = named('S', tx(++marker * 10, [[P, 0]], { value: 400 }))
    await hold(P, null)
    const before = posted.length
    await process_(await signed(S, beef([[A, 'proven'], [G, 'proven'], [Z, 'raw'], [P, 'raw']])))
    assert.deepEqual(await carries(lastPosted(before)), ['G:proven', 'P:raw', 'S:raw'])
  })
  await check(`${writes}: the monitor's send`, async () => {
    const { P, A, G, Z } = family(), S = named('S', tx(++marker * 10, [[P, 0]], { value: 400 }))
    await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status, input_beef) VALUES (?, ?, 'unsent', ?)", txid(S), S, beef([[A, 'proven'], [G, 'proven'], [Z, 'raw'], [P, 'raw']]))
    const before = posted.length
    await monitorRun()
    assert.deepEqual(await carries(lastPosted(before)), ['G:proven', 'P:raw', 'S:raw'])
  })
  for (const [how, pad, door] of [['in the call', 0, async b => ({ tx: b.toString('hex') })], ['at rest', 0, b => atRest(b, 'small')], ['at rest, past what a row holds', 2000, b => atRest(b, 'large')]]) {
    await check(`${writes}: internalizeAction, the payment ${how}: what it sends and both rows it keeps`, async () => {
      const { A, G, P } = family(pad), whole = beef([[A, 'proven'], [G, 'proven'], [P, 'raw']], P)
      const before = posted.length
      const r = await pay(await door(whole), P)
      assert.equal(r.accepted, true, JSON.stringify(r))
      if (posted.length === before) await monitorRun()
      const sent = lastPosted(before), rows = await keptOf(P)
      assert.deepEqual(await carries(sent), ['G:proven', 'P:raw'])
      for (const [table, bytes] of Object.entries(rows)) assert.deepEqual(await carries(bytes), ['G:proven', 'P:raw'], table)
    })
  }
  await check('the_compaction_leaves_nothing_above_a_proven_transaction', async () => {
    const { A, G, P } = family(2500), S = named('S', tx(++marker * 10, [[P, 0]], { value: 400 }))
    await prove(P)
    await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status, input_beef) VALUES (?, ?, 'completed', ?)", txid(S), S, beef([[A, 'raw'], [G, 'proven'], [P, 'raw']]))
    await monitorRun()
    const bytes = await kept('proven_tx_reqs', 'proven_tx_req_id', S)
    assert.deepEqual(await carries(bytes), ['P:proven'])
    assert.deepEqual(Beef.fromBinary([...bytes]).bumps.length, 1)
  })

  await check('a_bundle_with_nothing_to_drop_is_stored_as_it_came', async () => {
    for (const [how, pad] of [['in the call', 0], ['at rest', 5000]]) {
      const { G, P } = family(pad), exact = beef([[G, 'proven'], [P, 'raw']], P)
      const before = posted.length
      const r = await pay(pad ? await atRest(exact, 'exact') : { tx: exact.toString('hex') }, P)
      assert.equal(r.accepted, true)
      if (posted.length === before) await monitorRun()
      assert.equal(plain(lastPosted(before)), plain(exact), `${how}: sent`)
      for (const [table, bytes] of Object.entries(await keptOf(P))) assert.equal(bytes.toString('hex'), exact.toString('hex'), `${how}: ${table}`)
    }
  })
  await check('what_is_judged_is_what_is_sent', async () => {
    // An own action: the bundle sent is the library's own closure of the stored one with the
    // signed bytes, the one that was judged; and a payment door takes it.
    const { A, G, Z, P } = family(), S = named('S', tx(++marker * 10, [[P, 0]], { value: 400 }))
    const stored = beef([[A, 'proven'], [G, 'proven'], [Z, 'raw'], [P, 'raw']])
    await hold(P, null)
    const before = posted.length
    await process_(await signed(S, stored))
    const sent = lastPosted(before)
    const judged = Beef.fromBinary([...stored]); judged.mergeRawTx([...S])
    const closure = Beef.fromBinary(judged.toBinaryAtomic(txid(S)))
    assert.deepEqual(await carries(sent), ['G:proven', 'P:raw', 'S:raw'])
    for (const t of Beef.fromBinary([...sent]).txs) assert.deepEqual(t.rawTx, closure.findTxid(t.txid).rawTx)
    // A payment: the bytes sent are the bytes kept.
    const f = family(), whole = beef([[f.A, 'proven'], [f.G, 'proven'], [f.P, 'raw']], f.P)
    const paid = posted.length
    await pay({ tx: whole.toString('hex') }, f.P)
    for (const bytes of Object.values(await keptOf(f.P))) assert.equal(plain(bytes), plain(lastPosted(paid)))
  })
  await check('a_cut_never_drops_a_mined_conflict: a coin a mined transaction spends', async () => {
    const { G, P } = family(), X = named('X', tx(++marker * 10, [[P, 0]]))
    await hold(P, beef([[G, 'proven'], [P, 'raw'], [X, 'proven']]))
    const r = await createNaming([P])
    assert.deepEqual(await carries(r.inputBeef), ['G:proven', 'P:raw', 'X:proven'])
  })

  const byBytes = 'a_direct_input_is_in_the_bundle_by_its_bytes_whatever_an_earlier_inputs_stored_bundle_names'
  for (const order of ['the naming one first', 'the named one first']) {
    await check(`${byBytes}: ${order}`, async () => {
      // S rests on the mined P, which spent X's first output; S's stored BEEF gives X by its id.
      // The user holds X's second output.
      const { A: X, G: P, P: S } = family()
      names.set(txid(X), 'X'); names.set(txid(P), 'P'); names.set(txid(S), 'S')
      await prove(X); await hold(X, null, { status: 'completed', value: 16000 })
      await hold(S, beef([[P, 'proven'], [X, 'id'], [S, 'raw']], S))
      const r = await createNaming(order === 'the naming one first' ? [S, X] : [X, S])
      assert.deepEqual(await carries(r.inputBeef), ['P:proven', 'S:raw', 'X:proven'])
    })
  }

  // P is mined: X, proven and on no line of the subject's, spends its other output. The store
  // holds P's proof.
  const withProof = 'a_transaction_the_store_holds_a_proof_for_is_written_with_that_proof'
  const mined = async () => {
    const { G, P } = family(), X = named('X', tx(++marker * 10, [[P, 1]])), S = named('S', tx(++marker * 10, [[P, 0]], { value: 400 }))
    await prove(P)
    return { P, S, entries: [[G, 'proven'], [P, 'raw'], [X, 'proven']] }
  }
  await check(`${withProof}: createAction`, async () => {
    const { S, entries } = await mined()
    await hold(S, beef(entries))
    assert.deepEqual(await carries((await createNaming([S])).inputBeef), ['P:proven', 'S:raw'])
  })
  await check(`${withProof}: processAction's send`, async () => {
    const { P, S, entries } = await mined()
    await hold(P, null, { status: 'completed' })
    const before = posted.length
    await process_(await signed(S, beef(entries)))
    assert.deepEqual(await carries(lastPosted(before)), ['P:proven', 'S:raw'])
  })
  await check(`${withProof}: the monitor's send`, async () => {
    const { S, entries } = await mined()
    await exec("INSERT INTO proven_tx_reqs (txid, raw_tx, status, input_beef) VALUES (?, ?, 'unsent', ?)", txid(S), S, beef(entries))
    const before = posted.length
    await monitorRun()
    assert.deepEqual(await carries(lastPosted(before)), ['P:proven', 'S:raw'])
  })
  await check(`${withProof}: internalizeAction, of a payment that carries more than it rests on`, async () => {
    const { A, G, P } = family(), S = named('S', tx(++marker * 10, [[P, 0]], { value: 400 }))
    await prove(P)
    const before = posted.length
    await pay({ tx: beef([[A, 'proven'], [G, 'proven'], [P, 'raw'], [S, 'raw']], S).toString('hex') }, S)
    assert.deepEqual(await carries(lastPosted(before)), ['P:proven', 'S:raw'])
    for (const [table, bytes] of Object.entries(await keptOf(S))) assert.deepEqual(await carries(bytes), ['P:proven', 'S:raw'], table)
  })
} finally { await mf.dispose() }
console.log(`${ran - failed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
