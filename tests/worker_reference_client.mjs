// The reference's own storage client against the compiled Worker: `StorageClient` from
// @bsv/wallet-toolbox-client 2.19.1 over @bsv/sdk 3.2.0 (the versions ci.yml installs, with
// miniflare 4.20260426.0) completes makeAvailable, findOrInsertUser, internalizeAction, listOutputs, listActions, createAction,
// abortAction, processAction and destroy over its own BRC-31 AuthFetch, with arguments from
// the SDK's own validators as a reference wallet sends them, and the transaction signed as
// the reference's signer signs it (BRC-29 inputs, BRC-29 change). It names an input, spends a
// held action's change through `noSendChange`, and lists its outputs with their locking
// scripts and with their transactions. Beside them: getSettings,
// getCapabilities, migrate, insertCertificateAuth, relinquishCertificate, the error a
// refusal decodes to, and findOrInsertUser under another identity.
// Then the reference's own WALLET (`Wallet` over a `WalletStorageManager` holding one
// `StorageClient`) receives a payment, lists it, spends it (signed and processed by its own
// signer), lists its actions, takes back an action left to sign later, signs another later
// (`signAction`) and has it processed, and relinquishes an output.
// Stubbed, as the other Worker suites stub them: the broadcaster (Arcade answers a submission
// RECEIVED and its events stream SEEN_ON_NETWORK), the header source (the root of the block
// the funding transaction is alone in), WhatsOnChain. Nothing leaves the host.
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
const { Miniflare } = await import(process.env.MINIFLARE_MODULE)
const { AuthFetch, ProtoWallet, PrivateKey, KeyDeriver, Transaction, Script, P2PKH, Validation, Beef } = await import(process.env.BSV_SDK_MODULE)
const { StorageClient, Wallet, WalletStorageManager, ScriptTemplateBRC29 } = await import(process.env.REFERENCE_CLIENT_MODULE)
const sha = b => createHash('sha256').update(b).digest()
const hash = b => sha(sha(b))
const txid = b => Buffer.from(hash(b)).reverse().toString('hex')
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b }
const u64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b }
const HEIGHT = 900001

let arcadePosts = 0
const roots = new Map()
const mf = new Miniflare({ modules: true, scriptPath: resolve('build/worker/shim.mjs'),
  modulesRules: [{ type: 'ESModule', include: ['**/*.js', '**/*.mjs'] }, { type: 'CompiledWasm', include: ['**/*.wasm'] }],
  compatibilityDate: '2024-01-01', host: '127.0.0.1', port: 0,
  bindings: { SERVER_PRIVATE_KEY: PrivateKey.fromRandom().toHex(), MONITOR_TRIGGER_KEY: 'fixture-monitor', BROADCASTER: 'arcade', ARCADE_URL: 'https://arcade.test', CHAINTRACKS_URL: 'https://headers.test', BEEF_VERIFICATION: 'strict', ARCADE_CALLBACK_TOKEN: 'fixture-callback' },
  d1Databases: ['DB'], kvNamespaces: ['AUTH_SESSIONS'], r2Buckets: ['BLOBS', 'BEEF_AT_REST'],
  outboundService: async request => {
    const url = new URL(request.url)
    const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
    if (url.host === 'arcade.test' && request.method === 'POST' && ['/tx', '/txs'].includes(url.pathname)) { arcadePosts++; return json({ txStatus: 'RECEIVED' }, 202) }
    if (url.host === 'arcade.test' && url.pathname === '/events') return new Response(`data: ${JSON.stringify({ txid: url.searchParams.get('callbackToken'), txStatus: 'SEEN_ON_NETWORK' })}\n\n`, { headers: { 'content-type': 'text/event-stream' } })
    if (url.host === 'arcade.test' && url.pathname === '/policy') return json({ policy: { miningFee: { satoshis: 100, bytes: 1000 } } })
    if (url.host === 'headers.test' && url.pathname === '/findHeaderHexForHeight') {
      const height = Number(url.searchParams.get('height'))
      return json({ status: 'success', value: { merkleRoot: roots.get(height) ?? '00'.repeat(32), height } })
    }
    if (url.host === 'api.whatsonchain.com') return json([])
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
// The settings row as production stores it (README): chain `mainnet`, dbtype `D1`.
const storageKey = PrivateKey.fromRandom().toPublicKey().toString()
await db.prepare("INSERT INTO settings (storage_identity_key, storage_name, chain, dbtype, max_output_script) VALUES (?, 'wallet-infra', 'mainnet', 'D1', 10000)").bind(storageKey).run()

const rootKey = PrivateKey.fromRandom()
const identityKey = rootKey.toPublicKey().toString()
const keyDeriver = new KeyDeriver(rootKey)
const client = new StorageClient(new ProtoWallet(rootKey), new URL('/', base).toString())

let failed = 0, ran = 0
const check = async (name, f) => { ran++; try { const said = await f(); console.log(`PASS ${name}${said ? `: ${said}` : ''}`) } catch (e) { failed++; console.log(`FAIL ${name}: ${e?.name ?? ''} ${e?.message ?? e}`) } }
const state = {}

await check('makeAvailable: the settings as the reference client validates them', async () => {
  const s = await client.makeAvailable()
  assert.equal(s.chain, 'main'); assert.equal(s.dbtype, 'SQLite')
  assert.equal(s.storageIdentityKey, storageKey); assert.equal(s.storageName, 'wallet-infra'); assert.equal(s.maxOutputScript, 10000)
  assert.ok(Number.isFinite(new Date(s.createdAt).getTime()))
  const row = await db.prepare('SELECT chain, dbtype FROM settings').first()
  assert.deepEqual({ ...row }, { chain: 'mainnet', dbtype: 'D1' }, 'the row is not rewritten')
  return `chain ${s.chain}, dbtype ${s.dbtype}; the row still ${row.chain}/${row.dbtype}`
})

await check('findOrInsertUser: the session\'s own identity', async () => {
  const r = await client.findOrInsertUser(identityKey)
  assert.equal(r.user.identityKey, identityKey); assert.equal(r.isNew, true)
  // A new user names this store as its active one, as the reference writes it.
  assert.equal(r.user.activeStorage, storageKey)
  const row = await db.prepare('SELECT active_storage FROM users WHERE identity_key = ?').bind(identityKey).first()
  assert.equal(row.active_storage, storageKey)
  state.auth = { identityKey, userId: r.user.userId }
  return `userId ${r.user.userId}, isNew ${r.isNew}, activeStorage the store's key`
})

await check('findOrInsertUser: a user stored with no active store is answered with this store\'s key', async () => {
  const olderKey = PrivateKey.fromRandom()
  const older = olderKey.toPublicKey().toString()
  await db.prepare("INSERT INTO users (identity_key, active_storage, created_at, updated_at) VALUES (?, '', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')").bind(older).run()
  const r = await new StorageClient(new ProtoWallet(olderKey), new URL('/', base).toString()).findOrInsertUser(older)
  assert.equal(r.isNew, false); assert.equal(r.user.activeStorage, storageKey)
  const row = await db.prepare('SELECT active_storage FROM users WHERE identity_key = ?').bind(older).first()
  assert.equal(row.active_storage, '', 'the row is not rewritten')
  return 'answered the store\'s key; the row still empty'
})

await check('findOrInsertUser: another identity is refused as the reference refuses it', async () => {
  const other = PrivateKey.fromRandom().toPublicKey().toString()
  await assert.rejects(client.findOrInsertUser(other), e => {
    assert.equal(e.name, 'WERR_UNAUTHORIZED'); assert.equal(e.message, 'function may only access authenticated user.'); return true
  })
  const n = await db.prepare('SELECT COUNT(*) AS n FROM users WHERE identity_key = ?').bind(other).first()
  assert.equal(n.n, 0, 'no user written for the other key')
  return 'WERR_UNAUTHORIZED, nothing written'
})

// A payment from another party: one P2PKH output to this wallet's BRC-29 key, the transaction
// alone in a block at HEIGHT (its root is its txid), as an AtomicBEEF.
const payer = PrivateKey.fromRandom()
const derivationPrefix = Buffer.from('reference-client').toString('base64')
const derivationSuffix = Buffer.from('funding-0').toString('base64')
const paymentLock = new ScriptTemplateBRC29({ derivationPrefix, derivationSuffix, keyDeriver: new KeyDeriver(payer) }).lock(payer.toHex(), identityKey)
const lockBytes = Buffer.from(paymentLock.toBinary())
const funding = Buffer.concat([u32(1), Buffer.from([1]), Buffer.alloc(32, 7), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), u64(100000), Buffer.from([lockBytes.length]), lockBytes, u32(0)])
roots.set(HEIGHT, txid(funding))
const atomic = Buffer.concat([u32(0x01010101), hash(funding), u32(0xefbe0002), Buffer.from([1, 0xfe]), u32(HEIGHT), Buffer.from([1, 1, 0, 2]), hash(funding), Buffer.from([1, 1, 0]), funding])

await check('internalizeAction: a wallet payment, proven', async () => {
  const args = { tx: Array.from(atomic), outputs: [{ outputIndex: 0, protocol: 'wallet payment', paymentRemittance: { derivationPrefix, derivationSuffix, senderIdentityKey: payer.toPublicKey().toString() } }], description: 'reference client funding', labels: [] }
  Validation.validateInternalizeActionArgs(args)
  const r = await client.internalizeAction(state.auth, args)
  assert.equal(r.accepted, true); assert.equal(r.satoshis, 100000)
  return `accepted, ${r.satoshis} sats, isMerge ${r.isMerge}, txid ${r.txid}`
})

await check('listOutputs: the payment in the default basket', async () => {
  const r = await client.listOutputs(state.auth, Validation.validateListOutputsArgs({ basket: 'default' }))
  assert.equal(r.totalOutputs, 1); assert.equal(r.outputs[0].satoshis, 100000)
  // The object form callers in production read (docs/DIVERGENCES.md row 32).
  assert.deepEqual(r.outputs[0].outpoint, { txid: txid(funding), vout: 0 })
  return `${r.totalOutputs} output, ${r.outputs[0].satoshis} sats, outpoint ${JSON.stringify(r.outputs[0].outpoint)}`
})

await check('listActions: the payment\'s action', async () => {
  const r = await client.listActions(state.auth, Validation.validateListActionsArgs({ labels: [] }))
  assert.equal(r.totalActions, 1); assert.equal(r.actions[0].txid, txid(funding))
  return `${r.totalActions} action, status ${r.actions[0].status}`
})

const pay = n => ({ description: `reference client spend ${n}`, outputs: [{ lockingScript: new P2PKH().lock(PrivateKey.fromRandom().toPublicKey().toAddress()).toHex(), satoshis: 1000 + n, outputDescription: 'a payment out' }] })

await check('createAction then abortAction: the input is freed', async () => {
  const dcr = await client.createAction(state.auth, Validation.validateCreateActionArgs(pay(0)))
  assert.ok(dcr.reference); assert.equal(dcr.inputs.length, 1)
  assert.equal(Buffer.from(dcr.reference, 'base64').length, 12, 'a reference the reference wallet takes back')
  const r = await client.abortAction(state.auth, Validation.validateAbortActionArgs({ reference: dcr.reference }))
  assert.equal(r.aborted, true)
  const o = await db.prepare('SELECT spendable, spent_by FROM outputs WHERE txid = ?').bind(txid(funding)).first()
  assert.deepEqual({ ...o }, { spendable: 1, spent_by: null })
  return `reference ${dcr.reference} aborted, input spendable again`
})

// The reference's signer, as `buildSignableTransaction` and `completeSignedTransaction` build
// it at the pin: storage inputs unlocked under BRC-29 (prefix, suffix, the sender's key),
// storage change locked under BRC-29 to the wallet's own key.
const sign = dcr => {
  const tx = new Transaction(dcr.version, [], [], dcr.lockTime)
  for (const input of [...dcr.inputs].sort((a, b) => a.vin - b.vin)) {
    assert.equal(input.providedBy, 'storage'); assert.equal(input.type, 'P2PKH')
    const template = new ScriptTemplateBRC29({ derivationPrefix: input.derivationPrefix, derivationSuffix: input.derivationSuffix, keyDeriver })
    tx.addInput({ sourceTXID: input.sourceTxid, sourceOutputIndex: input.sourceVout, sequence: 0xffffffff,
      unlockingScriptTemplate: template.unlock(rootKey, input.senderIdentityKey || identityKey, input.sourceSatoshis, Script.fromHex(input.sourceLockingScript)) })
  }
  for (const out of [...dcr.outputs].sort((a, b) => a.vout - b.vout)) {
    const change = out.providedBy === 'storage' && out.purpose === 'change'
    const lockingScript = change
      ? new ScriptTemplateBRC29({ derivationPrefix: dcr.derivationPrefix, derivationSuffix: out.derivationSuffix, keyDeriver }).lock(rootKey.toHex(), identityKey)
      : Script.fromHex(out.lockingScript)
    tx.addOutput({ satoshis: out.satoshis, lockingScript })
  }
  return tx
}

await check('createAction then processAction: signed by the reference signer\'s rules and taken', async () => {
  const vargs = Validation.validateCreateActionArgs(pay(1))
  const dcr = await client.createAction(state.auth, vargs)
  const tx = sign(dcr)
  await tx.sign()
  const r = await client.processAction(state.auth, { isNewTx: vargs.isNewTx, isSendWith: vargs.isSendWith, isNoSend: vargs.isNoSend, isDelayed: vargs.isDelayed, reference: dcr.reference, txid: tx.id('hex'), rawTx: tx.toUint8Array(), sendWith: [] })
  const row = await db.prepare('SELECT status FROM transactions WHERE txid = ?').bind(tx.id('hex')).first()
  assert.ok(row, 'the action is stored under its txid')
  assert.ok(['unprocessed', 'sending', 'unproven', 'completed'].includes(row.status), row.status)
  state.spent = tx.id('hex')
  return `txid ${tx.id('hex')}, status ${row.status}, delayed ${vargs.isDelayed}, answer ${JSON.stringify(r)}`
})

// processAction's check of each stored output against the signed transaction
// (`processAction.ts:446-455` at the pin): a script stored at createAction is the one signed.
// A script over 4,096 bytes is kept in the bucket, its row's column NULL (`src/r2.rs`), and
// read back for the comparison. Each action: the outputs named, and the storage's change (not
// the caller's to give, so not compared); signed as the reference's signer signs it; then
// processAction with the scripts as created (taken), or with ONE byte of one script changed
// (refused with the reference's text and nothing written: the action's row, its outputs' and
// its inputs' rows and the requests as before the call; then aborted to free its inputs).
const dataScript = n => {
  const d = n - 5 <= 0xffff ? n - 5 : n - 7
  const h = d === n - 5 ? Buffer.from([0x00, 0x6a, 0x4d, d & 0xff, d >> 8]) : Buffer.concat([Buffer.from([0x00, 0x6a, 0x4e]), u32(d)])
  return Buffer.concat([h, Buffer.alloc(d, 0x5a)])
}
const p2pkhHex = () => new P2PKH().lock(PrivateKey.fromRandom().toPublicKey().toAddress()).toHex()
const rowsOf = async reference => {
  const t = { ...await db.prepare('SELECT transaction_id, status, txid, raw_tx IS NULL AS no_raw_tx, input_beef IS NULL AS no_input_beef, updated_at FROM transactions WHERE reference = ?').bind(reference).first() }
  const outputs = (await db.prepare('SELECT output_id, transaction_id, vout, change, spendable, spent_by, txid, script_offset, script_length, locking_script IS NULL AS no_script, length(locking_script) AS script_bytes, updated_at FROM outputs WHERE transaction_id = ? OR spent_by = ? ORDER BY output_id').bind(t.transaction_id, t.transaction_id).all()).results.map(r => ({ ...r }))
  const requests = (await db.prepare('SELECT COUNT(*) AS n FROM proven_tx_reqs').first()).n
  return { transaction: t, outputs, requests }
}
const blobs = await mf.getR2Bucket('BLOBS')
const notEqual = vout => `rawTx output locking script for vout ${vout} not equal to expected output script.`
const shown = v => JSON.stringify(v, (k, x) => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x) ? 'TXID' : x)
// outputs: [{ script, description }]; tamper: the description of the output whose signed
// script differs from the stored one by one byte; forget: the description of an output whose
// stored script is set NULL before the call (a row with no script recorded); drop: the
// description of an output whose bucket object is removed before the call (its row still
// records the length the bucket holds).
const scriptCase = async ({ outputs, tamper, forget, drop }) => {
  const vargs = Validation.validateCreateActionArgs({ description: 'the script check', outputs: outputs.map(o => ({ lockingScript: o.script.toString('hex'), satoshis: 1000, outputDescription: o.description })) })
  const dcr = await client.createAction(state.auth, vargs)
  assert.ok(dcr.outputs.some(o => o.providedBy === 'storage' && o.purpose === 'change'), 'the action has the storage\'s change')
  const t = (await db.prepare('SELECT transaction_id FROM transactions WHERE reference = ?').bind(dcr.reference).first()).transaction_id
  const vouts = {}
  for (const o of outputs) {
    const vout = dcr.outputs.find(x => x.outputDescription === o.description).vout
    vouts[o.description] = vout
    const row = await db.prepare('SELECT output_id, locking_script IS NULL AS no_script, script_length FROM outputs WHERE transaction_id = ? AND vout = ?').bind(t, vout).first()
    assert.equal(row.script_length, o.script.length)
    const blob = await blobs.get(`outputs/${row.output_id}/locking_script`)
    if (o.script.length > 4096) {
      assert.equal(row.no_script, 1, 'a large script is not in its row')
      assert.ok(blob && Buffer.from(await blob.arrayBuffer()).equals(o.script), 'a large script is in the bucket')
    } else {
      assert.equal(row.no_script, 0); assert.equal(blob, null)
    }
    if (o.description === forget) await db.prepare('UPDATE outputs SET locking_script = NULL WHERE output_id = ?').bind(row.output_id).run()
    if (o.description === drop) { await blobs.delete(`outputs/${row.output_id}/locking_script`); assert.equal(await blobs.get(`outputs/${row.output_id}/locking_script`), null) }
  }
  const tx = sign(dcr)
  if (tamper) {
    const out = tx.outputs[vouts[tamper]]
    const b = [...out.lockingScript.toBinary()]
    b[b.length - 2] ^= 1
    out.lockingScript = Script.fromBinary(b)
  }
  await tx.sign()
  for (const o of outputs) {
    const signed = Buffer.from(tx.outputs[vouts[o.description]].lockingScript.toBinary())
    assert.equal(signed.equals(o.script), o.description !== tamper, `${o.description}: the signed script as intended`)
  }
  const before = await rowsOf(dcr.reference)
  let answer, error
  try {
    answer = await client.processAction(state.auth, { isNewTx: vargs.isNewTx, isSendWith: vargs.isSendWith, isNoSend: vargs.isNoSend, isDelayed: vargs.isDelayed, reference: dcr.reference, txid: tx.id('hex'), rawTx: tx.toUint8Array(), sendWith: [] })
  } catch (e) { error = { name: e.name, message: e.message } }
  const after = await rowsOf(dcr.reference)
  return { dcr, vouts, answer, error, before, after }
}
const taken = r => {
  assert.equal(r.error, undefined, `refused: ${shown(r.error)}`)
  assert.ok(['unprocessed', 'sending', 'unproven', 'completed'].includes(r.after.transaction.status), r.after.transaction.status)
  return `taken, answer ${shown(r.answer)}, the action ${r.after.transaction.status}`
}
const refused = async (r, vout) => {
  assert.ok(r.error, `taken: answer ${shown(r.answer)}, the action ${r.after.transaction.status}`)
  assert.deepEqual(r.error, { name: 'WERR_INVALID_PARAMETER', message: notEqual(vout) })
  assert.deepEqual(r.after, r.before, 'nothing written')
  assert.equal(r.after.transaction.status, 'unsigned')
  const held = r.after.outputs.filter(o => o.spent_by === r.after.transaction.transaction_id).length
  assert.ok(held >= 1, 'its inputs still held')
  const a = await client.abortAction(state.auth, Validation.validateAbortActionArgs({ reference: r.dcr.reference }))
  assert.equal(a.aborted, true)
  return `refused ${r.error.name} "${r.error.message}"; after the call: the action ${r.after.transaction.status}, txid ${r.after.transaction.txid}, ${held} input(s) still held, no request written (${r.after.requests} before and after), every row as before; aborted`
}
// The server's internal error, the answer a failed bucket read gives: nothing written, the
// action left to be called again or aborted; aborted here, and its inputs free after.
const internal = async r => {
  assert.ok(r.error, `taken: answer ${shown(r.answer)}, the action ${r.after.transaction.status}`)
  assert.deepEqual(r.error, { name: 'WERR_INTERNAL', message: 'An internal error has occurred.' })
  assert.deepEqual(r.after, r.before, 'nothing written')
  assert.equal(r.after.transaction.status, 'unsigned')
  const t = r.after.transaction.transaction_id
  const held = r.after.outputs.filter(o => o.spent_by === t).map(o => o.output_id)
  assert.ok(held.length >= 1, 'its inputs still held')
  const a = await client.abortAction(state.auth, Validation.validateAbortActionArgs({ reference: r.dcr.reference }))
  assert.equal(a.aborted, true)
  const freed = (await db.prepare(`SELECT output_id, spendable, spent_by FROM outputs WHERE output_id IN (${held.join(',')}) ORDER BY output_id`).all()).results.map(o => ({ ...o }))
  assert.deepEqual(freed, held.map(output_id => ({ output_id, spendable: 1, spent_by: null })), 'its inputs free after the abort')
  return `answered ${r.error.name} "${r.error.message}"; after the call: the action ${r.after.transaction.status}, txid ${r.after.transaction.txid}, ${held.length} input(s) still held, no request written (${r.after.requests} before and after), every row as before; aborted, inputs ${held.join(',')} free (spendable 1, spent_by null); rows before ${shown(r.before)}; after ${shown(r.after)}`
}
const big = n => ({ script: dataScript(n), description: `a ${n}-byte data output` })
const small = () => ({ script: Buffer.from(p2pkhHex(), 'hex'), description: 'a 25-byte P2PKH' })

for (const n of [5000, 100000]) {
  await check(`processAction, a ${n}-byte script (in the bucket) beside a 25-byte one, one byte of the large one changed in the signed transaction: refused with the reference's text, nothing written`, async () => {
    const r = await scriptCase({ outputs: [big(n), small()], tamper: big(n).description })
    return refused(r, r.vouts[big(n).description])
  })
}
await check('processAction, a 25-byte script beside a 5000-byte one, one byte of the small one changed: refused with the reference\'s text, nothing written', async () => {
  const r = await scriptCase({ outputs: [big(5000), small()], tamper: 'a 25-byte P2PKH' })
  return refused(r, r.vouts['a 25-byte P2PKH'])
})
for (const n of [5000, 100000]) {
  await check(`processAction, a ${n}-byte script (in the bucket) and a 25-byte one, signed as created, with the storage's change: taken`, async () => taken(await scriptCase({ outputs: [big(n), small()] })))
}
await check('processAction, a 25-byte script alone, signed as created, with the storage\'s change: taken', async () => taken(await scriptCase({ outputs: [small()] })))
await check('processAction, a 5000-byte script whose bucket object is not there, signed as created: the internal error, nothing written; then aborted, its inputs free', async () => internal(await scriptCase({ outputs: [big(5000), small()], drop: big(5000).description })))
await check('processAction, a 5000-byte script whose bucket object is not there, one byte of it changed in the signed transaction: the internal error, nothing written; then aborted, its inputs free', async () => internal(await scriptCase({ outputs: [big(5000), small()], drop: big(5000).description, tamper: big(5000).description })))
await check('processAction, an output whose row holds no script (set NULL before the call), signed as created: taken', async () => taken(await scriptCase({ outputs: [big(5000), small()], forget: 'a 25-byte P2PKH' })))

await check('listActions: both actions after the spend', async () => {
  const r = await client.listActions(state.auth, Validation.validateListActionsArgs({ labels: [] }))
  assert.ok(r.actions.some(a => a.txid === state.spent))
  return `${r.totalActions} actions`
})

const chainRoots = { isValidRootForHeight: async (root, height) => roots.get(height) === root, currentHeight: async () => HEIGHT + 10 }
const listed = async args => client.listOutputs(state.auth, Validation.validateListOutputsArgs({ basket: 'default', limit: 1000, ...args }))

await check('listOutputs with includeLockingScripts: each output\'s lockingScript', async () => {
  const vargs = Validation.validateListOutputsArgs({ basket: 'default', include: 'locking scripts' })
  assert.equal(vargs.includeLockingScripts, true); assert.equal(vargs.include, undefined)
  const r = await listed({ include: 'locking scripts' })
  assert.ok(r.outputs.length >= 1)
  for (const o of r.outputs) {
    const row = await db.prepare('SELECT hex(locking_script) AS script FROM outputs WHERE txid = ? AND vout = ?').bind(o.outpoint.txid, o.outpoint.vout).first()
    assert.ok(row.script.length > 0); assert.equal(o.lockingScript?.toUpperCase(), row.script)
  }
  return `${r.outputs.length} outputs`
})

await check('listOutputs with includeTransactions: one BEEF that verifies and holds each output\'s transaction', async () => {
  const vargs = Validation.validateListOutputsArgs({ basket: 'default', include: 'entire transactions' })
  assert.equal(vargs.includeTransactions, true); assert.equal(vargs.include, undefined)
  const r = await listed({ include: 'entire transactions' })
  assert.ok(r.outputs.length >= 1); assert.ok(Array.isArray(r.BEEF), `members ${Object.keys(r)}`)
  const beef = Beef.fromBinary(r.BEEF)
  assert.equal(await beef.verify(chainRoots, false), true)
  for (const o of r.outputs) assert.ok(beef.findTxid(o.outpoint.txid)?.tx?.outputs[o.outpoint.vout], JSON.stringify(o.outpoint))
  return `${r.BEEF.length} bytes, ${beef.txs.length} transactions`
})

await check('createAction names an input by the object outpoint: it is the action\'s first, with the length and the description given', async () => {
  const { outpoint } = (await listed({})).outputs.at(-1)
  const vargs = Validation.validateCreateActionArgs({ ...pay(2), inputs: [{ outpoint: `${outpoint.txid}.${outpoint.vout}`, inputDescription: 'the input named', unlockingScriptLength: 107 }] })
  assert.deepEqual(vargs.inputs[0].outpoint, outpoint)
  const dcr = await client.createAction(state.auth, vargs)
  try {
    const input = dcr.inputs.find(i => i.vin === 0)
    assert.deepEqual([input.sourceTxid, input.sourceVout], [outpoint.txid, outpoint.vout])
    assert.equal(input.unlockingScriptLength, 107); assert.equal(input.spendingDescription, 'the input named')
  } finally {
    assert.equal((await client.abortAction(state.auth, Validation.validateAbortActionArgs({ reference: dcr.reference }))).aborted, true)
  }
  return `${outpoint.txid}.${outpoint.vout}`
})

// An action held (`noSend`), and a second that names the first's change in `noSendChange`.
await check('createAction with noSend, then one whose noSendChange names its change: the second spends it', async () => {
  const hold = async (n, noSendChange) => {
    const vargs = Validation.validateCreateActionArgs({ ...pay(n), options: { noSend: true, noSendChange } })
    assert.equal(vargs.isNoSend, true)
    const dcr = await client.createAction(state.auth, vargs)
    const tx = sign(dcr)
    await tx.sign()
    await client.processAction(state.auth, { isNewTx: true, isSendWith: false, isNoSend: true, isDelayed: vargs.isDelayed, reference: dcr.reference, txid: tx.id('hex'), rawTx: tx.toUint8Array(), sendWith: [] })
    assert.equal((await db.prepare('SELECT status FROM transactions WHERE txid = ?').bind(tx.id('hex')).first()).status, 'nosend')
    return { dcr, change: dcr.noSendChangeOutputVouts.map(vout => ({ txid: tx.id('hex'), vout })) }
  }
  const one = await hold(3, [])
  assert.equal(one.change.length, 1)
  const [{ txid: t, vout }] = one.change
  // A coin that fits the second better: the one the server would choose for itself.
  const fits = 1004 + 30
  await db.prepare("INSERT INTO outputs (user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, locking_script, script_length, spendable, change, derivation_prefix, derivation_suffix) SELECT user_id, transaction_id, basket_id, 99, ?, provided_by, purpose, type, txid, locking_script, script_length, 1, change, derivation_prefix, derivation_suffix FROM outputs WHERE txid = ? AND vout = ?").bind(fits, t, vout).run()
  try {
    const two = await hold(4, [`${t}.${vout}`])
    assert.deepEqual(two.dcr.inputs.map(i => [i.sourceTxid, i.sourceVout]), [[t, vout]])
    state.held = { first: t, last: two.change[0].txid }
  } finally { await db.prepare('DELETE FROM outputs WHERE txid = ? AND vout = 99').bind(t).run() }
  return `spends ${t}.${vout}`
})

await check('getBeefForTxid over the reference client\'s own call: a held, unproven action comes with a bundle the library verifies; another identity is answered null', async () => {
  const ask = c => c.rpcCall('getBeefForTxid', [state.auth, { txid: state.held.last }])
  const r = await ask(client)
  assert.deepEqual([r.txid, r.proven, r.merklePath], [state.held.last, false, null])
  const beef = Beef.fromString(r.beef)
  assert.equal(await beef.verify(chainRoots, false), true)
  assert.ok(beef.findTxid(state.held.last) && beef.findTxid(state.held.first))
  assert.equal(await new StorageClient(new ProtoWallet(PrivateKey.fromRandom()), new URL('/', base).toString()).rpcCall('getBeefForTxid', [state.auth, { txid: state.held.last }]), null)
  return `${beef.txs.length} transactions, ${beef.bumps.length} bumps`
})

await check('getSettings: as makeAvailable', async () => {
  const s = await client.rpcCall('getSettings', [])
  assert.equal(s.chain, 'main'); assert.equal(s.dbtype, 'SQLite'); assert.equal(s.storageIdentityKey, storageKey)
})

await check('getCapabilities: nothing the server does not do', async () => {
  const c = await client.getCapabilities()
  assert.deepEqual(c, {})
})

await check('updateTransactionStatusAfterBroadcast over the reference client\'s own call: [auth, txid, success] answered as [txid, success]', async () => {
  const before = await db.prepare('SELECT status FROM transactions WHERE txid = ?').bind(state.spent).first()
  for (const params of [[state.spent, true], [state.auth, state.spent, true], [state.auth, state.spent, true, { notes: [{ what: 'referenceClientNote' }] }]]) {
    assert.equal(await client.rpcCall('updateTransactionStatusAfterBroadcast', params), null)
  }
  const { history } = await db.prepare('SELECT history FROM proven_tx_reqs WHERE txid = ?').bind(state.spent).first()
  const notes = JSON.parse(history).notes
  assert.equal(notes.filter(n => n.what === 'clientBroadcastHint' && n.words.success === true).length, 3)
  assert.equal(notes.filter(n => n.what === 'referenceClientNote').length, 1)
  assert.deepEqual(await db.prepare('SELECT status FROM transactions WHERE txid = ?').bind(state.spent).first(), before)
  return 'null in both forms, three hints recorded'
})

await check('migrate: the chain as answered, no write', async () => {
  assert.equal(await client.migrate('wallet-infra', storageKey), 'main')
})

await check('insertCertificateAuth: the new certificate\'s id', async () => {
  const id = await client.insertCertificateAuth(state.auth, { type: Buffer.from('t').toString('base64'), serialNumber: Buffer.from('s').toString('base64'), certifier: payer.toPublicKey().toString(), subject: identityKey, revocationOutpoint: `${'00'.repeat(32)}.0`, signature: '3044', fields: [] })
  assert.equal(typeof id, 'number')
  const row = await db.prepare('SELECT user_id FROM certificates WHERE certificate_id = ?').bind(id).first()
  assert.equal(row.user_id, state.auth.userId)
  return `certificateId ${id}`
})

await check('relinquishCertificate: the count, as the reference answers it', async () => {
  assert.equal(await client.relinquishCertificate(state.auth, { type: Buffer.from('t').toString('base64'), serialNumber: Buffer.from('s').toString('base64'), certifier: payer.toPublicKey().toString() }), 1)
})

// relinquishCertificate with type and certifier sent: the lookup binds them (and binds a null
// for one not sent). Another user holds a row of the same serial number, type and certifier,
// stored BEFORE the caller's, so a lookup that ignored the user would meet it first.
await check('relinquishCertificate with type and certifier: a type or a certifier that does not match answered 0; the caller\'s own row 1; another user\'s same-serial row untouched; serial only (both bound null) 1', async () => {
  const b64 = s => Buffer.from(s).toString('base64')
  const certifier = payer.toPublicKey().toString()
  const other = (await db.prepare("INSERT INTO users (identity_key, active_storage, created_at, updated_at) VALUES (?, '', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z') RETURNING user_id").bind(PrivateKey.fromRandom().toPublicKey().toString()).first()).user_id
  const ids = {}
  for (const s of ['s2', 's3']) {
    const cert = { type: b64('t2'), serialNumber: b64(s), certifier, subject: identityKey, revocationOutpoint: `${'00'.repeat(32)}.0`, signature: '3044', fields: [] }
    ids[`theirs ${s}`] = (await db.prepare('INSERT INTO certificates (user_id, serial_number, type, certifier, subject, revocation_outpoint, signature) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING certificate_id').bind(other, cert.serialNumber, cert.type, certifier, identityKey, cert.revocationOutpoint, cert.signature).first()).certificate_id
    ids[`mine ${s}`] = await client.insertCertificateAuth(state.auth, cert)
  }
  const deleted = async () => Object.fromEntries(await Promise.all(Object.entries(ids).map(async ([k, id]) => [k, (await db.prepare('SELECT is_deleted FROM certificates WHERE certificate_id = ?').bind(id).first()).is_deleted])))
  const answers = {}
  answers.wrongType = await client.relinquishCertificate(state.auth, { type: b64('t3'), serialNumber: b64('s2'), certifier })
  answers.wrongCertifier = await client.relinquishCertificate(state.auth, { type: b64('t2'), serialNumber: b64('s2'), certifier: PrivateKey.fromRandom().toPublicKey().toString() })
  const afterWrong = await deleted()
  answers.matching = await client.relinquishCertificate(state.auth, { type: b64('t2'), serialNumber: b64('s2'), certifier })
  const afterMatching = await deleted()
  answers.serialOnly = await client.rpcCall('relinquishCertificate', [state.auth, { serialNumber: b64('s3') }])
  const afterSerialOnly = await deleted()
  const said = `answers ${JSON.stringify(answers)}; is_deleted after the two that do not match ${JSON.stringify(afterWrong)}, after the match ${JSON.stringify(afterMatching)}, after serial only ${JSON.stringify(afterSerialOnly)}`
  assert.deepEqual(answers, { wrongType: 0, wrongCertifier: 0, matching: 1, serialOnly: 1 }, said)
  assert.deepEqual(afterWrong, { 'theirs s2': 0, 'mine s2': 0, 'theirs s3': 0, 'mine s3': 0 }, said)
  assert.deepEqual(afterMatching, { 'theirs s2': 0, 'mine s2': 1, 'theirs s3': 0, 'mine s3': 0 }, said)
  assert.deepEqual(afterSerialOnly, { 'theirs s2': 0, 'mine s2': 1, 'theirs s3': 0, 'mine s3': 1 }, said)
  return said
})

await check('a refusal decodes as the reference\'s WalletError', async () => {
  await assert.rejects(client.abortAction(state.auth, { reference: 'bm8tc3VjaC1yZWZlcmVuY2U=' }), e => {
    assert.equal(e.name, 'WERR_INVALID_PARAMETER'); assert.ok(e.message.length > 0); return true
  })
})

await check('destroy: null, nothing destroyed', async () => {
  assert.equal(await client.destroy(), null)
  const n = await db.prepare('SELECT COUNT(*) AS n FROM outputs').first()
  assert.ok(n.n >= 2)
  assert.equal((await client.listOutputs(state.auth, Validation.validateListOutputsArgs({ basket: 'default' }))).totalOutputs >= 0, true)
})

// The reference's own WALLET over this server as its only store: `Wallet` over a
// `WalletStorageManager` holding one `StorageClient`, a fresh identity. Every storage call the
// wallet makes is counted from the client's own `rpcCall`. The wallet's services are a stub that
// serves only the chain tracker (the same roots the Worker's header source answers); any other
// service the wallet asks for fails the check that asked, by name.
const walletKey = PrivateKey.fromRandom()
const walletDeriver = new KeyDeriver(walletKey)
const walletClient = new StorageClient(new ProtoWallet(walletKey), new URL('/', base).toString())
const trace = new Map()
const rpcCall = walletClient.rpcCall.bind(walletClient)
const lastCreate = {}
walletClient.rpcCall = async (method, params, signal) => {
  const t = trace.get(method) ?? { calls: 0, errors: [] }; trace.set(method, t); t.calls++
  try {
    const r = await rpcCall(method, params, signal)
    if (method === 'createAction') Object.assign(lastCreate, { args: params[1], answer: r })
    return r
  } catch (e) { t.errors.push(e?.code ?? e?.name ?? String(e)); throw e }
}
const serviceCalls = new Map()
const chainTracker = { isValidRootForHeight: async (root, height) => roots.get(height) === root, currentHeight: async () => HEIGHT + 10 }
const services = new Proxy({ chain: 'main', getChainTracker: async () => chainTracker, getHeight: async () => HEIGHT + 10 }, {
  get (target, name) {
    if (typeof name !== 'string' || name === 'then') return target[name]
    serviceCalls.set(name, (serviceCalls.get(name) ?? 0) + 1)
    if (name in target) return target[name]
    return async () => { throw new Error(`the wallet asked the stubbed services for ${name}`) }
  } })
const manager = new WalletStorageManager(walletDeriver.identityKey, walletClient)
const wallet = new Wallet({ chain: 'main', keyDeriver: walletDeriver, storage: manager, services })
const walletState = {}

// A payment to the wallet, alone in a block at HEIGHT + 1.
const walletSuffix = Buffer.from('wallet-funding').toString('base64')
const walletLock = Buffer.from(new ScriptTemplateBRC29({ derivationPrefix, derivationSuffix: walletSuffix, keyDeriver: new KeyDeriver(payer) }).lock(payer.toHex(), walletDeriver.identityKey).toBinary())
const walletFunding = Buffer.concat([u32(1), Buffer.from([1]), Buffer.alloc(32, 8), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), u64(50000), Buffer.from([walletLock.length]), walletLock, u32(0)])
roots.set(HEIGHT + 1, txid(walletFunding))
const walletAtomic = Buffer.concat([u32(0x01010101), hash(walletFunding), u32(0xefbe0002), Buffer.from([1, 0xfe]), u32(HEIGHT + 1), Buffer.from([1, 1, 0, 2]), hash(walletFunding), Buffer.from([1, 1, 0]), walletFunding])
// listOutputs answers an outpoint as the object `{txid, vout}` (docs/DIVERGENCES.md row 32);
// the reference's wallet hands it on as the store answered it.
const isOutpoint = (o, t, v) => o?.txid === t && o?.vout === v && Object.keys(o).length === 2

await check('Wallet: internalizeAction receives a payment', async () => {
  const r = await wallet.internalizeAction({ tx: Array.from(walletAtomic), outputs: [{ outputIndex: 0, protocol: 'wallet payment', paymentRemittance: { derivationPrefix, derivationSuffix: walletSuffix, senderIdentityKey: payer.toPublicKey().toString() } }], description: 'reference wallet funding' })
  assert.equal(r.accepted, true)
  return `accepted, isActive ${manager.isActiveEnabled}`
})

await check('Wallet: listOutputs shows the payment, outpoint as the reference types it', async () => {
  const r = await wallet.listOutputs({ basket: 'default' })
  assert.equal(r.totalOutputs, 1); assert.equal(r.outputs[0].satoshis, 50000)
  assert.ok(isOutpoint(r.outputs[0].outpoint, txid(walletFunding), 0), `outpoint ${JSON.stringify(r.outputs[0].outpoint)}`)
  return `outpoint ${JSON.stringify(r.outputs[0].outpoint)}`
})

await check('Wallet: createAction spends what it received, signed and processed by the wallet', async () => {
  const r = await wallet.createAction(pay(10))
  assert.ok(r.txid, JSON.stringify(r))
  const row = await db.prepare('SELECT status FROM transactions WHERE txid = ?').bind(r.txid).first()
  assert.ok(row, 'the action is stored under its txid')
  const spent = await db.prepare('SELECT spendable, spent_by FROM outputs WHERE txid = ? AND vout = 0').bind(txid(walletFunding)).first()
  assert.equal(spent.spendable, 0)
  walletState.spend = r.txid
  return `txid ${r.txid}, status ${row.status}`
})

await check('Wallet: listOutputs with locking scripts, then with entire transactions, as the reference\'s wallet reads them', async () => {
  const scripts = await wallet.listOutputs({ basket: 'default', include: 'locking scripts' })
  assert.ok(scripts.outputs.length >= 1); assert.ok(scripts.outputs.every(o => o.lockingScript?.length === 50), JSON.stringify(scripts.outputs))
  const r = await wallet.listOutputs({ basket: 'default', include: 'entire transactions' })
  assert.ok(r.BEEF?.length > 0, `members ${Object.keys(r)}`)
  assert.equal(await Beef.fromBinary([...r.BEEF]).verify(chainRoots, false), true)
  return `${scripts.outputs.length} outputs, a BEEF of ${r.BEEF.length} bytes`
})

await check('Wallet: listActions shows both actions', async () => {
  const r = await wallet.listActions({ labels: [] })
  const txids = r.actions.map(a => a.txid)
  assert.ok(txids.includes(txid(walletFunding)) && txids.includes(walletState.spend), JSON.stringify(txids))
  return `${r.totalActions} actions`
})

// A createAction the wallet signs later (`signAndProcess: false`): the wallet sends
// `isSignAction` and `includeAllSourceTransactions`, and every storage input of the answer
// carries its `sourceTransaction`, which the reference's signer needs
// (`signer/methods/createAction.ts:270-277`). The first is taken back with abortAction, the
// second signed with signAction and processed.
const signedLater = (label) => {
  assert.equal(lastCreate.args.isSignAction, true, `${label}: isSignAction`)
  assert.equal(lastCreate.args.includeAllSourceTransactions, true, `${label}: includeAllSourceTransactions`)
  assert.ok(lastCreate.answer.inputs.length >= 1)
  for (const input of lastCreate.answer.inputs) {
    assert.ok(Array.isArray(input.sourceTransaction), `${label}: input ${input.vin} has no sourceTransaction`)
    assert.equal(Buffer.from(hash(Buffer.from(input.sourceTransaction))).reverse().toString('hex'), input.sourceTxid, `${label}: input ${input.vin}'s transaction`)
  }
  return lastCreate.answer.inputs.length
}

await check('Wallet: createAction left to sign later, then abortAction frees its input', async () => {
  const r = await wallet.createAction({ ...pay(11), options: { signAndProcess: false } })
  assert.ok(r.signableTransaction?.reference, JSON.stringify(r))
  const n = signedLater('createAction')
  const a = await wallet.abortAction({ reference: r.signableTransaction.reference })
  assert.equal(a.aborted, true)
  const held = await db.prepare('SELECT COUNT(*) AS n FROM outputs o JOIN users u ON u.user_id = o.user_id WHERE u.identity_key = ? AND o.spent_by IS NOT NULL AND o.txid = ?').bind(walletDeriver.identityKey, walletState.spend).first()
  assert.equal(held.n, 0, 'the change is free again')
  return `${n} input with its sourceTransaction; reference ${r.signableTransaction.reference} aborted`
})

await check('Wallet: createAction left to sign later, then signAction: signed and processed', async () => {
  const r = await wallet.createAction({ ...pay(12), options: { signAndProcess: false } })
  assert.ok(r.signableTransaction?.reference, JSON.stringify(r))
  const n = signedLater('createAction')
  const s = await wallet.signAction({ reference: r.signableTransaction.reference, spends: {} })
  assert.ok(s.txid, JSON.stringify(s))
  const row = await db.prepare('SELECT status FROM transactions WHERE txid = ?').bind(s.txid).first()
  assert.ok(row, 'the action is stored under its txid')
  assert.ok(['unprocessed', 'sending', 'unproven', 'completed'].includes(row.status), row.status)
  walletState.signed = s.txid
  return `${n} input with its sourceTransaction; txid ${s.txid}, status ${row.status}`
})

await check('Wallet: relinquishOutput takes the change out of its basket', async () => {
  const before = await wallet.listOutputs({ basket: 'default' })
  const change = before.outputs.find(o => isOutpoint(o.outpoint, walletState.signed, 1) || isOutpoint(o.outpoint, walletState.signed, 0))
  assert.ok(change, JSON.stringify(before.outputs.map(o => o.outpoint)))
  // The wallet's own argument is the reference's OutpointString.
  const output = `${change.outpoint.txid}.${change.outpoint.vout}`
  const r = await wallet.relinquishOutput({ basket: 'default', output })
  assert.equal(r.relinquished, true)
  const after = await wallet.listOutputs({ basket: 'default' })
  assert.equal(after.totalOutputs, before.totalOutputs - 1)
  return `${output} relinquished`
})

console.log(`TRACE storage methods the reference wallet called: ${JSON.stringify(Object.fromEntries(trace))}`)
console.log(`TRACE services the reference wallet asked for: ${JSON.stringify(Object.fromEntries(serviceCalls))}`)

await mf.dispose()
console.log(`${ran - failed}/${ran} passed (arcade submissions ${arcadePosts})`)
if (failed) process.exit(1)
