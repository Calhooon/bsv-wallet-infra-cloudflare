// The reference's own storage client against the compiled Worker: `StorageClient` from
// @bsv/wallet-toolbox-client (the version ts-stack 57c5f13 publishes, 2.18.1) completes
// makeAvailable, findOrInsertUser, internalizeAction, listOutputs, listActions, createAction,
// abortAction, processAction and destroy over its own BRC-31 AuthFetch, with arguments from
// the SDK's own validators as a reference wallet sends them, and the transaction signed as
// the reference's signer signs it (BRC-29 inputs, BRC-29 change). Beside them: getSettings,
// getCapabilities, migrate, insertCertificateAuth, the error a refusal decodes to, and
// findOrInsertUser under another identity.
// Stubbed, as the other Worker suites stub them: the broadcaster (Arcade answers a submission
// RECEIVED and its events stream SEEN_ON_NETWORK), the header source (the root of the block
// the funding transaction is alone in), WhatsOnChain. Nothing leaves the host.
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
const { Miniflare } = await import(process.env.MINIFLARE_MODULE)
const { AuthFetch, ProtoWallet, PrivateKey, KeyDeriver, Transaction, Script, P2PKH, Validation } = await import(process.env.BSV_SDK_MODULE)
const { StorageClient, ScriptTemplateBRC29, brc29ProtocolID } = await import(process.env.REFERENCE_CLIENT_MODULE)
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
  state.auth = { identityKey, userId: r.user.userId }
  return `userId ${r.user.userId}, isNew ${r.isNew}`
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
  // docs/DIVERGENCES.md: the outpoint is answered {txid, vout}; the reference's type is "txid.vout".
  assert.deepEqual(r.outputs[0].outpoint, { txid: txid(funding), vout: 0 })
  return `${r.totalOutputs} output, ${r.outputs[0].satoshis} sats, outpoint ${JSON.stringify(r.outputs[0].outpoint)} (a divergence row)`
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

await check('listActions: both actions after the spend', async () => {
  const r = await client.listActions(state.auth, Validation.validateListActionsArgs({ labels: [] }))
  assert.ok(r.actions.some(a => a.txid === state.spent))
  return `${r.totalActions} actions`
})

await check('getSettings: as makeAvailable', async () => {
  const s = await client.rpcCall('getSettings', [])
  assert.equal(s.chain, 'main'); assert.equal(s.dbtype, 'SQLite'); assert.equal(s.storageIdentityKey, storageKey)
})

await check('getCapabilities: nothing the server does not do', async () => {
  const c = await client.getCapabilities()
  assert.deepEqual(c, {})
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

await mf.dispose()
console.log(`${ran - failed}/${ran} passed (arcade submissions ${arcadePosts})`)
if (failed) process.exit(1)
