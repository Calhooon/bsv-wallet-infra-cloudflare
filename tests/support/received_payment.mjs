// What the compiled-Worker witnesses share of a received payment: the store read whole, the two
// answers of a payment that is not credited, and the rows of a payment the store holds without
// credit, put there by hand.
import { createHash } from 'node:crypto'
import assert from 'node:assert/strict'
const { Transaction } = await import(process.env.BSV_SDK_MODULE ?? '@bsv/sdk')

const sha = b => createHash('sha256').update(b).digest()
const bytes = (_, v) => v instanceof ArrayBuffer ? Buffer.from(v).toString('hex') : ArrayBuffer.isView(v) ? Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString('hex') : v

/** Every row of every table (but those named), and the bucket's objects. */
export const storeOf = async (db, blobs, ...but) => {
  const { results } = await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\' ORDER BY name").all()
  const tables = results.map(t => t.name)
  assert.ok(tables.length >= 15, tables.join())
  const held = {}
  for (const t of tables.filter(t => !but.includes(t))) held[t] = JSON.stringify((await db.prepare(`SELECT * FROM ${t}`).all()).results, bytes)
  const { objects, truncated } = await blobs.list()
  assert.ok(!truncated)
  return { ...held, objects: objects.map(o => `${o.key} ${o.etag}`) }
}

const AGAIN = 'present the same payment again, and do not pay a second time.'
const NOT_KEPT = `Nothing of the payment is kept here until a node holds it: ${AGAIN}`
const answered = (r, message, data) => {
  assert.ok(r.error, JSON.stringify(r).slice(0, 2000))
  assert.deepEqual(r.error, { code: -32602, message, data, isError: true, name: 'WERR_INVALID_PARAMETER', parameter: 'tx' })
}
/** The whole answer of a payment not judged: `stored`, the caller's row for it stands; `handed`,
 * this call handed it to the broadcaster. */
export const notJudged = (r, t, { stored = false, handed = true } = {}) => answered(r,
  `Transaction ${t} is not judged: the network is not known to hold it yet. ${stored ? `The payment is on record and is not credited: ${AGAIN}` : NOT_KEPT}`,
  { code: 'ERR_NOT_JUDGED', cause: 'other', txid: t, input: null, handedToBroadcaster: handed })
/** The whole answer of a payment refused, its member `refusal`. */
export const refusedAs = (r, t, refusal, { stored = false, handed = true } = {}) => {
  const what = {
    aborted: `The sending of transaction ${t} was ended here before the network was known to take it.`,
    unrecorded: `Transaction ${t} is not taken at this time, and this answer carries no reason.`,
  }[refusal] ?? `Transaction ${t} was refused at this time.`
  answered(r, `${what} ${stored ? `The payment is on record and may still be credited: ${AGAIN}` : NOT_KEPT}`,
    { code: 'ERR_TX_REFUSED', txid: t, refusal, handedToBroadcaster: handed })
}

/** A payment the store holds without credit. No call writes these rows: they are the rows an
 * earlier release's presentation left, which the server still serves. They are the user's incoming
 * transactions row (`status`), one outputs row for each of `outputs` (the call's own entries), held
 * (`spendable` 0, `updated_at` = `created_at`), their baskets, and, unless `request` is null, the
 * broadcast request in that status. Bytes past the D1 line (4,096) are in the bucket, as the blob
 * store keeps them. `payment`: its `subject` and its `atomic` BEEF. */
export const storeUncredited = async ({ db, blobs, user, payment: { subject, atomic }, outputs, request = 'unmined', status = 'unproven' }) => {
  const now = new Date().toISOString().replace('Z', '+00:00')
  const t = Buffer.from(sha(sha(subject))).reverse().toString('hex')
  const tx = Transaction.fromBinary([...subject])
  const first = (sql, ...args) => db.prepare(sql).bind(...args.map(a => Buffer.isBuffer(a) ? new Uint8Array(a) : a)).first()
  const keep = async (table, key, id, column, value) => {
    if (value.length > 4096) await blobs.put(`${table}/${id}/${column}`, new Uint8Array(value))
    else await first(`UPDATE ${table} SET ${column} = ? WHERE ${key} = ? RETURNING ${key}`, value, id)
  }
  const basketOf = async name => (await first('SELECT basket_id AS id FROM output_baskets WHERE user_id = ? AND name = ?', user, name)
    ?? await first('INSERT INTO output_baskets (user_id, name, number_of_desired_utxos, minimum_desired_utxo_value, created_at, updated_at) VALUES (?, ?, 6, 10000, ?, ?) RETURNING basket_id AS id', user, name, now, now)).id
  const named = outputs.map(o => {
    const { satoshis, lockingScript } = tx.outputs[o.outputIndex]
    return { ...o, satoshis, script: Buffer.from(lockingScript.toBinary()), pays: o.protocol === 'wallet payment' }
  })
  const total = named.filter(o => o.pays).reduce((sum, o) => sum + o.satoshis, 0)
  const { id } = await first("INSERT INTO transactions (user_id, txid, status, reference, description, satoshis, version, lock_time, is_outgoing, created_at, updated_at) VALUES (?, ?, ?, ?, 'a payment held without credit', ?, ?, ?, 0, ?, ?) RETURNING transaction_id AS id", user, t, status, `stored-${user}-${t.slice(0, 16)}`, total, tx.version, tx.lockTime, now, now)
  await keep('transactions', 'transaction_id', id, 'raw_tx', subject)
  await keep('transactions', 'transaction_id', id, 'input_beef', atomic)
  for (const o of named) {
    const paid = o.paymentRemittance ?? {}, basket = await basketOf(o.pays ? 'default' : o.insertionRemittance.basket)
    const row = await first("INSERT INTO outputs (user_id, transaction_id, basket_id, txid, vout, satoshis, script_length, type, spendable, change, derivation_prefix, derivation_suffix, sender_identity_key, custom_instructions, provided_by, purpose, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, 'storage', 'receive', ?, ?) RETURNING output_id AS id",
      user, id, basket, t, o.outputIndex, o.satoshis, o.script.length, o.pays ? 'P2PKH' : 'custom', o.pays ? 1 : 0,
      paid.derivationPrefix ?? null, paid.derivationSuffix ?? null, paid.senderIdentityKey ?? null, o.insertionRemittance?.customInstructions ?? null, now, now)
    await keep('outputs', 'output_id', row.id, 'locking_script', o.script)
  }
  if (request === null) return
  const req = await first("INSERT INTO proven_tx_reqs (txid, status, attempts, history, notify, notified, raw_tx, created_at, updated_at) VALUES (?, ?, 0, '{}', '{}', 0, ?, ?, ?) RETURNING proven_tx_req_id AS id", t, request, subject, now, now)
  await keep('proven_tx_reqs', 'proven_tx_req_id', req.id, 'input_beef', atomic)
}
