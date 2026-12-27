// ARC's answer to a post names the transaction it is about. The stubs of the compiled-Worker
// witnesses answer with the posted payment's own txid, read here from the post itself.
import { createHash } from 'node:crypto'
const sha = b => createHash('sha256').update(b).digest()

/** The txid of the payment in `body`, a post to ARC's /v1/tx: the transaction of a `rawTx` in JSON,
 * or, in a BEEF (BRC-62 or BRC-96, no BRC-95 prefix), the last one that no other of the bundle
 * spends. Empty for no body. */
export const postedTxid = body => {
  if (!body?.length) return ''
  if (body[0] === 0x7b) body = Buffer.from(JSON.parse(body.toString('utf8')).rawTx, 'hex')
  let at = 0
  const skip = n => { at += n }
  const varint = () => {
    const first = body[at++]
    if (first < 0xfd) return first
    const size = { 0xfd: 2, 0xfe: 4, 0xff: 8 }[first]
    const n = size === 8 ? Number(body.readBigUInt64LE(at)) : body.readUIntLE(at, size)
    skip(size)
    return n
  }
  const spent = new Set()
  const transaction = () => {
    const from = at
    skip(4)
    for (let n = varint(); n > 0; n--) { spent.add(body.toString('hex', at, at + 32)); skip(36); skip(varint()); skip(4) }
    for (let n = varint(); n > 0; n--) { skip(8); skip(varint()) }
    skip(4)
    return sha(sha(body.subarray(from, at)))
  }
  const version = body.readUInt32LE(0)
  if (version !== 0xefbe0001 && version !== 0xefbe0002) return transaction().reverse().toString('hex')
  skip(4)
  for (let bumps = varint(); bumps > 0; bumps--) {
    varint()
    for (let levels = body[at++]; levels > 0; levels--) {
      for (let leaves = varint(); leaves > 0; leaves--) { varint(); if (body[at++] !== 1) skip(32) }
    }
  }
  const held = []
  for (let n = varint(); n > 0; n--) {
    if (version === 0xefbe0001) { held.push(transaction()); if (body[at++]) varint(); continue }
    const form = body[at++]
    if (form === 2) { skip(32); continue }
    if (form === 1) varint()
    held.push(transaction())
  }
  return held.findLast(t => !spent.has(t.toString('hex'))).reverse().toString('hex')
}
