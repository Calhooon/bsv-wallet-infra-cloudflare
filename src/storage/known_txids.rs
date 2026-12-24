//! `listOutputs`'s `knownTxids`: the answer's bundle with each ancestor the
//! caller knows written by its id alone.
//!
//! As the reference's storage reads the member (`mergeInputBeefs`,
//! `storageProviderHelpers.ts:51-83` at ts-stack 57c5f13): the walk from a
//! listed transaction to its inputs stops at one the caller knows, which
//! enters by its id with nothing below it. A listed transaction is always
//! whole.

use std::collections::HashSet;

use bsv_sdk::transaction::{Beef, Txid};

use crate::error::{Error, Result};

/// `whole`, a bundle this server built and judged, walked again from its
/// `subjects` with the walk stopped at each of `known`.
pub(crate) fn by_id_alone(
    whole: &[u8],
    subjects: &[String],
    known: &HashSet<Txid>,
) -> Result<Vec<u8>> {
    let fault = |e: bsv_sdk::Error| Error::InternalError(format!("BEEF of known txids: {e}"));
    let whole = Beef::from_binary(whole).map_err(fault)?;
    let subjects: Vec<Txid> = subjects
        .iter()
        .filter_map(|txid| Txid::from_hex(txid).ok())
        .collect();
    let mut trimmed = Beef::new();
    let mut seen: HashSet<Txid> = subjects.iter().copied().collect();
    let mut by_id: Vec<Txid> = Vec::new();
    let mut pending = subjects;
    while let Some(txid) = pending.pop() {
        let Some(entry) = whole.find_txid(txid) else {
            continue;
        };
        let Some(raw) = entry.raw_tx() else {
            by_id.push(txid);
            continue;
        };
        let proof = entry
            .bump_index()
            .and_then(|at| whole.bumps().get(at))
            .cloned();
        let proven = proof.is_some();
        let at = proof.map(|bump| trimmed.merge_bump(bump));
        trimmed.merge_raw_tx(raw.to_vec(), at).map_err(fault)?;
        if proven {
            continue;
        }
        for &input in entry.input_txids() {
            if !seen.insert(input) {
                continue;
            }
            if known.contains(&input) {
                by_id.push(input);
            } else {
                pending.push(input);
            }
        }
    }
    for txid in by_id {
        trimmed.merge_txid_only(txid);
    }
    trimmed.sort_txs();
    trimmed.to_binary().map_err(fault)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A transaction of one input spending `prev`, and its id.
    fn spending(prev: [u8; 32], marker: u32) -> (Vec<u8>, Txid) {
        let mut raw = 1u32.to_le_bytes().to_vec();
        raw.push(1);
        raw.extend(prev);
        raw.extend(0u32.to_le_bytes());
        raw.push(0);
        raw.extend(0xffff_ffffu32.to_le_bytes());
        raw.push(1);
        raw.extend(1000u64.to_le_bytes());
        raw.extend([1, 0x51]);
        raw.extend(marker.to_le_bytes());
        let mut id = bsv_sdk::sha256d(&raw);
        id.reverse();
        let id = Txid::from_hex(&hex::encode(id)).unwrap();
        (raw, id)
    }

    fn internal(id: &Txid) -> [u8; 32] {
        let mut bytes: [u8; 32] = hex::decode(id.to_string()).unwrap().try_into().unwrap();
        bytes.reverse();
        bytes
    }

    #[test]
    fn a_known_ancestor_is_written_by_its_id_and_nothing_below_it() {
        let (oldest_raw, oldest) = spending([7; 32], 1);
        let (parent_raw, parent) = spending(internal(&oldest), 2);
        let (child_raw, child) = spending(internal(&parent), 3);
        let mut whole = Beef::new();
        for raw in [&oldest_raw, &parent_raw, &child_raw] {
            whole.merge_raw_tx(raw.clone(), None).unwrap();
        }
        let whole = whole.to_binary().unwrap();
        let walk = |known: &[Txid], subjects: &[Txid]| {
            let subjects: Vec<String> = subjects.iter().map(Txid::to_string).collect();
            let bytes = by_id_alone(&whole, &subjects, &known.iter().copied().collect()).unwrap();
            Beef::from_binary(&bytes).unwrap()
        };

        let trimmed = walk(&[parent], &[child]);
        assert_eq!(trimmed.txs().len(), 2);
        assert_eq!(
            trimmed.find_txid(child).unwrap().raw_tx().unwrap(),
            child_raw
        );
        assert!(trimmed.find_txid(parent).unwrap().is_txid_only());
        assert!(trimmed.find_txid(oldest).is_none());

        // One that is no ancestor changes nothing.
        let same = walk(&[Txid::from_hex(&"ab".repeat(32)).unwrap()], &[child]);
        assert_eq!(same.txs().len(), 3);
        assert!(same.txs().iter().all(|t| !t.is_txid_only()));

        // A listed transaction is whole, known or not.
        let both = walk(&[parent, child], &[child, parent]);
        assert_eq!(
            both.find_txid(parent).unwrap().raw_tx().unwrap(),
            parent_raw
        );
        assert_eq!(both.find_txid(child).unwrap().raw_tx().unwrap(), child_raw);
    }
}
