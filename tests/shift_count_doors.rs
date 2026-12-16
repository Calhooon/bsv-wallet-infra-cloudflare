//! A payment whose spent output shifts by a count above the signed 64-bit
//! range (GHSA-wwvq-gqg2-v2pj, bsv-rs 0.9.9), through both of this server's
//! payment doors:
//!
//! - the inline door: `internalizeAction` reads the AtomicBEEF whole and asks
//!   the local script check (`storage::tracker_rule::script_refusal`) of each
//!   input against its parent's output in the same BEEF, as
//!   `src/storage/internalize_action.rs` gathers them;
//! - the at-rest door: `beef_at_rest::read_at_rest` streams the same bytes
//!   through the library's verifier, which runs each spend.
//!
//! The count is the library's own (`tests/script_shift_count_overflow_1627.rs`
//! in bsv-rs): `+2^63` as a nine-byte script number. The node holds the count
//! whole: every bit shifts out, the element is zeroed and the script runs on,
//! so `<ffff> <count> OP_LSHIFT|OP_RSHIFT <0000> OP_EQUAL` is true. A negative
//! count is still refused at both doors.

use bsv_sdk::script::op::{OP_EQUAL, OP_LSHIFT, OP_RSHIFT};
use bsv_sdk::transaction::{Beef, TransactionOutput};
use rust_wallet_infra::beef_at_rest::{read_at_rest, AtRestError};
use rust_wallet_infra::node_word::NodeWord;
use rust_wallet_infra::services::chaintracker::HeaderService;
use rust_wallet_infra::storage::tracker_rule::script_refusal;

#[path = "support/beef_shapes.rs"]
mod beef_shapes;
mod support;
use beef_shapes::{atomic, beef, bump_of, id, varint, Entry, V2};
use support::beef_chain::Chunked;

const HEIGHT: u64 = 800_000;

/// `+2^63`: nine little-endian bytes, the sign byte clear.
const COUNT_ABOVE_I64_MAX: [u8; 9] = [0, 0, 0, 0, 0, 0, 0, 0x80, 0];
/// `-1`.
const NEGATIVE_ONE: [u8; 1] = [0x81];

/// `<ffff> <count> shift <0000> OP_EQUAL`.
fn shift_lock(count: &[u8], shift: u8) -> Vec<u8> {
    let mut s = vec![2, 0xff, 0xff, count.len() as u8];
    s.extend_from_slice(count);
    s.extend_from_slice(&[shift, 2, 0, 0, OP_EQUAL]);
    s
}

/// A transaction of `inputs` (outpoint, empty unlock) paying `locks`.
fn tx(inputs: &[([u8; 32], u32)], locks: &[Vec<u8>]) -> Vec<u8> {
    let mut o = 1u32.to_le_bytes().to_vec();
    varint(inputs.len() as u64, &mut o);
    for (txid, vout) in inputs {
        o.extend_from_slice(txid);
        o.extend_from_slice(&vout.to_le_bytes());
        o.push(0);
        o.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    varint(locks.len() as u64, &mut o);
    for lock in locks {
        o.extend_from_slice(&1_000u64.to_le_bytes());
        varint(lock.len() as u64, &mut o);
        o.extend_from_slice(lock);
    }
    o.extend_from_slice(&0u32.to_le_bytes());
    o
}

/// A proven parent paying the two shifts by `count`, and a subject spending
/// both, as an AtomicBEEF; with the parent's txid, its one-leaf BUMP's root.
fn payment(count: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let parent = tx(
        &[([0xAA; 32], 0)],
        &[shift_lock(count, OP_LSHIFT), shift_lock(count, OP_RSHIFT)],
    );
    let root = id(&parent);
    let subject = tx(&[(root, 0), (root, 1)], &[vec![0x51]]);
    let bundle = beef(
        V2,
        &[bump_of(HEIGHT, root)],
        &[Entry::Proven(0, parent), Entry::Raw(subject.clone())],
    );
    (atomic(id(&subject), &bundle), root)
}

/// The inline door's check: the BEEF read whole, each input's source the
/// parent's output it names in the same BEEF, then the local script check.
fn inline_verdict(bytes: &[u8]) -> Option<String> {
    let beef = Beef::from_binary(bytes).expect("the BEEF parses");
    let subject = beef.atomic_txid.expect("atomic");
    let tx = beef
        .find_txid(subject)
        .and_then(|e| e.tx())
        .expect("the subject");
    let sources: Vec<TransactionOutput> = tx
        .inputs()
        .iter()
        .map_while(|i| {
            let parent = beef.find_txid(i.get_source_txid().ok()?)?.tx()?;
            parent
                .outputs()
                .get(i.source_output_index as usize)
                .cloned()
        })
        .collect();
    assert_eq!(sources.len(), 2, "both parents' outputs found");
    script_refusal(tx, &sources)
}

/// Headers that carry the one root at its height.
struct Carry([u8; 32]);

impl HeaderService for Carry {
    async fn is_valid_root_for_height(&self, root: &str, height: u32) -> Result<bool, String> {
        let mut shown = self.0;
        shown.reverse();
        Ok(height as u64 == HEIGHT && root == hex::encode(shown))
    }
}

fn at_rest_verdict(bytes: &[u8], root: [u8; 32]) -> Result<(), AtRestError> {
    let mut source = Chunked {
        inner: bytes,
        size: 64 * 1024,
    };
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(read_at_rest(
            &mut source,
            &Carry(root),
            bytes.len() as u64,
            &NodeWord::of_this_server(),
        ))
        .map(|_| ())
}

#[test]
fn a_shift_count_above_the_signed_range_is_accepted_at_the_inline_door() {
    let (bytes, _) = payment(&COUNT_ABOVE_I64_MAX);
    assert_eq!(inline_verdict(&bytes), None);
}

#[test]
fn a_shift_count_above_the_signed_range_is_accepted_at_rest() {
    let (bytes, root) = payment(&COUNT_ABOVE_I64_MAX);
    assert_eq!(at_rest_verdict(&bytes, root), Ok(()));
}

#[test]
fn a_negative_shift_count_is_refused_at_both_doors() {
    let (bytes, root) = payment(&NEGATIVE_ONE);
    let inline = inline_verdict(&bytes).expect("refused inline");
    assert!(inline.starts_with("input 0: "), "{inline}");
    assert!(
        matches!(
            at_rest_verdict(&bytes, root),
            Err(AtRestError::SpendRefused { input: Some(0), .. })
        ),
        "refused at rest"
    );
}
