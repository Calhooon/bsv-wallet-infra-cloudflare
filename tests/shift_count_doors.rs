//! A payment whose spent output shifts by a count above the signed 64-bit
//! range (GHSA-wwvq-gqg2-v2pj, bsv-rs 0.9.9), through both of this server's
//! payment doors:
//!
//! - the inline door: `internalizeAction`'s local script check
//!   (`storage::internalize_action::inline_script_check`) over the AtomicBEEF
//!   in hand;
//! - the at-rest door: `beef_at_rest::read_at_rest` streams the same bytes
//!   through the library's verifier, which runs each spend.
//!
//! The count is the library's own (`tests/script_shift_count_overflow_1627.rs`
//! in bsv-rs): `+2^63` as a nine-byte script number. The node holds the count
//! whole: every bit shifts out, the element is zeroed and the script runs on,
//! so `<ffff> <count> OP_LSHIFT|OP_RSHIFT <0000> OP_EQUAL` is true. A negative
//! count is still refused at both doors.

use bsv_sdk::script::op::{OP_EQUAL, OP_LSHIFT, OP_RSHIFT};
use rust_wallet_infra::beef_at_rest::{
    read_at_rest, AtRestError, Roots, TipFrom, SPEND_REFUSED_CODE,
};
use rust_wallet_infra::error::Error;
use rust_wallet_infra::services::chaintracker::HeaderService;
use rust_wallet_infra::storage::internalize_action::inline_script_check;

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

/// The inline door's check, `internalizeAction`'s own.
fn inline_verdict(bytes: &[u8]) -> Result<(), Error> {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(inline_script_check(
            bytes,
            "the subject",
            Some(&EveryRoot),
            Roots::Checked,
            TipFrom::Held(None),
        ))
}

/// Headers that carry every root.
struct EveryRoot;

impl HeaderService for EveryRoot {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
        Ok(true)
    }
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
            Some(&Carry(root)),
            bytes.len() as u64,
            Roots::Checked,
            TipFrom::Held(None),
        ))
        .map(|_| ())
}

#[test]
fn a_shift_count_above_the_signed_range_is_accepted_at_the_inline_door() {
    let (bytes, _) = payment(&COUNT_ABOVE_I64_MAX);
    assert!(inline_verdict(&bytes).is_ok());
}

#[test]
fn a_shift_count_above_the_signed_range_is_accepted_at_rest() {
    let (bytes, root) = payment(&COUNT_ABOVE_I64_MAX);
    assert_eq!(at_rest_verdict(&bytes, root), Ok(()));
}

#[test]
fn a_negative_shift_count_is_refused_at_both_doors() {
    let (bytes, root) = payment(&NEGATIVE_ONE);
    match inline_verdict(&bytes) {
        Err(Error::Refused { data, .. }) => {
            assert_eq!(data["code"], SPEND_REFUSED_CODE, "{data}");
            assert_eq!(data["input"], 0, "{data}");
        }
        other => panic!("refused inline: {other:?}"),
    }
    assert!(
        matches!(
            at_rest_verdict(&bytes, root),
            Err(AtRestError::SpendRefused { input: Some(0), .. })
        ),
        "refused at rest"
    );
}
