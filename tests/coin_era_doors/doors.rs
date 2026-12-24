//! The two payment doors as this test calls them.

use rust_wallet_infra::beef_at_rest::{read_at_rest, Roots, TipFrom};
use rust_wallet_infra::storage::internalize_action::inline_script_check;

use super::{block_on, chunked, support, tip_at, Built, EveryRoot, V};

/// The inline door at the door's held tip `tip`; `checked`: the door's root
/// check is on (strict).
pub fn inline(b: &Built, tip: Option<u32>, checked: bool) -> V {
    let roots = if checked {
        Roots::Checked
    } else {
        Roots::Unchecked
    };
    match block_on(inline_script_check(
        &b.bytes,
        "the subject",
        Some(&EveryRoot),
        roots,
        TipFrom::Held(tip_at(tip)),
    )) {
        Ok(()) => V::Taken,
        Err(e) => V::of_error(&e),
    }
}

/// The at-rest door at the door's held tip `tip`.
pub fn at_rest(b: &Built, tip: Option<u32>) -> V {
    match block_on(read_at_rest(
        || chunked(&b.bytes),
        Some(&EveryRoot),
        b.bytes.len() as u64,
        Roots::Checked,
        TipFrom::Held(tip_at(tip)),
    )) {
        Ok(_) => V::Taken,
        Err(e) => V::of_error(&e.into()),
    }
}

/// The at-rest door at the door's held tip `tip`, the source read `size`
/// bytes at a time.
pub fn at_rest_in(b: &Built, tip: Option<u32>, size: usize) -> V {
    match block_on(read_at_rest(
        || support::beef_chain::Chunked {
            inner: &b.bytes[..],
            size,
        },
        Some(&EveryRoot),
        b.bytes.len() as u64,
        Roots::Checked,
        TipFrom::Held(tip_at(tip)),
    )) {
        Ok(_) => V::Taken,
        Err(e) => V::of_error(&e.into()),
    }
}

/// `processAction`'s judgment of the subject it is about to send, with the
/// bundle's other transactions as its input BEEF, at the tip `tip`:
/// `taken`, its refusal, or `sent` (no verdict: the network judges it).
pub fn signer(b: &Built, tip: Option<u32>) -> V {
    use rust_wallet_infra::node_word::NodeWord;
    use rust_wallet_infra::storage::tracker_rule::{judgment_before_send, SendJudgment};
    match block_on(judgment_before_send(
        &b.input_beef,
        &b.subject,
        &NodeWord::at(tip_at(tip)),
        Some(&super::EveryRoot),
    )) {
        Some(SendJudgment::Taken) => V::Taken,
        Some(SendJudgment::Refused(e)) => V::of_error(&e),
        Some(SendJudgment::NotJudged(_)) => V::Other("sent".into()),
        None => V::Other("no bundle".into()),
    }
}
