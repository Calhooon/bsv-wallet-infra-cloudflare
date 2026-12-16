//! The two payment doors as this test calls them.

use rust_wallet_infra::beef_at_rest::{read_at_rest, Roots, TipFrom};
use rust_wallet_infra::storage::internalize_action::inline_script_check;

use super::{block_on, chunked, tip_at, Built, EveryRoot, V};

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
        &mut chunked(&b.bytes),
        Some(&EveryRoot),
        b.bytes.len() as u64,
        Roots::Checked,
        TipFrom::Held(tip_at(tip)),
    )) {
        Ok(_) => V::Taken,
        Err(e) => V::of_error(&e.into()),
    }
}
