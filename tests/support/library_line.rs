//! Which line of bsv-rs a test is built against, read from the library
//! itself. Tests that pin a figure of the library's that moved at 0.9.15
//! (Calhooon/bsv-rs#1793) choose the figure of their line with this; the
//! reader and the earlier line's figures are removed when this repository's
//! bsv-rs requirement moves to 0.9.15 or later.
#![allow(dead_code)]

/// Whether the bsv-rs this test is built against is 0.9.15 or later: its
/// ProtoWallet's BRC-100 version, `bsv-rs-<its CARGO_PKG_VERSION>`. From
/// 0.9.15 the era-aware verifier judges an unproven coin under every era its
/// height can lie in, charges the sum of those runs, and answers
/// `CoinEraUnsettled` itself where they disagree.
pub fn judges_every_era() -> bool {
    use bsv_sdk::wallet::{ProtoWallet, WalletInterface};
    let version = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(ProtoWallet::new(None).get_version(None))
        .unwrap()
        .version;
    let numbers: Vec<u64> = version
        .strip_prefix("bsv-rs-")
        .unwrap_or_else(|| panic!("not a bsv-rs version: {version}"))
        .split(['.', '-', '+'])
        .take(3)
        .map(|n| n.parse().unwrap_or_else(|_| panic!("{version}")))
        .collect();
    assert_eq!(numbers.len(), 3, "{version}");
    (numbers[0], numbers[1], numbers[2]) >= (0, 9, 15)
}
