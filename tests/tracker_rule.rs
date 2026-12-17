//! Pure local-script witnesses of `processAction`'s check where it holds no
//! input BEEF: a coin whose stored proof is at or after Genesis is judged
//! under the node's standard word of its era; a coin with no stored proof,
//! or one before Genesis, and missing context, are never a verdict.
use bsv_sdk::script::{LockingScript, UnlockingScript};
use bsv_sdk::transaction::{Transaction, TransactionInput, TransactionOutput};
use rust_wallet_infra::node_word::NodeWord;
use rust_wallet_infra::storage::tracker_rule::{Coin, ScriptRefusal};

/// A height after Genesis and before Chronicle at which a coin is proven.
const AFTER_GENESIS: u32 = 800_000;

fn script_refusal(tx: &Transaction, sources: &[TransactionOutput]) -> Option<ScriptRefusal> {
    script_refusal_at(tx, sources, Some(AFTER_GENESIS))
}

fn script_refusal_at(
    tx: &Transaction,
    sources: &[TransactionOutput],
    proven_height: Option<u32>,
) -> Option<ScriptRefusal> {
    let coins: Vec<Coin> = sources
        .iter()
        .map(|output| Coin {
            output: output.clone(),
            proven_height,
        })
        .collect();
    rust_wallet_infra::storage::tracker_rule::script_refusal(
        &NodeWord::at(None),
        &tx.to_binary(),
        &coins,
    )
}

fn subject(unlock: &str) -> Transaction {
    Transaction::with_params(
        1,
        vec![TransactionInput {
            source_txid: Some(bsv_sdk::Txid::from_hex(&"ab".repeat(32)).unwrap()),
            source_output_index: 0,
            unlocking_script: Some(UnlockingScript::from_hex(unlock).unwrap()),
            sequence: u32::MAX,
            ..Default::default()
        }],
        vec![output("51")],
        0,
    )
}
fn output(script: &str) -> TransactionOutput {
    TransactionOutput {
        satoshis: Some(1000),
        locking_script: LockingScript::from_hex(script).unwrap(),
        change: false,
    }
}
#[test]
fn false_source_script_is_a_local_refusal() {
    assert!(script_refusal(&subject(""), &[output("00")]).is_some());
}
#[test]
fn true_script_is_not_a_refusal() {
    assert!(script_refusal(&subject(""), &[output("51")]).is_none());
}
// An unmined spend is judged under the standard word, which keeps the
// clean-stack rule: a spend that leaves an extra item on the stack fails.
#[test]
fn an_extra_stack_item_is_refused_under_the_standard_word() {
    assert!(matches!(
        script_refusal(&subject("51"), &[output("51")]),
        Some(ScriptRefusal::Fails(_))
    ));
}
#[test]
fn missing_sources_are_no_verdict() {
    assert!(script_refusal(&subject(""), &[]).is_none());
}
// A coin with no stored proof has no known era: it may be from before
// Genesis, which this server does not judge. Its spend is no verdict, even
// when its script fails under the spend's own era: the action is sent and
// the network judges it.
#[test]
fn a_failing_spend_of_a_coin_with_no_stored_proof_is_no_verdict() {
    let r = script_refusal_at(&subject(""), &[output("00")], None);
    assert!(
        matches!(r, Some(ScriptRefusal::NotJudged { input: 0, .. })),
        "{r:?}"
    );
}
#[test]
fn a_failing_spend_of_a_coin_proven_after_genesis_is_a_refusal() {
    let r = script_refusal_at(&subject(""), &[output("00")], Some(AFTER_GENESIS));
    assert!(matches!(r, Some(ScriptRefusal::Fails(_))), "{r:?}");
}
#[test]
fn a_failing_spend_of_a_coin_proven_before_genesis_is_no_verdict() {
    let r = script_refusal_at(&subject(""), &[output("00")], Some(600_000));
    assert!(
        matches!(r, Some(ScriptRefusal::NotJudged { input: 0, .. })),
        "{r:?}"
    );
}
#[test]
fn a_passing_spend_of_a_coin_with_no_stored_proof_is_not_a_refusal() {
    let r = script_refusal_at(&subject(""), &[output("51")], None);
    assert!(!matches!(r, Some(ScriptRefusal::Fails(_))), "{r:?}");
}

/// Every input is read: a coin with no stored proof ahead of a coin proven
/// after Genesis whose script fails, the action ends on the failing script.
#[test]
fn a_failing_spend_after_a_coin_with_no_stored_proof_is_a_refusal() {
    let input = |vout| TransactionInput {
        source_txid: Some(bsv_sdk::Txid::from_hex(&"ab".repeat(32)).unwrap()),
        source_output_index: vout,
        unlocking_script: Some(UnlockingScript::from_hex("").unwrap()),
        sequence: u32::MAX,
        ..Default::default()
    };
    let tx = Transaction::with_params(1, vec![input(0), input(1)], vec![output("51")], 0);
    let coins = [
        Coin {
            output: output("51"),
            proven_height: None,
        },
        Coin {
            output: output("00"),
            proven_height: Some(AFTER_GENESIS),
        },
    ];
    let refusal = rust_wallet_infra::storage::tracker_rule::script_refusal(
        &NodeWord::at(None),
        &tx.to_binary(),
        &coins,
    );
    assert!(
        matches!(refusal, Some(ScriptRefusal::Fails(ref m)) if m.starts_with("input 1")),
        "{refusal:?}"
    );
}
