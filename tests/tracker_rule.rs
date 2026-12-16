//! Pure local-script witnesses of `processAction`'s check: the node's
//! standard word of the spend's era; missing context is never a verdict.
use bsv_sdk::script::{LockingScript, UnlockingScript};
use bsv_sdk::transaction::{Transaction, TransactionInput, TransactionOutput};
use rust_wallet_infra::node_word::NodeWord;
use rust_wallet_infra::storage::tracker_rule::{Coin, ScriptRefusal};

fn script_refusal(tx: &Transaction, sources: &[TransactionOutput]) -> Option<ScriptRefusal> {
    let coins: Vec<Coin> = sources
        .iter()
        .map(|output| Coin {
            output: output.clone(),
            proven_height: None,
        })
        .collect();
    rust_wallet_infra::storage::tracker_rule::script_refusal(
        &NodeWord::of_this_server(),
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
// The expected verdict changed by the rule keeper's ruling of 2026-12-16
// (rule 22 (b)): an unmined spend is judged under the standard word, whose
// clean-stack rule the mempool keeps; before it, no policy flag was applied.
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
