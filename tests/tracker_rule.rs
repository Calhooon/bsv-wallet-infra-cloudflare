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

/// `processAction`'s judgment before a send, its input BEEF in hand.
mod chain {
    use bsv_sdk::primitives::ec::PrivateKey;
    use bsv_sdk::primitives::hash::{hash160, sha256d};
    use bsv_sdk::script::templates::P2PKH;
    use bsv_sdk::script::{LockingScript, ScriptTemplate, SignOutputs, UnlockingScript};
    use bsv_sdk::transaction::{Transaction, TransactionInput, TransactionOutput};
    use rust_wallet_infra::error::Error;
    use rust_wallet_infra::node_word::NodeWord;
    use rust_wallet_infra::services::chaintracker::HeaderService;
    use rust_wallet_infra::storage::tracker_rule::{judgment_before_send, SendJudgment};

    struct EveryRoot;

    impl HeaderService for EveryRoot {
        async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
            Ok(true)
        }
    }

    fn key(n: u8) -> PrivateKey {
        PrivateKey::from_bytes(&[n; 32]).unwrap()
    }

    fn pay_to(key: &PrivateKey) -> LockingScript {
        P2PKH::new()
            .lock(&hash160(&key.public_key().to_compressed()))
            .unwrap()
    }

    /// A transaction spending output 0 of `source`, signed by `key`,
    /// paying `satoshis` to `to`.
    async fn spend(
        source: &Transaction,
        key: &PrivateKey,
        satoshis: u64,
        to: &PrivateKey,
    ) -> Transaction {
        let mut input = TransactionInput::with_source_transaction(source.clone(), 0);
        input.set_unlocking_script_template(P2PKH::unlock(key, SignOutputs::All, false));
        let mut tx = Transaction::with_params(
            1,
            vec![input],
            vec![TransactionOutput::new(satoshis, pay_to(to))],
            0,
        );
        tx.sign().await.unwrap();
        tx
    }

    /// A BEEF (V2) of `proven`, alone in its block at `height` (its root its
    /// txid), and the `unproven` above it in order.
    fn beef(proven: &[u8], height: u32, unproven: &[Vec<u8>]) -> Vec<u8> {
        let mut o = 0xefbe_0002u32.to_le_bytes().to_vec();
        o.extend([1, 0xfe]);
        o.extend(height.to_le_bytes());
        o.extend([1, 1, 0, 2]);
        o.extend(sha256d(proven));
        o.push(1 + unproven.len() as u8);
        o.extend([1, 0]);
        o.extend(proven);
        for raw in unproven {
            o.push(0);
            o.extend(raw);
        }
        o
    }

    /// The wallet's own spend, signed rightly, of a coin C whose stored input
    /// BEEF carries an unproven chain down to a proven creator G: A spends
    /// G's pay-to-public-key-hash output, B spends A's, C spends B's. When A
    /// is signed by a key whose hash is not that output's (a well-formed
    /// signature that fails in every era), the judgment before the send
    /// refuses the spend, naming A and its input; signed by G's own key, the
    /// spend is taken.
    #[tokio::test]
    async fn an_own_spend_over_a_stored_chain_with_a_spend_by_the_wrong_key_is_refused_naming_it() {
        for wrong_key in [true, false] {
            let (kg, ka, kb, wallet) = (key(0x21), key(0x22), key(0x23), key(0x24));
            let g = Transaction::with_params(
                1,
                vec![TransactionInput {
                    source_txid: Some(bsv_sdk::Txid::from_hex(&"5c".repeat(32)).unwrap()),
                    source_output_index: 0,
                    unlocking_script: Some(UnlockingScript::from_hex("").unwrap()),
                    sequence: u32::MAX,
                    ..Default::default()
                }],
                vec![TransactionOutput::new(100_000, pay_to(&kg))],
                0,
            );
            let signer_of_a = if wrong_key { key(0x25) } else { kg };
            let a = spend(&g, &signer_of_a, 99_000, &ka).await;
            let b = spend(&a, &ka, 98_000, &kb).await;
            let c = spend(&b, &kb, 97_000, &wallet).await;
            let own = spend(&c, &wallet, 96_000, &key(0x26)).await;
            let input_beef = beef(
                &g.to_binary(),
                930_021,
                &[a.to_binary(), b.to_binary(), c.to_binary()],
            );
            let judged = judgment_before_send(
                &input_beef,
                &own.to_binary(),
                &NodeWord::at(None),
                Some(&EveryRoot),
            )
            .await;
            match (wrong_key, judged) {
                (true, Some(SendJudgment::Refused(Error::Refused { data, .. }))) => {
                    assert_eq!(data["code"], "ERR_SPEND_REFUSED", "{data}");
                    assert_eq!(data["txid"], a.txid().to_string(), "{data}");
                    assert_ne!(data["txid"], own.txid().to_string(), "{data}");
                    assert_eq!(data["input"], 0, "{data}");
                }
                (false, Some(SendJudgment::Taken)) => {}
                (_, other) => panic!("wrong key {wrong_key}: {other:?}"),
            }
        }
    }
}
