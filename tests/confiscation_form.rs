//! A transaction whose first output is of the node's confiscation form is
//! valid only when a node holds it on its list. This server holds no such list
//! and refuses a payment or an action whose bundle carries one with no proof:
//! at both payment doors, and before an action's judgment. The compiled Worker
//! is held to the same in `worker_beef_at_rest.mjs` (section 6d) and
//! `worker_tracker_rule.mjs` (`cf1` on).

use bsv_sdk::transaction::beef_stream::ChainTip;
use bsv_sdk::transaction::Beef;
use rust_wallet_infra::beef_at_rest::{read_at_rest, Roots, TipFrom};
use rust_wallet_infra::error::Error;
use rust_wallet_infra::node_word::NodeWord;
use rust_wallet_infra::services::chaintracker::HeaderService;
use rust_wallet_infra::storage::internalize_action::inline_script_check;
use rust_wallet_infra::storage::tracker_rule::{
    confiscation_carried, confiscation_refused, judgment_before_send, parents_to_ask, SendJudgment,
};

#[path = "support/beef_shapes.rs"]
mod beef_shapes;
mod support;
use beef_shapes::{atomic, beef, bump_of, id, varint, Entry, V1, V2};
use support::beef_chain::Chunked;

const NOW: u32 = 967_896;
const HEIGHT: u64 = 950_000;
/// A first output's script of the form.
const FORM: &[u8] = &[0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x78, 0x51];
const TRUE: &[u8] = &[0x51];
const FALSE: &[u8] = &[0x00];
/// What the form's first output is worth in the checks: nothing, and more.
const VALUES: [u64; 3] = [0, 1, 400];

struct EveryRoot;

impl HeaderService for EveryRoot {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
        Ok(true)
    }
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn tip() -> Option<ChainTip> {
    Some(ChainTip::new(NOW, 1_700_000_000))
}

/// One input spending `prev:vout` with no script, and `outputs`.
fn tx(prev: [u8; 32], vout: u32, outputs: &[(u64, &[u8])]) -> Vec<u8> {
    let mut o = 1u32.to_le_bytes().to_vec();
    o.push(1);
    o.extend_from_slice(&prev);
    o.extend_from_slice(&vout.to_le_bytes());
    o.push(0);
    o.extend_from_slice(&u32::MAX.to_le_bytes());
    varint(outputs.len() as u64, &mut o);
    for (satoshis, script) in outputs {
        o.extend_from_slice(&satoshis.to_le_bytes());
        varint(script.len() as u64, &mut o);
        o.extend_from_slice(script);
    }
    o.extend_from_slice(&0u32.to_le_bytes());
    o
}

fn display(raw: &[u8]) -> String {
    let mut txid = id(raw);
    txid.reverse();
    hex::encode(txid)
}

/// The proven coin the payments below rest on: 1,000 satoshis.
fn coin() -> Vec<u8> {
    tx([0x11; 32], 0, &[(1_000, TRUE)])
}

/// `txs` as a BEEF of each version, those of `proven` with their proofs.
fn both_versions(txs: &[Vec<u8>], proven: &[usize]) -> [Vec<u8>; 2] {
    let bumps: Vec<_> = proven
        .iter()
        .map(|k| bump_of(HEIGHT, id(&txs[*k])))
        .collect();
    let entries: Vec<Entry> = txs
        .iter()
        .enumerate()
        .map(|(k, raw)| match proven.iter().position(|p| *p == k) {
            Some(at) => Entry::Proven(at as u64, raw.clone()),
            None => Entry::Raw(raw.clone()),
        })
        .collect();
    [V1, V2].map(|version| beef(version, &bumps, &entries))
}

fn payment(bytes: &[u8]) -> Result<(), String> {
    let told = |e: Error| match e {
        Error::ValidationError(words) => words,
        other => panic!("not a refused argument: {other}"),
    };
    let doors: Vec<Result<(), String>> = std::iter::once(
        block_on(inline_script_check(
            bytes,
            "the payment",
            Some(&EveryRoot),
            Roots::Checked,
            TipFrom::Held(tip()),
        ))
        .map_err(told),
    )
    .chain([1 << 16, 13, 1].map(|size| {
        block_on(read_at_rest(
            &mut Chunked { inner: bytes, size },
            Some(&EveryRoot),
            bytes.len() as u64,
            Roots::Checked,
            TipFrom::Held(tip()),
        ))
        .map(|_| ())
        .map_err(|e| told(e.into()))
    }))
    .collect();
    assert!(
        doors.iter().all(|d| d.is_ok() == doors[0].is_ok()),
        "{doors:?}"
    );
    if let [Err(inline), Err(at_rest), Err(small), Err(least)] = &doors[..] {
        assert!(small == at_rest && least == at_rest, "{doors:?}");
        let words = |m: &str| m.split_once(": the first output").map(|w| w.1.to_string());
        assert!(words(inline).is_some(), "{inline}");
        assert_eq!(words(inline), words(at_rest));
    }
    doors.into_iter().next().unwrap()
}

/// The payment `txs` (the last its subject), at both payment doors, however
/// its bytes come: one answer.
fn paid(txs: &[Vec<u8>], proven: &[usize]) -> Result<(), String> {
    let subject = id(txs.last().unwrap());
    let [v1, v2] = both_versions(txs, proven).map(|b| payment(&atomic(subject, &b)));
    assert_eq!(v1, v2);
    v1
}

/// The words of the refusal, whole.
fn words(of: &[u8]) -> String {
    format!(
        "internalize: the local script check refuses the payment: the first output of {} is of \
         the node's confiscation form, valid only when a node holds it on its list, and this \
         server holds no such list",
        display(of)
    )
}

/// The payment itself or an ancestor with no proof, whatever the value of its
/// first output; and before any script is run: the ancestor's coin fails.
#[test]
fn a_payment_whose_bundle_carries_a_confiscation_form_is_refused() {
    for value in VALUES {
        let coin = coin();
        let itself = tx(id(&coin), 0, &[(value, FORM), (500, TRUE)]);
        assert_eq!(
            paid(&[coin.clone(), itself.clone()], &[0]),
            Err(words(&itself))
        );

        let ancestor = tx(id(&coin), 0, &[(value, FORM), (500, TRUE)]);
        let after = tx(id(&ancestor), 1, &[(400, TRUE)]);
        assert_eq!(
            paid(&[coin, ancestor.clone(), after], &[0]),
            Err(words(&ancestor))
        );

        let bad = tx([0x12; 32], 0, &[(1_000, FALSE)]);
        let itself = tx(id(&bad), 0, &[(value, FORM), (500, TRUE)]);
        assert_eq!(paid(&[bad, itself.clone()], &[0]), Err(words(&itself)));
    }
}

/// The same payment is refused with no proof and taken with its proof; an
/// ancestor that carries a proof is not refused.
#[test]
fn a_transaction_of_the_confiscation_form_with_its_proof_is_not_refused_for_it() {
    for value in VALUES {
        let coin = coin();
        let itself = tx(id(&coin), 0, &[(value, FORM), (500, TRUE)]);
        let bundle = [coin.clone(), itself.clone()];
        assert_eq!(paid(&bundle, &[0]), Err(words(&itself)));
        assert_eq!(paid(&bundle, &[0, 1]), Ok(()));
        assert_eq!(paid(std::slice::from_ref(&itself), &[0]), Ok(()));
        let after = tx(id(&itself), 1, &[(400, TRUE)]);
        assert_eq!(paid(&[itself, after], &[0]), Ok(()));
    }
}

/// An entry that names no BUMP, or one that does not carry it, carries no
/// proof.
#[test]
fn a_confiscation_form_whose_entry_names_no_proof_of_its_own_is_refused() {
    let coin = coin();
    let itself = tx(id(&coin), 0, &[(0, FORM), (500, TRUE)]);
    let bumps = [bump_of(HEIGHT, id(&coin)), bump_of(HEIGHT + 1, id(&itself))];
    for entry in [
        Entry::Raw(itself.clone()),
        Entry::Proven(0, itself.clone()),
        Entry::Proven(9, itself.clone()),
    ] {
        let bytes = beef(V2, &bumps, &[Entry::Proven(0, coin.clone()), entry]);
        assert_eq!(payment(&atomic(id(&itself), &bytes)), Err(words(&itself)));
    }
}

/// The form is the first output's, at its script's front and whole.
#[test]
fn a_payment_or_an_action_near_the_confiscation_form_is_taken() {
    let behind = [&[0x51], FORM].concat();
    let mut another = FORM.to_vec();
    another[6] ^= 1;
    let coin = coin();
    for outputs in [
        [(500, TRUE), (0, FORM)],
        [(0, &behind[..]), (500, TRUE)],
        [(0, &another[..]), (500, TRUE)],
        [(0, &FORM[..6]), (500, TRUE)],
    ] {
        let near = tx(id(&coin), 0, &outputs);
        assert_eq!(paid(&[coin.clone(), near.clone()], &[0]), Ok(()));
        for stored in both_versions(std::slice::from_ref(&coin), &[0]) {
            assert!(matches!(send(&stored, &near), Ok(SendJudgment::Taken)));
        }
    }
}

/// What `processAction` comes to for `raw` over the input BEEF `stored`: the
/// refusal of the form, asked first, or the judgment.
fn send(stored: &[u8], raw: &[u8]) -> Result<SendJudgment, String> {
    let held = Beef::from_binary(stored).unwrap();
    if let Some(txid) = confiscation_carried(raw, Some(&held)) {
        return Err(confiscation_refused("processAction", &txid).to_string());
    }
    let word = NodeWord::at(tip());
    Ok(block_on(judgment_before_send(stored, raw, &word)).unwrap())
}

/// The action's own transaction, an unproven ancestor in its input BEEF, or an
/// unproven entry it does not spend: refused. One with its proof is not
/// refused for it.
#[test]
fn an_action_whose_bundle_carries_a_confiscation_form_is_refused() {
    let refused = |of: &[u8]| {
        format!(
            "Validation error: {}",
            words(of).replace(
                "internalize: the local script check refuses the payment",
                "processAction"
            )
        )
    };
    for value in VALUES {
        let coin = coin();
        let itself = tx(id(&coin), 0, &[(value, FORM), (500, TRUE)]);
        let after = tx(id(&itself), 1, &[(400, TRUE)]);
        let beside = tx(id(&coin), 0, &[(900, TRUE)]);
        for stored in both_versions(std::slice::from_ref(&coin), &[0]) {
            assert_eq!(send(&stored, &itself).unwrap_err(), refused(&itself));
        }
        for stored in both_versions(&[coin.clone(), itself.clone()], &[0]) {
            assert_eq!(send(&stored, &after).unwrap_err(), refused(&itself));
            assert_eq!(send(&stored, &beside).unwrap_err(), refused(&itself));
            // The judgment of the bundle refuses it as well.
            let word = NodeWord::at(tip());
            let judged = block_on(judgment_before_send(&stored, &after, &word));
            assert!(
                matches!(judged, Some(SendJudgment::Refused(_))),
                "{judged:?}"
            );
        }
        for stored in both_versions(&[coin, itself], &[0, 1]) {
            for action in [&after, &beside] {
                assert!(matches!(send(&stored, action), Ok(SendJudgment::Taken)));
            }
        }
    }
}

/// What the test cannot read it does not pass: an action's own bytes, or its
/// input BEEF's, cut short or with a byte after them. Read whole, the test
/// answers the parents it still asks for: those the BEEF gives neither in
/// bytes nor by a proof.
#[test]
fn an_action_whose_bytes_cannot_be_read_is_not_passed() {
    let told =
        |raw: &[u8], stored: Option<&[u8]>| match parents_to_ask("processAction", raw, stored) {
            Err(Error::ValidationError(words)) => Err(words),
            Err(other) => panic!("not a refused argument: {other}"),
            Ok(parents) => Ok(parents.into_iter().collect::<Vec<_>>()),
        };
    let longer = |bytes: &[u8]| [bytes, &[0]].concat();
    let coin = coin();
    let parent = tx(id(&coin), 0, &[(900, TRUE)]);
    let unread = "Failed to parse the transaction: it cannot be read to its end";
    for lock in [FORM, TRUE] {
        let own = tx(id(&parent), 0, &[(0, lock), (800, TRUE)]);
        for stored in both_versions(&[coin.clone(), parent.clone()], &[0]) {
            for bytes in [&longer(&own)[..], &own[..own.len() - 1], &[]] {
                assert_eq!(told(bytes, Some(&stored)), Err(unread.to_string()));
                assert_eq!(told(bytes, None), Err(unread.to_string()));
            }
            for bytes in [&longer(&stored)[..], &stored[..stored.len() - 1], &[]] {
                let large = "the transaction is too large to process";
                assert_eq!(told(&own, Some(bytes)), Err(large.to_string()));
            }
        }
    }
    let own = tx(id(&parent), 0, &[(800, TRUE)]);
    for stored in both_versions(&[coin.clone(), parent.clone()], &[0]) {
        assert_eq!(told(&own, Some(&stored)), Ok(vec![]));
    }
    for stored in both_versions(std::slice::from_ref(&coin), &[0]) {
        assert_eq!(told(&own, Some(&stored)), Ok(vec![display(&parent)]));
    }
    assert_eq!(told(&own, None), Ok(vec![display(&parent)]));
}
