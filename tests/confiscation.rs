//! A confiscation transaction: one whose first locking script begins with
//! the bytes `00 6a 04 63 66 74 78`. Its other outputs are spent once it is
//! 1,000 blocks deep, counted for the next block. A spend before that is a
//! refusal at each payment door, and `processAction` does not send it; one
//! made in the payment and not proven is not judged.

use bsv_sdk::transaction::beef_stream::ChainTip;
use rust_wallet_infra::beef_at_rest::{read_at_rest, Roots, SliceSource, TipFrom};
use rust_wallet_infra::door::errors::rpc_error;
use rust_wallet_infra::error::Error;
use rust_wallet_infra::node_word::NodeWord;
use rust_wallet_infra::services::chaintracker::HeaderService;
use rust_wallet_infra::storage::internalize_action::inline_script_check;
use rust_wallet_infra::storage::tracker_rule::{judgment_before_send, SendJudgment};

#[path = "support/beef_shapes.rs"]
mod beef_shapes;
use beef_shapes::{atomic, beef, bump_of, id, varint, Entry, V2};

const NOW: u32 = 967_896;
const MTP: u32 = 1_700_000_000;
const OP_TRUE: &[u8] = &[0x51];
const OP_FALSE: &[u8] = &[0x00];
const CONFISCATION: &[u8] = &[0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x78];

/// Headers that carry every root.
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

/// A transaction spending `coin` with no script.
fn raw_tx(coin: ([u8; 32], u32), outputs: &[(u64, &[u8])]) -> Vec<u8> {
    let mut o = 1u32.to_le_bytes().to_vec();
    o.push(1);
    o.extend_from_slice(&coin.0);
    o.extend_from_slice(&coin.1.to_le_bytes());
    o.push(0);
    o.extend_from_slice(&u32::MAX.to_le_bytes());
    varint(outputs.len() as u64, &mut o);
    for (sats, lock) in outputs {
        o.extend_from_slice(&sats.to_le_bytes());
        varint(lock.len() as u64, &mut o);
        o.extend_from_slice(lock);
    }
    o.extend_from_slice(&[0; 4]);
    o
}

/// A payment: its BUMPs, the entries before the subject, and the subject.
struct Payment(Vec<Vec<u8>>, Vec<Entry>, Vec<u8>);

/// The subject spends the second output of a confiscation transaction
/// proven at `height`, locked by `lock`.
fn over_a_proven_one(height: u32, lock: &[u8]) -> Payment {
    let made = raw_tx(([0xAB; 32], 0), &[(0, CONFISCATION), (1_000, lock)]);
    let subject = raw_tx((id(&made), 1), &[(900, OP_TRUE)]);
    Payment(
        vec![bump_of(u64::from(height), id(&made))],
        vec![Entry::Proven(0, made)],
        subject,
    )
}

/// The subject is a confiscation transaction itself, over an ordinary proven
/// coin locked by `lock`.
fn one_of_its_own(lock: &[u8]) -> Payment {
    let coin = raw_tx(([0xAB; 32], 0), &[(1_000, lock), (0, OP_TRUE)]);
    let subject = raw_tx((id(&coin), 0), &[(0, CONFISCATION), (900, OP_TRUE)]);
    Payment(
        vec![bump_of(u64::from(NOW - 500), id(&coin))],
        vec![Entry::Proven(0, coin)],
        subject,
    )
}

/// The code, the cause, the input and the message a caller reads.
fn read(e: &Error) -> (String, String, Option<u64>, String) {
    let wire = rpc_error(serde_json::json!(1), e);
    let error = &wire["error"];
    let text = |v: &serde_json::Value| v.as_str().unwrap_or("").to_string();
    let data = &error["data"];
    let message = text(&error["message"]).replace(&text(&data["txid"]), "{t}");
    (
        text(&data["code"]),
        text(&data["cause"]),
        data["input"].as_u64(),
        message,
    )
}

/// The refusal at the inline door, at rest, and `processAction`'s judgment;
/// `None`: taken.
type Answers = (Option<Error>, Option<Error>, Option<SendJudgment>);

fn doors(Payment(bumps, entries, subject): &Payment, tip: Option<u32>) -> Answers {
    let tip = tip.map(|h| ChainTip::new(h, MTP));
    let stored = beef(V2, bumps, entries);
    let mut all = entries.clone();
    all.push(Entry::Raw(subject.clone()));
    let bytes = atomic(id(subject), &beef(V2, bumps, &all));
    let held = TipFrom::Held(tip);
    let inline = block_on(inline_script_check(
        &bytes,
        "the subject",
        Some(&EveryRoot),
        Roots::Checked,
        held,
    ));
    let rest = block_on(read_at_rest(
        &mut SliceSource(&bytes),
        Some(&EveryRoot),
        bytes.len() as u64,
        Roots::Checked,
        held,
    ));
    let sent = block_on(judgment_before_send(&stored, subject, &NodeWord::at(tip)));
    (inline.err(), rest.err().map(Error::from), sent)
}

/// Spent before the block it matures for: refused at both payment doors and
/// not sent; at that block and after it, taken.
#[test]
fn a_confiscation_spent_before_its_time_is_refused() {
    // The next block is NOW + 1: 1,000 deep there at NOW - 999.
    let early = over_a_proven_one(NOW - 998, OP_TRUE);
    let words = format!(
        "a confiscation transaction of height {} not matured for the next block",
        NOW - 998
    );
    let (inline, rest, sent) = doors(&early, Some(NOW));
    let Some(SendJudgment::Refused(sent)) = sent else {
        panic!("processAction: {sent:?}; inline {inline:?}; at rest {rest:?}");
    };
    for (door, e, says) in [
        (
            "inline",
            inline,
            format!("internalize: the local script check refuses the subject: input 0 of {{t}} does not spend ({words})"),
        ),
        (
            "at rest",
            rest,
            format!("the BEEF at rest is refused at offset 168: input 0 of {{t}} does not spend ({words})"),
        ),
        (
            "processAction",
            Some(sent),
            format!("processAction: input 0 of {{t}} does not spend ({words})"),
        ),
    ] {
        let e = e.unwrap_or_else(|| panic!("{door}: taken"));
        assert_eq!(
            read(&e),
            ("ERR_SPEND_REFUSED".into(), String::new(), Some(0), says),
            "{door}"
        );
    }

    let grown = over_a_proven_one(NOW - 999, OP_TRUE);
    let (inline, rest, sent) = doors(&grown, Some(NOW));
    assert!(inline.is_none(), "{inline:?}");
    assert!(rest.is_none(), "{rest:?}");
    assert!(matches!(sent, Some(SendJudgment::Taken)), "{sent:?}");
}

/// With no chain tip its age is not known: the payment is not judged, and
/// `processAction` sends as it does for a coinbase.
#[test]
fn with_no_tip_a_confiscations_age_is_not_judged() {
    let (inline, rest, sent) = doors(&over_a_proven_one(NOW - 5_000, OP_TRUE), None);
    for e in [inline, rest] {
        let (code, cause, input, _) = read(&e.expect("not judged"));
        assert_eq!(
            (code.as_str(), cause.as_str(), input),
            ("ERR_NOT_JUDGED", "needsTip", Some(0))
        );
    }
    assert!(matches!(sent, Some(SendJudgment::NotJudged(_))), "{sent:?}");
}

/// One the payment makes and does not prove is not judged, whatever its
/// scripts say.
#[test]
fn a_confiscation_the_payment_does_not_prove_is_not_judged() {
    for lock in [OP_TRUE, OP_FALSE] {
        let (inline, rest, sent) = doors(&one_of_its_own(lock), Some(NOW));
        for e in [inline, rest] {
            let (code, cause, _, _) = read(&e.expect("not judged"));
            assert_eq!((code.as_str(), cause.as_str()), ("ERR_NOT_JUDGED", "other"));
        }
        assert!(matches!(sent, Some(SendJudgment::NotJudged(_))), "{sent:?}");
    }
}
