//! Messages of the typed refusals of a payment, word for word: one table,
//! each row a code, its cause, the door and the message a caller reads.
//!
//! A message is part of the wire: a caller on the reference's client is given
//! it and nothing else. One in this table changes only with it and a
//! changelog line. `{t}` stands for the transaction the refusal names
//! (`data.txid`), `{mined}` for another. A refusal of the bytes has no code: it
//! says what the bytes are not, and never that a new payment may be asked for.

use bsv_sdk::transaction::beef_stream::ChainTip;
use rust_wallet_infra::beef_at_rest::{read_at_rest, AtRestError, Roots, SliceSource, TipFrom};
use rust_wallet_infra::door::bounds::{bound_response, MAX_RESPONSE_BYTES};
use rust_wallet_infra::door::errors::rpc_error;
use rust_wallet_infra::door::payment;
use rust_wallet_infra::error::Error;
use rust_wallet_infra::node_word::NodeWord;
use rust_wallet_infra::services::chaintracker::HeaderService;
use rust_wallet_infra::storage::internalize_action::{inline_script_check, tx_refused_error};
use rust_wallet_infra::storage::tracker_rule::{judgment_before_send, SendJudgment};

#[path = "support/beef_shapes.rs"]
mod beef_shapes;
use beef_shapes::{atomic, beef, bump_of, id, varint, Entry, V2};

const NOW: u32 = 967_896;
const MTP: u32 = 1_700_000_000;
const FINAL: u32 = u32::MAX;
/// 21,000,000 coins in satoshis: the most a transaction's inputs are worth.
const MAX_MONEY: u64 = 2_100_000_000_000_000;
const OP_TRUE: &[u8] = &[0x51];
const OP_FALSE: &[u8] = &[0x00];
/// `OP_2 OP_2MUL OP_4 OP_EQUAL`: runs only for a coin after Chronicle.
const NEWER_ONLY: &[u8] = &[0x52, 0x8d, 0x54, 0x87];

/// Headers that carry every root, and serve no tip of their own.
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

/// A transaction spending each `(prev, vout)` of `inputs` with no script.
fn raw_tx(
    inputs: &[([u8; 32], u32)],
    sequence: u32,
    outputs: &[(u64, &[u8])],
    lock: u32,
) -> Vec<u8> {
    let mut o = 1u32.to_le_bytes().to_vec();
    varint(inputs.len() as u64, &mut o);
    for (prev, vout) in inputs {
        o.extend_from_slice(prev);
        o.extend_from_slice(&vout.to_le_bytes());
        // A coinbase's input carries a script; any other's is empty.
        let script: &[u8] = if *prev == [0; 32] { &[3, 1, 2, 3] } else { &[] };
        varint(script.len() as u64, &mut o);
        o.extend_from_slice(script);
        o.extend_from_slice(&sequence.to_le_bytes());
    }
    varint(outputs.len() as u64, &mut o);
    for (sats, lock) in outputs {
        o.extend_from_slice(&sats.to_le_bytes());
        varint(lock.len() as u64, &mut o);
        o.extend_from_slice(lock);
    }
    o.extend_from_slice(&lock.to_le_bytes());
    o
}

/// A payment: a creator proven at `proven`, `between` (when given) an unproven
/// transaction that spends it and makes the coin, and the subject.
struct Payment {
    from: ([u8; 32], u32),
    proven: u32,
    /// The coin's lock, and whether an unproven transaction makes it.
    coin: Vec<u8>,
    unproven: bool,
    vout: u32,
    pays: (u64, Vec<u8>),
    sequence: u32,
    lock_time: u32,
}

/// An ordinary payment of a coin proven 500 blocks back.
fn ordinary() -> Payment {
    Payment {
        from: ([0xAB; 32], 0),
        proven: NOW - 500,
        coin: OP_TRUE.to_vec(),
        unproven: false,
        vout: 0,
        pays: (900, OP_TRUE.to_vec()),
        sequence: FINAL,
        lock_time: 0,
    }
}

/// What a payment carries: its BUMPs, the entries before the subject, and
/// the subject.
type Parts = (Vec<Vec<u8>>, Vec<Entry>, Vec<u8>);

fn parts_of(p: &Payment) -> Parts {
    let first: &[u8] = if p.unproven { OP_TRUE } else { &p.coin };
    let creator = raw_tx(&[p.from], FINAL, &[(1_000, first), (0, OP_TRUE)], 0);
    let mut coin = id(&creator);
    let bumps = vec![bump_of(u64::from(p.proven), coin)];
    let mut entries = vec![Entry::Proven(0, creator)];
    if p.unproven {
        let between = raw_tx(&[(coin, 0)], FINAL, &[(1_000, &p.coin)], 0);
        coin = id(&between);
        entries.push(Entry::Raw(between));
    }
    let subject = raw_tx(
        &[(coin, p.vout)],
        p.sequence,
        &[(p.pays.0, &p.pays.1)],
        p.lock_time,
    );
    (bumps, entries, subject)
}

fn atomic_of((bumps, mut entries, subject): Parts) -> Vec<u8> {
    entries.push(Entry::Raw(subject.clone()));
    atomic(id(&subject), &beef(V2, &bumps, &entries))
}

fn bytes_of(p: &Payment) -> Vec<u8> {
    atomic_of(parts_of(p))
}

/// The ordinary payment with its creator given by its id alone, the
/// creator's proof carried.
fn parent_by_id_alone() -> Vec<u8> {
    let (bumps, entries, subject) = parts_of(&ordinary());
    let ids = entries.iter().map(|e| match e {
        Entry::Proven(_, raw) | Entry::Raw(raw) => Entry::TxidOnly(id(raw)),
        other => other.clone(),
    });
    atomic_of((bumps, ids.collect(), subject))
}

/// A payment of two coins, each of `sats` under `lock`, each the first
/// output of a proven creator of its own.
fn two_coins(sats: u64, lock: &[u8]) -> Vec<u8> {
    let creators = [0xABu8, 0xAC].map(|from| raw_tx(&[([from; 32], 0)], FINAL, &[(sats, lock)], 0));
    let coins: Vec<_> = creators.iter().map(|c| (id(c), 0)).collect();
    let bumps = vec![
        bump_of(u64::from(NOW - 500), coins[0].0),
        bump_of(u64::from(NOW - 501), coins[1].0),
    ];
    let [first, second] = creators;
    let entries = vec![Entry::Proven(0, first), Entry::Proven(1, second)];
    let subject = raw_tx(&coins, FINAL, &[(900, OP_TRUE)], 0);
    atomic_of((bumps, entries, subject))
}

/// The ordinary payment, and a transaction it does not rest on that spends
/// the coin it spends, written ahead of the subject.
fn beside_a_stranger() -> Vec<u8> {
    let (bumps, mut entries, subject) = parts_of(&ordinary());
    let coin = txid_of(&entries[0]);
    entries.push(Entry::Raw(raw_tx(
        &[(coin, 0)],
        FINAL,
        &[(800, OP_TRUE)],
        0,
    )));
    atomic_of((bumps, entries, subject))
}

/// The ordinary payment, and a mined transaction that spends its coin too.
fn beside_a_mined_spender() -> Vec<u8> {
    let (mut bumps, mut entries, subject) = parts_of(&ordinary());
    let spender = raw_tx(&[(txid_of(&entries[0]), 0)], FINAL, &[(800, OP_TRUE)], 0);
    bumps.push(bump_of(u64::from(NOW - 400), id(&spender)));
    entries.push(Entry::Proven(1, spender));
    atomic_of((bumps, entries, subject))
}

/// A payment over a transaction whose script fails, which a proven one also
/// paid from spends.
fn over_a_mined_one() -> Vec<u8> {
    let creator = raw_tx(&[([0xAB; 32], 0)], FINAL, &[(1_000, OP_FALSE)], 0);
    let two = [(400, OP_TRUE), (400, OP_TRUE)];
    let parent = raw_tx(&[(id(&creator), 0)], FINAL, &two, 0);
    let above = raw_tx(&[(id(&parent), 0)], FINAL, &[(300, OP_TRUE)], 0);
    let coins = [(id(&parent), 1), (id(&above), 0)];
    let subject = raw_tx(&coins, FINAL, &[(500, OP_TRUE)], 0);
    let bumps = vec![
        bump_of(u64::from(NOW - 500), id(&creator)),
        bump_of(u64::from(NOW - 400), id(&above)),
    ];
    let entries = vec![
        Entry::Proven(0, creator),
        Entry::Raw(parent),
        Entry::Proven(1, above),
    ];
    atomic_of((bumps, entries, subject))
}

/// The ordinary payment, its creator left out of what it carries, and
/// `beside` in its place: a proof of another transaction, and that one or the
/// creator's id alone.
fn without_its_parent(by_id: bool, a_proof: bool) -> Vec<u8> {
    let (_, entries, subject) = parts_of(&ordinary());
    let other = raw_tx(&[([0xAC; 32], 0)], FINAL, &[(700, OP_TRUE)], 0);
    let bumps = a_proof.then(|| bump_of(u64::from(NOW - 300), id(&other)));
    let parent = by_id.then(|| Entry::TxidOnly(txid_of(&entries[0])));
    atomic_of((
        bumps.into_iter().collect(),
        parent.into_iter().collect(),
        subject,
    ))
}

/// The inline door's refusals of a payment that is not whole, given ahead of
/// its judgment: where some proof is carried and roots are checked, and else.
fn not_whole_inline(strict: &[u8], other: &[u8]) -> [(&'static str, Error); 2] {
    use bsv_sdk::transaction::{Beef, Transaction};
    use rust_wallet_infra::storage::beef_verification::verify_beef;
    use rust_wallet_infra::storage::internalize_action::{
        unproven_subject_lacks_a_parent, VALID_ATOMIC_BEEF_TEXT,
    };
    use rust_wallet_infra::types::BeefVerificationMode::Strict;
    let mut beef = Beef::from_binary(strict).unwrap();
    let first = block_on(verify_beef(&mut beef, None, Strict, &Default::default()));
    let mut beef = Beef::from_binary(other).unwrap();
    block_on(verify_beef(&mut beef, None, Strict, &Default::default())).expect("no proof to check");
    let subject = beef.atomic_txid.unwrap();
    let parents: Vec<_> = {
        let entry = beef.find_txid(subject).unwrap();
        let subject: &Transaction = entry.tx().unwrap();
        let spends = subject.inputs().iter();
        spends.map(|i| i.get_source_txid().unwrap()).collect()
    };
    assert!(unproven_subject_lacks_a_parent(&beef, subject, &parents));
    [
        ("inline", first.expect_err("its structure is refused")),
        (
            "inline",
            Error::ValidationError(VALID_ATOMIC_BEEF_TEXT.to_string()),
        ),
    ]
}

/// A payment of more transactions than a judgment holds a record of, whose
/// last script fails.
fn past_the_record() -> Vec<u8> {
    let (bumps, mut entries, _) = parts_of(&ordinary());
    let mut last = txid_of(&entries[0]);
    for n in 1..=17_000 {
        let lock = if n == 17_000 { OP_FALSE } else { OP_TRUE };
        let link = raw_tx(&[(last, 0)], FINAL, &[(1_000, lock)], 0);
        last = id(&link);
        entries.push(Entry::Raw(link));
    }
    let subject = raw_tx(&[(last, 0)], FINAL, &[(900, OP_TRUE)], 0);
    atomic_of((bumps, entries, subject))
}

/// The txid of an entry written with its bytes.
fn txid_of(entry: &Entry) -> [u8; 32] {
    match entry {
        Entry::Proven(_, raw) | Entry::Raw(raw) => id(raw),
        Entry::TxidOnly(txid) => *txid,
    }
}

/// `processAction`'s refusal of `p` before it is sent, its stored input BEEF
/// carrying what the payment carries.
fn before_a_send(p: &Payment) -> (&'static str, Error) {
    let (bumps, entries, subject) = parts_of(p);
    let word = NodeWord::at(Some(ChainTip::new(NOW, MTP)));
    let stored = beef(V2, &bumps, &entries);
    match block_on(judgment_before_send(
        &stored,
        &subject,
        &word,
        Some(&EveryRoot),
    )) {
        Some(SendJudgment::Refused(e)) => ("processAction", e),
        other => panic!("processAction: {other:?}"),
    }
}

/// The words of `method`'s refusal where its answer passes the response bound:
/// `413`, `-32005`.
fn past_the_response_bound(method: &str) -> Error {
    let past = "x".repeat(MAX_RESPONSE_BYTES as usize + 1);
    let (status, text) = bound_response(past, &serde_json::json!(1), method);
    let answer: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        (status, &answer["error"]["code"]),
        (413, &serde_json::json!(-32005))
    );
    Error::ValidationError(answer["error"]["message"].as_str().unwrap().to_string())
}

/// The refusal of `p` at each door, the tip held at `tip`.
fn refusals(p: &Payment, tip: Option<u32>) -> [(&'static str, Error); 2] {
    refusals_of(&bytes_of(p), tip)
}

/// The refusal of the payment `bytes` at each door, the tip held at `tip`.
fn refusals_of(bytes: &[u8], tip: Option<u32>) -> [(&'static str, Error); 2] {
    let held = TipFrom::Held(tip.map(|h| ChainTip::new(h, MTP)));
    let inline = block_on(inline_script_check(
        bytes,
        "the subject",
        Some(&EveryRoot),
        Roots::Checked,
        held,
    ))
    .expect_err("the inline door refuses it");
    let rest = block_on(read_at_rest(
        || SliceSource(bytes),
        Some(&EveryRoot),
        bytes.len() as u64,
        Roots::Checked,
        held,
    ))
    .expect_err("the at-rest door refuses it");
    [("inline", inline), ("at rest", rest.into())]
}

/// The refusal of `p` at the inline door where no root is checked
/// (`BEEF_VERIFICATION` not strict), so that no proof's height is a floor.
fn unchecked(p: &Payment) -> (&'static str, Error) {
    let held = TipFrom::Held(Some(ChainTip::new(NOW, MTP)));
    let bytes = bytes_of(p);
    let door = inline_script_check(
        &bytes,
        "the subject",
        Some(&EveryRoot),
        Roots::Unchecked,
        held,
    );
    ("inline", block_on(door).expect_err("the door refuses it"))
}

/// `OP_1 <size> OP_NUM2BIN`, `times` (`OP_DUP OP_SHA256 OP_DROP`), `OP_DROP
/// OP_1`: one element of `size` bytes, hashed `times` times, then true.
fn element(size: u32, times: usize) -> Vec<u8> {
    let mut s = vec![0x51, 0x03];
    s.extend_from_slice(&size.to_le_bytes()[..3]);
    s.push(0x80);
    s.extend_from_slice(&[0x76, 0xa8, 0x75].repeat(times));
    s.extend_from_slice(&[0x75, 0x51]);
    s
}

/// What a caller reads: the code, the cause and the message, the transaction
/// the refusal names written `{t}` (one for its size names none).
fn read(e: &Error) -> (String, String, String) {
    let wire = rpc_error(serde_json::json!(1), e);
    let error = &wire["error"];
    assert_eq!(error["code"], -32602, "{wire}");
    let text = |v: &serde_json::Value| v.as_str().unwrap_or("").to_string();
    let code = text(&error["data"]["code"]);
    let mut message = text(&error["message"]);
    if code.is_empty() {
        assert!(error.get("data").is_none(), "{wire}");
        assert!(!message.contains("new payment"), "{wire}");
    } else if code != payment::CODE {
        let t = text(&error["data"]["txid"]);
        assert_eq!(t.len(), 64, "{wire}");
        message = message.replace(&t, "{t}");
    }
    if let Some((before, after)) = message.split_once("a mined transaction, ") {
        assert_eq!(after.find(','), Some(64), "{wire}");
        message = format!("{before}a mined transaction, {{mined}}{}", &after[64..]);
    }
    (code, text(&error["data"]["cause"]), message)
}

/// A finding the walk of a payment makes that the library's verdict does
/// not: no payment is known to give one, so each is written by hand.
fn other(input: Option<u32>, cause: &str) -> [(&'static str, Error); 1] {
    [(
        "at rest",
        AtRestError::NotJudged {
            offset: 48,
            txid: "77".repeat(32),
            input,
            cause: cause.to_string(),
            word: rust_wallet_infra::node_word::OTHER,
        }
        .into(),
    )]
}

#[test]
fn the_messages_in_this_table_are_pinned() {
    use rust_wallet_infra::beef_at_rest::{
        COIN_NOT_CARRIED_TEXT, NOT_PLACED_TEXT, SUBJECT_NOT_PLACED_TEXT,
    };
    let tip = Some(NOW);
    let not_final = 0xFFFF_FFFE;
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend_from_slice(&[7; 20]);
    p2sh.push(0x87);
    let mut met: Vec<(&'static str, Error)> = Vec::new();
    for (p, tip) in [
        (
            Payment {
                coin: OP_FALSE.to_vec(),
                ..ordinary()
            },
            tip,
        ),
        (
            Payment {
                pays: (900, p2sh.clone()),
                ..ordinary()
            },
            tip,
        ),
        (
            Payment {
                pays: (1_001, OP_TRUE.to_vec()),
                ..ordinary()
            },
            tip,
        ),
        (
            Payment {
                vout: 5,
                ..ordinary()
            },
            tip,
        ),
        (
            Payment {
                sequence: not_final,
                lock_time: NOW + 1,
                ..ordinary()
            },
            tip,
        ),
        (
            Payment {
                from: ([0; 32], u32::MAX),
                proven: NOW + 1 - 99,
                ..ordinary()
            },
            tip,
        ),
        (
            Payment {
                proven: 600_000,
                ..ordinary()
            },
            tip,
        ),
        (
            Payment {
                proven: 600_000,
                unproven: true,
                ..ordinary()
            },
            tip,
        ),
        (
            Payment {
                proven: 700_000,
                unproven: true,
                coin: NEWER_ONLY.to_vec(),
                ..ordinary()
            },
            tip,
        ),
        (
            Payment {
                coin: element(3_999_900, 540),
                ..ordinary()
            },
            tip,
        ),
        (
            Payment {
                coin: element(8_000_000 - 31, 0),
                ..ordinary()
            },
            tip,
        ),
        (
            Payment {
                sequence: not_final,
                lock_time: NOW,
                ..ordinary()
            },
            None,
        ),
        (
            Payment {
                from: ([0; 32], u32::MAX),
                proven: NOW - 200,
                ..ordinary()
            },
            None,
        ),
    ] {
        met.extend(refusals(&p, tip));
    }
    met.push(unchecked(&Payment {
        unproven: true,
        ..ordinary()
    }));
    met.extend(other(None, SUBJECT_NOT_PLACED_TEXT));
    met.extend(other(Some(1), NOT_PLACED_TEXT));
    met.extend(other(Some(1), COIN_NOT_CARRIED_TEXT));
    for refusal in ["invalidTx", "doubleSpend", "aborted", "unrecorded"] {
        met.push(("both", tx_refused_error(&"77".repeat(32), refusal)));
    }
    met.extend(refusals_of(&parent_by_id_alone(), tip));
    met.extend(refusals_of(
        &two_coins(1_000, &element(3_999_900, 300)),
        tip,
    ));
    met.extend(refusals_of(&two_coins(MAX_MONEY, OP_TRUE), tip));
    // Over the door's byte bound: its size known, and past it as it is read.
    met.push(("both", payment::admit(614_401, 614_400).unwrap_err()));
    let (size, budget) = (None, 614_400);
    met.push(("both", Error::PaymentSize { size, budget }));
    for p in [
        Payment {
            coin: OP_FALSE.to_vec(),
            ..ordinary()
        },
        Payment {
            sequence: not_final,
            lock_time: NOW + 1,
            ..ordinary()
        },
        Payment {
            from: ([0; 32], u32::MAX),
            proven: NOW + 1 - 99,
            ..ordinary()
        },
    ] {
        met.push(before_a_send(&p));
    }
    // One input past the transaction's bound: its coin is read in two eras.
    met.extend(refusals(
        &Payment {
            proven: 700_000,
            unproven: true,
            coin: element(3_999_900, 300),
            ..ordinary()
        },
        tip,
    ));
    met.extend(refusals_of(&beside_a_stranger(), tip));
    // No root checked, and the eras read the coin differently.
    met.push(unchecked(&Payment {
        proven: 700_000,
        unproven: true,
        coin: NEWER_ONLY.to_vec(),
        ..ordinary()
    }));
    met.extend(refusals_of(&beside_a_mined_spender(), tip));
    met.extend(refusals_of(&over_a_mined_one(), tip));
    met.extend(refusals(
        &Payment {
            proven: 600_000,
            pays: (900, p2sh),
            ..ordinary()
        },
        tip,
    ));
    met.extend(refusals_of(&past_the_record(), tip));
    // A payment that is not whole: a parent not carried, and one given by its
    // id alone that no proof carries.
    met.extend(refusals_of(&without_its_parent(false, false), tip));
    let [_, at_rest] = refusals_of(&without_its_parent(true, true), tip);
    met.push(at_rest);
    met.extend(not_whole_inline(
        &without_its_parent(true, true),
        &without_its_parent(true, false),
    ));
    // An answer past the response bound, whose text a listing completes.
    for method in ["listOutputs", "listActions", "getBeefForTxid"] {
        met.push((method, past_the_response_bound(method)));
    }
    let table: &[(&str, &str, &str, &str)] = &[
        ("ERR_SPEND_REFUSED", "", "inline", "internalize: the local script check refuses the subject: input 0 of {t} does not spend (Script(\"The top stack element must be truthy after script evaluation.\"))"),
        ("ERR_SPEND_REFUSED", "", "at rest", "the BEEF at rest is refused at offset 162: input 0 of {t} does not spend (Script(\"The top stack element must be truthy after script evaluation.\"))"),
        ("ERR_SPEND_REFUSED", "", "inline", "internalize: the local script check refuses the subject: {t} does not spend (P2shOutput { vout: 0 })"),
        ("ERR_SPEND_REFUSED", "", "at rest", "the BEEF at rest is refused at offset 204: {t} does not spend (P2shOutput { vout: 0 })"),
        ("ERR_SPEND_REFUSED", "", "inline", "internalize: the local script check refuses the subject: {t} does not spend (CreatesValue)"),
        ("ERR_SPEND_REFUSED", "", "at rest", "the BEEF at rest is refused at offset 157: {t} does not spend (CreatesValue)"),
        ("ERR_SPEND_REFUSED", "", "inline", "internalize: the local script check refuses the subject: input 0 of {t} does not spend (OutputNotAvailable { vout: 5 })"),
        ("ERR_SPEND_REFUSED", "", "at rest", "the BEEF at rest is refused at offset 162: input 0 of {t} does not spend (OutputNotAvailable { vout: 5 })"),
        ("ERR_NOT_FINAL", "", "inline", "internalize: the local script check refuses the subject: {t} is not final for the next block (lock time 967897)"),
        ("ERR_NOT_FINAL", "", "at rest", "the BEEF at rest is refused at offset 157: {t} is not final for the next block (lock time 967897)"),
        ("ERR_IMMATURE_COINBASE", "", "inline", "internalize: the local script check refuses the subject: input 0 of {t} spends a coinbase of height 967798 not matured for the next block"),
        ("ERR_IMMATURE_COINBASE", "", "at rest", "the BEEF at rest is refused at offset 166: input 0 of {t} spends a coinbase of height 967798 not matured for the next block"),
        ("ERR_NOT_JUDGED", "beforeGenesis", "inline", "internalize: the local script check refuses the subject: input 0 of {t} is not judged (coin height 600000 is before Genesis height 620538.)"),
        ("ERR_NOT_JUDGED", "beforeGenesis", "at rest", "the BEEF at rest is declined at offset 162: input 0 of {t} is not judged (coin height 600000 is before Genesis height 620538.); not judged invalid"),
        ("ERR_NOT_JUDGED", "beforeGenesis", "inline", "internalize: the local script check refuses the subject: input 0 of {t} is not judged (coin height 600000 is before Genesis height 620538.)"),
        ("ERR_NOT_JUDGED", "beforeGenesis", "at rest", "the BEEF at rest is declined at offset 162: input 0 of {t} is not judged (coin height 600000 is before Genesis height 620538.); not judged invalid"),
        ("ERR_NOT_JUDGED", "coinEraUnsettled", "inline", "internalize: the local script check refuses the subject: input 0 of {t} is not judged (the coin's creator is not proven and the eras its height can lie in read the coin differently: present the creator's proof, or present the payment again once the creator is mined)"),
        ("ERR_NOT_JUDGED", "coinEraUnsettled", "at rest", "the BEEF at rest is declined at offset 222: input 0 of {t} is not judged (the coin's creator is not proven and the eras its height can lie in read the coin differently: present the creator's proof, or present the payment again once the creator is mined); not judged invalid"),
        ("ERR_NOT_JUDGED", "workBudget", "inline", "internalize: the local script check refuses the subject: input 0 of {t} is not judged (exceeded work budget 2147483648 units after 2143948013 units of work.)"),
        ("ERR_NOT_JUDGED", "workBudget", "at rest", "the BEEF at rest is declined at offset 1791: input 0 of {t} is not judged (exceeded work budget 2147483648 units after 2143948013 units of work.); not judged invalid"),
        ("ERR_NOT_JUDGED", "memoryBudget", "inline", "internalize: the local script check refuses the subject: input 0 of {t} is not judged (Stack memory usage has exceeded 8000000 bytes)"),
        ("ERR_NOT_JUDGED", "memoryBudget", "at rest", "the BEEF at rest is declined at offset 169: input 0 of {t} is not judged (Stack memory usage has exceeded 8000000 bytes); not judged invalid"),
        ("ERR_NOT_JUDGED", "needsTip", "inline", "internalize: the local script check refuses the subject: {t} cannot be judged without the mining tip (Finality); not judged"),
        ("ERR_NOT_JUDGED", "needsTip", "at rest", "the BEEF at rest is declined at offset 157: {t} cannot be judged without the mining tip (Finality); not judged invalid"),
        ("ERR_NOT_JUDGED", "needsTip", "inline", "internalize: the local script check refuses the subject: input 0 of {t} cannot be judged without the mining tip (CoinbaseMaturity); not judged"),
        ("ERR_NOT_JUDGED", "needsTip", "at rest", "the BEEF at rest is declined at offset 166: input 0 of {t} cannot be judged without the mining tip (CoinbaseMaturity); not judged invalid"),
        ("ERR_NOT_JUDGED", "beforeGenesis", "inline", "internalize: the local script check refuses the subject: input 0 of {t} is not judged (the coin's creator is not proven and its height can lie before Genesis: present the creator's proof)"),
        ("ERR_NOT_JUDGED", "other", "at rest", "the BEEF at rest is declined at offset 48: {t} is not judged (the walk of the payment's transactions did not place the subject the verifier took); not judged invalid"),
        ("ERR_NOT_JUDGED", "other", "at rest", "the BEEF at rest is declined at offset 48: input 1 of {t} is not judged (the walk of the payment's transactions could not place this transaction: the creator this input names has no output left); not judged invalid"),
        ("ERR_NOT_JUDGED", "other", "at rest", "the BEEF at rest is declined at offset 48: input 1 of {t} is not judged (the coin's output is not in the payment); not judged invalid"),
        ("ERR_TX_REFUSED", "", "both", "Transaction {t} was refused at this time. The payment is on record and may still be credited: present the same payment again, and do not pay a second time."),
        ("ERR_TX_REFUSED", "", "both", "Transaction {t} was refused at this time. The payment is on record and may still be credited: present the same payment again, and do not pay a second time."),
        ("ERR_TX_REFUSED", "", "both", "The sending of transaction {t} was ended here before the network was known to take it. The payment is on record and may still be credited: present the same payment again, and do not pay a second time."),
        ("ERR_TX_REFUSED", "", "both", "Transaction {t} is not taken at this time, and this answer carries no reason. The payment is on record and may still be credited: present the same payment again, and do not pay a second time."),
        ("ERR_NOT_JUDGED", "other", "inline", "internalize: the local script check refuses the subject: input 0 of {t} is not judged (the input's parent was read by its id alone and the payment was not judged: present the same payment again with that parent's bytes, naming its proof, ahead of the transaction that spends it (for a parent of 64 bytes, its own ancestry too), and do not pay a second time)"),
        ("ERR_NOT_JUDGED", "other", "at rest", "the BEEF at rest is declined at offset 122: input 0 of {t} is not judged (the input's parent was read by its id alone and the payment was not judged: present the same payment again with that parent's bytes, naming its proof, ahead of the transaction that spends it (for a parent of 64 bytes, its own ancestry too), and do not pay a second time); not judged invalid"),
        ("ERR_NOT_JUDGED", "workBudget", "inline", "internalize: the local script check refuses the subject: input 1 of {t} is not judged (judging the transaction exceeded transaction work budget 2147483648 units after 2399941810 units of work)"),
        ("ERR_NOT_JUDGED", "workBudget", "at rest", "the BEEF at rest is declined at offset 2115: input 1 of {t} is not judged (judging the transaction exceeded transaction work budget 2147483648 units after 2399941810 units of work); not judged invalid"),
        ("ERR_SPEND_REFUSED", "", "inline", "internalize: the local script check refuses the subject: input 1 of {t} does not spend (the input's value, or the inputs' total with it, is more than 21,000,000 coins)"),
        ("ERR_SPEND_REFUSED", "", "at rest", "the BEEF at rest is refused at offset 297: input 1 of {t} does not spend (the input's value, or the inputs' total with it, is more than 21,000,000 coins)"),
        ("ERR_PAYMENT_SIZE", "", "both", "Not judged: this payment is 614401 bytes, and this host reads at most 614400 bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block."),
        ("ERR_PAYMENT_SIZE", "", "both", "Not judged: this payment is more than 614400 bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block."),
        ("ERR_SPEND_REFUSED", "", "processAction", "processAction: input 0 of {t} does not spend (Script(\"The top stack element must be truthy after script evaluation.\"))"),
        ("ERR_NOT_FINAL", "", "processAction", "processAction: {t} is not final for the next block (lock time 967897)"),
        ("ERR_IMMATURE_COINBASE", "", "processAction", "processAction: input 0 of {t} spends a coinbase of height 967798 not matured for the next block"),
        ("ERR_NOT_JUDGED", "workBudget", "inline", "internalize: the local script check refuses the subject: input 0 of {t} is not judged (judging the transaction exceeded transaction work budget 2147483648 units after 2399941810 units of work)"),
        ("ERR_NOT_JUDGED", "workBudget", "at rest", "the BEEF at rest is declined at offset 1133: input 0 of {t} is not judged (judging the transaction exceeded transaction work budget 2147483648 units after 2399941810 units of work); not judged invalid"),
        ("ERR_NOT_JUDGED", "other", "inline", "internalize: the local script check refuses the subject: {t} is not judged (the payment does not rest on this transaction, and the payment was not judged: present the same payment again with only what it rests on, each line ending at its first proven transaction, and do not pay a second time)"),
        ("ERR_NOT_JUDGED", "other", "at rest", "the BEEF at rest is declined at offset 157: {t} is not judged (the payment does not rest on this transaction, and the payment was not judged: present the same payment again with only what it rests on, each line ending at its first proven transaction, and do not pay a second time); not judged invalid"),
        ("ERR_NOT_JUDGED", "coinEraUnsettled", "inline", "internalize: the local script check refuses the subject: input 0 of {t} is not judged (the coin's creator is not proven and the eras its height can lie in read the coin differently: present the creator's proof, or present the payment again once the creator is mined)"),
        ("ERR_SPEND_REFUSED", "", "inline", "internalize: the local script check refuses the subject: input 0 of {t} does not spend (a mined transaction, {mined}, spent this coin)"),
        ("ERR_SPEND_REFUSED", "", "at rest", "the BEEF at rest is refused at offset 266: input 0 of {t} does not spend (a mined transaction, {mined}, spent this coin)"),
        ("ERR_NOT_JUDGED", "other", "inline", "internalize: the local script check refuses the subject: {t} is not judged (a rule for transactions not yet mined refuses this one, and the bundle's own proofs show it is mined: the payment was not judged: present the same payment again with this transaction's own proof and only what the payment rests on, and do not pay a second time)"),
        ("ERR_NOT_JUDGED", "other", "at rest", "the BEEF at rest is declined at offset 193: {t} is not judged (a rule for transactions not yet mined refuses this one, and the bundle's own proofs show it is mined: the payment was not judged: present the same payment again with this transaction's own proof and only what the payment rests on, and do not pay a second time); not judged invalid"),
        ("ERR_NOT_JUDGED", "beforeGenesis", "inline", "internalize: the local script check refuses the subject: {t} is not judged (this transaction is not proven and its height can lie before Genesis, where its pay-to-script-hash output is allowed: the payment was not judged: present the same payment again with this transaction's own proof, and do not pay a second time)"),
        ("ERR_NOT_JUDGED", "beforeGenesis", "at rest", "the BEEF at rest is declined at offset 204: {t} is not judged (this transaction is not proven and its height can lie before Genesis, where its pay-to-script-hash output is allowed: the payment was not judged: present the same payment again with this transaction's own proof, and do not pay a second time); not judged invalid"),
        ("ERR_NOT_JUDGED", "other", "inline", "internalize: the local script check refuses the subject: input 0 of {t} is not judged (a spend here is refused, and the bundle carries more than this server holds of one beside its judgment, so the payment was not judged: present the same payment again with only what it rests on, each line ending at its first proven transaction, and do not pay a second time)"),
        ("ERR_NOT_JUDGED", "other", "at rest", "the BEEF at rest is declined at offset 1054164: input 0 of {t} is not judged (a spend here is refused, and the bundle carries more than this server holds of one beside its judgment, so the payment was not judged: present the same payment again with only what it rests on, each line ending at its first proven transaction, and do not pay a second time); not judged invalid"),
        ("", "", "inline", "internalize: the local script check refuses the subject: the payment's bytes are refused at offset 48: InputNamesNoElement (InputNamesNoElement { txid: [142, 230, 255, 208, 138, 255, 114, 152, 203, 198, 226, 22, 247, 183, 48, 238, 74, 175, 34, 138, 53, 114, 230, 65, 83, 107, 143, 89, 243, 213, 179, 89] })"),
        ("", "", "at rest", "the BEEF at rest is refused at offset 48: InputNamesNoElement (InputNamesNoElement { txid: [142, 230, 255, 208, 138, 255, 114, 152, 203, 198, 226, 22, 247, 183, 48, 238, 74, 175, 34, 138, 53, 114, 230, 65, 83, 107, 143, 89, 243, 213, 179, 89] })"),
        ("", "", "at rest", "the BEEF at rest is refused at offset 84: StubNotProven (StubNotProven { txid: [142, 230, 255, 208, 138, 255, 114, 152, 203, 198, 226, 22, 247, 183, 48, 238, 74, 175, 34, 138, 53, 114, 230, 65, 83, 107, 143, 89, 243, 213, 179, 89] })"),
        ("", "", "inline", "BEEF structure is invalid: missing inputs or broken proof chain"),
        ("", "", "inline", "The tx parameter must be valid AtomicBEEF"),
        ("", "", "listOutputs", "The requested response exceeds the configured service limit. Ask for fewer outputs a call, by limit and offset."),
        ("", "", "listActions", "The requested response exceeds the configured service limit. Ask for fewer actions a call, by limit and offset."),
        ("", "", "getBeefForTxid", "The requested response exceeds the configured service limit."),
    ];
    let met: Vec<(String, String, &str, String)> = met
        .iter()
        .map(|(door, e)| {
            let (code, cause, message) = read(e);
            (code, cause, *door, message)
        })
        .collect();
    for (code, cause, door, message) in &met {
        println!("ROW ({code:?}, {cause:?}, {door:?}, {message:?}),");
    }
    assert_eq!(met.len(), table.len());
    let differ: Vec<String> = met
        .iter()
        .zip(table)
        .map(|(m, row)| ((m.0.as_str(), m.1.as_str(), m.2, m.3.as_str()), *row))
        .filter(|(m, row)| m != row)
        .map(|(m, row)| format!("met {m:?}\nnot {row:?}"))
        .collect();
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// A refusal that names no transaction carries no `txid`, never an empty
/// one, and its words speak of the payment.
#[test]
fn a_refusal_that_names_no_transaction_carries_no_txid() {
    let refusal = AtRestError::NotJudged {
        offset: 0,
        txid: String::new(),
        input: None,
        cause: "a cause".to_string(),
        word: rust_wallet_infra::node_word::OTHER,
    };
    let data = refusal.wire_data().expect("a typed refusal");
    assert_eq!(data["code"], "ERR_NOT_JUDGED");
    assert_eq!(data["cause"], "other");
    assert!(data.get("txid").is_none(), "{data}");
    assert_eq!(
        refusal.verdict_words(),
        "the payment is not judged (a cause)"
    );
}
