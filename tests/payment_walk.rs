//! A payment's transactions as both payment doors walk and read them.
//!
//! - `a_payment_written_child_first_is_walked_in_one_pass`: a chain of
//!   unproven transactions over a proven coin, written every child ahead of
//!   its parent: taken at both doors, as written parent first, and the walk
//!   grows with the chain's length alone;
//! - `the_other_readings_read_a_transaction_once`: a subject spending every
//!   output of an unproven parent over a coin proven before Chronicle: each
//!   input read in both eras, taken at both doors, and the readings grow
//!   with the inputs' number alone;
//! - `a_refusal_at_an_unsettled_input_that_is_not_its_script_stands`: an
//!   amount out of range at an input whose coin's era is not settled is that
//!   refusal at both doors;
//! - `a_subject_carried_twice_is_proven_alike_at_both_doors`;
//! - `two_transactions_spending_one_coin_are_refused_in_every_order`;
//! - `a_proof_an_entry_does_not_name_is_waited_on_as_the_library_waits`: a
//!   transaction a BUMP carries, written without naming it, ahead of its
//!   parent: each door answers as for the same set written in the usual
//!   order, whatever the size of the reads;
//! - `a_transaction_carried_again_is_read_once`: a chain over a coin proven
//!   before Chronicle, then its prefixes written again: each transaction's
//!   other readings run once, as for the chain written once.

use std::time::{Duration, Instant};

use bsv_sdk::transaction::beef_stream::ChainTip;
use bsv_sdk::transaction::Beef;
use rust_wallet_infra::beef_at_rest::{
    other_readings_run, read_at_rest, AtRestReading, Roots, TipFrom,
};
use rust_wallet_infra::error::Error;
use rust_wallet_infra::services::chaintracker::HeaderService;
use rust_wallet_infra::storage::internalize_action::inline_script_check;

#[path = "support/beef_shapes.rs"]
mod beef_shapes;
mod support;
use beef_shapes::{atomic, beef, bump_of, id, varint, Entry, V2};
use support::beef_chain::Chunked;

/// A tip after Chronicle.
const NOW: u32 = 967_896;
/// A height after Genesis and before Chronicle.
const OLD: u64 = 700_000;
/// A height after Chronicle.
const NEW: u64 = 950_000;
/// The most satoshis there are (the node's `MAX_MONEY`).
const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// A door's answer: taken, or the refusal's `data.code`.
fn answer(e: Result<(), Error>) -> String {
    match e {
        Ok(()) => "taken".into(),
        Err(Error::Refused { data, .. }) => {
            let code = data["code"].as_str().unwrap_or("no code").to_string();
            match data["cause"].as_str() {
                Some(cause) => format!("{code} {cause}"),
                None => code,
            }
        }
        Err(other) => format!("error {other}"),
    }
}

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

fn tip() -> TipFrom {
    TipFrom::Held(Some(ChainTip::new(NOW, 1_700_000_000)))
}

fn inline(bytes: &[u8]) -> String {
    answer(block_on(inline_script_check(
        bytes,
        "the subject",
        Some(&EveryRoot),
        Roots::Checked,
        tip(),
    )))
}

fn reading(bytes: &[u8]) -> Result<AtRestReading, Error> {
    block_on(read_at_rest(
        &mut Chunked {
            inner: bytes,
            size: 64 * 1024,
        },
        Some(&EveryRoot),
        bytes.len() as u64,
        Roots::Checked,
        tip(),
    ))
    .map_err(Error::from)
}

fn at_rest(bytes: &[u8]) -> String {
    answer(reading(bytes).map(|_| ()))
}

/// Both doors' answers and the time both took.
fn both(bytes: &[u8]) -> ((String, String), Duration) {
    let t = Instant::now();
    let v = (inline(bytes), at_rest(bytes));
    (v, t.elapsed())
}

/// A transaction of version 1, every sequence final, lock time 0: each
/// input empty-unlocked, each output `(satoshis, lock)`.
fn tx(inputs: &[([u8; 32], u32)], outputs: &[(u64, &[u8])]) -> Vec<u8> {
    let mut o = 1u32.to_le_bytes().to_vec();
    varint(inputs.len() as u64, &mut o);
    for (txid, vout) in inputs {
        o.extend_from_slice(txid);
        o.extend_from_slice(&vout.to_le_bytes());
        o.push(0);
        o.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    varint(outputs.len() as u64, &mut o);
    for (sats, lock) in outputs {
        o.extend_from_slice(&sats.to_le_bytes());
        varint(lock.len() as u64, &mut o);
        o.extend_from_slice(lock);
    }
    o.extend_from_slice(&0u32.to_le_bytes());
    o
}

const TRUE: &[u8] = &[0x51];

/// A coin proven at `height` with `outputs` outputs of `sats` each, from a
/// coin outside the BEEF named by `mark`.
fn proven(mark: u8, outputs: usize, sats: u64) -> Vec<u8> {
    tx(&[([mark; 32], 0)], &vec![(sats, TRUE); outputs])
}

/// A proof at a height after Chronicle, then a chain of `n` unproven
/// transactions over it, one input and one output each; `child_first`
/// writes every child ahead of its parent.
fn chain(n: usize, child_first: bool) -> Vec<u8> {
    let p = proven(0xA1, 1, 1_000);
    let mut links = Vec::new();
    let mut prev = id(&p);
    for _ in 0..n {
        let t = tx(&[(prev, 0)], &[(1_000, TRUE)]);
        prev = id(&t);
        links.push(Entry::Raw(t));
    }
    if child_first {
        links.reverse();
    }
    let mut entries = vec![Entry::Proven(0, p.clone())];
    entries.extend(links);
    atomic(prev, &beef(V2, &[bump_of(NEW, id(&p))], &entries))
}

/// The walk of a payment is one step for each transaction and each input,
/// whatever the order on the wire: a chain written child first is taken at
/// both doors, as written parent first, and four times the links cost
/// about four times the time, never the square or the cube of it.
#[test]
fn a_payment_written_child_first_is_walked_in_one_pass() {
    let taken = ("taken".to_string(), "taken".to_string());
    assert_eq!(both(&chain(200, false)).0, taken);
    assert_eq!(both(&chain(200, true)).0, taken);
    let (short, t_short) = both(&chain(1_000, true));
    let (long, t_long) = both(&chain(4_000, true));
    println!("child first: 1,000 links {t_short:?}, 4,000 links {t_long:?}");
    assert_eq!((short, long), (taken.clone(), taken));
    assert!(
        t_long < t_short * 10,
        "4,000 links {t_long:?}, 1,000 links {t_short:?}"
    );
}

/// A proof before Chronicle; an unproven parent over it with `n` outputs;
/// the subject spending them all: each input's coin can lie in either era,
/// so each is read in both.
fn wide(n: usize) -> Vec<u8> {
    let p = proven(0xA2, 1, n as u64);
    let u = tx(&[(id(&p), 0)], &vec![(1, TRUE); n]);
    let inputs: Vec<([u8; 32], u32)> = (0..n as u32).map(|v| (id(&u), v)).collect();
    let s = tx(&inputs, &[(1, TRUE)]);
    let entries = [
        Entry::Proven(0, p.clone()),
        Entry::Raw(u),
        Entry::Raw(s.clone()),
    ];
    atomic(id(&s), &beef(V2, &[bump_of(OLD, id(&p))], &entries))
}

/// The other readings of a transaction read it once, its inputs sharing
/// the reading: four times the inputs cost about four times the time.
#[test]
fn the_other_readings_read_a_transaction_once() {
    let taken = ("taken".to_string(), "taken".to_string());
    let (short, t_short) = both(&wide(1_000));
    let (long, t_long) = both(&wide(4_000));
    println!("unsettled inputs: 1,000 {t_short:?}, 4,000 {t_long:?}");
    assert_eq!((short, long), (taken.clone(), taken));
    assert!(
        t_long < t_short * 10,
        "4,000 inputs {t_long:?}, 1,000 inputs {t_short:?}"
    );
}

/// An amount out of range at an input whose coin's era is not settled: the
/// subject spends a coin proven after Chronicle, then the output of an
/// unproven parent over a coin proven before it, the two together more
/// than there are. The refusal is the amount's, the same in every era, at
/// both doors; the input's script, which passes in both eras, does not
/// settle it.
#[test]
fn a_refusal_at_an_unsettled_input_that_is_not_its_script_stands() {
    let big = MAX_MONEY - 1;
    let q = proven(0xA3, 1, big);
    let p = proven(0xA4, 1, big);
    let u = tx(&[(id(&p), 0)], &[(big, TRUE)]);
    let s = tx(&[(id(&q), 0), (id(&u), 0)], &[(1, TRUE)]);
    let entries = [
        Entry::Proven(0, q.clone()),
        Entry::Proven(1, p.clone()),
        Entry::Raw(u),
        Entry::Raw(s.clone()),
    ];
    let bumps = [bump_of(NEW, id(&q)), bump_of(OLD, id(&p))];
    let bytes = atomic(id(&s), &beef(V2, &bumps, &entries));
    let refused = "ERR_SPEND_REFUSED".to_string();
    assert_eq!(both(&bytes).0, (refused.clone(), refused));
}

/// A subject carried twice, once with its proof's index and once without,
/// in each order: both doors say alike whether it is proven (a BUMP
/// carries its txid), and both take it.
#[test]
fn a_subject_carried_twice_is_proven_alike_at_both_doors() {
    let p = proven(0xA5, 2, 1_000);
    let s = tx(&[(id(&p), 0)], &[(500, TRUE), (400, TRUE)]);
    let bumps = [bump_of(NEW, id(&p)), bump_of(NEW + 1, id(&s))];
    for (name, entries) in [
        (
            "proven copy first",
            vec![
                Entry::Proven(0, p.clone()),
                Entry::Proven(1, s.clone()),
                Entry::Raw(s.clone()),
            ],
        ),
        (
            "unproven copy first",
            vec![
                Entry::Proven(0, p.clone()),
                Entry::Raw(s.clone()),
                Entry::Proven(1, s.clone()),
            ],
        ),
    ] {
        let bundle = beef(V2, &bumps, &entries);
        let bytes = atomic(id(&s), &bundle);
        // The inline door's word: a BUMP of the parsed BEEF carries it.
        let parsed = Beef::from_binary(&bytes).expect("parses");
        let subject = parsed.atomic_txid.expect("atomic");
        let inline_proven = parsed.find_bump(subject).is_some();
        let read = reading(&bytes).expect("taken at rest");
        assert_eq!(read.has_proof, inline_proven, "{name}");
        assert!(read.has_proof, "{name}");
        assert_eq!(inline(&bytes), "taken", "{name}");
    }
}

/// Two transactions of one payment spending the same coin, over a coin
/// proven after Chronicle and over an unproven parent whose era is not
/// settled, written in every order: refused at both doors, never taken.
#[test]
fn two_transactions_spending_one_coin_are_refused_in_every_order() {
    for old in [false, true] {
        let p = proven(0xA6, 1, 1_000);
        let (creator, bumps, mut entries) = if old {
            let u = tx(&[(id(&p), 0)], &[(1_000, TRUE)]);
            (
                id(&u),
                vec![bump_of(OLD, id(&p))],
                vec![Entry::Proven(0, p.clone()), Entry::Raw(u)],
            )
        } else {
            (
                id(&p),
                vec![bump_of(NEW, id(&p))],
                vec![Entry::Proven(0, p.clone())],
            )
        };
        let a = tx(&[(creator, 0)], &[(600, TRUE)]);
        let b = tx(&[(creator, 0)], &[(500, TRUE)]);
        let s = tx(&[(id(&a), 0), (id(&b), 0)], &[(100, TRUE)]);
        let fixed = entries.len();
        entries.extend([Entry::Raw(a), Entry::Raw(b), Entry::Raw(s.clone())]);
        for order in [
            [0, 1, 2],
            [1, 0, 2],
            [2, 1, 0],
            [2, 0, 1],
            [0, 2, 1],
            [1, 2, 0],
        ] {
            let mut written = entries[..fixed].to_vec();
            written.extend(order.iter().map(|k| entries[fixed + k].clone()));
            let bytes = atomic(id(&s), &beef(V2, &bumps, &written));
            let (inline, at_rest) = both(&bytes).0;
            println!("old {old}, order {order:?}: inline {inline}, at rest {at_rest}");
            assert_eq!(inline, "ERR_SPEND_REFUSED", "old {old}, order {order:?}");
            assert_eq!(at_rest, inline, "old {old}, order {order:?}");
        }
    }
}

/// `OP_0 OP_IF OP_VERIF OP_ENDIF OP_1`: passes for a coin after Genesis and
/// before Chronicle (`OP_VERIF` in an unexecuted branch is skipped), fails
/// for a coin after Chronicle (it opens a branch the script never closes).
const OLDER_ONLY: &[u8] = &[0x00, 0x63, 0x65, 0x68, 0x51];

/// The at-rest door with the source read `size` bytes at a time.
fn at_rest_in(bytes: &[u8], size: usize) -> String {
    answer(
        block_on(read_at_rest(
            &mut Chunked { inner: bytes, size },
            Some(&EveryRoot),
            bytes.len() as u64,
            Roots::Checked,
            tip(),
        ))
        .map(|_| ())
        .map_err(Error::from),
    )
}

/// A transaction a BUMP carries, written without naming its BUMP, is
/// unproven where the library reads it: it waits for its parent, and its
/// children with it. Q is proven before Chronicle with an output of 150,000
/// bytes; X spends Q, a BUMP carries X, and X is written with no index; U
/// spends X, its output locked by [`OLDER_ONLY`]; the subject S spends U.
/// Written X, U, S ahead of Q, as written Q first with X's index named, or
/// with X unnamed: not judged at both doors, the readings differ, whatever
/// the size of the reads.
#[test]
fn a_proof_an_entry_does_not_name_is_waited_on_as_the_library_waits() {
    let mut filler = vec![0x00, 0x6a, 0x4e];
    filler.extend_from_slice(&150_000u32.to_le_bytes());
    filler.resize(filler.len() + 150_000, 0);
    let q = tx(&[([0xA7; 32], 0)], &[(1_000, TRUE), (0, &filler)]);
    let x = tx(&[(id(&q), 0)], &[(1_000, TRUE), (0, TRUE)]);
    let u = tx(&[(id(&x), 0)], &[(1_000, OLDER_ONLY), (0, TRUE)]);
    let s = tx(&[(id(&u), 0)], &[(900, TRUE)]);
    let bumps = [bump_of(OLD - 1, id(&q)), bump_of(OLD, id(&x))];
    let unsettled = "ERR_NOT_JUDGED coinEraUnsettled".to_string();
    for (name, entries) in [
        (
            "X, U and S ahead of Q, X unnamed",
            vec![
                Entry::Raw(x.clone()),
                Entry::Raw(u.clone()),
                Entry::Raw(s.clone()),
                Entry::Proven(0, q.clone()),
            ],
        ),
        (
            "Q first, X named",
            vec![
                Entry::Proven(0, q.clone()),
                Entry::Proven(1, x.clone()),
                Entry::Raw(u.clone()),
                Entry::Raw(s.clone()),
            ],
        ),
        (
            "Q first, X unnamed",
            vec![
                Entry::Proven(0, q.clone()),
                Entry::Raw(x.clone()),
                Entry::Raw(u.clone()),
                Entry::Raw(s.clone()),
            ],
        ),
        (
            "X named, U and S ahead of Q",
            vec![
                Entry::Proven(1, x.clone()),
                Entry::Raw(u.clone()),
                Entry::Raw(s.clone()),
                Entry::Proven(0, q.clone()),
            ],
        ),
    ] {
        let bytes = atomic(id(&s), &beef(V2, &bumps, &entries));
        let (got, _) = both(&bytes);
        let small = at_rest_in(&bytes, 97);
        println!(
            "{name}: inline {}, at rest {}, at rest read 97 bytes at a time {small}",
            got.0, got.1
        );
        assert_eq!(got, (unsettled.clone(), unsettled.clone()), "{name}");
        assert_eq!(small, unsettled, "{name}, small reads");
    }
}

/// The bytes of a chain over a coin proven before Chronicle with two
/// outputs (the second never spent): U1 spends its first, U2 to U`m` each
/// spend the one before, the subject spends U`m`; each output locked by
/// `lock`. With `again`, the chain's prefixes U1..U`k` are written again
/// after it, `k` from `m` down to 2.
fn chain_again(m: usize, lock: &[u8], again: bool) -> Vec<u8> {
    let p = proven(0xA8, 2, 1_000);
    let mut links = Vec::new();
    let mut prev = id(&p);
    for _ in 0..m {
        let t = tx(&[(prev, 0)], &[(1_000, lock)]);
        prev = id(&t);
        links.push(t);
    }
    let s = tx(&[(prev, 0)], &[(900, TRUE)]);
    let mut entries = vec![Entry::Proven(0, p.clone())];
    entries.extend(links.iter().cloned().map(Entry::Raw));
    entries.push(Entry::Raw(s.clone()));
    if again {
        for k in (2..=m).rev() {
            entries.extend(links[..k].iter().cloned().map(Entry::Raw));
        }
    }
    atomic(id(&s), &beef(V2, &[bump_of(OLD, id(&p))], &entries))
}

/// A transaction's other readings run once however often it is carried, as
/// the library keeps a repeat's first copy and runs nothing again: a chain
/// of ten over a coin proven before Chronicle, each link's coin read in
/// both eras, then its prefixes written again. The readings each door runs
/// are those of the chain written once.
#[test]
fn a_transaction_carried_again_is_read_once() {
    let taken = ("taken".to_string(), "taken".to_string());
    for (name, lock) in [("any era", TRUE), ("older only", OLDER_ONLY)] {
        let mut runs = Vec::new();
        for again in [false, true] {
            let bytes = chain_again(10, lock, again);
            let before = other_readings_run();
            let inline_answer = inline(&bytes);
            let at_inline = other_readings_run() - before;
            let rest_answer = at_rest(&bytes);
            let at_rest_runs = other_readings_run() - before - at_inline;
            println!(
                "{name}, prefixes again {again}: inline {inline_answer} ({at_inline} readings), \
                 at rest {rest_answer} ({at_rest_runs} readings)"
            );
            if name == "any era" {
                assert_eq!((inline_answer, rest_answer), taken.clone(), "{name}");
            }
            runs.push((at_inline, at_rest_runs));
        }
        assert_eq!(runs[1], runs[0], "{name}: readings with the repeats");
    }
}
