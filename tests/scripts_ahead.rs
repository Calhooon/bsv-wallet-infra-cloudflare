//! The reading of a call's scripts before any of them runs
//! (`door::scripts`), against the judgment that runs them
//! (`beef_at_rest::read_at_rest`).
//!
//! - `every_value_of_an_operation_is_named`: all 256, and which are ordinary;
//! - `steps_are_counted_where_they_run`: one operation off the list, in a
//!   script that fails, placed in each part of a payment in turn, under every
//!   order of its entries: read exactly when the judgment's own answer shows
//!   that it ran the script;
//! - `a_script_the_judgment_runs_is_always_read`: the same over random
//!   payments, each transaction written up to three times, with its proof or
//!   without, or by its txid alone. `SCRIPTS_AHEAD_COUNT` sets how many
//!   (20,000 by default);
//! - `the_answers_are_p4s`: a payment at rest read once into memory answers
//!   as its object does, and a read of it that fails is no reason to count;
//! - `a_call_of_ordinary_scripts_past_the_figure_is_medium`: 1,024 operations
//!   and 1,025, in one input or over several, the pushes of an input that
//!   checks a multi-signature among them, and an operation that puts two or
//!   three elements counted as two or three;
//! - `an_operation_counts_the_elements_it_puts`: what each of the 256 counts;
//! - `a_reading_that_cannot_tell_is_counted`: bytes cut short anywhere, a
//!   trailing byte, a push of more bytes than its script has;
//! - `the_shapes_of_ordinary_payments_are_ordinary`: payments to a key, a
//!   multi-signature, a push-and-drop token, an inscription's envelope.

use bsv_sdk::transaction::AsyncByteSource;
use rust_wallet_infra::beef_at_rest::{
    read_at_rest, AtRestError, InHand, Roots, SliceSource, SpendRule, TipFrom,
};
use rust_wallet_infra::door::rate::{call_binding, MEDIUM_BINDING, UNCOUNTED_MAX_BYTES};
use rust_wallet_infra::door::scripts::{is_ordinary, steps_of, Scripts, UNCOUNTED_MAX_STEPS};
use rust_wallet_infra::services::chaintracker::HeaderService;

#[path = "support/beef_shapes.rs"]
mod beef_shapes;
use beef_shapes::{atomic, beef, bump_of, id, varint, Entry, Rng, V1, V2};

/// A height after Chronicle, of every proof here.
const HEIGHT: u64 = 950_000;
const OP_1: &[u8] = &[0x51];
/// `OP_1 OP_2MUL OP_1 OP_EQUALVERIFY OP_1`: fails wherever it is run.
const FAILS: &[u8] = &[0x51, 0x8d, 0x51, 0x88, 0x51];

struct EveryRoot;

impl HeaderService for EveryRoot {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
        Ok(true)
    }
}

/// What the judgment's own answer says of the one failing script.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Ran {
    /// The payment is refused by a script: it was run.
    Yes,
    /// The payment is taken: it was not run.
    No,
    /// The payment is refused for another reason.
    Unknown,
}

fn judged(bytes: &[u8]) -> Ran {
    let answer = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(read_at_rest(
            &mut SliceSource(bytes),
            Some(&EveryRoot),
            bytes.len() as u64,
            Roots::Checked,
            TipFrom::Held(None),
        ));
    match answer {
        Ok(_) => Ran::No,
        Err(AtRestError::SpendRefused {
            rule: SpendRule::Script,
            ..
        }) => Ran::Yes,
        Err(_) => Ran::Unknown,
    }
}

fn read(bytes: &[u8]) -> Scripts {
    let mut scripts = Scripts::new();
    scripts.beef(bytes);
    scripts
}

/// A transaction of version 2: its inputs (outpoint, unlock), its locks.
fn tx(inputs: &[([u8; 32], u32, Vec<u8>)], locks: &[Vec<u8>]) -> Vec<u8> {
    let mut o = 2u32.to_le_bytes().to_vec();
    varint(inputs.len() as u64, &mut o);
    for (txid, vout, unlock) in inputs {
        o.extend_from_slice(txid);
        o.extend_from_slice(&vout.to_le_bytes());
        varint(unlock.len() as u64, &mut o);
        o.extend_from_slice(unlock);
        o.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    varint(locks.len() as u64, &mut o);
    for lock in locks {
        o.extend_from_slice(&0u64.to_le_bytes());
        varint(lock.len() as u64, &mut o);
        o.extend_from_slice(lock);
    }
    o.extend_from_slice(&0u32.to_le_bytes());
    o
}

/// What an input spends: an earlier transaction's place and output, or a coin
/// from outside (`None`).
type From = Option<(usize, u32)>;

/// A transaction of a payment as each test names it: what it spends with its
/// unlocks, and its locks.
#[derive(Clone)]
struct T {
    spends: Vec<(From, Vec<u8>)>,
    locks: Vec<Vec<u8>>,
}

fn t(spends: &[(From, &[u8])], locks: &[&[u8]]) -> T {
    T {
        spends: spends.iter().map(|(o, u)| (*o, u.to_vec())).collect(),
        locks: locks.iter().map(|l| l.to_vec()).collect(),
    }
}

/// How one copy is written.
#[derive(Clone, Copy, Debug)]
enum As {
    Proven,
    Raw,
    TxidOnly,
}

/// The raw transactions of `set`.
fn raws(set: &[T]) -> Vec<Vec<u8>> {
    let mut raws: Vec<Vec<u8>> = Vec::new();
    for (k, t) in set.iter().enumerate() {
        let inputs: Vec<_> = t
            .spends
            .iter()
            .enumerate()
            .map(|(vin, (from, unlock))| match from {
                Some((p, vout)) => (id(&raws[*p]), *vout, unlock.clone()),
                None => ([0xA0 + k as u8; 32], vin as u32, unlock.clone()),
            })
            .collect();
        raws.push(tx(&inputs, &t.locks));
    }
    raws
}

/// `set` as an AtomicBEEF of its last transaction, `copies` its entries. Each
/// transaction written proven has its BUMP, at a height of its own.
fn payment(version: u32, set: &[T], copies: &[(usize, As)]) -> Vec<u8> {
    let raws = raws(set);
    let mut proven: Vec<usize> = copies
        .iter()
        .filter(|(_, a)| matches!(a, As::Proven))
        .map(|(k, _)| *k)
        .collect();
    proven.sort_unstable();
    proven.dedup();
    let bumps: Vec<_> = proven
        .iter()
        .map(|k| bump_of(HEIGHT + *k as u64, id(&raws[*k])))
        .collect();
    let entries: Vec<Entry> = copies
        .iter()
        .map(|(k, a)| match a {
            As::Proven => Entry::Proven(
                proven.iter().position(|p| p == k).unwrap() as u64,
                raws[*k].clone(),
            ),
            As::Raw => Entry::Raw(raws[*k].clone()),
            As::TxidOnly => Entry::TxidOnly(id(&raws[*k])),
        })
        .collect();
    atomic(id(raws.last().unwrap()), &beef(version, &bumps, &entries))
}

fn orders<X: Copy>(items: &[X]) -> Vec<Vec<X>> {
    if items.is_empty() {
        return vec![Vec::new()];
    }
    let mut all = Vec::new();
    for k in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(k);
        for mut order in orders(&rest) {
            order.insert(0, first);
            all.push(order);
        }
    }
    all
}

#[test]
fn every_value_of_an_operation_is_named() {
    const OFF: [u8; 12] = [
        0x50, // RESERVED
        0x7e, // CAT
        0x80, // NUM2BIN
        0x89, 0x8a, // RESERVED1, RESERVED2
        0x8d, 0x8e, // 2MUL, 2DIV
        0x95, 0x96, 0x97, // MUL, DIV, MOD
        0xb6, 0xb7, // LSHIFTNUM, RSHIFTNUM
    ];
    let mut on = 0;
    for op in 0..=u8::MAX {
        // 0xba and above name no operation.
        let ordinary = op < 0xba && !OFF.contains(&op);
        assert_eq!(is_ordinary(op), ordinary, "{op:#04x}");
        on += usize::from(ordinary);
        // The same in a script, each push with the bytes it says it has.
        let script: Vec<u8> = match op {
            0x01..=0x4b => [vec![op], vec![0xff; usize::from(op)]].concat(),
            0x4c => vec![op, 2, 0xff, 0xff],
            0x4d => vec![op, 2, 0, 0xff, 0xff],
            0x4e => vec![op, 2, 0, 0, 0, 0xff, 0xff],
            _ => vec![op],
        };
        for (unlock, lock) in [(&script[..], OP_1), (OP_1, &script[..])] {
            let mut scripts = Scripts::new();
            scripts.input(unlock, lock);
            assert_eq!(scripts.ordinary(), ordinary, "{op:#04x}");
        }
    }
    assert_eq!(on, 174);
}

#[test]
fn steps_are_counted_where_they_run() {
    use As::{Proven, Raw, TxidOnly};
    let grand = t(&[(None, &[])], &[OP_1, OP_1]);
    let subject = t(&[(Some((1, 0)), &[])], &[OP_1]);
    let plain = [(0, Proven), (1, Raw), (2, Raw)];
    // Its parent is proven: the grandparent need not be there.
    let short = [(1, Proven), (2, Raw)];
    // The parent written unproven, and again with its proof.
    let twice = [(0, Proven), (1, Raw), (1, Proven), (2, Raw)];
    // A place, the payment, how it is written, and whether the judgment runs
    // the failing script (`None`: by the order of its entries).
    type Row<'a> = (&'a str, Vec<T>, &'a [(usize, As)], Option<bool>);
    let rows: Vec<Row> = vec![
        (
            "the subject's unlock",
            vec![
                grand.clone(),
                t(&[(Some((0, 0)), &[])], &[OP_1]),
                t(&[(Some((1, 0)), FAILS)], &[OP_1]),
            ],
            &plain,
            Some(true),
        ),
        (
            "an unproven parent's unlock",
            vec![
                grand.clone(),
                t(&[(Some((0, 0)), FAILS)], &[OP_1]),
                subject.clone(),
            ],
            &plain,
            Some(true),
        ),
        (
            "a lock the subject spends",
            vec![
                grand.clone(),
                t(&[(Some((0, 0)), &[])], &[FAILS]),
                subject.clone(),
            ],
            &plain,
            Some(true),
        ),
        (
            "a proven parent's lock an unproven transaction spends",
            vec![
                t(&[(None, &[])], &[FAILS]),
                t(&[(Some((0, 0)), &[])], &[OP_1]),
                subject.clone(),
            ],
            &plain,
            Some(true),
        ),
        (
            "the lock of the subject's second input",
            vec![
                t(&[(None, &[])], &[OP_1, FAILS]),
                t(&[(Some((0, 0)), &[])], &[OP_1]),
                t(&[(Some((1, 0)), &[]), (Some((0, 1)), &[])], &[OP_1]),
            ],
            &plain,
            Some(true),
        ),
        (
            "an output nothing spends, of each transaction",
            vec![
                t(&[(None, &[])], &[OP_1, FAILS]),
                t(&[(Some((0, 0)), &[])], &[OP_1, FAILS]),
                t(&[(Some((1, 0)), &[])], &[FAILS]),
            ],
            &plain,
            Some(false),
        ),
        (
            "a proven transaction's unlock",
            vec![
                t(&[(None, FAILS)], &[OP_1]),
                t(&[(Some((0, 0)), &[])], &[OP_1]),
                subject.clone(),
            ],
            &plain,
            Some(false),
        ),
        (
            "a proven parent's unlock, what it spends not carried",
            vec![
                grand.clone(),
                t(&[(Some((0, 0)), FAILS)], &[OP_1]),
                subject.clone(),
            ],
            &short,
            Some(false),
        ),
        (
            "the unlock of a parent written with its proof and without",
            vec![
                grand.clone(),
                t(&[(Some((0, 0)), FAILS)], &[OP_1]),
                subject.clone(),
            ],
            &twice,
            None,
        ),
        (
            "what follows a return outside every conditional",
            vec![
                grand.clone(),
                t(
                    &[(Some((0, 0)), &[])],
                    &[&[0x51, 0x63, 0x51, 0x68, 0x6a, 0x8d, 0x4c]],
                ),
                subject.clone(),
            ],
            &plain,
            Some(false),
        ),
    ];
    for (place, set, copies, runs) in &rows {
        let mut seen = [0usize; 2];
        for order in orders(copies) {
            for version in [V1, V2] {
                let bytes = payment(version, set, &order);
                let ran = judged(&bytes);
                assert_ne!(ran, Ran::Unknown, "{place}: {order:?}");
                let ran = ran == Ran::Yes;
                seen[usize::from(ran)] += 1;
                if let Some(runs) = runs {
                    assert_eq!(ran, *runs, "the judgment: {place}: {order:?}");
                }
                let read = read(&bytes);
                assert_eq!(!read.ordinary(), ran, "the reading: {place}: {order:?}");
                let class = call_binding(bytes.len() as u64, || read.ordinary());
                assert_eq!(class, ran.then_some(MEDIUM_BINDING), "{place}");
            }
        }
        if runs.is_none() {
            assert!(seen[0] > 0 && seen[1] > 0, "{place}: {seen:?}");
        }
    }
    // An output that is not there, a parent named by its txid alone, or one
    // with a copy that waits for what never comes: the judgment ends with none
    // of that transaction's scripts run.
    let missing = vec![
        t(&[(None, &[])], &[FAILS]),
        t(&[(Some((0, 0)), &[]), (Some((0, 7)), &[])], &[OP_1]),
        subject.clone(),
    ];
    let by_id = vec![grand, t(&[(Some((0, 0)), FAILS)], &[OP_1]), subject];
    type Ended<'a> = (&'a [T], [(usize, As); 3]);
    let rows: [Ended; 3] = [
        (&missing, [(0, Proven), (1, Raw), (2, Raw)]),
        (&by_id, [(0, TxidOnly), (1, Raw), (2, Raw)]),
        (&by_id, [(1, Raw), (1, Proven), (2, Raw)]),
    ];
    for (set, copies) in rows {
        for order in orders(&copies) {
            let bytes = payment(V2, set, &order);
            assert_eq!(judged(&bytes), Ran::Unknown, "{order:?}");
            assert!(read(&bytes).ordinary(), "{order:?}");
        }
    }
}

#[test]
fn a_script_the_judgment_runs_is_always_read() {
    let count: u64 = std::env::var("SCRIPTS_AHEAD_COUNT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20_000);
    let mut rng = Rng(0x0811_5CA1_AB1E_0005);
    let (mut ran, mut taken, mut read_not_run) = (0, 0, 0);
    for case in 0..count {
        let n = 2 + rng.below(4) as usize;
        let mut set: Vec<T> = Vec::new();
        for k in 0..n {
            let mut spends: Vec<(From, Vec<u8>)> = Vec::new();
            if k == 0 || (k + 1 < n && rng.below(4) == 0) {
                spends.push((None, Vec::new()));
            } else {
                for _ in 0..1 + rng.below(2) {
                    let from = (rng.below(k as u64) as usize, rng.below(3) as u32);
                    if !spends.iter().any(|(s, _)| *s == Some(from)) {
                        spends.push((Some(from), Vec::new()));
                    }
                }
            }
            set.push(T {
                spends,
                locks: vec![OP_1.to_vec(); 3],
            });
        }
        // The one failing script: an unlock or a lock of any transaction.
        let at = rng.below(n as u64) as usize;
        if rng.below(2) == 0 {
            let vin = rng.below(set[at].spends.len() as u64) as usize;
            set[at].spends[vin].1 = FAILS.to_vec();
        } else {
            set[at].locks[rng.below(3) as usize] = FAILS.to_vec();
        }
        let mut copies: Vec<(usize, As)> = Vec::new();
        for (k, t) in set.iter().enumerate() {
            for _ in 0..1 + rng.below(3) / 2 {
                let last = k + 1 == n;
                let from_outside = t.spends.iter().any(|(s, _)| s.is_none());
                copies.push((
                    k,
                    match rng.below(20) {
                        0 => As::TxidOnly,
                        1..=6 if !last => As::Proven,
                        _ if from_outside => As::Proven,
                        _ => As::Raw,
                    },
                ));
            }
        }
        if rng.below(3) > 0 {
            for i in (1..copies.len()).rev() {
                copies.swap(i, rng.below(i as u64 + 1) as usize);
            }
        }
        let bytes = payment(V2, &set, &copies);
        let ordinary = read(&bytes).ordinary();
        match judged(&bytes) {
            Ran::Yes => {
                ran += 1;
                assert!(!ordinary, "case {case}: run and not read: {copies:?}");
            }
            Ran::No => {
                taken += 1;
                assert!(ordinary, "case {case}: read and not run: {copies:?}");
            }
            Ran::Unknown => read_not_run += u64::from(!ordinary),
        }
    }
    println!(
        "{count} payments: {ran} refused by the script, {taken} taken, {read_not_run} refused otherwise and read"
    );
    assert!(ran * 20 > count && taken * 20 > count, "{ran} {taken}");
}

/// A source that hands out `chunks`, then fails or ends.
struct Broken {
    chunks: Vec<Vec<u8>>,
    fails: bool,
}

impl AsyncByteSource for Broken {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        if !self.chunks.is_empty() {
            return Ok(Some(self.chunks.remove(0)));
        }
        match self.fails {
            true => Err(std::io::Error::other("the store went away")),
            false => Ok(None),
        }
    }
}

/// A small payment at rest is judged from its bytes read once into memory:
/// where the object is shorter or longer than its reference names, or the
/// store fails part way, the answer is the one the object itself gets, and
/// the call is counted only for a script its judgment ran. (The answers on
/// whole objects are held in every form by `every_form.rs`.)
#[test]
fn the_answers_are_p4s() {
    let whole = spending(&[(vec![0x51], vec![0x75, 0x51])]);
    let refused = spending(&[(Vec::new(), FAILS.to_vec())]);
    let run = |source: &mut dyn FnMut() -> Broken, named: u64, in_hand: bool| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let mut source = source();
                let tip = TipFrom::Held(None);
                if !in_hand {
                    return read_at_rest(&mut source, Some(&EveryRoot), named, Roots::Checked, tip)
                        .await;
                }
                let read = InHand::read(&mut source, named).await;
                read_at_rest(
                    &mut read.replay(),
                    Some(&EveryRoot),
                    named,
                    Roots::Checked,
                    tip,
                )
                .await
            })
    };
    let class = |source: &mut dyn FnMut() -> Broken, named: u64| {
        let read = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(InHand::read(&mut source(), named));
        let mut scripts = Scripts::new();
        read.read_into(&mut scripts);
        call_binding(named, || scripts.ordinary())
    };
    let mut kinds = std::collections::BTreeSet::new();
    for bytes in [&whole, &refused] {
        for size in [1, 7, 64, bytes.len()] {
            for cut in (0..=bytes.len()).step_by(13).chain([bytes.len()]) {
                for named in [bytes.len() - 1, bytes.len(), bytes.len() + 1] {
                    for fails in [false, true] {
                        let mut source = || Broken {
                            chunks: bytes[..cut].chunks(size).map(<[u8]>::to_vec).collect(),
                            fails,
                        };
                        let named = named as u64;
                        let object = run(&mut source, named, false).map(|r| r.txid);
                        let in_hand = run(&mut source, named, true).map(|r| r.txid);
                        assert_eq!(in_hand, object, "{size} {cut} {named} {fails}");
                        // Bytes read whole that are no whole BEEF cannot be told.
                        let failed = fails || cut as u64 != named;
                        let ran = matches!(object, Err(AtRestError::SpendRefused { .. }));
                        let counted = ran || (!failed && cut < bytes.len());
                        assert_eq!(
                            class(&mut source, named),
                            counted.then_some(MEDIUM_BINDING),
                            "{size} {cut} {named} {fails}"
                        );
                        kinds.insert(match object {
                            Ok(_) => "taken",
                            Err(AtRestError::Size { .. }) => "size",
                            Err(AtRestError::Source(_)) => "source",
                            Err(AtRestError::SpendRefused { .. }) => "script",
                            Err(_) => "other",
                        });
                    }
                }
            }
        }
    }
    for kind in ["taken", "size", "source", "script"] {
        assert!(kinds.contains(kind), "{kinds:?}");
    }
}

/// A payment whose subject spends `inputs` (unlock, lock) of one proven
/// transaction.
fn spending(inputs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let parent = T {
        spends: vec![(None, Vec::new())],
        locks: inputs.iter().map(|(_, lock)| lock.clone()).collect(),
    };
    let subject = T {
        spends: (0..)
            .zip(inputs)
            .map(|(vout, (unlock, _))| (Some((0, vout)), unlock.clone()))
            .collect(),
        locks: vec![OP_1.to_vec()],
    };
    payment(V2, &[parent, subject], &[(0, As::Proven), (1, As::Raw)])
}

#[test]
fn a_call_of_ordinary_scripts_past_the_figure_is_medium() {
    let nops = |n: usize| [vec![0x61; n], OP_1.to_vec()].concat();
    // `OP_0` nine times, then a check of no signature of no key: the check,
    // and every push of both scripts.
    let multisig = |nops: usize| {
        let lock = [vec![0x61; nops], vec![0x00, 0x00, 0xae]].concat();
        (vec![0x00; 9], lock)
    };
    let figure = UNCOUNTED_MAX_STEPS as usize;
    assert_eq!(figure, 1_024);
    let none = Vec::new;
    // Each payment's inputs with `more` operations added to the last.
    type Inputs = Vec<(Vec<u8>, Vec<u8>)>;
    type Of<'a> = Box<dyn Fn(usize) -> Inputs + 'a>;
    let rows: Vec<(&str, Of)> = vec![
        (
            "one lock",
            Box::new(|more| vec![(none(), nops(figure + more))]),
        ),
        (
            "an unlock and a lock, the pushes not counted",
            Box::new(|more| {
                vec![(
                    [nops(24), vec![0x51; 600]].concat(),
                    nops(figure - 24 + more),
                )]
            }),
        ),
        (
            "three inputs",
            Box::new(|more| {
                vec![
                    (none(), nops(500)),
                    (none(), nops(500)),
                    (none(), nops(24 + more)),
                ]
            }),
        ),
        (
            "a multi-signature's pushes, of its own input alone",
            Box::new(|more| {
                vec![
                    (vec![0x51; 100], nops(1_000)),
                    // 9 pushes, 2 pushes and the check: 12.
                    multisig(12 + more),
                ]
            }),
        ),
        (
            "2DUP",
            Box::new(|more| vec![(none(), [vec![0x6e; 512], nops(more)].concat())]),
        ),
        (
            "2OVER, in an unlock",
            Box::new(|more| vec![(vec![0x70; 512], nops(more))]),
        ),
        (
            "SPLIT",
            Box::new(|more| vec![(none(), [vec![0x7f; 512], nops(more)].concat())]),
        ),
        (
            "3DUP",
            Box::new(|more| vec![(none(), [vec![0x6f; 341], nops(1 + more)].concat())]),
        ),
        (
            "3DUP in a multi-signature's input, 2DUP and 2OVER in another",
            Box::new(|more| {
                let (unlock, lock) = multisig(more);
                vec![
                    // 300 threes and the multi-signature's 12.
                    ([unlock, vec![0x6f; 300]].concat(), lock),
                    // 56 twos.
                    (vec![0x6e; 28], [vec![0x70; 28], nops(0)].concat()),
                ]
            }),
        ),
    ];
    for (name, inputs) in &rows {
        for (more, counted) in [(0, None), (1, Some(MEDIUM_BINDING))] {
            let bytes = spending(&inputs(more));
            assert!(bytes.len() as u64 <= UNCOUNTED_MAX_BYTES);
            let read = read(&bytes);
            assert_eq!(read.steps(), (figure + more) as u64, "{name}");
            let class = call_binding(bytes.len() as u64, || read.ordinary());
            assert_eq!(class, counted, "{name}");
        }
    }
    // Over the whole call: two bundles read into one count.
    let half = spending(&[(none(), nops(513))]);
    let mut call = Scripts::new();
    call.beef(&half);
    assert!(call.ordinary());
    call.beef(&half);
    assert_eq!((call.steps(), call.ordinary()), (1_026, false));
}

#[test]
fn an_operation_counts_the_elements_it_puts() {
    for op in 0..=u8::MAX {
        let elements = match op {
            0x6e => 2, // 2DUP
            0x6f => 3, // 3DUP
            0x70 => 2, // 2OVER
            0x7f => 2, // SPLIT
            _ => 1,
        };
        assert_eq!(steps_of(op), elements, "{op:#04x}");
        // As a script of it alone is read.
        if is_ordinary(op) && !matches!(op, 0x00..=0x60) {
            let mut scripts = Scripts::new();
            scripts.input(&[], &[op]);
            assert_eq!(scripts.steps(), elements, "{op:#04x}");
        }
    }
}

#[test]
fn a_reading_that_cannot_tell_is_counted() {
    let whole = spending(&[(vec![0x51], vec![0x75, 0x51])]);
    assert!(read(&whole).ordinary());
    for cut in 0..whole.len() {
        assert!(!read(&whole[..cut]).ordinary(), "cut at {cut}");
    }
    let trailing = [whole, vec![0]].concat();
    assert!(!read(&trailing).ordinary());
    // (No lock here is of four bytes: its transaction would be of 64, whose
    // proof is set aside.) A push of more bytes than its script has, and of a length cut short.
    for cut in [
        &[0x02u8, 0x01][..],
        &[0x4c],
        &[0x4c, 0x02, 0x01],
        &[0x4d, 0x01],
        &[0x4d, 0x03, 0x00, 0x01, 0x01],
        &[0x4e, 0x01, 0x00],
        &[0x4e, 0xff, 0xff, 0xff, 0xff, 0x01],
    ] {
        for (unlock, lock) in [(cut, OP_1), (OP_1, cut)] {
            let mut scripts = Scripts::new();
            scripts.input(unlock, lock);
            assert!(!scripts.ordinary(), "{cut:02x?}");
            let bytes = spending(&[(unlock.to_vec(), lock.to_vec())]);
            assert!(!read(&bytes).ordinary(), "{cut:02x?}");
        }
    }
}

#[test]
fn the_shapes_of_ordinary_payments_are_ordinary() {
    let push = |n: usize| {
        let mut o = match n {
            0..=75 => vec![n as u8],
            76..=255 => vec![0x4c, n as u8],
            _ => vec![0x4d, n as u8, (n >> 8) as u8],
        };
        o.resize(o.len() + n, 0xab);
        o
    };
    // An unlock of a signature and a key; DUP HASH160 <20> EQUALVERIFY CHECKSIG.
    let p2pkh_lock = [vec![0x76, 0xa9], push(20), vec![0x88, 0xac]].concat();
    let p2pkh = ([push(72), push(33)].concat(), p2pkh_lock.clone());
    let of = |inputs: usize| spending(&vec![p2pkh.clone(); inputs]);
    // The fullest payment to a key inside the bytes that are never counted.
    let fullest = (1..)
        .take_while(|n| of(*n).len() as u64 <= UNCOUNTED_MAX_BYTES)
        .last()
        .unwrap();
    assert_eq!(fullest, 89);
    for inputs in [1, 5, fullest] {
        let read = read(&of(inputs));
        assert_eq!((read.steps(), read.ordinary()), (4 * inputs as u64, true));
    }
    // 2 of 3: OP_0 and two signatures; OP_2, three keys, OP_3 and the check.
    let keys = [push(33), push(33), push(33)].concat();
    let two_of_three = (
        [vec![0x00], push(72), push(72)].concat(),
        [vec![0x52], keys, vec![0x53, 0xae]].concat(),
    );
    assert_eq!(read(&spending(&[two_of_three])).steps(), 9);
    // A token: <key> CHECKSIG, its fields pushed and dropped.
    let fields = [push(4), push(40), push(300), push(71)].concat();
    let token = [push(33), vec![0xac], fields, vec![0x6d, 0x6d]].concat();
    let token = spending(&[(push(72), token)]);
    assert!(read(&token).ordinary());
    // An inscription: a payment to a key, then OP_0 OP_IF "ord" ... OP_ENDIF.
    let envelope = [
        vec![0x00, 0x63],
        push(3),
        vec![0x51],
        push(24),
        vec![0x00],
        push(2_000),
        vec![0x68],
    ]
    .concat();
    let inscription = [p2pkh_lock.clone(), envelope.clone()].concat();
    let before = [envelope, p2pkh_lock].concat();
    for lock in [inscription, before] {
        assert!(read(&spending(&[(p2pkh.0.clone(), lock)])).ordinary());
    }
}
