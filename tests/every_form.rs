//! Every form a payment's transactions can be written in, at both payment
//! doors, against the library's own reading of that form.
//!
//! A form is a set of transactions written as an AtomicBEEF: each
//! transaction written one to three times, each copy naming the BUMP that
//! carries it or not (and now and then naming one that does not carry it),
//! a proof carried or left out, the entries in any order. The library's
//! verifier takes each transaction where it first folds it: an entry whose
//! named BUMP carries it is proven where it is read; any other waits until
//! every transaction it spends is in. The usual form of a form is what the
//! library took it to be, written plainly: each transaction once, in the
//! order the library folded it (every transaction whose scripts are run
//! after each one it spends), proven exactly where the library proved it.
//!
//! - `the_named_forms_answer_as_their_usual_form`: a copy naming its proof
//!   of a transaction whose earlier copy waits for a parent, in five
//!   payments, each against its usual form at both doors;
//! - `every_form_answers_as_its_usual_form`: the property. For each form:
//!   each door's typed answer (code, cause, the transaction and the input
//!   it names) equals that door's answer on the usual form; a form the
//!   library refuses as a form is refused so at both doors; a transaction's
//!   other readings run at most once; nothing is taken that the usual form
//!   does not take; both doors agree; no answer is the walk's own
//!   `other`. `EVERY_FORM_COUNT` sets how many forms are drawn (20,000 by
//!   default), `EVERY_FORM_SEED` the seed.
//! - `the_spend_height_is_one_value_for_a_payment`: proofs on both sides of
//!   Chronicle in each order, with no tip and a tip below them: one answer;
//! - `two_spenders_of_one_coin`: the library's answer, at both doors in
//!   each order.

use std::collections::{HashMap, HashSet};

use bsv_sdk::transaction::beef_stream::{ChainTip, Verdict};
use bsv_sdk::transaction::{ChainTracker, ChainTrackerError};
use rust_wallet_infra::beef_at_rest::{other_readings_run, read_at_rest, Roots, TipFrom};
use rust_wallet_infra::error::Error;
use rust_wallet_infra::node_word::NodeWord;
use rust_wallet_infra::services::chaintracker::HeaderService;
use rust_wallet_infra::storage::internalize_action::inline_script_check;

#[path = "support/beef_shapes.rs"]
mod beef_shapes;
mod support;
use beef_shapes::{atomic, beef, bump_of, id, varint, Entry, Rng, V2};
use support::beef_chain::Chunked;

const GENESIS: u32 = 620_538;
const CHRONICLE: u32 = 943_816;
const NOW: u32 = 967_896;
const MTP: u32 = 1_700_000_000;
const SATS: u64 = 10_000;

/// `OP_TRUE`: passes in every era.
const ANY_ERA: &[u8] = &[0x51];
/// `OP_FALSE`: fails in every era.
const NO_ERA: &[u8] = &[0x00];
/// `OP_0 OP_IF OP_VERIF OP_ENDIF OP_1`: passes for a coin after Genesis and
/// before Chronicle only.
const OLDER_ONLY: &[u8] = &[0x00, 0x63, 0x65, 0x68, 0x51];
/// `OP_2 OP_2MUL OP_4 OP_EQUAL`: passes for a coin after Chronicle only.
const NEWER_ONLY: &[u8] = &[0x52, 0x8d, 0x54, 0x87];

// =============================================================================
// Answers
// =============================================================================

/// A door's answer: taken; a typed refusal with the transaction and input
/// it names; or a refusal of the form, by the library's words for it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum A {
    Taken,
    Typed {
        code: String,
        cause: String,
        txid: String,
        input: Option<u64>,
    },
    Form(String),
}

impl A {
    fn of(e: &Error) -> Self {
        match e {
            Error::Refused { data, .. } => A::Typed {
                code: data["code"].as_str().unwrap_or("").to_string(),
                cause: data["cause"].as_str().unwrap_or("").to_string(),
                txid: data["txid"].as_str().unwrap_or("").to_string(),
                input: data["input"].as_u64(),
            },
            Error::ValidationError(m) => match m.find("refused at offset ") {
                Some(at) => A::Form(m[at..].to_string()),
                None => A::Form(m.clone()),
            },
            other => panic!("a door's error this test does not expect: {other}"),
        }
    }

    fn short(&self) -> String {
        match self {
            A::Taken => "taken".into(),
            A::Typed {
                code, cause, input, ..
            } => format!("{code} {cause} input {input:?}"),
            A::Form(m) => format!("form: {m}"),
        }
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

fn tip_at(tip: u32) -> Option<ChainTip> {
    Some(ChainTip::new(tip, MTP))
}

/// The inline door, and how many transactions' other readings it ran.
fn inline(bytes: &[u8], tip: u32) -> (A, u64) {
    let before = other_readings_run();
    let a = match block_on(inline_script_check(
        bytes,
        "the subject",
        Some(&EveryRoot),
        Roots::Checked,
        TipFrom::Held(tip_at(tip)),
    )) {
        Ok(()) => A::Taken,
        Err(e) => A::of(&e),
    };
    (a, other_readings_run() - before)
}

/// The at-rest door, its source read `size` bytes at a time.
fn at_rest(bytes: &[u8], tip: u32, size: usize) -> (A, u64) {
    let before = other_readings_run();
    let a = match block_on(read_at_rest(
        &mut Chunked { inner: bytes, size },
        Some(&EveryRoot),
        bytes.len() as u64,
        Roots::Checked,
        TipFrom::Held(tip_at(tip)),
    )) {
        Ok(_) => A::Taken,
        Err(e) => A::of(&e.into()),
    };
    (a, other_readings_run() - before)
}

struct Tracker(Option<ChainTip>);

#[async_trait::async_trait]
impl ChainTracker for Tracker {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, ChainTrackerError> {
        Ok(true)
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Ok(self.0.map_or(0, |t| t.height))
    }

    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(self.0)
    }
}

/// The library's own verifier on the bytes: its refusal of the form, if it
/// refuses the form (not a spend), by its kind.
fn library_refuses_form(bytes: &[u8], tip: u32) -> Option<String> {
    let verdict = block_on(NodeWord::at(tip_at(tip)).verifier().run(
        &mut Chunked {
            inner: bytes,
            size: 1 << 16,
        },
        &Tracker(tip_at(tip)),
    ))
    .expect("the bytes are read");
    match verdict {
        Verdict::Invalid { kind, .. } => Some(format!("{kind:?}")),
        _ => None,
    }
}

// =============================================================================
// Sets and forms
// =============================================================================

/// One transaction of a set: the outputs of the set's earlier transactions
/// it spends (none: it spends a coin from outside the payment), the locks
/// of its outputs, and the height of the block that mined it with whether
/// the payment carries that proof.
#[derive(Clone, Debug)]
struct T {
    spends: Vec<(usize, u32)>,
    locks: Vec<Vec<u8>>,
    mined: Option<u32>,
    carried: bool,
}

/// How one copy of a transaction is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Name {
    /// Naming the BUMP that carries it.
    Named,
    /// Naming no BUMP.
    Unnamed,
    /// Naming the BUMP at this place, which does not carry it.
    Wrong(u64),
}

/// A set written in a form: the set's transactions (the last the
/// subject), and the copies written, in order.
struct Form<'a> {
    set: &'a [T],
    salt: u32,
    copies: Vec<(usize, Name)>,
}

struct Written {
    bytes: Vec<u8>,
    /// Each transaction's txid in display order.
    txids: Vec<String>,
    /// The place among the BUMPs of each transaction's carried proof.
    bump_of: Vec<Option<u64>>,
}

/// Version 1, every sequence final, lock time 0; the first output `SATS`,
/// any other none.
fn raw_tx(inputs: &[([u8; 32], u32)], locks: &[Vec<u8>]) -> Vec<u8> {
    let mut o = 1u32.to_le_bytes().to_vec();
    varint(inputs.len() as u64, &mut o);
    for (txid, vout) in inputs {
        o.extend_from_slice(txid);
        o.extend_from_slice(&vout.to_le_bytes());
        o.push(0);
        o.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    varint(locks.len() as u64, &mut o);
    for (k, lock) in locks.iter().enumerate() {
        let sats = if k == 0 { SATS } else { 0 };
        o.extend_from_slice(&sats.to_le_bytes());
        varint(lock.len() as u64, &mut o);
        o.extend_from_slice(lock);
    }
    o.extend_from_slice(&0u32.to_le_bytes());
    o
}

fn raws(set: &[T], salt: u32) -> Vec<Vec<u8>> {
    let mut ids: Vec<[u8; 32]> = Vec::new();
    let mut raws = Vec::new();
    for (k, t) in set.iter().enumerate() {
        let inputs: Vec<([u8; 32], u32)> = if t.spends.is_empty() {
            let mut outside = [0xA0u8; 32];
            outside[..4].copy_from_slice(&salt.to_le_bytes());
            outside[4] = k as u8;
            vec![(outside, 0)]
        } else {
            t.spends.iter().map(|(p, v)| (ids[*p], *v)).collect()
        };
        let raw = raw_tx(&inputs, &t.locks);
        ids.push(id(&raw));
        raws.push(raw);
    }
    raws
}

fn display(txid: &[u8; 32]) -> String {
    let mut d = *txid;
    d.reverse();
    hex::encode(d)
}

impl Form<'_> {
    fn write(&self) -> Written {
        let raws = raws(self.set, self.salt);
        let mut bumps = Vec::new();
        let mut bump_of_tx = Vec::new();
        for (t, raw) in self.set.iter().zip(&raws) {
            match t.mined {
                Some(h) if t.carried => {
                    bump_of_tx.push(Some(bumps.len() as u64));
                    bumps.push(bump_of(u64::from(h), id(raw)));
                }
                _ => bump_of_tx.push(None),
            }
        }
        let entries: Vec<Entry> = self
            .copies
            .iter()
            .map(|(k, name)| match (name, bump_of_tx[*k]) {
                (Name::Named, Some(i)) => Entry::Proven(i, raws[*k].clone()),
                (Name::Wrong(i), _) => Entry::Proven(*i, raws[*k].clone()),
                _ => Entry::Raw(raws[*k].clone()),
            })
            .collect();
        let subject = id(raws.last().unwrap());
        Written {
            bytes: atomic(subject, &beef(V2, &bumps, &entries)),
            txids: raws.iter().map(|r| display(&id(r))).collect(),
            bump_of: bump_of_tx,
        }
    }

    /// What the library's verifier takes this form to be, written plainly:
    /// each transaction once, in the order it is folded, named where it is
    /// folded proven; up to a copy whose claim is false, where the library
    /// refuses the form if it reads that far.
    fn usual(&self) -> Form<'_> {
        let bump_of_tx = self.write().bump_of;
        let parents = |k: usize| -> Option<HashSet<usize>> {
            let t = &self.set[k];
            if t.spends.is_empty() {
                // A coin from outside the payment: never in.
                None
            } else {
                Some(t.spends.iter().map(|(p, _)| *p).collect())
            }
        };
        let mut folded: Vec<(usize, Name)> = Vec::new();
        let mut is_in: HashSet<usize> = HashSet::new();
        let mut held: Vec<(usize, usize)> = Vec::new();
        let ready = |k: usize, is_in: &HashSet<usize>| {
            parents(k).is_some_and(|ps| ps.iter().all(|p| is_in.contains(p)))
        };
        for (at, (k, name)) in self.copies.iter().enumerate() {
            match name {
                Name::Wrong(_) => break,
                Name::Named if bump_of_tx[*k].is_some() => {
                    if is_in.insert(*k) {
                        folded.push((*k, Name::Named));
                    }
                }
                _ => {
                    if ready(*k, &is_in) {
                        if is_in.insert(*k) {
                            folded.push((*k, Name::Unnamed));
                        }
                    } else {
                        held.push((at, *k));
                    }
                }
            }
            // Release the held ones whose every parent is in, the earliest
            // on the wire first, until none is ready.
            while let Some(i) = held.iter().position(|(_, h)| ready(*h, &is_in)) {
                let (_, h) = held.remove(i);
                if is_in.insert(h) {
                    folded.push((h, Name::Unnamed));
                }
            }
        }
        Form {
            set: self.set,
            salt: self.salt,
            copies: folded,
        }
    }
}

/// Each door on a form and on its usual form; what differs, in words.
struct Judged {
    form: (A, A),
    usual: Option<(A, A)>,
    wrong: Vec<String>,
}

fn judge(form: &Form, tip: u32, size: usize) -> Judged {
    let w = form.write();
    let (fi, ri) = inline(&w.bytes, tip);
    let (fa, ra) = at_rest(&w.bytes, tip, size);
    let mut wrong = Vec::new();
    let distinct = form
        .copies
        .iter()
        .map(|(k, _)| *k)
        .collect::<HashSet<_>>()
        .len() as u64;
    // (iv) Both doors agree.
    if fi != fa {
        wrong.push(format!("the doors differ: inline {fi:?}, at rest {fa:?}"));
    }
    // (ii) No transaction's other readings run twice.
    if ri > distinct || ra > distinct {
        wrong.push(format!(
            "readings run {ri} inline, {ra} at rest, of {distinct} transactions"
        ));
    }
    // (v) The walk places every transaction it comes to and reads every
    // input it owes a reading: no answer is its own `other`.
    let walk_short = |a: &A| matches!(a, A::Typed { code, cause, .. } if code == "ERR_NOT_JUDGED" && cause == "other");
    for (door, a) in [("inline", &fi), ("at rest", &fa)] {
        if walk_short(a) {
            wrong.push(format!("{door} {a:?}: the walk did not read the payment"));
        }
    }
    let usual = match library_refuses_form(&w.bytes, tip) {
        // A form the library refuses as a form: that refusal at both doors.
        Some(kind) => {
            for (door, a) in [("inline", &fi), ("at rest", &fa)] {
                if !matches!(a, A::Form(m) if m.contains(&kind)) {
                    wrong.push(format!(
                        "the library refuses the form ({kind}); {door} {a:?}"
                    ));
                }
            }
            None
        }
        None => {
            let usual = form.usual();
            let u = usual.write();
            let (ui, rui) = inline(&u.bytes, tip);
            let (ua, rua) = at_rest(&u.bytes, tip, size);
            // (i) Each door answers as on the usual form; (iii) so takes
            // nothing the usual form does not.
            if fi != ui || fa != ua {
                wrong.push(format!(
                    "inline {}, at rest {}; the usual form: inline {}, at rest {}",
                    fi.short(),
                    fa.short(),
                    ui.short(),
                    ua.short()
                ));
            }
            if walk_short(&ui) || walk_short(&ua) {
                wrong.push("the usual form: the walk did not read the payment".to_string());
            }
            if (fi == A::Taken && ui != A::Taken) || (fa == A::Taken && ua != A::Taken) {
                wrong.push("taken where the usual form is not".to_string());
            }
            // A form the verifier takes reads each transaction's other
            // readings as its usual form does.
            if fi == A::Taken && (ri != rui || ra != rua) {
                wrong.push(format!("readings {ri}/{ra}; the usual form's {rui}/{rua}"));
            }
            Some((ui, ua))
        }
    };
    Judged {
        form: (fi, fa),
        usual,
        wrong,
    }
}

// =============================================================================
// The named forms
// =============================================================================

fn t(spends: &[(usize, u32)], locks: &[&[u8]], mined: Option<u32>) -> T {
    T {
        spends: spends.to_vec(),
        locks: locks.iter().map(|l| l.to_vec()).collect(),
        mined,
        carried: mined.is_some(),
    }
}

/// `OP_FALSE OP_RETURN` and `n` bytes: an output that makes its
/// transaction large.
fn filler(n: u32) -> Vec<u8> {
    let mut s = vec![0x00, 0x6a, 0x4e];
    s.extend_from_slice(&n.to_le_bytes());
    s.extend(std::iter::repeat_n(0u8, n as usize));
    s
}

/// A named payment: its name, its set, its copies, and its usual form's
/// answer.
type Named<'a> = (&'a str, &'a [T], Vec<(usize, Name)>, &'a str);

/// A copy of a transaction whose earlier copy waits for a parent, naming
/// its proof: each payment, at both doors (the at-rest door read in chunks
/// of 64 KiB and of 13 bytes), answers as its usual form does.
#[test]
fn the_named_forms_answer_as_their_usual_form() {
    use Name::{Named as N, Unnamed as U};
    let big = filler(150_000);
    let mid = filler(70_000);
    // (a) P proven before Chronicle; Q unproven over it, its output
    // passing for a newer coin only; X mined after Chronicle, spending Q;
    // the subject spending X. Written P, X unnamed, X named, Q, S.
    let a = vec![
        t(&[], &[ANY_ERA], Some(900_000)),
        t(&[(0, 0)], &[NEWER_ONLY], None),
        t(&[(1, 0)], &[ANY_ERA], Some(950_000)),
        t(&[(2, 0)], &[ANY_ERA], None),
    ];
    // (b) P proven; Q over it, large; X proven before Chronicle spending Q;
    // C over X, its output passing for an older coin only; the subject
    // spending C. Written P, X unnamed, X named, C, S, Q.
    let b = vec![
        t(&[], &[ANY_ERA], Some(899_000)),
        t(&[(0, 0)], &[ANY_ERA, &big], None),
        t(&[(1, 0)], &[ANY_ERA], Some(900_000)),
        t(&[(2, 0)], &[OLDER_ONLY], None),
        t(&[(3, 0)], &[ANY_ERA], None),
    ];
    // A. G proven; Q over it, its output passing for a newer coin only;
    // the subject mined after Chronicle spending Q. Written S unnamed, S
    // named, Q, G.
    let sa = vec![
        t(&[], &[ANY_ERA], Some(700_000)),
        t(&[(0, 0)], &[NEWER_ONLY], None),
        t(&[(1, 0)], &[ANY_ERA], Some(945_001)),
    ];
    // B. Q proven, large; X proven spending Q; U over X, its output
    // passing for an older coin only; the subject spending U. Written X
    // unnamed, X named, U, S, Q.
    let sb = vec![
        t(&[], &[ANY_ERA, &mid], Some(699_999)),
        t(&[(0, 0)], &[ANY_ERA], Some(700_000)),
        t(&[(1, 0)], &[OLDER_ONLY], None),
        t(&[(2, 0)], &[ANY_ERA], None),
    ];
    // C. Q proven; X proven spending Q; Y unproven spending the same
    // output; U over X, its output passing for a newer coin only; the
    // subject spending U and Y. Written Y, X unnamed, X named, U, S, Q.
    let sc = vec![
        t(&[], &[ANY_ERA], Some(699_999)),
        t(&[(0, 0)], &[ANY_ERA], Some(700_000)),
        t(&[(0, 0)], &[ANY_ERA, ANY_ERA], None),
        t(&[(1, 0)], &[NEWER_ONLY], None),
        t(&[(3, 0), (2, 0)], &[ANY_ERA], None),
    ];
    let cases: Vec<Named> = vec![
        (
            "(a)",
            &a,
            vec![(0, N), (2, U), (2, N), (1, U), (3, U)],
            "taken",
        ),
        (
            "(b)",
            &b,
            vec![(0, N), (2, U), (2, N), (3, U), (4, U), (1, U)],
            "ERR_NOT_JUDGED coinEraUnsettled",
        ),
        ("A", &sa, vec![(2, U), (2, N), (1, U), (0, N)], "taken"),
        (
            "B",
            &sb,
            vec![(1, U), (1, N), (2, U), (3, U), (0, N)],
            "ERR_NOT_JUDGED coinEraUnsettled",
        ),
        (
            "C",
            &sc,
            vec![(2, U), (1, U), (1, N), (3, U), (4, U), (0, N)],
            "ERR_NOT_JUDGED coinEraUnsettled",
        ),
    ];
    let mut wrong = Vec::new();
    for (name, set, copies, expected) in cases {
        let form = Form {
            set,
            salt: 0x0084_0001,
            copies,
        };
        for size in [1 << 16, 13] {
            let j = judge(&form, NOW, size);
            let (ui, ua) = j.usual.clone().unwrap_or((A::Taken, A::Taken));
            println!(
                "{name} read {size}: inline {}, at rest {}; usual form inline {}, at rest {}",
                j.form.0.short(),
                j.form.1.short(),
                ui.short(),
                ua.short()
            );
            wrong.extend(j.wrong.iter().map(|w| format!("{name} read {size}: {w}")));
            let words = |a: &A| match a {
                A::Taken => "taken".to_string(),
                A::Typed { code, cause, .. } => format!("{code} {cause}"),
                A::Form(m) => m.clone(),
            };
            if words(&ua) != expected {
                wrong.push(format!("{name}: the usual form {ua:?}, not {expected}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// =============================================================================
// The property
// =============================================================================

/// The property's seed, named so a run can be repeated.
const FORM_SEED: u64 = 0x0084_4C0F_0E5E_ED01;

const HEIGHTS: [u32; 6] = [
    600_000,
    GENESIS + 1,
    800_000,
    CHRONICLE - 1,
    CHRONICLE,
    955_000,
];

/// A small random set: one to three proven roots at heights on each side
/// of both activations; one to four transactions over them in chains and
/// fans, some mined; the subject over every transaction no other spends.
/// Each output is spent once in the set. Locks: one that passes in every
/// era, one that fails in every era, one for the older era only, one for
/// the newer only.
fn draw_set(r: &mut Rng) -> Vec<T> {
    let lock = |r: &mut Rng| -> Vec<u8> {
        match r.below(10) {
            0..=4 => ANY_ERA.to_vec(),
            5 => NO_ERA.to_vec(),
            6 | 7 => OLDER_ONLY.to_vec(),
            _ => NEWER_ONLY.to_vec(),
        }
    };
    let height = |r: &mut Rng| HEIGHTS[r.below(HEIGHTS.len() as u64) as usize];
    let mut set = Vec::new();
    let mut unspent: Vec<(usize, u32)> = Vec::new();
    for k in 0..1 + r.below(3) as usize {
        set.push(T {
            spends: Vec::new(),
            locks: vec![lock(r), lock(r)],
            mined: Some(height(r)),
            carried: r.below(12) != 0,
        });
        unspent.extend([(k, 0), (k, 1)]);
    }
    for _ in 0..1 + r.below(4) {
        let k = set.len();
        let mut spends = Vec::new();
        for _ in 0..1 + r.below(2) {
            if unspent.is_empty() {
                break;
            }
            spends.push(unspent.remove(r.below(unspent.len() as u64) as usize));
        }
        let mined = (r.below(3) == 0).then(|| height(r));
        set.push(T {
            spends,
            locks: vec![lock(r), lock(r)],
            mined,
            carried: r.below(5) != 0,
        });
        unspent.extend([(k, 0), (k, 1)]);
    }
    // The subject spends one output of each transaction none spends.
    let spent: HashSet<usize> = set
        .iter()
        .flat_map(|t| t.spends.iter().map(|(p, _)| *p))
        .collect();
    let spends: Vec<(usize, u32)> = (0..set.len())
        .filter(|k| !spent.contains(k))
        .map(|k| (k, r.below(2) as u32))
        .collect();
    let mined = (r.below(8) == 0).then(|| height(r));
    set.push(T {
        spends,
        locks: vec![ANY_ERA.to_vec()],
        mined,
        carried: true,
    });
    set
}

/// A form drawn freely: each transaction written one to three times, each
/// copy naming its carried proof or not, now and then naming a BUMP that
/// does not carry it; the copies in any order.
fn draw_form<'a>(set: &'a [T], r: &mut Rng, salt: u32) -> Form<'a> {
    let n_bumps = set
        .iter()
        .filter(|t| t.mined.is_some() && t.carried)
        .count() as u64;
    let mut copies = Vec::new();
    for (k, t) in set.iter().enumerate() {
        let n = match r.below(20) {
            0..=9 => 1,
            10..=16 => 2,
            _ => 3,
        };
        for _ in 0..n {
            let carried = t.mined.is_some() && t.carried;
            let name = if r.below(60) == 0 {
                Name::Wrong(r.below(n_bumps + 1))
            } else if carried && r.below(3) != 0 {
                Name::Named
            } else {
                Name::Unnamed
            };
            copies.push((k, name));
        }
    }
    for i in (1..copies.len()).rev() {
        copies.swap(i, r.below(i as u64 + 1) as usize);
    }
    // A wrong place that is the carrying BUMP's own is a true claim.
    let written = Form {
        set,
        salt,
        copies: copies.clone(),
    }
    .write();
    for (k, name) in &mut copies {
        if let Name::Wrong(i) = name {
            if written.bump_of[*k] == Some(*i) {
                *name = Name::Named;
            }
        }
    }
    Form { set, salt, copies }
}

fn forms_count() -> u64 {
    std::env::var("EVERY_FORM_COUNT")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(20_000)
}

fn form_seed() -> u64 {
    std::env::var("EVERY_FORM_SEED")
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(FORM_SEED)
}

/// The property: every form of every drawn set answers, at both doors, as
/// the usual form of what the library took it to be.
#[test]
fn every_form_answers_as_its_usual_form() {
    let count = forms_count();
    let seed = form_seed();
    let mut r = Rng(seed);
    let started = std::time::Instant::now();
    let mut differ: Vec<(usize, String)> = Vec::new();
    let mut tally: HashMap<String, u64> = HashMap::new();
    for n in 0..count {
        let set = draw_set(&mut r);
        let form = draw_form(&set, &mut r, n as u32);
        let tip = if r.below(4) == 0 { CHRONICLE - 1 } else { NOW };
        let size = if r.below(4) == 0 { 13 } else { 1 << 16 };
        let j = judge(&form, tip, size);
        let key = match (&j.usual, &j.form.1) {
            (None, _) => "a refusal of the form".to_string(),
            (Some(_), a) => match a {
                A::Taken => "taken".to_string(),
                A::Typed { code, cause, .. } => format!("{code} {cause}"),
                A::Form(_) => "a refusal of the form at the finish".to_string(),
            },
        };
        *tally.entry(key).or_default() += 1;
        if !j.wrong.is_empty() {
            differ.push((
                form.copies.len(),
                format!(
                    "form {n} (tip {tip}, reads of {size}): set {:?}; copies {:?}: {}",
                    set.iter()
                        .map(|t| (t.spends.clone(), t.mined, t.carried, t.locks.clone()))
                        .collect::<Vec<_>>(),
                    form.copies,
                    j.wrong.join("; ")
                ),
            ));
        }
    }
    let mut tally: Vec<_> = tally.into_iter().collect();
    tally.sort();
    println!(
        "{count} forms, seed {seed:#x}, in {:.1} s: {tally:?}",
        started.elapsed().as_secs_f64()
    );
    differ.sort_by_key(|(len, _)| *len);
    println!("{} of {count} forms differ", differ.len());
    if let Some((_, smallest)) = differ.first() {
        println!("the smallest: {smallest}");
    }
    assert!(
        differ.is_empty(),
        "{} of {count} forms differ; the first ten by size:\n{}",
        differ.len(),
        differ
            .iter()
            .take(10)
            .map(|(_, d)| d.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The spend's height is one value for a payment: every proof is checked
/// before the tip is taken and any transaction placed. P proven before
/// Chronicle; M proven at Chronicle; Q unproven over P, its output passing
/// for an older coin only; the subject spending Q and M. With no tip, and
/// with a tip below M's height, the proofs in each order, each copy named
/// or not, and the at-rest door reading 1, 13 and 65,536 bytes at a time:
/// each answers `coinEraUnsettled` at the subject's spend of Q, at both
/// doors.
#[test]
fn the_spend_height_is_one_value_for_a_payment() {
    use Name::{Named as N, Unnamed as U};
    let p_first = vec![
        t(&[], &[OLDER_ONLY], Some(800_000)),
        t(&[], &[ANY_ERA], Some(CHRONICLE)),
        t(&[(0, 0)], &[OLDER_ONLY], None),
        t(&[(2, 0), (1, 0)], &[ANY_ERA], None),
    ];
    let m_first = vec![
        t(&[], &[ANY_ERA], Some(CHRONICLE)),
        t(&[], &[OLDER_ONLY], Some(800_000)),
        t(&[(1, 0)], &[OLDER_ONLY], None),
        t(&[(2, 0), (0, 0)], &[ANY_ERA], None),
    ];
    let judge_at = |bytes: &[u8], tip: Option<ChainTip>, size: usize| -> (A, A) {
        let inline = match block_on(inline_script_check(
            bytes,
            "the subject",
            Some(&EveryRoot),
            Roots::Checked,
            TipFrom::Held(tip),
        )) {
            Ok(()) => A::Taken,
            Err(e) => A::of(&e),
        };
        let at_rest = match block_on(read_at_rest(
            &mut Chunked { inner: bytes, size },
            Some(&EveryRoot),
            bytes.len() as u64,
            Roots::Checked,
            TipFrom::Held(tip),
        )) {
            Ok(_) => A::Taken,
            Err(e) => A::of(&e.into()),
        };
        (inline, at_rest)
    };
    let mut wrong = Vec::new();
    for (name, set) in [("P first", &p_first), ("M first", &m_first)] {
        for copies in [
            vec![(0, N), (1, N), (2, U), (3, U)],
            vec![(3, U), (2, U), (1, N), (0, N)],
            vec![(2, U), (0, N), (3, U), (1, N)],
        ] {
            let form = Form {
                set,
                salt: 0x0084_0003,
                copies: copies.clone(),
            };
            let w = form.write();
            let s = w.txids[3].clone();
            for tip in [None, tip_at(CHRONICLE - 2)] {
                for size in [1, 13, 1 << 16] {
                    let (i, a) = judge_at(&w.bytes, tip, size);
                    for (door, x) in [("inline", &i), ("at rest", &a)] {
                        let right = matches!(x, A::Typed { code, cause, input, .. }
                            if code == "ERR_NOT_JUDGED" && cause == "coinEraUnsettled" && *input == Some(0))
                            && matches!(x, A::Typed { txid, .. } if *txid == s);
                        if !right {
                            wrong.push(format!(
                                "{name} {copies:?}, tip {:?}, read {size}: {door} {}",
                                tip.map(|t| t.height),
                                x.short()
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Two spenders of one coin in one payment: the library's answer, which
/// each door passes on, in each order (kept out of the property's sets).
#[test]
fn two_spenders_of_one_coin() {
    use Name::{Named as N, Unnamed as U};
    // Q proven; A and B both spend Q:0; the subject spends A and B.
    let both_unproven = vec![
        t(&[], &[ANY_ERA], Some(700_000)),
        t(&[(0, 0)], &[ANY_ERA], None),
        t(&[(0, 0)], &[ANY_ERA, ANY_ERA], None),
        t(&[(1, 0), (2, 0)], &[ANY_ERA], None),
    ];
    // The same with A mined and named.
    let one_proven = vec![
        t(&[], &[ANY_ERA], Some(700_000)),
        t(&[(0, 0)], &[ANY_ERA], Some(700_001)),
        t(&[(0, 0)], &[ANY_ERA, ANY_ERA], None),
        t(&[(1, 0), (2, 0)], &[ANY_ERA], None),
    ];
    for (name, set) in [("both unproven", &both_unproven), ("A proven", &one_proven)] {
        for order in [
            vec![(0, N), (1, N), (2, U), (3, U)],
            vec![(0, N), (2, U), (1, N), (3, U)],
            vec![(1, N), (0, N), (2, U), (3, U)],
        ] {
            let form = Form {
                set,
                salt: 0x0084_0002,
                copies: order.clone(),
            };
            let w = form.write();
            let (i, _) = inline(&w.bytes, NOW);
            let (a, _) = at_rest(&w.bytes, NOW, 1 << 16);
            let named = |x: &A| match x {
                A::Typed { txid, .. } => w
                    .txids
                    .iter()
                    .position(|t| t == txid)
                    .map_or("?".to_string(), |p| ["Q", "A", "B", "S"][p].to_string()),
                _ => String::new(),
            };
            println!(
                "two spenders, {name}, order {order:?}: inline {} {}, at rest {} {}",
                i.short(),
                named(&i),
                a.short(),
                named(&a)
            );
            assert_eq!(i, a, "{name} {order:?}");
        }
    }
}
