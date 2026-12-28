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
//!   `other`; the signer, over the form as its stored input BEEF, answers
//!   as a payment door does on that bundle cut to the subject's ancestry at
//!   a tip never below any proof the bundle carries. The tip is drawn on
//!   both sides of each activation, and below the newest proof carried by
//!   one block and by two. `EVERY_FORM_COUNT` sets how many forms are drawn (20,000 by
//!   default), `EVERY_FORM_SEED` the seed.
//! - `no_door_takes_a_payment_that_spends_a_coin_proven_before_genesis`:
//!   over as many forms, each with a transaction that spends a coin proven
//!   before Genesis, whatever its script: neither door takes one, and the
//!   signer ends no action for that spend;
//! - `a_coin_proven_before_genesis_is_answered_where_it_is_spent`: what a
//!   payment's other faults, ahead of that spend and past it, answer;
//! - `the_spend_height_is_one_value_for_a_payment`: proofs on both sides of
//!   Chronicle in each order, with no tip and a tip below them: one answer;
//! - `two_spenders_of_one_coin`: the library's answer, at both doors in
//!   each order;
//! - `a_payment_is_refused_an_output_only_for_what_it_rests_on`: an output
//!   not there to spend, in every order of each payment: refused where the
//!   payment rests on every spend that takes it, not judged where one is a
//!   transaction's it does not rest on, and never taken.

use std::collections::{BTreeMap, HashMap, HashSet};

use bsv_sdk::transaction::beef_stream::{ChainTip, Verdict};
use bsv_sdk::transaction::{ChainTracker, ChainTrackerError};
use rust_wallet_infra::beef_at_rest::{
    other_readings_run, read_at_rest, take_readings_spent, ReadingsSpent, Roots, TipFrom,
};
use rust_wallet_infra::error::Error;
use rust_wallet_infra::node_word::{NodeWord, SCRIPT_WORK_FIGURE};
use rust_wallet_infra::services::chaintracker::HeaderService;
use rust_wallet_infra::storage::internalize_action::inline_script_check;
use rust_wallet_infra::storage::tracker_rule::{judgment_before_send, SendJudgment};

#[path = "support/beef_shapes.rs"]
mod beef_shapes;
mod support;
use beef_shapes::{atomic, beef, bump_of, id, varint, Entry, Rng, V1, V2};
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
/// `OP_NOP1 OP_1`: an upgradable NOP, which the standard word refuses or
/// takes by the spend's era and the spending transaction's version.
const UPGRADABLE_NOP: &[u8] = &[0xb0, 0x51];
/// `OP_1 OP_NOP OP_NOP OP_NOP`: passes in every era, four bytes.
const ANY_ERA_4: &[u8] = &[0x51, 0x61, 0x61, 0x61];
/// `OP_0 OP_NOP OP_NOP OP_NOP`: fails in every era, four bytes.
const NO_ERA_4: &[u8] = &[0x00, 0x61, 0x61, 0x61];

/// A lock that passes for a coin after Chronicle only, `n` its one
/// parameter: the tests that spend it hold that a transaction's other
/// readings stop at its first input not taken, inside the work budget's
/// bounds.
fn newer_only_of(n: usize) -> Vec<u8> {
    let mut s = vec![0x00, 0x63, 0x65, 0x67, 0x51];
    for _ in 0..n {
        s.extend_from_slice(&[0x76, 0xa8, 0x75]);
    }
    s.extend_from_slice(&[0x75, 0x00, 0x69, 0x68, 0x68, 0x51]);
    s
}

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

fn tip_at(tip: impl Into<Option<u32>>) -> Option<ChainTip> {
    tip.into().map(|h| ChainTip::new(h, MTP))
}

/// The inline door, how many transactions' other readings it ran, and
/// their work.
fn inline(bytes: &[u8], tip: impl Into<Option<u32>>) -> (A, u64, ReadingsSpent) {
    let before = other_readings_run();
    take_readings_spent();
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
    (a, other_readings_run() - before, take_readings_spent())
}

/// The at-rest door, its source read `size` bytes at a time.
fn at_rest(bytes: &[u8], tip: impl Into<Option<u32>>, size: usize) -> (A, u64, ReadingsSpent) {
    let before = other_readings_run();
    take_readings_spent();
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
    (a, other_readings_run() - before, take_readings_spent())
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

/// The library's own verifier on the bytes, alone (no walk): its verdict.
fn library_verdict(bytes: &[u8], tip: impl Into<Option<u32>>) -> Verdict {
    let tip = tip.into();
    block_on(NodeWord::at(tip_at(tip)).verifier().run(
        &mut Chunked {
            inner: bytes,
            size: 1 << 16,
        },
        &Tracker(tip_at(tip)),
    ))
    .expect("the bytes are read")
}

/// The library's refusal of the form, if its verifier refuses the form
/// (not a spend), by its kind.
fn library_refuses_form(verdict: &Verdict) -> Option<String> {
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
    /// The transaction's version: 1, or 2 (Chronicle's rules differ).
    version: u32,
    spends: Vec<(usize, u32)>,
    locks: Vec<Vec<u8>>,
    mined: Option<u32>,
    carried: bool,
    /// It also spends a coin from outside the payment.
    outside: bool,
}

/// A set with what lies above its proven transactions taken out, and the
/// copies written of it.
type Trimmed = (Vec<T>, Vec<(usize, Name)>);

/// How one copy of a transaction is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Name {
    /// Naming the BUMP that carries it.
    Named,
    /// Naming no BUMP.
    Unnamed,
    /// Naming the BUMP at this place, which does not carry it.
    Wrong(u64),
    /// Its txid alone (V2).
    TxidOnly,
}

/// A set written in a form: the set's transactions (the last the
/// subject), and the copies written, in order.
struct Form<'a> {
    set: &'a [T],
    salt: u32,
    copies: Vec<(usize, Name)>,
    /// BEEF V1 or V2.
    version: u32,
}

struct Written {
    bytes: Vec<u8>,
    /// Each transaction's txid in display order.
    txids: Vec<String>,
    /// The place among the BUMPs of each transaction's carried proof.
    bump_of: Vec<Option<u64>>,
    /// The greatest height of the proofs carried, named by an entry or not.
    highest: Option<u32>,
}

impl Written {
    /// `tip`, never below a proof the payment carries: the tip the spend's
    /// height is read from.
    fn lifted(&self, tip: Option<u32>) -> Option<u32> {
        tip.map(|t| t.max(self.highest.unwrap_or(0)))
    }
}

/// Every sequence final, lock time 0; the first output `SATS`, any other
/// none.
fn raw_tx(version: u32, inputs: &[([u8; 32], u32)], locks: &[Vec<u8>]) -> Vec<u8> {
    let mut o = version.to_le_bytes().to_vec();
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
        let mut outside = [0xA0u8; 32];
        outside[..4].copy_from_slice(&salt.to_le_bytes());
        outside[4] = k as u8;
        let inputs: Vec<([u8; 32], u32)> = if t.spends.is_empty() {
            vec![(outside, 0)]
        } else {
            let mut inputs: Vec<_> = t.spends.iter().map(|(p, v)| (ids[*p], *v)).collect();
            if t.outside {
                inputs.push((outside, 0));
            }
            inputs
        };
        let raw = raw_tx(t.version, &inputs, &t.locks);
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
    /// The raw transactions, the BUMPs carried, the place of each
    /// transaction's among them, and each copy as an entry.
    #[allow(clippy::type_complexity)]
    fn parts(&self) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Option<u64>>, Vec<Entry>) {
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
                (Name::TxidOnly, _) => Entry::TxidOnly(id(&raws[*k])),
                _ => Entry::Raw(raws[*k].clone()),
            })
            .collect();
        (raws, bumps, bump_of_tx, entries)
    }

    fn write(&self) -> Written {
        let (raws, bumps, bump_of_tx, entries) = self.parts();
        let subject = id(raws.last().unwrap());
        Written {
            bytes: atomic(subject, &beef(self.version, &bumps, &entries)),
            txids: raws.iter().map(|r| display(&id(r))).collect(),
            bump_of: bump_of_tx,
            highest: self
                .set
                .iter()
                .filter(|t| t.carried)
                .filter_map(|t| t.mined)
                .max(),
        }
    }

    /// The form as a signer's stored input BEEF, every copy but the subject's
    /// and every proof carried, and the signed subject beside it.
    fn stored(&self) -> (Vec<u8>, Vec<u8>) {
        let (raws, bumps, _, entries) = self.parts();
        let last = self.set.len() - 1;
        let kept: Vec<Entry> = self
            .copies
            .iter()
            .zip(entries)
            .filter(|((k, _), _)| *k != last)
            .map(|(_, entry)| entry)
            .collect();
        (beef(self.version, &bumps, &kept), raws[last].clone())
    }

    /// What the library's verifier takes this form to be, written plainly:
    /// each transaction once, in the order it is folded, named where it is
    /// folded proven; up to a copy whose claim is false, where the library
    /// refuses the form if it reads that far.
    fn usual(&self) -> Form<'_> {
        // A 64-byte transaction's proof is set aside: it is folded as one
        // that names none.
        let lengths: Vec<usize> = raws(self.set, self.salt).iter().map(Vec::len).collect();
        let bump_of_tx: Vec<Option<u64>> = self
            .write()
            .bump_of
            .into_iter()
            .zip(&lengths)
            .map(|(b, len)| b.filter(|_| *len != 64))
            .collect();
        let parents = |k: usize| -> Option<HashSet<usize>> {
            let t = &self.set[k];
            if t.spends.is_empty() || t.outside {
                // A coin from outside the payment: never in.
                None
            } else {
                Some(t.spends.iter().map(|(p, _)| *p).collect())
            }
        };
        let mut folded: Vec<(usize, Name)> = Vec::new();
        // In the library's index: written raw, or a txid alone (a BUMP
        // proves it), which a transaction waiting for it reads as in.
        let mut is_in: HashSet<usize> = HashSet::new();
        let mut raw_in: HashSet<usize> = HashSet::new();
        let mut held: Vec<(usize, usize)> = Vec::new();
        let ready = |k: usize, is_in: &HashSet<usize>| {
            parents(k).is_some_and(|ps| ps.iter().all(|p| is_in.contains(p)))
        };
        for (at, (k, name)) in self.copies.iter().enumerate() {
            match name {
                Name::Wrong(_) => break,
                Name::TxidOnly => {
                    if is_in.insert(*k) {
                        folded.push((*k, Name::TxidOnly));
                    }
                }
                Name::Named if bump_of_tx[*k].is_some() => {
                    if raw_in.insert(*k) {
                        is_in.insert(*k);
                        folded.push((*k, Name::Named));
                    }
                }
                _ => {
                    if ready(*k, &is_in) {
                        if raw_in.insert(*k) {
                            is_in.insert(*k);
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
                if raw_in.insert(h) {
                    is_in.insert(h);
                    folded.push((h, Name::Unnamed));
                }
            }
        }
        Form {
            set: self.set,
            salt: self.salt,
            copies: folded,
            version: self.version,
        }
    }

    /// Whether a transaction whose spends are judged (this form the usual
    /// one: folded unproven) spends a coin the payment proves before Genesis.
    fn spends_before_genesis(&self) -> bool {
        let raws = raws(self.set, self.salt);
        self.copies
            .iter()
            .filter(|(_, name)| *name == Name::Unnamed)
            .flat_map(|(k, _)| &self.set[*k].spends)
            .any(|(p, _)| {
                self.set[*p].carried
                    && self.set[*p].mined.is_some_and(|h| h < GENESIS)
                    && raws[*p].len() != 64
            })
    }

    /// The usual form without what lies above its proven transactions:
    /// each transaction the subject reaches over the inputs of transactions
    /// folded unproven, proofs carried for those alone.
    fn without_above_proven(&self) -> Option<Trimmed> {
        let folded: HashMap<usize, Name> = self.copies.iter().copied().collect();
        let subject = self.set.len() - 1;
        let mut reached = HashSet::from([subject]);
        let mut next = vec![subject];
        while let Some(k) = next.pop() {
            if matches!(folded.get(&k), Some(Name::Named | Name::TxidOnly)) {
                continue;
            }
            for (p, _) in &self.set[k].spends {
                if reached.insert(*p) {
                    next.push(*p);
                }
            }
        }
        if self.copies.iter().all(|(k, _)| reached.contains(k)) {
            return None;
        }
        let set: Vec<T> = self
            .set
            .iter()
            .enumerate()
            .map(|(k, t)| T {
                carried: t.carried && reached.contains(&k),
                ..t.clone()
            })
            .collect();
        let copies = self
            .copies
            .iter()
            .copied()
            .filter(|(k, _)| reached.contains(k))
            .collect();
        Some((set, copies))
    }
}

/// Each door on a form and on its usual form; what differs, in words.
struct Judged {
    form: (A, A),
    usual: Option<(A, A)>,
    wrong: Vec<String>,
    /// The library's verifier alone, at the tip the spend's height is read
    /// from, and at the tip as given.
    verdict: Verdict,
    verdict_as_given: Verdict,
    signer: &'static str,
}

/// The signer's judgment of a transaction it is about to send, over its
/// stored input BEEF.
fn signer(stored: &[u8], subject: &[u8], tip: Option<u32>) -> Option<SendJudgment> {
    block_on(judgment_before_send(
        stored,
        subject,
        &NodeWord::at(tip_at(tip)),
    ))
}

/// The signer's answer in a word.
fn signer_kind(j: &Option<SendJudgment>) -> &'static str {
    match j {
        Some(SendJudgment::Taken) => "taken",
        Some(SendJudgment::Refused(_)) => "refused",
        Some(SendJudgment::NotJudged(_)) => "not judged",
        None => "no BEEF",
    }
}

/// The signer under the property: its answer on the form as its stored input
/// BEEF is a payment door's on that bundle cut to the subject and its
/// ancestors, at a tip never below any proof the bundle carries, kept by the
/// cut or not; it takes only what the library's verifier alone takes there;
/// and it refuses nothing both payment doors take, but where the entry the
/// cut keeps of a proven transaction does not name its proof: that
/// transaction's own spends are judged, and the answer is "refused, a proof
/// not named".
fn judge_signer(
    form: &Form,
    tip: Option<u32>,
    lifted: Option<u32>,
    doors: (&A, &A),
    wrong: &mut Vec<String>,
) -> &'static str {
    let (stored, subject) = form.stored();
    let judged = signer(&stored, &subject, tip);
    let cut = bsv_sdk::transaction::Beef::from_binary(&stored).and_then(|mut b| {
        let txid = b.merge_raw_tx(subject.clone(), None)?.txid();
        b.to_binary_atomic(txid)
    });
    let door = cut.as_ref().ok().map(|c| at_rest(c, lifted, 1 << 16).0);
    let same = match (&judged, &door) {
        (None, None) | (Some(SendJudgment::Taken), Some(A::Taken)) => true,
        (Some(SendJudgment::Refused(e)), Some(a)) => A::of(e) == *a,
        (Some(SendJudgment::NotJudged(_)), Some(A::Form(_))) => true,
        (Some(SendJudgment::NotJudged(_)), Some(A::Typed { code, .. })) => code == "ERR_NOT_JUDGED",
        _ => false,
    };
    if !same {
        wrong.push(format!("the signer {judged:?}; a door on its cut {door:?}"));
    }
    if let (Some(SendJudgment::Taken), Ok(cut)) = (&judged, &cut) {
        let alone = library_verdict(cut, lifted);
        if !matches!(alone, Verdict::Valid { .. }) {
            wrong.push(format!("the signer takes; the library alone: {alone:?}"));
        }
    }
    if matches!(judged, Some(SendJudgment::Refused(_))) && doors == (&A::Taken, &A::Taken) {
        let cut = bsv_sdk::transaction::Beef::from_binary(&cut.expect("judged")).unwrap();
        let raws = raws(form.set, form.salt);
        let not_named = form.set.iter().zip(&raws).any(|(t, raw)| {
            t.carried
                && t.mined.is_some()
                && cut
                    .find_txid(
                        bsv_sdk::transaction::Transaction::from_binary(raw)
                            .unwrap()
                            .txid(),
                    )
                    .is_some_and(|e| !e.is_txid_only() && !e.proof_vouches())
        });
        if not_named {
            return "refused, a proof not named";
        }
        wrong.push(format!("the doors take; the signer {judged:?}"));
    }
    signer_kind(&judged)
}

/// A verdict in a word or two.
fn verdict_kind(v: &Verdict) -> String {
    match v {
        Verdict::Valid { .. } => "valid".into(),
        Verdict::Invalid { kind, .. } => format!("invalid {kind:?}"),
        Verdict::SpendRefused { why, .. } => {
            let w = format!("{why:?}");
            format!(
                "spend refused {}",
                w.split([' ', '(', '{']).next().unwrap_or("")
            )
        }
        Verdict::NotJudged { .. } => "not judged".into(),
        other => format!("{other:?}"),
    }
}

fn judge(form: &Form, tip: impl Into<Option<u32>>, size: usize) -> Judged {
    let tip = tip.into();
    let w = form.write();
    let (fi, ri, si) = inline(&w.bytes, tip);
    let (fa, ra, sa) = at_rest(&w.bytes, tip, size);
    let mut wrong = Vec::new();
    // (vi) A transaction's other readings charge at most its total's bound
    // to it, and run at most one input not charged.
    for (door, spent) in [("inline", si), ("at rest", sa)] {
        if spent.most_charged > SCRIPT_WORK_FIGURE || spent.most_uncharged > 1 {
            wrong.push(format!(
                "{door}: a transaction's other readings charged {} units and ran {} inputs \
                 not charged",
                spent.most_charged, spent.most_uncharged
            ));
        }
    }
    // (vii) A door takes only what the library's verifier, alone on the
    // bytes, takes: its tip never below a proof the payment carries.
    let verdict = library_verdict(&w.bytes, w.lifted(tip));
    let verdict_as_given = library_verdict(&w.bytes, tip);
    if (fi == A::Taken || fa == A::Taken) && !matches!(verdict, Verdict::Valid { .. }) {
        wrong.push(format!(
            "inline {}, at rest {}; the library alone: {verdict:?}",
            fi.short(),
            fa.short()
        ));
    }
    // (x) No door takes a payment that spends a coin proven before Genesis:
    // the door's own rule, where the library goes on. An answer it gives for
    // that is held to the usual form's, not to what the library reads past
    // that spend.
    let before_genesis = form.usual().spends_before_genesis();
    if before_genesis && (fi == A::Taken || fa == A::Taken) {
        wrong.push("a payment that spends a coin proven before Genesis is taken".to_string());
    }
    let held = before_genesis
        && matches!(&fa, A::Typed { code, cause, .. }
            if code == "ERR_NOT_JUDGED" && cause == "beforeGenesis");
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
    // (v) A parent the payment gives by its id alone is `other` at both
    // doors, and there alone (a set spends no output twice): the walk places every transaction it comes to
    // and reads every input it owes a reading, so no answer is its own.
    let by_id_alone = |v: &Verdict| verdict_kind(v) == "spend refused ParentIsTxidOnly";
    let walk_short = |a: &A| matches!(a, A::Typed { code, cause, .. } if code == "ERR_NOT_JUDGED" && cause == "other");
    for (door, a) in [("inline", &fi), ("at rest", &fa)] {
        if !held && by_id_alone(&verdict) != walk_short(a) {
            wrong.push(format!("{door} {a:?}; the library alone: {verdict:?}"));
        }
    }
    let usual = match library_refuses_form(&verdict).filter(|_| !held) {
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
            let (ui, rui, _) = inline(&u.bytes, tip);
            let (ua, rua, _) = at_rest(&u.bytes, tip, size);
            // (viii) Nothing above a proven transaction makes a door take:
            // a form taken is taken without it.
            if fi == A::Taken || fa == A::Taken {
                if let Some((set, copies)) = usual.without_above_proven() {
                    let trimmed = Form {
                        set: &set,
                        salt: form.salt,
                        copies,
                        version: form.version,
                    }
                    .write();
                    // At the whole payment's spend height: a proof taken
                    // out with what lies above lowers no tip.
                    let (ti, _, _) = inline(&trimmed.bytes, w.lifted(tip));
                    let (ta, _, _) = at_rest(&trimmed.bytes, w.lifted(tip), size);
                    if (fi == A::Taken && ti != A::Taken) || (fa == A::Taken && ta != A::Taken) {
                        wrong.push(format!(
                            "taken, and without what lies above its proven transactions: \
                             inline {}, at rest {}",
                            ti.short(),
                            ta.short()
                        ));
                    }
                }
            }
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
            if (walk_short(&ui) || walk_short(&ua))
                && !by_id_alone(&library_verdict(&u.bytes, u.lifted(tip)))
            {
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
    // (ix) The signer, over the form as its stored input BEEF.
    let signer = judge_signer(form, tip, w.lifted(tip), (&fi, &fa), &mut wrong);
    Judged {
        form: (fi, fa),
        usual,
        wrong,
        signer,
        verdict,
        verdict_as_given,
    }
}

// =============================================================================
// The named forms
// =============================================================================

fn t(spends: &[(usize, u32)], locks: &[&[u8]], mined: Option<u32>) -> T {
    T {
        version: 1,
        spends: spends.to_vec(),
        locks: locks.iter().map(|l| l.to_vec()).collect(),
        mined,
        carried: mined.is_some(),
        outside: false,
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
            version: V2,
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

const HEIGHTS: [u32; 9] = [
    600_000,
    GENESIS - 1,
    GENESIS,
    GENESIS + 1,
    800_000,
    CHRONICLE - 1,
    CHRONICLE,
    CHRONICLE + 1,
    955_000,
];

/// The tips a form is judged at beside now and those just behind its newest
/// proof: on both sides of each activation, and none named.
const TIPS: [Option<u32>; 6] = [
    None,
    Some(GENESIS - 2),
    Some(GENESIS - 1),
    Some(CHRONICLE - 2),
    Some(CHRONICLE - 1),
    Some(CHRONICLE),
];

/// The tip of a form: now one time in three; one in three, one or two
/// blocks behind the newest proof the payment carries; else one of
/// [`TIPS`].
fn draw_tip(set: &[T], r: &mut Rng) -> Option<u32> {
    let newest = set
        .iter()
        .filter(|t| t.carried)
        .filter_map(|t| t.mined)
        .max();
    match (r.below(6), newest) {
        (0 | 1, _) => Some(NOW),
        (2 | 3, Some(h)) => Some(h - 1 - r.below(2) as u32),
        _ => TIPS[r.below(TIPS.len() as u64) as usize],
    }
}

/// A small random set: one to three proven roots at heights on each side
/// of both activations; one to four transactions over them in chains and
/// fans, some mined, each with one to three outputs and now and then a
/// coin from outside the payment as well; the subject over every
/// transaction no other spends. Each output is spent once in the set.
/// Locks: one that passes in every era, one that fails in every era, one
/// for the older era only, one for the newer only, and one for the newer
/// only whose other reading is charged in units; a transaction of one
/// input and one output now and then 64 bytes long; version 1 or 2.
/// One set in two is gentle: three locks in four pass in every era and the
/// rest after Chronicle alone, so the spend's era decides it.
fn draw_set(r: &mut Rng) -> Vec<T> {
    let gentle = r.below(2) == 0;
    let version = |r: &mut Rng| 1 + u32::from(r.below(3) == 0);
    let lock = |r: &mut Rng| -> Vec<u8> {
        if gentle {
            return if r.below(4) == 0 {
                NEWER_ONLY.to_vec()
            } else {
                ANY_ERA.to_vec()
            };
        }
        match r.below(13) {
            0..=4 => ANY_ERA.to_vec(),
            5 => NO_ERA.to_vec(),
            6 | 7 => OLDER_ONLY.to_vec(),
            8 | 9 => NEWER_ONLY.to_vec(),
            10 => UPGRADABLE_NOP.to_vec(),
            _ => newer_only_of(1 + r.below(3) as usize),
        }
    };
    // One output of four bytes: with one input, 64 bytes.
    let short = |r: &mut Rng| -> Vec<u8> {
        match r.below(4) {
            0 | 1 => ANY_ERA_4.to_vec(),
            2 => NO_ERA_4.to_vec(),
            _ => NEWER_ONLY.to_vec(),
        }
    };
    let height = |r: &mut Rng| HEIGHTS[r.below(HEIGHTS.len() as u64) as usize];
    let mut set = Vec::new();
    let mut unspent: Vec<(usize, u32)> = Vec::new();
    for k in 0..1 + r.below(3) as usize {
        let locks = if r.below(10) == 0 {
            vec![short(r)]
        } else {
            vec![lock(r), lock(r)]
        };
        unspent.extend((0..locks.len() as u32).map(|v| (k, v)));
        set.push(T {
            version: 1,
            spends: Vec::new(),
            locks,
            mined: Some(height(r)),
            carried: r.below(12) != 0,
            outside: false,
        });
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
        let outside = r.below(10) == 0;
        let locks = if spends.len() == 1 && !outside && r.below(6) == 0 {
            vec![short(r)]
        } else {
            (0..1 + r.below(3)).map(|_| lock(r)).collect()
        };
        let mined = (r.below(3) == 0).then(|| height(r));
        unspent.extend((0..locks.len() as u32).map(|v| (k, v)));
        set.push(T {
            version: version(r),
            spends,
            locks,
            mined,
            carried: r.below(5) != 0,
            outside,
        });
    }
    // The subject spends one output of each transaction none spends.
    let spent: HashSet<usize> = set
        .iter()
        .flat_map(|t| t.spends.iter().map(|(p, _)| *p))
        .collect();
    let spends: Vec<(usize, u32)> = (0..set.len())
        .filter(|k| !spent.contains(k))
        .map(|k| (k, r.below(set[k].locks.len() as u64) as u32))
        .collect();
    let mined = (r.below(8) == 0).then(|| height(r));
    let locks = if spends.len() == 1 && r.below(6) == 0 {
        vec![ANY_ERA_4.to_vec()]
    } else {
        vec![ANY_ERA.to_vec()]
    };
    set.push(T {
        version: version(r),
        spends,
        locks,
        mined,
        carried: true,
        outside: false,
    });
    set
}

/// A form drawn freely: BEEF V2 or, one in four, V1; each transaction
/// written one to three times, each copy naming its carried proof or not,
/// now and then naming a BUMP that does not carry it, and in V2 now and
/// then a transaction's txid alone as well (any transaction, a carried one
/// more often) or in place of every full copy of it; the copies in any
/// order, and now and then a carried transaction's txid alone after every
/// other entry.
fn draw_form<'a>(set: &'a [T], r: &mut Rng, salt: u32) -> Form<'a> {
    let version = if r.below(4) == 0 { V1 } else { V2 };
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
        let carried = t.mined.is_some() && t.carried;
        // Its txid in place of its bytes.
        let alone = version == V2 && k + 1 < set.len() && {
            let one_in = if carried { 14 } else { 90 };
            r.below(one_in) == 0
        };
        if alone {
            copies.push((k, Name::TxidOnly));
            continue;
        }
        for _ in 0..n {
            let name = if r.below(60) == 0 {
                Name::Wrong(r.below(n_bumps + 1))
            } else if carried && r.below(3) != 0 {
                Name::Named
            } else {
                Name::Unnamed
            };
            copies.push((k, name));
        }
        if version == V2 && r.below(if carried { 6 } else { 90 }) == 0 {
            copies.push((k, Name::TxidOnly));
        }
    }
    for i in (1..copies.len()).rev() {
        copies.swap(i, r.below(i as u64 + 1) as usize);
    }
    let proven: Vec<usize> = (0..set.len())
        .filter(|k| set[*k].mined.is_some() && set[*k].carried)
        .collect();
    if version == V2 && !proven.is_empty() && r.below(12) == 0 {
        let k = proven[r.below(proven.len() as u64) as usize];
        copies.push((k, Name::TxidOnly));
    }
    // A wrong place that is the carrying BUMP's own is a true claim.
    let written = Form {
        set,
        salt,
        copies: copies.clone(),
        version,
    }
    .write();
    for (k, name) in &mut copies {
        if let Name::Wrong(i) = name {
            if written.bump_of[*k] == Some(*i) {
                *name = Name::Named;
            }
        }
    }
    Form {
        set,
        salt,
        copies,
        version,
    }
}

/// Which of the property's dimensions a form draws.
fn dimensions(set: &[T], form: &Form, tip: Option<u32>) -> Vec<(&'static str, bool)> {
    let raws = raws(set, form.salt);
    let inner = &set[..set.len() - 1];
    let usual_above = form.usual().without_above_proven().is_some();
    let highest = form.write().highest;
    let behind = |by: u32| matches!((tip, highest), (Some(t), Some(h)) if t + by == h);
    let below = matches!((tip, highest), (Some(t), Some(h)) if t < h);
    let across =
        |at: u32| matches!((tip, highest), (Some(t), Some(h)) if t + 1 < at && h + 1 >= at);
    let first_name = |k: usize| {
        form.copies
            .iter()
            .find(|(j, n)| *j == k && *n != Name::TxidOnly)
            .map(|(_, n)| *n)
    };
    let late_name =
        |k: usize| first_name(k) == Some(Name::Unnamed) && form.copies.contains(&(k, Name::Named));
    let full = |k: usize| first_name(k).is_some();
    vec![
        ("tip: none", tip.is_none()),
        ("tip: below the newest carried proof", below),
        ("tip: one block below it", behind(1)),
        ("tip: two blocks below it", behind(2)),
        ("tip: below it across Genesis", across(GENESIS)),
        ("tip: below it across Chronicle", across(CHRONICLE)),
        (
            "a proof named by a later copy only",
            (0..set.len()).any(late_name),
        ),
        (
            "the newest proof named by a later copy only, the tip below it",
            below
                && (0..set.len())
                    .any(|k| set[k].carried && set[k].mined == highest && late_name(k)),
        ),
        (
            "the newest proof named by no copy, the tip below it",
            below
                && (0..set.len()).any(|k| {
                    set[k].carried
                        && set[k].mined == highest
                        && !form.copies.contains(&(k, Name::Named))
                }),
        ),
        (
            "a wrong bump index",
            form.copies.iter().any(|(_, n)| matches!(n, Name::Wrong(_))),
        ),
        (
            "a txid alone, first",
            form.copies
                .first()
                .is_some_and(|(_, n)| *n == Name::TxidOnly),
        ),
        (
            "a txid alone, last",
            form.copies
                .last()
                .is_some_and(|(_, n)| *n == Name::TxidOnly),
        ),
        (
            "a txid alone in place of a parent's bytes",
            (0..set.len()).any(|k| !full(k)),
        ),
        (
            "a transaction of version 2",
            set.iter().any(|t| t.version == 2),
        ),
        ("BEEF V1", form.version == V1),
        (
            "a txid alone",
            form.copies.iter().any(|(_, n)| *n == Name::TxidOnly),
        ),
        ("a 64-byte transaction", raws.iter().any(|r| r.len() == 64)),
        (
            "an intermediate of one output",
            inner
                .iter()
                .any(|t| !t.spends.is_empty() && t.locks.len() == 1),
        ),
        (
            "an intermediate of several outputs",
            inner
                .iter()
                .any(|t| !t.spends.is_empty() && t.locks.len() > 1),
        ),
        (
            "a coin from outside below a non-root",
            set.iter().any(|t| t.outside),
        ),
        ("a transaction above a proven one", usual_above),
        (
            "a lock whose other reading is charged",
            set.iter().any(|t| {
                t.locks
                    .iter()
                    .any(|l| l.len() > NEWER_ONLY.len() + 2 && l[3] == 0x67)
            }),
        ),
    ]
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
    let mut dims: HashMap<&str, u64> = HashMap::new();
    let mut library: BTreeMap<String, u64> = BTreeMap::new();
    let mut strict: BTreeMap<String, u64> = BTreeMap::new();
    let mut signer: BTreeMap<&str, u64> = BTreeMap::new();
    let (mut taken_where_refused, mut taken_as_given, mut strict_inline) = ([0u64; 2], 0u64, 0u64);
    for n in 0..count {
        let set = draw_set(&mut r);
        let form = draw_form(&set, &mut r, n as u32);
        let tip = draw_tip(&set, &mut r);
        let size = if r.below(4) == 0 { 13 } else { 1 << 16 };
        for (dim, drawn) in dimensions(&set, &form, tip) {
            if drawn {
                *dims.entry(dim).or_default() += 1;
            }
        }
        let j = judge(&form, tip, size);
        let key = match (&j.usual, &j.form.1) {
            (None, _) => "a refusal of the form".to_string(),
            (Some(_), a) => match a {
                A::Taken => "taken".to_string(),
                A::Typed { code, cause, .. } => format!("{code} {cause}"),
                A::Form(_) => "a refusal of the form at the finish".to_string(),
            },
        };
        *tally.entry(key.clone()).or_default() += 1;
        *library.entry(verdict_kind(&j.verdict)).or_default() += 1;
        let (taken_inline, taken_at_rest) = (j.form.0 == A::Taken, j.form.1 == A::Taken);
        let valid = matches!(j.verdict, Verdict::Valid { .. });
        taken_where_refused[0] += u64::from(taken_inline && !valid);
        taken_where_refused[1] += u64::from(taken_at_rest && !valid);
        if (taken_inline || taken_at_rest) && !matches!(j.verdict_as_given, Verdict::Valid { .. }) {
            taken_as_given += 1;
        }
        if valid && !taken_at_rest {
            *strict.entry(key).or_default() += 1;
        }
        if valid && !taken_inline {
            strict_inline += 1;
        }
        *signer.entry(j.signer).or_default() += 1;
        if !j.wrong.is_empty() {
            differ.push((
                form.copies.len(),
                format!(
                    "form {n} (tip {tip:?}, reads of {size}): set {:?}; copies {:?}: {}",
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
    let mut dims: Vec<_> = dims.into_iter().collect();
    dims.sort();
    println!("forms drawing each dimension: {dims:?}");
    println!("the library's verifier alone: {library:?}");
    println!("the signer: {signer:?}");
    println!(
        "taken where the verifier alone refuses: inline {}, at rest {} of {count} forms \
         (with the verifier at the tip as given, below a carried proof: {taken_as_given})",
        taken_where_refused[0], taken_where_refused[1]
    );
    println!(
        "the strict side (the verifier alone takes, the door does not): at rest {} by cause {strict:?}; inline {strict_inline}",
        strict.values().sum::<u64>()
    );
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

/// No door takes a payment that spends a coin proven before Genesis, whatever
/// its script says, and `processAction` ends no action for it: over as many
/// forms as the property above draws, each with a proven transaction before
/// Genesis and an unproven one spending it. Each form is held to every other
/// part of the property as well.
#[test]
fn no_door_takes_a_payment_that_spends_a_coin_proven_before_genesis() {
    let count = forms_count();
    let mut r = Rng(form_seed() ^ 0x6E51_5000);
    let (mut drawn, mut answered) = (0u64, 0u64);
    let mut wrong = Vec::new();
    let mut n = 0u32;
    while drawn < count {
        n += 1;
        let mut set = draw_set(&mut r);
        // A proven transaction and one that spends it, unproven.
        let Some((k, p)) = (0..set.len()).find_map(|k| {
            let (p, _) = set[k]
                .spends
                .iter()
                .find(|(p, _)| set[*p].mined.is_some())?;
            Some((k, *p))
        }) else {
            continue;
        };
        set[p].mined = Some([600_000, GENESIS - 1][r.below(2) as usize]);
        set[p].carried = true;
        set[k].mined = None;
        let form = draw_form(&set, &mut r, n);
        if !form.usual().spends_before_genesis() {
            continue;
        }
        drawn += 1;
        let tip = draw_tip(&set, &mut r);
        let size = if r.below(4) == 0 { 13 } else { 1 << 16 };
        let j = judge(&form, tip, size);
        answered +=
            u64::from(matches!(&j.form.1, A::Typed { cause, .. } if cause == "beforeGenesis"));
        if !j.wrong.is_empty() {
            wrong.push(format!("form {n} (tip {tip:?}): {}", j.wrong.join("; ")));
        }
    }
    println!(
        "{drawn} forms that spend a coin proven before Genesis; {answered} answered beforeGenesis"
    );
    assert!(answered > drawn / 4, "{answered} of {drawn}");
    assert!(
        wrong.is_empty(),
        "{} of {drawn} forms; the first ten:\n{}",
        wrong.len(),
        wrong
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// A payment that spends a coin proven before Genesis is answered in the
/// order its transactions and inputs are read: a fault read ahead of that
/// spend is the answer (an earlier transaction's or input's script, an output
/// this transaction may not pay), and nothing past it is (its own script, a
/// later input's or transaction's, the sum of its amounts, a later entry's
/// false proof). At both doors, the at-rest door read in chunks of 64 KiB and
/// of 13 bytes, and by the signer, who sends what is not judged.
#[test]
fn a_coin_proven_before_genesis_is_answered_where_it_is_spent() {
    use Name::{Named as N, Unnamed as U, Wrong};
    const OLD: Option<u32> = Some(GENESIS - 1);
    let p2sh = [&[0xa9, 0x14][..], &[0u8; 20], &[0x87]].concat();
    let one = |lock: &[u8]| vec![t(&[], &[lock], OLD), t(&[(0, 0)], &[ANY_ERA], None)];
    // Two proven coins, one after Genesis and one before, spent in turn.
    let two = |first: &[u8], second: &[u8], old_first: bool| {
        let heights = if old_first {
            [OLD, Some(NOW)]
        } else {
            [Some(NOW), OLD]
        };
        vec![
            t(&[], &[first], heights[0]),
            t(&[], &[second], heights[1]),
            t(&[(0, 0), (1, 0)], &[ANY_ERA], None),
        ]
    };
    // A chain of two over the old coin, and one ahead of its spend.
    let after = vec![
        t(&[], &[ANY_ERA], OLD),
        t(&[(0, 0)], &[NO_ERA], None),
        t(&[(1, 0)], &[ANY_ERA], None),
    ];
    let ahead = vec![
        t(&[], &[NO_ERA], Some(NOW)),
        t(&[], &[ANY_ERA], OLD),
        t(&[(0, 0)], &[ANY_ERA], None),
        t(&[(2, 0), (1, 0)], &[ANY_ERA], None),
    ];
    let creates = vec![
        t(&[], &[ANY_ERA, ANY_ERA], OLD),
        t(&[(0, 1)], &[ANY_ERA], None),
    ];
    let pays_p2sh = vec![t(&[], &[ANY_ERA], OLD), t(&[(0, 0)], &[&p2sh], None)];
    let old = |k: usize, vin: u64| ("ERR_NOT_JUDGED", "beforeGenesis", k, Some(vin));
    let refused = |k: usize, vin: Option<u64>| ("ERR_SPEND_REFUSED", "", k, vin);
    type Row<'a> = (
        &'a str,
        Vec<T>,
        Vec<(usize, Name)>,
        (&'a str, &'a str, usize, Option<u64>),
    );
    let rows: Vec<Row> = vec![
        (
            "its script passes",
            one(ANY_ERA),
            vec![(0, N), (1, U)],
            old(1, 0),
        ),
        (
            "its script fails",
            one(NO_ERA),
            vec![(0, N), (1, U)],
            old(1, 0),
        ),
        (
            "the spend ahead of the coin",
            one(NO_ERA),
            vec![(1, U), (0, N)],
            old(1, 0),
        ),
        (
            "a later input fails",
            two(ANY_ERA, NO_ERA, true),
            vec![(0, N), (1, N), (2, U)],
            old(2, 0),
        ),
        (
            "an earlier input fails",
            two(NO_ERA, ANY_ERA, false),
            vec![(0, N), (1, N), (2, U)],
            refused(2, Some(0)),
        ),
        (
            "an earlier input passes",
            two(ANY_ERA, NO_ERA, false),
            vec![(0, N), (1, N), (2, U)],
            old(2, 1),
        ),
        (
            "a later spend fails",
            after.clone(),
            vec![(0, N), (1, U), (2, U)],
            old(1, 0),
        ),
        (
            "a later spend fails, released by the same entry",
            after.clone(),
            vec![(2, U), (1, U), (0, N)],
            old(1, 0),
        ),
        (
            "an earlier spend fails",
            ahead.clone(),
            vec![(0, N), (1, N), (2, U), (3, U)],
            refused(2, Some(0)),
        ),
        (
            "an earlier spend fails, released by the same entry",
            ahead,
            vec![(1, N), (2, U), (3, U), (0, N)],
            refused(2, Some(0)),
        ),
        (
            "it pays more than it spends",
            creates,
            vec![(0, N), (1, U)],
            old(1, 0),
        ),
        (
            "it pays a P2SH output",
            pays_p2sh,
            vec![(0, N), (1, U)],
            refused(1, None),
        ),
        (
            "a later entry's proof is false",
            after,
            vec![(0, N), (1, U), (2, Wrong(7))],
            old(1, 0),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, set, copies, (code, cause, k, input)) in rows {
        let signable = !copies.iter().any(|(_, n)| matches!(n, Wrong(_)));
        let form = Form {
            set: &set,
            salt: 0x0012_0001,
            copies,
            version: V2,
        };
        let w = form.write();
        let want = A::Typed {
            code: code.into(),
            cause: cause.into(),
            txid: w.txids[k].clone(),
            input,
        };
        for (door, a) in [
            ("inline", inline(&w.bytes, NOW).0),
            ("at rest", at_rest(&w.bytes, NOW, 1 << 16).0),
            ("at rest by 13", at_rest(&w.bytes, NOW, 13).0),
            ("with no tip", at_rest(&w.bytes, None, 1 << 16).0),
        ] {
            if a != want {
                wrong.push(format!("{name}, {door}: {a:?}, not {want:?}"));
            }
        }
        if signable {
            let (stored, subject) = form.stored();
            let signed = signer(&stored, &subject, Some(NOW));
            let right = match &signed {
                Some(SendJudgment::NotJudged(words)) => {
                    code == "ERR_NOT_JUDGED" && words.contains("before Genesis")
                }
                Some(SendJudgment::Refused(e)) => A::of(e) == want,
                _ => false,
            };
            if !right {
                wrong.push(format!("{name}, the signer: {signed:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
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
                version: V2,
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
                version: V2,
            };
            let w = form.write();
            let (i, _, _) = inline(&w.bytes, NOW);
            let (a, _, _) = at_rest(&w.bytes, NOW, 1 << 16);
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

/// Every order of `0..n`.
fn orders(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut all = Vec::new();
    for shorter in orders(n - 1) {
        for at in 0..n {
            let mut order = shorter.clone();
            order.insert(at, n - 1);
            all.push(order);
        }
    }
    all
}

/// An output a transaction spends that is not there to spend, in every order
/// the entries can be written in, at both doors (the at-rest door read in
/// chunks of 64 KiB and of 13 bytes). The payment is refused where it can
/// never be mined as it is: the subject or a transaction it rests on names
/// an output its parent does not have, or two of them spend one output. It
/// is not judged (`other`) where a transaction it does not rest on takes
/// part: the subject alone may be good. Neither is ever taken, and the
/// library's verifier alone takes none of them. The signer's bundle is cut
/// to what its action rests on, so it takes the second kind.
#[test]
fn a_payment_is_refused_an_output_only_for_what_it_rests_on() {
    let two: &[&[u8]] = &[ANY_ERA, ANY_ERA];
    let root = |h: u32| t(&[], &[ANY_ERA], Some(h));
    let (g, h) = (950_000, 950_001);
    // The set (the subject last), the names of its transactions, and the
    // doors' and the signer's answers.
    type Row<'a> = (&'a str, &'a [&'a str], Vec<T>, &'a str, &'a str);
    #[rustfmt::skip]
    let rows: Vec<Row> = vec![
        ("a stranger spends the coin the subject spends", &["G", "X", "S"],
            vec![root(g), t(&[(0, 0)], two, None), t(&[(0, 0)], &[ANY_ERA], None)],
            "not judged", "taken"),
        ("a stranger spends the coin an ancestor spends", &["G", "A", "X", "S"],
            vec![root(g), t(&[(0, 0)], &[ANY_ERA], None), t(&[(0, 0)], two, None), t(&[(1, 0)], &[ANY_ERA], None)],
            "not judged", "taken"),
        ("two strangers spend one coin", &["G", "H", "X", "Y", "S"],
            vec![root(g), root(h), t(&[(1, 0)], &[ANY_ERA], None), t(&[(1, 0)], two, None), t(&[(0, 0)], &[ANY_ERA], None)],
            "not judged", "taken"),
        ("a stranger names an output its parent does not have", &["G", "X", "S"],
            vec![root(g), t(&[(0, 5)], two, None), t(&[(0, 0)], &[ANY_ERA], None)],
            "not judged", "taken"),
        ("the subject names an output its parent does not have", &["G", "S"],
            vec![root(g), t(&[(0, 5)], &[ANY_ERA], None)],
            "refused", "refused"),
        ("the same beside a stranger that takes nothing from it", &["G", "H", "X", "S"],
            vec![root(g), root(h), t(&[(1, 0)], &[ANY_ERA], None), t(&[(0, 5)], &[ANY_ERA], None)],
            "refused", "refused"),
        ("an ancestor spends the coin the subject spends", &["G", "A", "S"],
            vec![root(g), t(&[(0, 0)], &[ANY_ERA], None), t(&[(1, 0), (0, 0)], &[ANY_ERA], None)],
            "refused", "refused"),
        ("two ancestors spend one coin", &["G", "A", "B", "S"],
            vec![root(g), t(&[(0, 0)], &[ANY_ERA], None), t(&[(0, 0)], two, None), t(&[(1, 0), (2, 0)], &[ANY_ERA], None)],
            "refused", "refused"),
        ("an ancestor and a stranger spend the coin the subject spends", &["G", "A", "X", "S"],
            vec![root(g), t(&[(0, 0)], &[ANY_ERA], None), t(&[(0, 0)], two, None), t(&[(1, 0), (0, 0)], &[ANY_ERA], None)],
            "refused", "refused"),
    ];
    let mut wrong = Vec::new();
    for (name, names, set, door_want, signer_want) in &rows {
        for order in orders(set.len()) {
            let written: Vec<&str> = order.iter().map(|k| names[*k]).collect();
            let copies = order
                .iter()
                .map(|k| match set[*k].mined {
                    Some(_) => (*k, Name::Named),
                    None => (*k, Name::Unnamed),
                })
                .collect();
            let form = Form {
                set,
                salt: 0x0085_0002,
                copies,
                version: V2,
            };
            let w = form.write();
            let alone = library_verdict(&w.bytes, NOW);
            let named = match &alone {
                Verdict::SpendRefused { txid, input, .. } => {
                    let at = w.txids.iter().position(|t| *t == display(txid));
                    format!("{} input {input:?}", at.map_or("?", |k| names[k]))
                }
                _ => "none".to_string(),
            };
            if verdict_kind(&alone) != "spend refused OutputNotAvailable" {
                wrong.push(format!("{name}, {written:?}: the library alone {alone:?}"));
            }
            for (door, a) in [
                ("inline", inline(&w.bytes, NOW).0),
                ("at rest 64 KiB", at_rest(&w.bytes, NOW, 1 << 16).0),
                ("at rest 13 B", at_rest(&w.bytes, NOW, 13).0),
            ] {
                println!(
                    "{name}, {written:?}: the library names {named}; {door}: {}",
                    a.short()
                );
                let got = match &a {
                    A::Taken => "taken",
                    A::Typed { code, .. } if code == "ERR_SPEND_REFUSED" => "refused",
                    A::Typed { code, cause, .. }
                        if code == "ERR_NOT_JUDGED" && cause == "other" =>
                    {
                        "not judged"
                    }
                    _ => "another answer",
                };
                if got != *door_want {
                    wrong.push(format!(
                        "{name}, {written:?}, the library names {named}: {door}: {}, not {door_want}",
                        a.short()
                    ));
                }
            }
            let (stored, subject) = form.stored();
            let own = signer(&stored, &subject, Some(NOW));
            if signer_kind(&own) != *signer_want {
                wrong.push(format!(
                    "{name}, {written:?}: the signer {own:?}, not {signer_want}"
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// What a payment rests on is read of a bundle up to a bound, above every
/// bundle the default payment figure admits; past it an output not there to
/// spend is not judged, never refused, and never taken. A chain over a
/// proven root, and a subject that spends its last output and the root's,
/// which the chain's first link spends.
#[test]
fn past_the_bound_of_what_is_read_a_double_spend_is_not_judged() {
    let mut wrong = Vec::new();
    for (links, want) in [
        (100, "ERR_SPEND_REFUSED"),
        (9_900, "ERR_SPEND_REFUSED"),
        (17_000, "ERR_NOT_JUDGED"),
    ] {
        let root = paying(&[([0xA7; 32], 0, &[])], SATS, ANY_ERA);
        let first = id(&root);
        let mut last = first;
        let mut entries = vec![Entry::Proven(0, root)];
        for _ in 0..links {
            let link = paying(&[(last, 0, &[])], SATS, ANY_ERA);
            last = id(&link);
            entries.push(Entry::Raw(link));
        }
        let subject = paying(&[(last, 0, &[]), (first, 0, &[])], SATS, ANY_ERA);
        entries.push(Entry::Raw(subject.clone()));
        let bumps = [bump_of(950_000, first)];
        let bytes = atomic(id(&subject), &beef(V2, &bumps, &entries));
        for (door, a) in [
            ("inline", inline(&bytes, NOW).0),
            ("at rest", at_rest(&bytes, NOW, 1 << 16).0),
        ] {
            println!(
                "{links} links, {} bytes, {door}: {}",
                bytes.len(),
                a.short()
            );
            if !matches!(&a, A::Typed { code, input: Some(1), .. } if code == want) {
                wrong.push(format!("{links} links, {door}: {}, not {want}", a.short()));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A transaction's other readings stop at its first input that is not
/// taken: G proven at 700,000; U unproven over it, its two outputs passing
/// for a coin after Chronicle only; the subject spending both. At both
/// doors (the at-rest door read in chunks of 64 KiB and of 13 bytes): not
/// judged (`coinEraUnsettled`) at the subject's input 0, where the library's
/// verifier stops: none of this server's other readings is run or charged.
#[test]
fn a_transactions_other_readings_stop_at_its_first_input_not_taken() {
    use Name::{Named as N, Unnamed as U};
    let lock = newer_only_of(3);
    let set = vec![
        t(&[], &[ANY_ERA], Some(700_000)),
        t(&[(0, 0)], &[&lock, &lock], None),
        t(&[(1, 0), (1, 1)], &[ANY_ERA], None),
    ];
    let form = Form {
        set: &set,
        salt: 0x0084_0004,
        copies: vec![(0, N), (1, U), (2, U)],
        version: V2,
    };
    let w = form.write();
    let mut wrong = Vec::new();
    let mut runs = Vec::new();
    for (door, (a, _, spent)) in [
        ("inline", inline(&w.bytes, NOW)),
        ("at rest 64 KiB", at_rest(&w.bytes, NOW, 1 << 16)),
        ("at rest 13 B", at_rest(&w.bytes, NOW, 13)),
    ] {
        println!(
            "{door}: {}; other readings: {} inputs run, {} units charged, at most {} \
             inputs of one transaction not charged",
            a.short(),
            spent.inputs,
            spent.charged,
            spent.most_uncharged
        );
        runs.push(spent.inputs);
        let right = matches!(&a, A::Typed { code, cause, txid, input }
            if code == "ERR_NOT_JUDGED" && cause == "coinEraUnsettled"
                && *txid == w.txids[2] && *input == Some(0));
        if !right {
            wrong.push(format!("{door}: {}", a.short()));
        }
        if spent != ReadingsSpent::default() {
            wrong.push(format!("{door}: {spent:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "inputs run {runs:?}: {}",
        wrong.join("; ")
    );
}

/// The subject spends a proven X, and the payment carries X's parent Q,
/// unproven, with what Q rests on: C unproven over G proven at 700,000,
/// and Q spending C's output under a lock the eras read differently.
/// Each door answers not judged (`coinEraUnsettled`) naming Q, its input
/// 0: half one, the lock passes for a coin after Chronicle only; half two,
/// for a coin before it only. The same payment without what lies above X
/// is taken at both doors.
#[test]
fn a_payment_carrying_an_unproven_transaction_above_a_proven_one_is_not_judged() {
    use Name::{Named as N, Unnamed as U};
    let mut wrong = Vec::new();
    for (half, lock) in [("one", NEWER_ONLY), ("two", OLDER_ONLY)] {
        let set = vec![
            t(&[], &[ANY_ERA], Some(700_000)),
            t(&[(0, 0)], &[lock], None),
            t(&[(1, 0)], &[ANY_ERA], None),
            t(&[(2, 0)], &[ANY_ERA], Some(945_000)),
            t(&[(3, 0)], &[ANY_ERA], None),
        ];
        for copies in [
            vec![(0, N), (1, U), (2, U), (3, N), (4, U)],
            vec![(3, N), (4, U), (2, U), (1, U), (0, N)],
        ] {
            let form = Form {
                set: &set,
                salt: 0x0084_0005,
                copies: copies.clone(),
                version: V2,
            };
            let w = form.write();
            for (door, a) in [
                ("inline", inline(&w.bytes, NOW).0),
                ("at rest", at_rest(&w.bytes, NOW, 1 << 16).0),
            ] {
                println!(
                    "half {half}, {copies:?}, {door}: {} (Q is {})",
                    a.short(),
                    w.txids[2]
                );
                let right = matches!(&a, A::Typed { code, cause, txid, input }
                    if code == "ERR_NOT_JUDGED" && cause == "coinEraUnsettled"
                        && *txid == w.txids[2] && *input == Some(0));
                if !right {
                    wrong.push(format!("half {half} {copies:?} {door}: {}", a.short()));
                }
            }
            let (set, copies) = form.usual().without_above_proven().expect("Q lies above X");
            let trimmed = Form {
                set: &set,
                salt: 0x0084_0005,
                copies,
                version: V2,
            }
            .write();
            for (door, a) in [
                ("inline", inline(&trimmed.bytes, NOW).0),
                ("at rest", at_rest(&trimmed.bytes, NOW, 1 << 16).0),
            ] {
                if a != A::Taken {
                    wrong.push(format!("half {half} without Q, {door}: {}", a.short()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// =============================================================================
// A proof the payment carries and a later copy names, the tip below it
// =============================================================================

/// The smallest form of its kind: P proven at Genesis; X proven at Chronicle
/// over P and written first without naming its proof, then naming it; M over
/// X; the subject over M. The header source's tip is a block below P.
const NAMED_BY_A_LATER_COPY: &str = concat!(
    "010101017e8ab71d72fa1deafdf525db0202917834d727c70b06bc9451d113727d36a9470100",
    "beef02fefa77090001010002c2eb45ea17aed665b014cb0592d5cf461c82aef98a39f543d645",
    "8cbb8f336bbcfec8660e000101000259bedc33e690b80e2b8530cb6072562e2041cf04a10fd9",
    "f28a1aba27b5952ee7050100000001fb39040000a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0",
    "a0a0a0a0a0a0a0a0a00000000000ffffffff0288130000000000000500636568518813000000",
    "0000000500636568510000000001000100000002c2eb45ea17aed665b014cb0592d5cf461c82",
    "aef98a39f543d6458cbb8f336bbc0000000000ffffffffc2eb45ea17aed665b014cb0592d5cf",
    "461c82aef98a39f543d6458cbb8f336bbc0100000000ffffffff01102700000000000004528d",
    "548700000000000100000002c2eb45ea17aed665b014cb0592d5cf461c82aef98a39f543d645",
    "8cbb8f336bbc0000000000ffffffffc2eb45ea17aed665b014cb0592d5cf461c82aef98a39f5",
    "43d6458cbb8f336bbc0100000000ffffffff01102700000000000004528d5487000000000101",
    "020000000159bedc33e690b80e2b8530cb6072562e2041cf04a10fd9f28a1aba27b5952ee700",
    "00000000ffffffff03050d000000000000050063656851050d00000000000004528d5487050d",
    "000000000000015100000000000200000001c0638ef8f3ee0cc90b1fb0034f101beaea30e309",
    "769ec4461b6c88456b7a98090000000000ffffffff01050d0000000000001976a914adf6b682",
    "d4883fbbcd3e9c28afe87a048cc03e2688ac0000000000",
);

/// A header service that confirms `0`'s roots and no other.
struct TheseRoots(Vec<(u32, String)>);

impl HeaderService for TheseRoots {
    async fn is_valid_root_for_height(&self, root: &str, height: u32) -> Result<bool, String> {
        Ok(self
            .0
            .iter()
            .any(|(h, r)| *h == height && r.eq_ignore_ascii_case(root)))
    }
}

/// Each door's answer on `bytes` with `headers` confirming the roots.
fn doors_of<H: HeaderService>(bytes: &[u8], headers: &H, tip: Option<u32>) -> [(String, A); 3] {
    let at_rest = |size: usize| match block_on(read_at_rest(
        &mut Chunked { inner: bytes, size },
        Some(headers),
        bytes.len() as u64,
        Roots::Checked,
        TipFrom::Held(tip_at(tip)),
    )) {
        Ok(_) => A::Taken,
        Err(e) => A::of(&e.into()),
    };
    let inline = match block_on(inline_script_check(
        bytes,
        "the subject",
        Some(headers),
        Roots::Checked,
        TipFrom::Held(tip_at(tip)),
    )) {
        Ok(()) => A::Taken,
        Err(e) => A::of(&e),
    };
    [
        ("inline".to_string(), inline),
        ("at rest 64 KiB".to_string(), at_rest(1 << 16)),
        ("at rest 13 B".to_string(), at_rest(13)),
    ]
}

/// The spend's height is above every proof the payment carries, whichever
/// copy names it: neither door nor the signer takes the form, at any tip.
#[test]
fn a_proof_a_later_copy_names_raises_the_spends_height() {
    let bytes = hex::decode(NAMED_BY_A_LATER_COPY).unwrap();
    let beef = bsv_sdk::transaction::Beef::from_binary(&bytes).unwrap();
    let roots: Vec<(u32, String)> = beef
        .bumps()
        .iter()
        .map(|b| (b.block_height, b.compute_root(None).unwrap().to_string()))
        .collect();
    let highest = roots.iter().map(|(h, _)| *h).max();
    let subject = beef.atomic_txid.unwrap();
    let raw = beef.find_txid(subject).unwrap().tx().unwrap().to_binary();
    println!(
        "the form's proofs: {:?}",
        roots.iter().map(|r| r.0).collect::<Vec<_>>()
    );
    let headers = TheseRoots(roots);
    let mut wrong = Vec::new();
    for tip in [
        Some(GENESIS - 2),
        Some(GENESIS - 1),
        Some(CHRONICLE - 2),
        Some(CHRONICLE - 1),
        Some(CHRONICLE),
        Some(NOW),
        None,
    ] {
        let lifted = tip.map(|t| t.max(highest.unwrap()));
        let alone = verdict_kind(&library_verdict(&bytes, lifted));
        let given = verdict_kind(&library_verdict(&bytes, tip));
        let own = signer(&bytes, &raw, tip);
        if !matches!(own, Some(SendJudgment::Refused(_))) {
            wrong.push(format!("tip {tip:?}, the signer: {own:?}"));
        }
        for (door, a) in doors_of(&bytes, &headers, tip) {
            println!(
                "tip {tip:?}: {door}: {}; the verifier alone: {alone} (at the tip as given: {given})",
                a.short()
            );
            // The verifier's own refusal, at the height the payment proves.
            let refused = matches!(&a, A::Typed { code, input, .. }
                if code == "ERR_SPEND_REFUSED" && *input == Some(0));
            if !refused || alone != "spend refused Script" {
                wrong.push(format!("tip {tip:?}, {door}: {}; alone {alone}", a.short()));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// =============================================================================
// A parent given by its txid alone
// =============================================================================

/// One transaction: inputs (txid, vout, unlock), one output of `sats`.
fn paying(inputs: &[([u8; 32], u32, &[u8])], sats: u64, lock: &[u8]) -> Vec<u8> {
    let mut o = 1u32.to_le_bytes().to_vec();
    varint(inputs.len() as u64, &mut o);
    for (txid, vout, unlock) in inputs {
        o.extend_from_slice(txid);
        o.extend_from_slice(&vout.to_le_bytes());
        varint(unlock.len() as u64, &mut o);
        o.extend_from_slice(unlock);
        o.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    varint(1, &mut o);
    o.extend_from_slice(&sats.to_le_bytes());
    varint(lock.len() as u64, &mut o);
    o.extend_from_slice(lock);
    o.extend_from_slice(&0u32.to_le_bytes());
    o
}

/// The subject spends a parent the payment gives by its txid alone. Neither
/// door takes it, whatever its unlocking script and whether or not a proof
/// is carried: `ERR_NOT_JUDGED`, `other`, at the input where a proof of the
/// txid is carried, a refusal of the form where none is. The signer does not
/// judge it. With the parent's bytes naming their proof beside the txid, in
/// either order, the doors judge the spend; bytes that do not name it leave
/// the parent read by its txid, not judged. The signer judges it where the
/// entry it keeps is the bytes naming their proof. (The parent's lock is `OP_2 OP_EQUAL`; `OP_2`
/// unlocks it, `OP_3` does not.)
#[test]
fn an_own_action_is_ended_only_where_a_reading_refuses_it_and_a_door_takes_no_parent_by_id_alone() {
    let lock: &[u8] = &[0x52, 0x87];
    let (good, bad): (&[u8], &[u8]) = (&[0x52], &[0x53]);
    let parent = paying(&[([0xA7; 32], 0, &[])], SATS, lock);
    let (known, unknown) = (id(&parent), [0xEE; 32]);
    let alone = || Entry::TxidOnly(known);
    let named = || Entry::Proven(0, parent.clone());
    let bare = || Entry::Raw(parent.clone());
    let other = || Entry::TxidOnly(unknown);
    // The coin's creator, the unlocking script, whether its proof is carried,
    // the entries before the subject; the doors' answer and the signer's.
    type Row<'a> = (
        &'a str,
        [u8; 32],
        &'a [u8],
        bool,
        Vec<Entry>,
        &'a str,
        &'a str,
    );
    #[rustfmt::skip]
    let rows: Vec<Row> = vec![
        ("the id alone, proven, a valid unlock", known, good, true, vec![alone()], "not judged", "not judged"),
        ("the id alone, proven, an invalid unlock", known, bad, true, vec![alone()], "not judged", "not judged"),
        ("another id alone, proven", unknown, good, true, vec![other()], "not judged", "not judged"),
        ("the id alone, no proof, a valid unlock", known, good, false, vec![alone()], "form", "not judged"),
        ("the id alone, no proof, an invalid unlock", known, bad, false, vec![alone()], "form", "not judged"),
        ("another id alone, no proof", unknown, good, false, vec![other()], "form", "not judged"),
        ("no entry, its proof carried", known, bad, true, vec![], "form", "not judged"),
        ("the bytes, valid", known, good, true, vec![named()], "taken", "taken"),
        ("the bytes, invalid", known, bad, true, vec![named()], "refused", "refused"),
        ("the id then the bytes, valid", known, good, true, vec![alone(), named()], "taken", "taken"),
        ("the id then the bytes, invalid", known, bad, true, vec![alone(), named()], "refused", "refused"),
        ("the bytes then the id, invalid", known, bad, true, vec![named(), alone()], "refused", "not judged"),
        ("the id then the bytes unnamed, invalid", known, bad, true, vec![alone(), bare()], "not judged", "not judged"),
        ("the id then the bytes unnamed, valid", known, good, true, vec![alone(), bare()], "not judged", "not judged"),
    ];
    let mut wrong = Vec::new();
    for (name, prev, unlock, proven, entries, door_want, signer_want) in rows {
        let subject = paying(&[(prev, 0, unlock)], SATS - 1, ANY_ERA);
        let bumps = if proven {
            vec![bump_of(950_000, prev)]
        } else {
            vec![]
        };
        let stored = beef(V2, &bumps, &entries);
        let mut all = entries;
        all.push(Entry::Raw(subject.clone()));
        let bytes = atomic(id(&subject), &beef(V2, &bumps, &all));
        for (door, a) in doors_of(&bytes, &EveryRoot, Some(NOW)) {
            println!("{name}: {door}: {}", a.short());
            let got = match &a {
                A::Taken => "taken",
                A::Typed { code, input, .. }
                    if code == "ERR_SPEND_REFUSED" && *input == Some(0) =>
                {
                    "refused"
                }
                A::Typed {
                    code, cause, input, ..
                } if code == "ERR_NOT_JUDGED" && cause == "other" && *input == Some(0) => {
                    "not judged"
                }
                A::Typed { .. } => "another answer",
                A::Form(_) => "form",
            };
            if got != door_want {
                wrong.push(format!("{name}: {door}: {}, not {door_want}", a.short()));
            }
        }
        let own = signer(&stored, &subject, Some(NOW));
        println!("{name}: the signer: {own:?}");
        if signer_kind(&own) != signer_want {
            wrong.push(format!("{name}: the signer: {own:?}, not {signer_want}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Every form in which a parent is read by its txid alone, and what makes
/// the same payment judged: the parent's bytes, naming their proof, ahead of
/// the transaction that spends them, whether or not the txid stands there
/// too. A parent of 64 bytes is proven by no path, so it is judged where its
/// own parents are there as well. Bytes after the spender are read in time
/// only where no txid of the parent stands ahead of them.
#[test]
fn a_parent_read_by_its_id_alone_and_what_makes_the_payment_judged() {
    let over = paying(&[([0xA7; 32], 0, &[])], SATS, ANY_ERA);
    let parent = paying(&[(id(&over), 0, &[])], SATS, ANY_ERA);
    let short = paying(&[(id(&over), 0, &[])], SATS, ANY_ERA_4);
    assert_eq!(short.len(), 64);
    let mut wrong = Vec::new();
    for (size, parent) in [("ordinary", &parent), ("64 bytes", &short)] {
        let subject = paying(&[(id(parent), 0, &[])], SATS - 1, ANY_ERA);
        let entry = |name: &str| match name {
            "id" => Entry::TxidOnly(id(parent)),
            "named" => Entry::Proven(0, parent.clone()),
            "unnamed" => Entry::Raw(parent.clone()),
            "over" => Entry::Proven(1, over.clone()),
            _ => Entry::Raw(subject.clone()),
        };
        // The entries in order; the answer for an ordinary parent, and for
        // one of 64 bytes.
        #[rustfmt::skip]
        let rows: [(&[&str], &str, &str); 16] = [
            (&["id", "S"], "not judged", "not judged"),
            (&["S", "id"], "not judged", "not judged"),
            (&["id", "unnamed", "S"], "not judged", "not judged"),
            (&["unnamed", "id", "S"], "not judged", "not judged"),
            (&["id", "S", "named"], "not judged", "not judged"),
            (&["S", "id", "named"], "not judged", "not judged"),
            (&["id", "S", "over", "unnamed"], "not judged", "not judged"),
            (&["id", "unnamed", "S", "over"], "not judged", "not judged"),
            (&["id", "named", "S"], "taken", "not judged"),
            (&["named", "id", "S"], "taken", "not judged"),
            (&["named", "S"], "taken", "form"),
            (&["S", "named"], "taken", "form"),
            (&["over", "named", "S"], "taken", "taken"),
            (&["id", "over", "named", "S"], "taken", "taken"),
            (&["id", "over", "unnamed", "S"], "taken", "taken"),
            (&["over", "unnamed", "S"], "taken", "taken"),
        ];
        for (names, ordinary, sixty_four) in rows {
            let want = if parent.len() == 64 {
                sixty_four
            } else {
                ordinary
            };
            let entries: Vec<Entry> = names.iter().map(|n| entry(n)).collect();
            let mut bumps = vec![bump_of(950_001, id(parent))];
            if names.contains(&"over") {
                bumps.push(bump_of(950_000, id(&over)));
            }
            let bytes = atomic(id(&subject), &beef(V2, &bumps, &entries));
            for (door, a) in doors_of(&bytes, &EveryRoot, Some(NOW)) {
                println!("{size}, {names:?}: {door}: {}", a.short());
                let got = match &a {
                    A::Taken => "taken",
                    A::Typed {
                        code,
                        cause,
                        input: Some(0),
                        txid,
                    } if code == "ERR_NOT_JUDGED"
                        && cause == "other"
                        && *txid == display(&id(&subject)) =>
                    {
                        "not judged"
                    }
                    A::Typed { .. } => "another answer",
                    A::Form(_) => "form",
                };
                if got != want {
                    wrong.push(format!(
                        "{size}, {names:?}: {door}: {}, not {want}",
                        a.short()
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The signer's spend height is above every proof its stored bundle carries,
/// one no entry names among them, as a payment door's is: G proven before
/// Chronicle; C unproven over G, its output passing for a coin before
/// Chronicle only; the subject spending C; and a proof at Chronicle or above
/// that no entry names, of a transaction X the bundle carries or of one it
/// does not. With a tip below that proof the spend is after Chronicle, so C
/// can be either era's coin: not judged. Without the proof, taken; and a
/// lock for the newer era alone, refused without it, is not judged with it.
#[test]
fn a_proof_no_entry_names_raises_the_signers_spend_height() {
    let g = paying(&[([0xA7; 32], 0, &[])], SATS, ANY_ERA);
    let x = paying(&[([0xA8; 32], 0, &[])], SATS, ANY_ERA);
    let mut wrong = Vec::new();
    for (lock, without) in [(OLDER_ONLY, "taken"), (NEWER_ONLY, "refused")] {
        let c = paying(&[(id(&g), 0, &[])], SATS - 1, lock);
        let subject = paying(&[(id(&c), 0, &[])], SATS - 2, ANY_ERA);
        for tip in [CHRONICLE - 3, CHRONICLE - 2] {
            for height in [CHRONICLE, CHRONICLE + 1, 955_000] {
                let own = bump_of(900_000, id(&g));
                let chain = || vec![Entry::Proven(0, g.clone()), Entry::Raw(c.clone())];
                let mut with_x = chain();
                with_x.insert(0, Entry::Raw(x.clone()));
                let unnamed = [own.clone(), bump_of(u64::from(height), id(&x))];
                for (name, bumps, entries, want) in [
                    ("no other proof", &unnamed[..1], chain(), without),
                    (
                        "X carried, its proof unnamed",
                        &unnamed[..],
                        with_x,
                        "not judged",
                    ),
                    (
                        "a proof of a transaction not carried",
                        &unnamed[..],
                        chain(),
                        "not judged",
                    ),
                ] {
                    let judged = signer(&beef(V2, bumps, &entries), &subject, Some(tip));
                    let got = signer_kind(&judged);
                    let mut all = entries;
                    all.push(Entry::Raw(subject.clone()));
                    let bytes = atomic(id(&subject), &beef(V2, bumps, &all));
                    let door = at_rest(&bytes, tip, 1 << 16).0;
                    let line = format!(
                        "tip {tip}, a proof at {height}, {name}: the signer {got}; a door {}",
                        door.short()
                    );
                    println!("{line}");
                    if got != want {
                        wrong.push(format!("{line}; not {want}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A transaction's txid alone in every place of a payment, beside its bytes
/// and in place of them, for every transaction of it, at a tip on each side
/// of every proof: each form judged as the property judges one.
#[test]
fn a_txid_alone_in_every_place() {
    use Name::{Named as N, TxidOnly as I, Unnamed as U};
    let sets = [
        vec![
            t(&[], &[ANY_ERA], Some(GENESIS)),
            t(&[(0, 0)], &[NEWER_ONLY], None),
            t(&[(1, 0)], &[ANY_ERA], Some(CHRONICLE)),
            t(&[(2, 0)], &[ANY_ERA], None),
        ],
        vec![
            t(&[], &[OLDER_ONLY], Some(800_000)),
            t(&[(0, 0)], &[ANY_ERA], Some(CHRONICLE + 1)),
            t(&[(1, 0)], &[ANY_ERA], None),
            t(&[(2, 0)], &[ANY_ERA], None),
        ],
    ];
    let mut wrong = Vec::new();
    let (mut n, mut taken) = (0u64, 0u64);
    for set in &sets {
        let named = |k: usize| if set[k].mined.is_some() { N } else { U };
        let mut bases: Vec<Vec<(usize, Name)>> =
            vec![(0..set.len()).map(|k| (k, named(k))).collect()];
        // The first copy of each proven transaction unnamed, a later named.
        for k in (0..set.len()).filter(|k| set[*k].mined.is_some()) {
            for at in k + 1..=set.len() {
                let mut c = bases[0].clone();
                c[k].1 = U;
                c.insert(at, (k, N));
                bases.push(c);
            }
        }
        for base in bases {
            let mut forms = Vec::new();
            for k in 0..set.len() {
                for at in 0..=base.len() {
                    let mut c = base.clone();
                    c.insert(at, (k, I));
                    forms.push(c);
                }
                let mut c: Vec<_> = base.iter().copied().filter(|(j, _)| *j != k).collect();
                for at in 0..=c.len() {
                    c.insert(at, (k, I));
                    forms.push(c.clone());
                    c.remove(at);
                }
            }
            for copies in forms {
                for tip in [
                    Some(NOW),
                    Some(GENESIS - 1),
                    Some(CHRONICLE - 2),
                    Some(CHRONICLE - 1),
                    None,
                ] {
                    let form = Form {
                        set,
                        salt: 0x0085_0001,
                        copies: copies.clone(),
                        version: V2,
                    };
                    let j = judge(&form, tip, 1 << 16);
                    n += 1;
                    taken += u64::from(j.form.1 == A::Taken);
                    wrong.extend(
                        j.wrong
                            .iter()
                            .map(|w| format!("{copies:?} at {tip:?}: {w}")),
                    );
                }
            }
        }
    }
    println!(
        "{n} forms with a txid alone in every place: {taken} taken, {} wrong",
        wrong.len()
    );
    assert!(
        wrong.is_empty(),
        "{} wrong: {}",
        wrong.len(),
        wrong
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
