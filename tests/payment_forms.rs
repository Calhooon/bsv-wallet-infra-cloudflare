//! The forms a payment's bundle can take beside what the payment rests on,
//! each with its word.
//!
//! A form is a set of transactions, which of them a proof carries, and what
//! the header service says of each root. Its word is one whatever the order
//! its entries are written in, at both payment judgments and however the bytes
//! are cut into chunks; a form with two words is marked so, and answers one of
//! the two and no third.
//!
//! The bytes are made here and are nobody's: no stored or real transaction.
#![allow(dead_code)]

use std::cell::Cell;
use std::collections::BTreeSet;

use bsv_sdk::transaction::beef_stream::ChainTip;
use rust_wallet_infra::beef_at_rest::{read_at_rest, Roots, TipFrom};
use rust_wallet_infra::error::Error;
use rust_wallet_infra::node_word::NodeWord;
use rust_wallet_infra::services::chaintracker::HeaderService;
use rust_wallet_infra::storage::internalize_action::inline_script_check;
use rust_wallet_infra::storage::tracker_rule::{judgment_before_send, SendJudgment};

#[path = "support/beef_shapes.rs"]
mod beef_shapes;
mod support;
use beef_shapes::{atomic, beef, bump_of, id, varint, Entry, V2};
use support::beef_chain::Chunked;

const TIP: u32 = 967_896;
const MTP: u32 = 1_700_000_000;

/// `OP_1`: passes in every era.
const TRUE: &[u8] = &[0x51];
/// `OP_0`: fails in every era.
const FALSE: &[u8] = &[0x00];
/// A one-byte push of 1, which `OP_1` writes shorter: a block may hold a spend
/// of it, and the relay rules refuse one.
const RELAY: &[u8] = &[0x01, 0x01];
/// `OP_2 OP_2MUL OP_4 OP_EQUAL`: passes for a coin after Chronicle only.
const NEWER: &[u8] = &[0x52, 0x8d, 0x54, 0x87];
/// `OP_0 OP_IF OP_VERIF OP_ENDIF OP_1`: passes for a coin before Chronicle.
const OLDER: &[u8] = &[0x00, 0x63, 0x65, 0x68, 0x51];
/// `OP_1 <8,000,000> OP_NUM2BIN OP_DROP OP_1`: past the memory budget.
const WIDE: &[u8] = &[0x51, 0x03, 0x00, 0x12, 0x7a, 0x80, 0x75, 0x51];
/// `OP_1 OP_NOP OP_NOP OP_NOP`: with one input and one output, 64 bytes.
const FOUR: &[u8] = &[0x51, 0x61, 0x61, 0x61];
/// `OP_HASH160 <20 bytes> OP_EQUAL`.
const P2SH: &[u8] = &[
    0xa9, 0x14, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 0x87,
];

// =============================================================================
// Forms
// =============================================================================

/// One transaction: the outputs it spends by the name of their creator (none:
/// a coin from outside the bundle) and the locks of its own.
#[derive(Clone)]
struct Tx {
    name: &'static str,
    spends: Vec<(&'static str, u32)>,
    locks: Vec<&'static [u8]>,
    /// Not final for the next block.
    waits: bool,
    /// Its bytes, where they are not made from the rest.
    bytes: Option<Vec<u8>>,
}

fn tx(name: &'static str, spends: &[(&'static str, u32)], locks: &[&'static [u8]]) -> Tx {
    Tx {
        name,
        spends: spends.to_vec(),
        locks: locks.to_vec(),
        waits: false,
        bytes: None,
    }
}

impl Tx {
    fn not_final(mut self) -> Self {
        self.waits = true;
        self
    }
}

/// What the header service says of a proof's root.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Header {
    /// It holds the height, with this root.
    Held,
    /// It holds the height, with another root.
    Denied,
    /// It does not hold the height.
    NotHeld,
}

/// A proof of the bundle, alone in its block.
#[derive(Clone)]
struct Proof {
    of: &'static str,
    height: u32,
    header: Header,
    /// Its bytes are no proof (a tree of no level).
    malformed: bool,
}

fn proof(of: &'static str, height: u32) -> Proof {
    Proof {
        of,
        height,
        header: Header::Held,
        malformed: false,
    }
}

fn proof_as(of: &'static str, height: u32, header: Header) -> Proof {
    Proof {
        header,
        ..proof(of, height)
    }
}

/// How an entry is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum E {
    /// Its bytes, naming no proof.
    Raw(&'static str),
    /// Its bytes, naming the proof that carries it.
    Proven(&'static str),
    /// Its bytes, naming a proof that carries another.
    False(&'static str),
    /// Its id alone.
    Id(&'static str),
}

/// A form's word.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Word {
    code: &'static str,
    cause: &'static str,
    /// The transaction it names, and the input.
    names: Option<(String, Option<u32>)>,
}

/// A word as a form is written, its transactions by their names.
#[derive(Clone)]
enum W {
    Taken,
    /// Refused at an input.
    Refused(&'static str, u32),
    /// Refused as a whole.
    RefusedWhole(&'static str),
    /// Two of the payment's own, each at the input it spends the one output
    /// with: the least by its id is named.
    OwnPair([(&'static str, u32); 2]),
    NotFinal(&'static str),
    /// Not judged, with its cause.
    NotJudged(&'static str, &'static str),
    /// The same at an input.
    NotJudgedAt(&'static str, &'static str, u32),
    /// Not judged (`other`): the least of these by its id is named.
    Beside(&'static [&'static str]),
    Structure,
    NoVerdict,
}

struct Form {
    form: &'static str,
    name: &'static str,
    txs: Vec<Tx>,
    proofs: Vec<Proof>,
    entries: Vec<E>,
    tip: u32,
    /// Bytes written after the bundle.
    after: Vec<u8>,
    /// Its proofs are written in every order too.
    proof_orders: bool,
    words: Vec<W>,
    /// The bundle's structure alone does not stand (`Beef::verify_valid`): the
    /// strict inline door answers so ahead of its judgment.
    whole: bool,
}

/// A form over an ordinary tip: each transaction with a proof is written
/// naming it, each other by its bytes.
fn form(
    form: &'static str,
    name: &'static str,
    txs: Vec<Tx>,
    proofs: Vec<Proof>,
    words: Vec<W>,
) -> Form {
    let entries = txs
        .iter()
        .map(|t| match proofs.iter().any(|p| p.of == t.name) {
            true => E::Proven(t.name),
            false => E::Raw(t.name),
        })
        .collect();
    Form {
        form,
        name,
        txs,
        proofs,
        entries,
        tip: TIP,
        after: Vec::new(),
        proof_orders: false,
        words,
        whole: true,
    }
}

impl Form {
    /// Its structure does not stand on its own.
    fn beside(mut self) -> Self {
        self.whole = false;
        self
    }

    fn written(mut self, entries: &[E]) -> Self {
        self.entries = entries.to_vec();
        self
    }

    fn at(mut self, tip: u32) -> Self {
        self.tip = tip;
        self
    }

    fn every_proof_order(mut self) -> Self {
        self.proof_orders = true;
        self
    }

    fn build(&self) -> Built {
        let mut made: Vec<(&'static str, Vec<u8>, Vec<u64>)> = Vec::new();
        for (k, t) in self.txs.iter().enumerate() {
            let mut inputs = Vec::new();
            let mut worth = 0;
            for (from, vout) in &t.spends {
                let creator = made.iter().find(|(name, ..)| name == from);
                let (_, raw, values) = creator.unwrap_or_else(|| panic!("{from} is made first"));
                inputs.push((id(raw), *vout));
                worth += values.get(*vout as usize).copied().unwrap_or(1_000);
            }
            if inputs.is_empty() {
                let mut outside = [0xA0; 32];
                outside[0] = k as u8;
                inputs.push((outside, 0));
                worth = 64_000_000;
            }
            // Two of one shape are two transactions: their values differ.
            let each = worth / t.locks.len().max(1) as u64 - k as u64;
            let values = vec![each; t.locks.len()];
            let raw = t.bytes.clone().unwrap_or_else(|| {
                raw_tx(&inputs, &t.locks, each, t.waits.then_some(self.tip + 1))
            });
            made.push((t.name, raw, values));
        }
        Built {
            made: made.into_iter().map(|(name, raw, _)| (name, raw)).collect(),
        }
    }
}

fn raw_tx(inputs: &[([u8; 32], u32)], locks: &[&[u8]], each: u64, waits: Option<u32>) -> Vec<u8> {
    let sequence = if waits.is_some() { 0 } else { u32::MAX };
    let mut o = 1u32.to_le_bytes().to_vec();
    varint(inputs.len() as u64, &mut o);
    for (prev, vout) in inputs {
        o.extend_from_slice(prev);
        o.extend_from_slice(&vout.to_le_bytes());
        o.push(0);
        o.extend_from_slice(&sequence.to_le_bytes());
    }
    varint(locks.len() as u64, &mut o);
    for lock in locks {
        o.extend_from_slice(&each.to_le_bytes());
        varint(lock.len() as u64, &mut o);
        o.extend_from_slice(lock);
    }
    o.extend_from_slice(&waits.unwrap_or(0).to_le_bytes());
    o
}

struct Built {
    made: Vec<(&'static str, Vec<u8>)>,
}

impl Built {
    fn raw(&self, name: &str) -> &[u8] {
        let found = self.made.iter().find(|(n, _)| *n == name);
        &found.unwrap_or_else(|| panic!("no {name}")).1
    }

    fn id(&self, name: &str) -> [u8; 32] {
        id(self.raw(name))
    }

    fn subject(&self) -> [u8; 32] {
        self.id("S")
    }

    fn bump(&self, p: &Proof) -> Vec<u8> {
        if p.malformed {
            let mut o = vec![0xfe];
            o.extend_from_slice(&p.height.to_le_bytes());
            o.push(0);
            return o;
        }
        bump_of(u64::from(p.height), self.id(p.of))
    }

    /// The form's bytes with its proofs and its entries in the orders given.
    fn bytes(&self, form: &Form, proofs: &[usize], entries: &[usize]) -> Vec<u8> {
        let place = |of: &str| proofs.iter().position(|p| form.proofs[*p].of == of);
        let bumps: Vec<Vec<u8>> = proofs.iter().map(|p| self.bump(&form.proofs[*p])).collect();
        let entries: Vec<Entry> = entries
            .iter()
            .map(|e| match form.entries[*e] {
                E::Raw(name) => Entry::Raw(self.raw(name).to_vec()),
                E::Proven(name) => {
                    let at = place(name).expect("a proof carries it");
                    Entry::Proven(at as u64, self.raw(name).to_vec())
                }
                E::False(name) => {
                    let at = proofs.iter().position(|p| form.proofs[*p].of != name);
                    Entry::Proven(
                        at.expect("a proof of another") as u64,
                        self.raw(name).to_vec(),
                    )
                }
                E::Id(name) => Entry::TxidOnly(self.id(name)),
            })
            .collect();
        let mut bytes = atomic(self.subject(), &beef(V2, &bumps, &entries));
        bytes.extend_from_slice(&form.after);
        bytes
    }

    fn word(&self, w: &W) -> Word {
        let named = |code, cause, name: &str, input| Word {
            code,
            cause,
            names: Some((display(&self.id(name)), input)),
        };
        let bare = |code| Word {
            code,
            cause: "",
            names: None,
        };
        match w {
            W::Taken => bare(TAKEN),
            W::Structure => bare(STRUCTURE),
            W::NoVerdict => bare(NO_VERDICT),
            W::Refused(name, vin) => named("ERR_SPEND_REFUSED", "", name, Some(*vin)),
            W::RefusedWhole(name) => named("ERR_SPEND_REFUSED", "", name, None),
            W::NotFinal(name) => named("ERR_NOT_FINAL", "", name, None),
            W::NotJudged(cause, name) => named("ERR_NOT_JUDGED", cause, name, None),
            W::NotJudgedAt(cause, name, vin) => named("ERR_NOT_JUDGED", cause, name, Some(*vin)),
            W::OwnPair(pair) => {
                let least = pair.iter().min_by_key(|(name, vin)| (self.id(name), *vin));
                let (name, vin) = least.expect("a pair");
                named("ERR_SPEND_REFUSED", "", name, Some(*vin))
            }
            W::Beside(names) => {
                let least = names.iter().min_by_key(|name| self.id(name));
                named("ERR_NOT_JUDGED", "other", least.expect("one"), None)
            }
        }
    }
}

fn display(txid: &[u8; 32]) -> String {
    let mut d = *txid;
    d.reverse();
    hex::encode(d)
}

const TAKEN: &str = "taken";
/// The bytes are not a payment that can be read, or not a whole one: `-32602`
/// with no code.
const STRUCTURE: &str = "structure";
/// No answer: `-32603`.
const NO_VERDICT: &str = "no verdict";

// =============================================================================
// The two judgments
// =============================================================================

/// The header service of a form, and how many roots it was asked.
struct Headers {
    says: Vec<(u32, Header)>,
    asked: Cell<usize>,
}

impl Headers {
    fn of(form: &Form) -> Self {
        Headers {
            says: form.proofs.iter().map(|p| (p.height, p.header)).collect(),
            asked: Cell::new(0),
        }
    }
}

impl HeaderService for Headers {
    async fn is_valid_root_for_height(&self, _: &str, height: u32) -> Result<bool, String> {
        self.asked.set(self.asked.get() + 1);
        match self.says.iter().find(|(h, _)| *h == height) {
            Some((_, Header::Held)) => Ok(true),
            Some((_, Header::Denied)) => Ok(false),
            _ => Err("no header at this height".to_string()),
        }
    }
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn word_of(answer: Result<(), Error>) -> Word {
    let bare = |code| Word {
        code,
        cause: "",
        names: None,
    };
    match answer {
        Ok(()) => bare(TAKEN),
        Err(Error::ValidationError(_)) => bare(STRUCTURE),
        Err(Error::InternalError(_)) => bare(NO_VERDICT),
        Err(Error::Refused { data, .. }) => {
            let text = |member: &str| data[member].as_str().unwrap_or("");
            let known = |s: &str| -> &'static str {
                let all = [
                    "ERR_SPEND_REFUSED",
                    "ERR_NOT_FINAL",
                    "ERR_NOT_JUDGED",
                    "ERR_IMMATURE_COINBASE",
                    "other",
                    "beforeGenesis",
                    "coinEraUnsettled",
                    "memoryBudget",
                    "",
                ];
                all.into_iter()
                    .find(|k| *k == s)
                    .unwrap_or_else(|| panic!("an unexpected word: {s}"))
            };
            Word {
                code: known(text("code")),
                cause: known(text("cause")),
                names: Some((
                    text("txid").to_string(),
                    data["input"].as_u64().map(|v| v as u32),
                )),
            }
        }
        Err(other) => panic!("an error no judgment gives: {other}"),
    }
}

/// The payment judged at rest, its source read `size` bytes at a time.
fn at_rest(bytes: &[u8], headers: &Headers, roots: Roots, tip: u32, size: usize) -> Word {
    let read = block_on(read_at_rest(
        &mut Chunked { inner: bytes, size },
        Some(headers),
        bytes.len() as u64,
        roots,
        TipFrom::Held(Some(ChainTip::new(tip, MTP))),
    ));
    word_of(read.map(|_| ()).map_err(Error::from))
}

/// The payment judged inline: the same judgment over the bytes in hand.
fn inline(bytes: &[u8], headers: &Headers, roots: Roots, tip: u32) -> Word {
    word_of(block_on(inline_script_check(
        bytes,
        "the subject",
        Some(headers),
        roots,
        TipFrom::Held(Some(ChainTip::new(tip, MTP))),
    )))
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

/// Every bundle a form is written as: its proofs in the order given, or in
/// every one, and its entries in every order.
fn written(form: &Form) -> Vec<(Vec<usize>, Vec<usize>)> {
    let proofs = match form.proof_orders {
        true => orders(form.proofs.len()),
        false => vec![(0..form.proofs.len()).collect()],
    };
    let entries = orders(form.entries.len());
    proofs
        .iter()
        .flat_map(|p| entries.iter().map(move |e| (p.clone(), e.clone())))
        .collect()
}

/// Each form of `forms` in every order at each judgment: what is not its word.
fn wrong(forms: &[Form], roots: Roots) -> (Vec<String>, usize) {
    let mut wrong = Vec::new();
    let mut asserted = 0;
    for form in forms {
        let built = form.build();
        let want: BTreeSet<Word> = form.words.iter().map(|w| built.word(w)).collect();
        let mut met: BTreeSet<Word> = BTreeSet::new();
        let (mut said, mut all) = (0, 0);
        for (proofs, entries) in written(form) {
            let bytes = built.bytes(form, &proofs, &entries);
            let headers = Headers::of(form);
            for (door, word) in [
                ("inline", inline(&bytes, &headers, roots, form.tip)),
                (
                    "at rest, 64 KiB",
                    at_rest(&bytes, &headers, roots, form.tip, 1 << 16),
                ),
                (
                    "at rest, 13 bytes",
                    at_rest(&bytes, &headers, roots, form.tip, 13),
                ),
            ] {
                asserted += 1;
                all += 1;
                if !want.contains(&word) {
                    said += 1;
                    if said == 1 {
                        let order: Vec<E> = entries.iter().map(|e| form.entries[*e]).collect();
                        wrong.push(format!(
                            "form {} ({}), {order:?}, {door}: {word:?}, not {want:?}",
                            form.form, form.name
                        ));
                    }
                }
                met.insert(word);
            }
            assert!(
                headers.asked.get() <= 3 * form.proofs.len(),
                "form {}: a root is asked once",
                form.form
            );
        }
        if said > 0 {
            wrong.push(format!("  {said} of {all} answers of form {}", form.form));
        } else if met != want {
            wrong.push(format!(
                "form {}: only {met:?} is met, of {want:?}",
                form.form
            ));
        }
    }
    (wrong, asserted)
}

fn assert_words(forms: &[Form], roots: Roots) {
    let (wrong, asserted) = wrong(forms, roots);
    println!("{} forms, {asserted} answers", forms.len());
    let forms_wrong = wrong.iter().filter(|w| w.starts_with("form")).count();
    assert!(
        wrong.is_empty(),
        "{forms_wrong} of {} forms are not their word:\n{}",
        forms.len(),
        wrong.join("\n")
    );
}

// =============================================================================
// The family
// =============================================================================

/// The forms where the bundle shows that a transaction of the payment's own is
/// mined, or that it can be of a block before Genesis.
fn forms_of_one_mined() -> Vec<Form> {
    let g = |lock| tx("G", &[], &[lock]);
    let s = |spends: &[(&'static str, u32)]| tx("S", spends, &[TRUE]);
    let a = || tx("A", &[("G", 0)], &[TRUE, TRUE]);
    let old = || tx("A", &[("G", 0)], &[P2SH, TRUE]);
    let (at_g, at_p) = (950_000, 950_100);
    vec![
        form(
            "33",
            "a relay rule refuses an ancestor the bundle shows is mined, by a transaction beside the payment",
            vec![g(RELAY), a(), tx("P", &[("A", 0)], &[TRUE]), s(&[("A", 1)])],
            vec![proof("G", at_g), proof("P", at_p)],
            vec![W::NotJudged("other", "A")],
        )
        .beside(),
        form(
            "34",
            "a relay rule refuses an ancestor the bundle shows is mined, by the payment's own parent",
            vec![g(RELAY), a(), tx("P", &[("A", 0)], &[TRUE]), s(&[("A", 1), ("P", 0)])],
            vec![proof("G", at_g), proof("P", at_p)],
            vec![W::NotJudged("other", "A")],
        ),
        form(
            "39",
            "a relay rule refuses an ancestor nothing shows is mined",
            vec![g(RELAY), a(), s(&[("A", 1)])],
            vec![proof("G", at_g)],
            vec![W::Refused("A", 0)],
        ),
        form(
            "40",
            "a relay rule refuses the payment, and the bundle shows it is mined",
            vec![g(RELAY), s(&[("G", 0)]), tx("C", &[("S", 0)], &[TRUE])],
            vec![proof("G", at_g), proof("C", at_p)],
            vec![W::NotJudged("other", "S")],
        )
        .beside(),
        form(
            "42",
            "a proof carries an ancestor a relay rule refuses, and its entry does not name it",
            vec![g(RELAY), a(), s(&[("A", 1)])],
            vec![proof("G", at_g), proof("A", at_p)],
            vec![W::NotJudged("other", "A")],
        )
        .written(&[E::Proven("G"), E::Raw("A"), E::Raw("S")]),
        form(
            "43",
            "an ancestor pays a script hash, and its height can lie before Genesis",
            vec![g(TRUE), old(), s(&[("A", 1)])],
            vec![proof("G", 600_000)],
            vec![W::NotJudged("beforeGenesis", "A")],
        ),
        form(
            "45",
            "the same, and the bundle shows the ancestor is mined",
            vec![g(TRUE), old(), tx("P", &[("A", 0)], &[TRUE]), s(&[("A", 1)])],
            vec![proof("G", 600_000), proof("P", 610_000)],
            vec![W::NotJudged("other", "A")],
        ),
        form(
            "48",
            "an ancestor pays a script hash, and no height it can have is before Genesis",
            vec![g(TRUE), old(), s(&[("A", 1)])],
            vec![proof("G", 620_538)],
            vec![W::RefusedWhole("A")],
        ),
        form(
            "49",
            "the payment pays a script hash, and its height can lie before Genesis",
            vec![g(TRUE), tx("S", &[("G", 0)], &[P2SH])],
            vec![proof("G", 600_000)],
            vec![W::NotJudged("beforeGenesis", "S")],
        ),
    ]
}

#[test]
fn a_rule_of_one_not_mined_yet_refuses_none_the_bundle_shows_is_mined() {
    assert_words(&forms_of_one_mined(), Roots::Checked);
}

/// The signer's word on a form: its bundle stored, the subject signed.
fn signer(form: &Form) -> &'static str {
    let built = form.build();
    let subject = form.entries.len() - 1;
    let bumps: Vec<Vec<u8>> = form.proofs.iter().map(|p| built.bump(p)).collect();
    let place = |of: &str| form.proofs.iter().position(|p| p.of == of);
    let entries: Vec<Entry> = form.entries[..subject]
        .iter()
        .map(|e| match e {
            E::Raw(name) => Entry::Raw(built.raw(name).to_vec()),
            E::Proven(name) => Entry::Proven(
                place(name).expect("a proof") as u64,
                built.raw(name).to_vec(),
            ),
            other => panic!("no signer's form writes {other:?}"),
        })
        .collect();
    let stored = beef(V2, &bumps, &entries);
    let word = NodeWord::at(Some(ChainTip::new(form.tip, MTP)));
    match block_on(judgment_before_send(&stored, built.raw("S"), &word)) {
        Some(SendJudgment::Taken) => "sent",
        Some(SendJudgment::NotJudged(_)) => "sent, not judged",
        Some(SendJudgment::Refused(_)) => "refused",
        None => "no bundle",
    }
}

/// An own action is ended only for what a door would refuse it for: one over
/// an ancestor the stored bundle shows is mined, or that can be of a block
/// before Genesis, is sent, and the network judges it.
#[test]
fn an_own_action_over_one_the_bundle_shows_is_mined_is_sent() {
    let words: Vec<(&str, &str)> = forms_of_one_mined()
        .iter()
        .filter(|f| ["33", "34", "39", "42", "43", "48"].contains(&f.form))
        .map(|f| (f.form, signer(f)))
        .collect();
    assert_eq!(
        words,
        [
            ("33", "sent, not judged"),
            ("34", "sent, not judged"),
            ("39", "refused"),
            ("42", "sent, not judged"),
            ("43", "sent, not judged"),
            ("48", "refused"),
        ]
    );
}
