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
//! They are kept as JSON in `tests/fixtures/payment-forms.json`, which another
//! repository can read as it is; `WRITE_PAYMENT_FORMS=1` writes it anew.

use std::cell::Cell;
use std::collections::BTreeSet;

use bsv_sdk::script::flags::STACK_ELEMENT_OVERHEAD;
use bsv_sdk::transaction::beef_stream::{ChainTip, SpendRefusal, Verdict};
use bsv_sdk::transaction::{ChainTracker, ChainTrackerError};
use rust_wallet_infra::beef_at_rest::{read_at_rest, Roots, TipFrom};
use rust_wallet_infra::error::Error;
use rust_wallet_infra::node_word::{NodeWord, MEMORY_BUDGET, SCRIPT_MEMORY_BUDGET};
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
/// `OP_1 <8,000,000> OP_NUM2BIN OP_DROP OP_1`: past this server's memory
/// budget, and sound under one that holds the element.
const WIDE: &[u8] = &[0x51, 0x03, 0x00, 0x12, 0x7a, 0x80, 0x75, 0x51];
/// The least memory budget that holds [`WIDE`]'s element.
const HOLDS_WIDE: usize = 8_000_000 + STACK_ELEMENT_OVERHEAD;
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

    /// Whether it carries a transaction the subject does not reach through the
    /// inputs of those that name no proof.
    fn carries_others(&self) -> bool {
        let named = |e: &E| match *e {
            E::Raw(name) | E::Proven(name) | E::False(name) | E::Id(name) => name,
        };
        let mut rests_on = BTreeSet::new();
        let mut next = vec!["S"];
        while let Some(name) = next.pop() {
            let ends = self.entries.contains(&E::Proven(name));
            let made = self.txs.iter().find(|t| t.name == name);
            if rests_on.insert(name) && !ends {
                next.extend(made.iter().flat_map(|t| &t.spends).map(|(from, _)| *from));
            }
        }
        self.entries.iter().any(|e| !rests_on.contains(named(e)))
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
                    "needsTip",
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

/// The payment judged at rest, its source read `size` bytes at a time, and how
/// often the source was opened.
fn at_rest(bytes: &[u8], headers: &Headers, roots: Roots, tip: u32, size: usize) -> (Word, usize) {
    let mut opened = 0;
    let read = block_on(read_at_rest(
        || {
            opened += 1;
            Chunked { inner: bytes, size }
        },
        Some(headers),
        bytes.len() as u64,
        roots,
        TipFrom::Held(Some(ChainTip::new(tip, MTP))),
    ));
    (word_of(read.map(|_| ()).map_err(Error::from)), opened)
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
            let (large, opened) = at_rest(&bytes, &headers, roots, form.tip, 1 << 16);
            let (small, again) = at_rest(&bytes, &headers, roots, form.tip, 13);
            // Read once, and once more where the first word is not the
            // payment's own.
            let most = if form.carries_others() { 2 } else { 1 };
            assert!(opened <= most, "form {}: opened {opened} times", form.form);
            assert_eq!(opened, again, "form {}", form.form);
            for (door, word) in [
                ("inline", inline(&bytes, &headers, roots, form.tip)),
                ("at rest, 64 KiB", large),
                ("at rest, 13 bytes", small),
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
            "an ancestor pays a script hash and its height can lie before Genesis, as the coin it spends does",
            vec![g(TRUE), old(), s(&[("A", 1)])],
            vec![proof("G", 600_000)],
            vec![W::NotJudged("beforeGenesis", "A")],
        ),
        form(
            "45",
            "the same, and the bundle shows the ancestor is mined: two grounds for not judging it",
            vec![g(TRUE), old(), tx("P", &[("A", 0)], &[TRUE]), s(&[("A", 1)])],
            vec![proof("G", 600_000), proof("P", 610_000)],
            vec![W::NotJudged("other", "A")],
        ).beside(),
        form(
            "48",
            "an ancestor pays a script hash, and no height it can have is before Genesis",
            vec![g(TRUE), old(), s(&[("A", 1)])],
            vec![proof("G", 620_538)],
            vec![W::RefusedWhole("A")],
        ),
        form(
            "49",
            "the payment pays a script hash and its height can lie before Genesis, as the coin it spends does",
            vec![g(TRUE), tx("S", &[("G", 0)], &[P2SH])],
            vec![proof("G", 600_000)],
            vec![W::NotJudged("beforeGenesis", "S")],
        ),
        form(
            "43, the parent by its id",
            "the same as 43, the ancestor's own parent given by its id alone",
            vec![g(TRUE), old(), s(&[("A", 1)])],
            vec![proof("G", 600_000)],
            vec![W::NotJudged("beforeGenesis", "A")],
        )
        .written(&[E::Id("G"), E::Raw("A"), E::Raw("S")]),
        form(
            "49, the parent by its id",
            "the same as 49, the parent given by its id alone",
            vec![g(TRUE), tx("S", &[("G", 0)], &[P2SH])],
            vec![proof("G", 600_000)],
            vec![W::NotJudged("beforeGenesis", "S")],
        )
        .written(&[E::Id("G"), E::Raw("S")]),
        form(
            "49, the parent by its id and by its bytes",
            "the same as 49, the parent given by its id alone and again by its bytes with its proof",
            vec![g(TRUE), tx("S", &[("G", 0)], &[P2SH])],
            vec![proof("G", 600_000)],
            vec![W::NotJudged("beforeGenesis", "S")],
        )
        .written(&[E::Id("G"), E::Raw("S"), E::Proven("G")]),
        form(
            "48, the parent by its id",
            "the same as 48, the ancestor's own parent given by its id alone",
            vec![g(TRUE), old(), s(&[("A", 1)])],
            vec![proof("G", 620_538)],
            vec![W::RefusedWhole("A")],
        )
        .written(&[E::Id("G"), E::Raw("A"), E::Raw("S")]),
    ]
}

/// The forms of a bundle that carries what the payment does not rest on, or a
/// payment whose own transactions do not agree.
#[rustfmt::skip]
fn forms_of_the_whole_bundle() -> Vec<Form> {
    use E::{False, Id, Proven, Raw};
    let g = |lock| tx("G", &[], &[lock]);
    let h = |lock| tx("H", &[], &[lock]);
    let s = |spends: &[(&'static str, u32)]| tx("S", spends, &[TRUE]);
    let over = |name, from: &[(&'static str, u32)]| tx(name, from, &[TRUE]);
    let a2 = || tx("A", &[("G", 0)], &[TRUE, TRUE]);
    let of_g = || proof("G", 950_000);
    let of_h = || proof("H", 950_001);
    let later = |name| proof(name, 950_100);
    let bytes = |name, bytes: Vec<u8>| Tx { bytes: Some(bytes), ..tx(name, &[], &[TRUE]) };
    let one = [([0xB0u8; 32], 0u32)];
    let coinbase = || raw_tx(&[([0; 32], u32::MAX)], &[TRUE], 5_000, None);
    let mut forms = vec![
        form("1", "a transaction beside the payment spends its coin",
            vec![g(TRUE), over("X", &[("G", 0)]), s(&[("G", 0)])],
            vec![of_g()], vec![W::NotJudged("other", "X")]).beside(),
        form("2", "a transaction beside the payment spends an ancestor's coin",
            vec![g(TRUE), over("X", &[("G", 0)]), over("A", &[("G", 0)]), s(&[("A", 0)])],
            vec![of_g()], vec![W::NotJudged("other", "X")]).beside(),
        form("3", "a mined transaction beside the payment spent its coin",
            vec![g(TRUE), over("X", &[("G", 0)]), s(&[("G", 0)])],
            vec![of_g(), later("X")], vec![W::Refused("S", 0)]).beside(),
        form("4", "a mined transaction beside the payment spent an ancestor's coin",
            vec![g(TRUE), over("X", &[("G", 0)]), over("A", &[("G", 0)]), s(&[("A", 0)])],
            vec![of_g(), later("X")], vec![W::Refused("A", 0)]).beside(),
        form("5", "two transactions beside the payment spend one coin",
            vec![g(TRUE), h(TRUE), over("X", &[("H", 0)]), over("Y", &[("H", 0)]), s(&[("G", 0)])],
            vec![of_g(), of_h()], vec![W::Beside(&["X", "Y"])]).beside(),
        form("6", "a transaction beside the payment names an output its parent does not have",
            vec![g(TRUE), over("X", &[("G", 5)]), s(&[("G", 0)])],
            vec![of_g()], vec![W::NotJudged("other", "X")]).beside(),
        form("7", "a mined transaction the payment rests on spent the coin of another it rests on",
            vec![g(TRUE), over("A", &[("G", 0)]), over("P", &[("G", 0)]), s(&[("A", 0), ("P", 0)])],
            vec![of_g(), later("P")], vec![W::Refused("A", 0)]),
        form("8", "a mined transaction the payment rests on spent the payment's coin",
            vec![g(TRUE), over("P", &[("G", 0)]), s(&[("P", 0), ("G", 0)])],
            vec![of_g(), later("P")], vec![W::Refused("S", 1)]),
        form("9", "a transaction above a proven one spent the payment's coin",
            vec![g(TRUE), over("X", &[("G", 0)]), over("P", &[("X", 0)]), s(&[("P", 0), ("G", 0)])],
            vec![of_g(), later("P")], vec![W::Refused("S", 1)]),
        form("10", "a script of a transaction beside the payment fails",
            vec![g(TRUE), h(FALSE), over("X", &[("H", 0)]), s(&[("G", 0)])],
            vec![of_g(), of_h()], vec![W::NotJudged("other", "X")]).beside(),
        form("11", "a script fails beside the payment, and one of the payment's own",
            vec![g(FALSE), h(FALSE), over("X", &[("H", 0)]), s(&[("G", 0)])],
            vec![of_g(), of_h()], vec![W::Refused("S", 0)]).beside(),
        form("12", "a sound transaction beside a sound payment",
            vec![g(TRUE), h(TRUE), over("X", &[("H", 0)]), s(&[("G", 0)])],
            vec![of_g(), of_h()], vec![W::NotJudged("other", "X")]).beside(),
        form("13", "a sound transaction beside a payment whose script fails",
            vec![g(FALSE), h(TRUE), over("X", &[("H", 0)]), s(&[("G", 0)])],
            vec![of_g(), of_h()], vec![W::Refused("S", 0)]).beside(),
        form("14", "a mined transaction beside the payment spends nothing of the payment's",
            vec![g(TRUE), h(TRUE), over("X", &[("H", 0)]), s(&[("G", 0)])],
            vec![of_g(), of_h(), later("X")], vec![W::NotJudged("other", "X")]).beside(),
        form("15", "a transaction beside the payment is not final",
            vec![g(TRUE), h(TRUE), over("X", &[("H", 0)]).not_final(), s(&[("G", 0)])],
            vec![of_g(), of_h()], vec![W::NotJudged("other", "X")]).beside(),
        form("16", "a relay rule refuses a transaction above a proven one",
            vec![g(RELAY), over("X", &[("G", 0)]), over("P", &[("X", 0)]), s(&[("P", 0)])],
            vec![of_g(), later("P")], vec![W::NotJudged("other", "X")]),
        form("17", "a sound transaction above a proven one",
            vec![g(TRUE), over("X", &[("G", 0)]), over("P", &[("X", 0)]), s(&[("P", 0)])],
            vec![of_g(), later("P")], vec![W::Taken]),
        form("18", "a sound transaction above a proven one, and the payment's script fails",
            vec![g(TRUE), over("X", &[("G", 0)]), tx("P", &[("X", 0)], &[FALSE]), s(&[("P", 0)])],
            vec![of_g(), later("P")], vec![W::Refused("S", 0)]),
        form("19", "two the payment rests on spend one coin, and one beside it spends another",
            vec![g(TRUE), h(TRUE), over("A", &[("G", 0)]), over("B", &[("G", 0)]), over("C", &[("H", 0)]),
                over("X", &[("H", 0)]), s(&[("A", 0), ("B", 0), ("C", 0)])],
            vec![of_g(), of_h()], vec![W::OwnPair([("A", 0), ("B", 0)])]).beside(),
        form("20", "two the payment rests on spend one coin, beside an entry whose proof is not its own",
            vec![g(TRUE), over("A", &[("G", 0)]), over("B", &[("G", 0)]), over("Z", &[]), s(&[("A", 0), ("B", 0)])],
            vec![of_g()], vec![W::OwnPair([("A", 0), ("B", 0)])])
            .written(&[Proven("G"), Raw("A"), Raw("B"), False("Z"), Raw("S")]).beside(),
        form("21", "a sound payment beside an entry whose proof is not its own",
            vec![g(TRUE), over("Z", &[]), s(&[("G", 0)])],
            vec![of_g()], vec![W::NotJudged("other", "Z")])
            .written(&[Proven("G"), False("Z"), Raw("S")]).beside(),
        form("22", "one mined and one not, both beside the payment, spend its coin",
            vec![g(TRUE), over("X", &[("G", 0)]), over("Y", &[("G", 0)]), s(&[("G", 0)])],
            vec![of_g(), later("Y")], vec![W::Refused("S", 0)]).beside(),
        form("23", "the payment names an output its parent does not have, and one beside it spends its coin",
            vec![g(TRUE), over("X", &[("G", 0)]), s(&[("G", 0), ("G", 5)])],
            vec![of_g()], vec![W::Refused("S", 1)]).beside(),
        form("24", "a mined transaction spent the payment's coin, and the payment's script fails",
            vec![g(FALSE), over("X", &[("G", 0)]), s(&[("G", 0)])],
            vec![of_g(), later("X")], vec![W::Refused("S", 0)]).beside(),
        form("25", "a transaction beside the payment waits for a parent not carried",
            vec![g(TRUE), over("Q", &[]), over("X", &[("Q", 0)]), s(&[("G", 0)])],
            vec![of_g()], vec![W::NotJudged("other", "X")])
            .written(&[Proven("G"), Raw("X"), Raw("S")]).beside(),
        form("26", "the payment names an output its parent does not have",
            vec![g(TRUE), s(&[("G", 5)])],
            vec![of_g()], vec![W::Refused("S", 0)]),
        form("27", "the payment and its ancestor spend one coin",
            vec![g(TRUE), over("A", &[("G", 0)]), s(&[("A", 0), ("G", 0)])],
            vec![of_g()], vec![W::OwnPair([("A", 0), ("S", 1)])]),
        form("28", "two the payment rests on, one whose script fails and one not final",
            vec![g(FALSE), h(TRUE), over("A", &[("G", 0)]), over("B", &[("H", 0)]).not_final(), s(&[("A", 0), ("B", 0)])],
            vec![of_g(), of_h()], vec![W::Refused("A", 0), W::NotFinal("B")]),
        form("29", "a mined payment beside another mined transaction",
            vec![g(TRUE), h(TRUE), s(&[("G", 0)]), over("X", &[("H", 0)])],
            vec![of_g(), of_h(), later("S"), later("X")], vec![W::NotJudged("other", "X")]).beside(),
        form("30", "a transaction beside the payment spends the coin of an ancestor the bundle shows is mined",
            vec![g(TRUE), over("X", &[("G", 0)]), a2(), over("P", &[("A", 0)]), s(&[("P", 0), ("A", 1)])],
            vec![of_g(), later("P")], vec![W::NotJudged("other", "X")]).beside(),
        form("31", "a mined payment, alone",
            vec![g(TRUE), s(&[("G", 0)])],
            vec![later("S")], vec![W::Taken]).written(&[Proven("S")]),
        form("32", "a sound payment beside a proven transaction that spends it",
            vec![g(TRUE), s(&[("G", 0)]), over("C", &[("S", 0)])],
            vec![of_g(), later("C")], vec![W::NotJudged("other", "C")]).beside(),
        form("35", "a sound ancestor the bundle shows is mined, by the payment's own parent",
            vec![g(TRUE), a2(), over("P", &[("A", 0)]), s(&[("A", 1), ("P", 0)])],
            vec![of_g(), later("P")], vec![W::Taken]),
        form("36", "a sound ancestor the bundle shows is mined, by a transaction beside the payment",
            vec![g(TRUE), a2(), over("P", &[("A", 0)]), s(&[("A", 1)])],
            vec![of_g(), later("P")], vec![W::NotJudged("other", "P")]).beside(),
        form("37", "a relay rule refuses an ancestor carried with its own proof",
            vec![g(RELAY), a2(), s(&[("A", 1)])],
            vec![of_g(), later("A")], vec![W::Taken]),
        form("38", "the same, and nothing above that ancestor is carried",
            vec![g(RELAY), a2(), s(&[("A", 1)])],
            vec![later("A")], vec![W::Taken]).written(&[Proven("A"), Raw("S")]),
        form("41", "a relay rule refuses an ancestor the bundle shows is mined, and a script fails beside the payment",
            vec![g(RELAY), h(FALSE), a2(), over("P", &[("A", 0)]), over("X", &[("H", 0)]), s(&[("A", 1)])],
            vec![of_g(), of_h(), later("P")], vec![W::NotJudged("other", "A")]).beside(),
        form("44", "an ancestor pays a script hash and its height can lie before Genesis, as the coin it spends does, beside a sound transaction",
            vec![g(TRUE), h(TRUE), tx("A", &[("G", 0)], &[P2SH, TRUE]), over("X", &[("H", 0)]), s(&[("A", 1)])],
            vec![proof("G", 600_000), of_h()], vec![W::NotJudged("beforeGenesis", "A")]).beside(),
        form("46", "a mined transaction spent the payment's coin, and the payment is not final",
            vec![g(TRUE), over("X", &[("G", 0)]), s(&[("G", 0)]).not_final()],
            vec![of_g(), later("X")], vec![W::Refused("S", 0)]).beside(),
        form("47", "a relay rule refuses an ancestor the bundle shows is mined, and another's script fails",
            vec![g(RELAY), h(FALSE), a2(), over("P", &[("A", 0)]), over("B", &[("H", 0)]), s(&[("A", 1), ("B", 0)])],
            vec![of_g(), of_h(), later("P")], vec![W::NotJudged("other", "A"), W::Refused("B", 0)]).beside(),
        form("50", "a proof beside the payment sets the height it is judged at",
            vec![g(TRUE), tx("A", &[("G", 0)], &[NEWER]), over("Y", &[]), s(&[("A", 0)])],
            vec![proof("G", 943_000), proof("Y", 950_000)],
            vec![W::NotJudgedAt("coinEraUnsettled", "S", 0)]).at(943_100).beside(),
        form("51", "a proof no entry names gives the height of the coin the payment spends",
            vec![g(TRUE), tx("A", &[("G", 0)], &[OLDER]), h(FALSE), over("X", &[("H", 0)]), s(&[("A", 0)])],
            vec![proof("G", 943_000), proof("A", 950_000), of_h()], vec![W::Refused("S", 0)])
            .written(&[Proven("G"), Raw("A"), Proven("H"), Raw("X"), Raw("S")]).beside(),
        form("52", "a parent given by its id alone, beside a sound transaction",
            vec![g(TRUE), h(TRUE), over("X", &[("H", 0)]), s(&[("G", 0)])],
            vec![of_g(), of_h()], vec![W::NotJudgedAt("other", "S", 0)])
            .written(&[Id("G"), Proven("H"), Raw("X"), Raw("S")]).beside(),
        form("53", "one parent whole, one given by its id alone with its proof",
            vec![g(TRUE), over("Q", &[]), s(&[("G", 0), ("Q", 0)])],
            vec![of_g(), later("Q")], vec![W::NotJudgedAt("other", "S", 1)])
            .written(&[Proven("G"), Id("Q"), Raw("S")]),
        form("54", "one parent whole, one not carried",
            vec![g(TRUE), over("Q", &[]), s(&[("G", 0), ("Q", 0)])],
            vec![of_g()], vec![W::Structure]).written(&[Proven("G"), Raw("S")]).beside(),
        form("55", "two the payment rests on spend one coin, and a third parent is given by its id alone",
            vec![g(TRUE), over("Q", &[]), over("A", &[("G", 0)]), over("B", &[("G", 0)]), s(&[("A", 0), ("B", 0), ("Q", 0)])],
            vec![of_g(), later("Q")], vec![W::OwnPair([("A", 0), ("B", 0)])])
            .written(&[Proven("G"), Id("Q"), Raw("A"), Raw("B"), Raw("S")]),
        form("56", "a parent written twice, once without its proof, and its own parent not carried",
            vec![over("K", &[]), over("G", &[("K", 0)]), s(&[("G", 0)])],
            vec![of_g()], vec![W::Structure]).written(&[Raw("G"), Proven("G"), Raw("S")]).beside(),
        form("57", "a transaction of 64 bytes beside the payment, a path carried for it, spends its coin",
            vec![g(TRUE), tx("X", &[("G", 0)], &[FOUR]), s(&[("G", 0)])],
            vec![of_g(), later("X")], vec![W::NotJudged("other", "X")]).beside(),
        form("58", "a root the header service denies",
            vec![g(TRUE), s(&[("G", 0)])],
            vec![proof_as("G", 950_000, Header::Denied)], vec![W::Structure]),
        form("58, with a mined conflict", "a root the header service denies, and a mined transaction spent the payment's coin",
            vec![g(TRUE), over("X", &[("G", 0)]), s(&[("G", 0)])],
            vec![proof_as("G", 950_000, Header::Denied), later("X")], vec![W::Structure]).beside(),
        form("59", "a proof at a height the header service does not hold",
            vec![g(TRUE), s(&[("G", 0)])],
            vec![proof_as("G", 950_000, Header::NotHeld)], vec![W::NoVerdict]),
        form("60", "one root denied, and one at a height not held",
            vec![g(TRUE), h(TRUE), s(&[("G", 0), ("H", 0)])],
            vec![proof_as("G", 950_000, Header::Denied), proof_as("H", 950_001, Header::NotHeld)],
            vec![W::Structure, W::NoVerdict]).every_proof_order(),
        form("61", "one proof that is no proof, and one at a height not held",
            vec![g(TRUE), s(&[("G", 0)])],
            vec![proof_as("G", 950_000, Header::NotHeld), Proof { malformed: true, ..proof("none", 950_001) }],
            vec![W::Structure, W::NoVerdict]).every_proof_order().beside(),
        form("62", "a proof no entry uses, its root denied",
            vec![g(TRUE), over("U", &[]), s(&[("G", 0)])],
            vec![of_g(), proof_as("U", 950_200, Header::Denied)], vec![W::Structure])
            .written(&[Proven("G"), Raw("S")]),
        form("63", "an ancestor a relay rule refuses, written twice, once with its proof",
            vec![g(RELAY), a2(), s(&[("A", 1)])],
            vec![of_g(), later("A")], vec![W::Taken, W::NotJudged("other", "A")])
            .written(&[Proven("G"), Raw("A"), Proven("A"), Raw("S")]),
        form("64", "a coinbase written twice, once without its proof",
            vec![bytes("G", raw_tx(&[([0; 32], u32::MAX)], &[TRUE], 64_000_000, None)), s(&[("G", 0)])],
            vec![of_g()], vec![W::Structure]).written(&[Raw("G"), Proven("G"), Raw("S")]).beside(),
        Form { after: vec![0], ..form("66", "the payment's script fails, and a byte follows the bundle",
            vec![g(FALSE), s(&[("G", 0)])],
            vec![of_g()], vec![W::Structure]).beside() },
        form("70", "a sound payment whose parent is written twice, once with its proof, beside another",
            vec![tx("K", &[], &[TRUE, TRUE]), over("G", &[("K", 0)]), over("X", &[("K", 1)]), s(&[("G", 0)])],
            vec![proof("K", 949_000), of_g()], vec![W::NotJudged("other", "X")])
            .written(&[Proven("K"), Proven("G"), Raw("G"), Raw("X"), Raw("S")]).beside(),
        form("71", "a sound payment whose parent is written twice, once with its proof",
            vec![tx("K", &[], &[TRUE, TRUE]), over("G", &[("K", 0)]), s(&[("G", 0)])],
            vec![proof("K", 949_000), of_g()], vec![W::Taken])
            .written(&[Proven("K"), Proven("G"), Raw("G"), Raw("S")]),
        form("72", "one ancestor's script fails, and another's parent is not carried",
            vec![g(FALSE), over("Q", &[]), over("A", &[("G", 0)]), over("B", &[("Q", 0)]), s(&[("A", 0), ("B", 0)])],
            vec![of_g()], vec![W::Refused("A", 0)])
            .written(&[Proven("G"), Raw("A"), Raw("B"), Raw("S")]).beside(),
        form("73", "a parent given by its id alone and again by its bytes with its proof",
            vec![g(TRUE), s(&[("G", 0)])],
            vec![of_g()], vec![W::Taken, W::NotJudgedAt("other", "S", 0)])
            .written(&[Id("G"), Proven("G"), Raw("S")]),
        form("80", "a payment not final, beside the id alone of a transaction no proof carries",
            vec![g(TRUE), over("U", &[]), s(&[("G", 0)]).not_final()],
            vec![of_g()], vec![W::NotFinal("S")])
            .written(&[Proven("G"), Id("U"), Raw("S")]).beside(),
        form("79", "a transaction whose script fails, and the payment itself not carried",
            vec![g(FALSE), over("X", &[("G", 0)]), s(&[("G", 0)])],
            vec![of_g()], vec![W::Structure]).written(&[Proven("G"), Raw("X")]).beside(),
    ];
    // Beside one script of the payment's own that fails (B's), one ground for
    // not judging another of its own (A's): one of the two, by the order.
    let beside_a_fault = |n, name, coin: &'static [u8], height, ground: W| {
        form(n, name,
            vec![g(coin), h(FALSE), over("A", &[("G", 0)]), over("B", &[("H", 0)]), s(&[("A", 0), ("B", 0)])],
            vec![proof("G", height), of_h()], vec![ground, W::Refused("B", 0)])
    };
    forms.extend([
        beside_a_fault("74", "a parent given by its id alone beside a script that fails", TRUE, 950_000,
            W::NotJudgedAt("other", "A", 0))
            .written(&[Id("G"), Proven("H"), Raw("A"), Raw("B"), Raw("S")]),
        form("75", "a coin whose era is not settled beside a script that fails",
            vec![g(TRUE), h(FALSE), tx("C", &[("G", 0)], &[NEWER]), over("A", &[("C", 0)]), over("B", &[("H", 0)]), s(&[("A", 0), ("B", 0)])],
            vec![proof("G", 700_000), of_h()], vec![W::NotJudgedAt("coinEraUnsettled", "A", 0), W::Refused("B", 0)]),
        beside_a_fault("76", "a coin of before Genesis beside a script that fails", TRUE, 600_000,
            W::NotJudgedAt("beforeGenesis", "A", 0)),
        beside_a_fault("77", "a script past the memory budget beside a script that fails", WIDE, 950_000,
            W::NotJudgedAt("memoryBudget", "A", 0)),
        form("78", "an ancestor that pays a script hash and can lie before Genesis, as the coin it spends does, beside a script that fails",
            vec![g(TRUE), h(FALSE), tx("A", &[("G", 0)], &[P2SH, TRUE]), over("B", &[("H", 0)]), s(&[("A", 1), ("B", 0)])],
            vec![proof("G", 600_000), of_h()], vec![W::NotJudged("beforeGenesis", "A"), W::Refused("B", 0)]),
    ]);
    // A transaction beside the payment that its own bytes make none.
    let faults: [(&str, &str, Vec<u8>); 6] = [
        ("65, a coinbase", "an unproven coinbase beside the payment", coinbase()),
        ("65, no input", "a transaction with no input beside the payment", raw_tx(&[], &[TRUE], 5_000, None)),
        ("65, no output", "a transaction with no output beside the payment, its parent not carried", raw_tx(&one, &[], 0, None)),
        ("65, a value", "a value past the money range beside the payment, its parent not carried",
            raw_tx(&one, &[TRUE], 2_100_000_000_000_001, None)),
        ("65, a null input", "a null input among others beside the payment, the others' parent not carried",
            raw_tx(&[one[0], ([0; 32], u32::MAX)], &[TRUE], 5_000, None)),
        ("65, one input twice", "one input written twice beside the payment, its parent not carried",
            raw_tx(&[one[0], one[0]], &[TRUE], 5_000, None)),
    ];
    for (n, name, raw) in faults {
        forms.push(form(n, name, vec![g(TRUE), bytes("X", raw), s(&[("G", 0)])], vec![of_g()], vec![W::Structure]).beside());
    }
    forms
}

fn every_form() -> Vec<Form> {
    let mut forms = forms_of_one_mined();
    forms.extend(forms_of_the_whole_bundle());
    forms
}

#[test]
fn a_rule_of_one_not_mined_yet_refuses_none_the_bundle_shows_is_mined() {
    assert_words(&forms_of_one_mined(), Roots::Checked);
}

#[test]
fn a_payment_has_one_word_whatever_the_order_of_its_bundle() {
    assert_words(&forms_of_the_whole_bundle(), Roots::Checked);
}

/// Where no root is asked, a proof is a claim: it refuses no payment, and it
/// still shows that a refusal is not one of a transaction not mined yet.
#[test]
fn a_root_nobody_asked_is_no_ground_to_refuse_a_payment() {
    let words = [
        ("3", W::NotJudged("other", "X")),
        ("7", W::Refused("A", 0)),
        ("9", W::NotJudged("other", "X")),
        ("33", W::NotJudged("other", "A")),
    ];
    let forms: Vec<Form> = every_form()
        .into_iter()
        .filter_map(|form| {
            let (_, word) = words.iter().find(|(n, _)| *n == form.form)?;
            Some(Form {
                words: vec![word.clone()],
                ..form
            })
        })
        .collect();
    assert_eq!(forms.len(), words.len());
    assert_words(&forms, Roots::Unchecked);
}

/// Which forms the inline door's own reading of the structure stands on, ahead
/// of its judgment (`storage/beef_verification.rs`, under `strict`): every
/// other form it answers as a structure refusal, whatever the form's word.
#[test]
fn the_structure_the_inline_door_reads_first() {
    let mut differ = Vec::new();
    for form in every_form() {
        let built = form.build();
        for (proofs, entries) in written(&form) {
            let bytes = built.bytes(&form, &proofs, &entries);
            let stands = bsv_sdk::transaction::Beef::from_binary(&bytes)
                .is_ok_and(|mut beef| beef.verify_valid(false).valid);
            if stands != form.whole {
                differ.push(format!("form {}: stands {stands}", form.form));
                break;
            }
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

// =============================================================================
// The vectors
// =============================================================================

const VECTORS: &str = "tests/fixtures/payment-forms.json";

fn json_of(word: &Word) -> serde_json::Value {
    let mut json = serde_json::json!({ "answer": word.code });
    if !word.cause.is_empty() {
        json["cause"] = word.cause.into();
    }
    if let Some((txid, input)) = &word.names {
        json["txid"] = txid.as_str().into();
        json["input"] = (*input).into();
    }
    json
}

/// The family as JSON, one form a line.
fn vectors() -> String {
    let forms = every_form();
    let lines: Vec<String> = forms
        .iter()
        .map(|form| {
            let built = form.build();
            let proofs: Vec<serde_json::Value> = form
                .proofs
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "hex": hex::encode(built.bump(p)),
                        "height": p.height,
                        "header": match p.header {
                            Header::Held => "held",
                            Header::Denied => "another root",
                            Header::NotHeld => "not held",
                        },
                    })
                })
                .collect();
            let place =
                |name: &str, own: bool| form.proofs.iter().position(|p| (p.of == name) == own);
            let entries: Vec<serde_json::Value> = form
                .entries
                .iter()
                .map(|e| {
                    let (name, proof, whole) = match e {
                        E::Raw(name) => (name, None, true),
                        E::Proven(name) => (name, place(name, true), true),
                        E::False(name) => (name, place(name, false), true),
                        E::Id(name) => (name, None, false),
                    };
                    let mut entry = serde_json::json!({
                        "name": name, "txid": display(&built.id(name)), "names_proof": proof,
                    });
                    if whole {
                        entry["hex"] = hex::encode(built.raw(name)).into();
                    }
                    entry
                })
                .collect();
            let mut line = serde_json::json!({
                "form": form.form,
                "rule": form.name,
                "subject_txid": display(&built.subject()),
                "tip": { "height": form.tip, "median_time_past": MTP },
                "proofs": proofs,
                "entries": entries,
                "orders": if form.proof_orders { "proofs and entries" } else { "entries" },
                "words": form.words.iter().map(|w| json_of(&built.word(w))).collect::<Vec<_>>(),
            });
            // Its words turn on the memory budget: which one each is met under.
            if form
                .words
                .iter()
                .any(|w| built.word(w).cause == MEMORY_BUDGET)
            {
                line["memory_budget"] = SCRIPT_MEMORY_BUDGET.into();
                for word in line["words"].as_array_mut().expect("words") {
                    word["under"] = match word["cause"] == MEMORY_BUDGET {
                        true => format!("a memory budget under {HOLDS_WIDE}"),
                        false => "any memory budget".to_string(),
                    }
                    .into();
                }
            }
            if !form.after.is_empty() {
                line["after"] = hex::encode(&form.after).into();
            }
            line.to_string()
        })
        .collect();
    let read = "Each form is an AtomicBEEF of `subject_txid` (version V2): `proofs` its BUMPs, \
        `entries` its transactions, one without `hex` its id alone, `names_proof` the place \
        among `proofs` its entry names, `after` bytes written past its end. `header` is what \
        the header service says of a proof's root at its height. It is judged for the block \
        after `tip`, under the relay rules, in every order `orders` says. `words` is the \
        answer; of two, one or the other by the order, and no third. `structure` is a refusal \
        of the bytes with no code; `no verdict` is no answer. Of two of the payment's own that \
        spend one output, and of several beside it, the least id (its bytes in wire order) is \
        named. `memory_budget` is the bytes one script's stacks may hold, where the words \
        turn on it, and `under` the budget each is met under: under one that holds the \
        script's element the one answer is the word of any budget. The transactions are \
        made up.";
    format!(
        "{{\"schema\": \"payment-forms/1\", \"count\": {}, \"read\": {},\n\"forms\": [\n{}\n]}}\n",
        lines.len(),
        serde_json::json!(read),
        lines.join(",\n")
    )
}

#[test]
fn the_vectors_are_the_family() {
    let made = vectors();
    if std::env::var_os("WRITE_PAYMENT_FORMS").is_some() {
        std::fs::write(VECTORS, &made).unwrap();
    }
    let parsed: serde_json::Value = serde_json::from_str(&made).unwrap();
    let forms = parsed["forms"].as_array().unwrap();
    let names: BTreeSet<&str> = forms.iter().map(|f| f["form"].as_str().unwrap()).collect();
    assert_eq!(names.len(), forms.len(), "each form is named once");
    assert!(
        std::fs::read_to_string(VECTORS).unwrap_or_default() == made,
        "{VECTORS} is not the family: WRITE_PAYMENT_FORMS=1 writes it"
    );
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
    let headers = Headers::of(form);
    let judged = block_on(judgment_before_send(
        &stored,
        built.raw("S"),
        &word,
        Some(&headers),
    ));
    let refused = matches!(judged, Some(SendJudgment::Refused(_)));
    assert!(
        refused || headers.asked.get() <= form.proofs.len(),
        "a root is asked once"
    );
    match judged {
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
        .chain(&forms_of_the_whole_bundle())
        .filter(|f| ["7", "8", "33", "34", "39", "42", "43", "48"].contains(&f.form))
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
            ("7", "refused"),
            ("8", "refused"),
        ]
    );
}

/// An own action is ended only where the header service confirms, then, the
/// proofs the refusal rests on: denied or not answered, it is sent. A fault
/// its own bytes show rests on no proof, and asks nothing.
#[test]
fn an_own_action_is_ended_only_over_proofs_the_header_service_confirms() {
    // The form, and the proof its refusal rests on.
    for (n, of) in [("39", "G"), ("48", "G"), ("7", "P"), ("8", "P")] {
        for (header, want) in [
            (Header::Held, "refused"),
            (Header::Denied, "sent, not judged"),
            (Header::NotHeld, "sent, not judged"),
        ] {
            let mut form = every_form().into_iter().find(|f| f.form == n).unwrap();
            let rests = form.proofs.iter_mut().find(|p| p.of == of).unwrap();
            rests.header = header;
            assert_eq!(signer(&form), want, "form {n}, the proof of {of}");
        }
    }
    for n in ["26", "27"] {
        let mut form = every_form().into_iter().find(|f| f.form == n).unwrap();
        form.proofs[0].header = Header::Denied;
        assert_eq!(signer(&form), "refused", "form {n}");
    }
}

/// What a payment does not rest on is never named among what it does: whoever
/// drops the transaction named, each time, is left with the payment, taken.
#[test]
fn dropping_the_transaction_named_ends_at_the_payment() {
    for n in ["1", "2", "5", "12", "14", "29", "32", "36"] {
        let mut form = every_form().into_iter().find(|f| f.form == n).unwrap();
        let built = form.build();
        let mut rests_on = BTreeSet::new();
        let mut next = vec!["S"];
        while let Some(name) = next.pop() {
            if rests_on.insert(name) {
                let made = form.txs.iter().find(|t| t.name == name).unwrap();
                next.extend(made.spends.iter().map(|(from, _)| *from));
            }
        }
        loop {
            let every = |k: usize| (0..k).collect::<Vec<_>>();
            let bytes = built.bytes(&form, &every(form.proofs.len()), &every(form.entries.len()));
            let word = inline(&bytes, &Headers::of(&form), Roots::Checked, form.tip);
            if word.code == TAKEN {
                break;
            }
            let (txid, _) = word
                .names
                .unwrap_or_else(|| panic!("form {n}: {}", word.code));
            let named = built.made.iter().find(|(_, raw)| display(&id(raw)) == txid);
            let named = named.expect("one of the form").0;
            assert!(
                !rests_on.contains(named),
                "form {n} names {named}, which the payment rests on"
            );
            let is = |e: &E| match *e {
                E::Raw(name) | E::Proven(name) | E::False(name) | E::Id(name) => name == named,
            };
            form.entries.retain(|e| !is(e));
            form.proofs.retain(|p| p.of != named);
        }
        let left = form.entries.len();
        assert!(left <= rests_on.len(), "form {n}: {left} entries left");
    }
}

struct Tracker(ChainTip);

#[async_trait::async_trait]
impl ChainTracker for Tracker {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, ChainTrackerError> {
        Ok(true)
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Ok(self.0.height)
    }

    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(Some(self.0))
    }
}

/// Form 77's first word is one of a budget below its element: under the least
/// that holds it, that script is sound and the other's failure is the one
/// answer, whatever the order.
#[test]
fn a_memory_budget_that_holds_the_element_gives_one_answer() {
    let form = every_form().into_iter().find(|f| f.form == "77").unwrap();
    let built = form.build();
    let tip = ChainTip::new(form.tip, MTP);
    let mut met = [BTreeSet::new(), BTreeSet::new()];
    for (proofs, entries) in written(&form) {
        let bytes = built.bytes(&form, &proofs, &entries);
        for (budget, met) in [HOLDS_WIDE - 1, HOLDS_WIDE].into_iter().zip(&mut met) {
            let mut verifier = NodeWord::at(Some(tip)).verifier();
            verifier.set_memory_limit(Some(budget));
            let mut source = Chunked {
                inner: &bytes[..],
                size: 1 << 16,
            };
            let verdict = block_on(verifier.run(&mut source, &Tracker(tip))).expect("read");
            met.insert(match verdict {
                Verdict::SpendRefused { txid, why, .. } => match why {
                    SpendRefusal::Resource(_) => ("the budget", display(&txid)),
                    _ => ("refused", display(&txid)),
                },
                other => panic!("{other:?}"),
            });
        }
    }
    let (a, b) = (display(&built.id("A")), display(&built.id("B")));
    let refused = BTreeSet::from([("refused", b)]);
    assert_eq!(met[1], refused);
    assert_eq!(
        met[0],
        BTreeSet::from([("the budget", a)])
            .union(&refused)
            .cloned()
            .collect()
    );
}

/// A proof of nothing the payment rests on is something more than the
/// payment, as an entry is: what is stored of it is cut.
#[test]
fn a_proof_nothing_uses_is_something_more_than_the_payment() {
    for (unused, want) in [(true, true), (false, false)] {
        let mut form = every_form().into_iter().find(|f| f.form == "62").unwrap();
        form.proofs[1].header = Header::Held;
        if !unused {
            form.proofs.truncate(1);
        }
        let built = form.build();
        let every = |k: usize| (0..k).collect::<Vec<_>>();
        let bytes = built.bytes(&form, &every(form.proofs.len()), &every(2));
        let reading = block_on(read_at_rest(
            || Chunked {
                inner: &bytes[..],
                size: 1 << 16,
            },
            Some(&Headers::of(&form)),
            bytes.len() as u64,
            Roots::Checked,
            TipFrom::Held(Some(ChainTip::new(form.tip, MTP))),
        ));
        assert_eq!(reading.expect("taken").carries_more, want);
    }
}
