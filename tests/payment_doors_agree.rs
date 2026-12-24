//! One payment through both of this server's payment doors, beside the
//! node's word for it (every live door judges a payment's scripts under the
//! node's word of the spend's era).
//!
//! - the inline door: `internalizeAction`'s local script check
//!   (`storage::internalize_action::inline_script_check`) over the AtomicBEEF
//!   in hand;
//! - the at-rest door: `beef_at_rest::read_at_rest` streams the same bytes
//!   through the library's verifier;
//! - the node's word: the library's own resolver,
//!   `ChainParams::word_for_input(Word::Standard, tip + 1, source height)`
//!   (the latest era the parameters know with no tip), each input of every
//!   unproven transaction judged under it by the library's one-input door,
//!   at this server's budgets (8,000,000 bytes of stack; the stack's 2^31
//!   units of work per input and for each unproven transaction's total,
//!   charged by the library's `WorkBudget`), a spend or a coin from before
//!   Genesis and a run past
//!   a budget not judged, an output of the pay-to-script-hash shape refused
//!   after Genesis (the node's transaction check), and a transaction the BEEF
//!   proves not run.
//!
//! Each door's verdict is one of three: taken, refused (`ERR_SPEND_REFUSED`)
//! or not judged (`ERR_NOT_JUDGED`). `the_rows_through_both_doors` asserts the
//! three verdicts of each row equal; the property
//! `both_payment_doors_say_the_nodes_word` runs every rule at heights on both
//! sides of each era boundary the library names and asserts the same.
//!
//! The finality and maturity oracle (`node`, below) is the rule as written:
//! a transaction is final when its lock time is 0, or every sequence is
//! final, or its lock time is under the next block's height (a height lock)
//! or the tip's median time past (a time lock); a coinbase's output is
//! spendable a hundred blocks deep at the next block's height. Its measured
//! source for "not final is never accepted" is the stack's measure of two
//! node clients (one holds a non-final transaction in its non-final pool,
//! the other refuses it; neither accepts it), at a lock time equal to the
//! next block's height. The coinbase depth of a hundred, the median time
//! past for a time lock, and a lock time exactly at the tip's height being
//! final for the next block rest on the rule's words.

use bsv_sdk::block::ChainParams;
use bsv_sdk::primitives::bsv::sighash::{
    compute_sighash_dispatched_for_signing, SighashParams, TxInput, TxOutput,
};
use bsv_sdk::primitives::ec::PrivateKey;
use bsv_sdk::primitives::hash::hash160;
use bsv_sdk::script::Word;
use bsv_sdk::transaction::beef_stream::ChainTip;
use bsv_sdk::transaction::{verify_input, InputRefusal, InputRules, WorkBudget};
use rust_wallet_infra::beef_at_rest::{
    read_at_rest, Roots, TipFrom, IMMATURE_COINBASE_CODE, NOT_FINAL_CODE, NOT_JUDGED_CODE,
    SPEND_REFUSED_CODE,
};
use rust_wallet_infra::error::Error;
use rust_wallet_infra::node_word::NodeWord;
use rust_wallet_infra::services::chaintracker::HeaderService;
use rust_wallet_infra::storage::internalize_action::inline_script_check;

#[path = "support/beef_shapes.rs"]
mod beef_shapes;
mod support;
use beef_shapes::{atomic, beef, bump_of, id, varint, Entry, V2};
use support::beef_chain::Chunked;

const GENESIS: u32 = 620_538;
const CHRONICLE: u32 = 943_816;
/// A height after Chronicle: where a coin of the rows is proven.
const NOW: u32 = 950_000;
const SATS: u64 = 10_000;
const MTP: u32 = 1_700_000_000;
/// This server's stack-memory figure for both payment doors.
const MEMORY_BUDGET: usize = 8_000_000;
/// The stack's work figure: 2^31 units an input, and the same figure for an
/// unproven transaction's total, anchored on the node's own bound for
/// validating a non-standard transaction.
const STACK_WORK: u64 = 1 << 31;
/// The work budget at the stack's figure.
const WORK_BUDGET: WorkBudget = WorkBudget::new()
    .with_per_input(Some(STACK_WORK))
    .with_per_transaction(Some(STACK_WORK));

// =============================================================================
// Verdicts
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum V {
    Taken,
    /// The node's word refuses a spend.
    Refused,
    /// Not judged (a spend or a coin before Genesis, a budget passed, a
    /// lock time or a coinbase with no tip): refused as such, never taken.
    NotJudged,
    /// Not final for the next block under the tip.
    NotFinal,
    /// A coinbase output not matured for the next block.
    Immature,
}

impl V {
    fn word(self) -> &'static str {
        match self {
            V::Taken => "taken",
            V::Refused => "refused",
            V::NotJudged => "not judged",
            V::NotFinal => "not final",
            V::Immature => "immature coinbase",
        }
    }

    /// A door's refusal by its `data.code`.
    fn of_data(data: Option<&serde_json::Value>) -> Self {
        match data.and_then(|d| d["code"].as_str()) {
            Some(c) if c == NOT_JUDGED_CODE => V::NotJudged,
            Some(c) if c == SPEND_REFUSED_CODE => V::Refused,
            Some(c) if c == NOT_FINAL_CODE => V::NotFinal,
            Some(c) if c == IMMATURE_COINBASE_CODE => V::Immature,
            // Every case here is well formed: a refusal of the bytes would be
            // the test's own fault, and says so.
            other => panic!("a refusal with no spend verdict: {other:?}"),
        }
    }
}

// =============================================================================
// Payments
// =============================================================================

/// What an input of the subject spends.
#[derive(Clone)]
enum Coin {
    /// An output of a parent proven at a height (a BUMP in the bundle).
    Proven(u32),
    /// An output of a coinbase proven at a height.
    Coinbase(u32),
    /// An output of an unproven parent whose own input spends a proven
    /// grandparent's output locked by `grand_lock`, unlocked by `unlock`.
    Unproven {
        grand_lock: Vec<u8>,
        unlock: Vec<u8>,
    },
}

/// How the subject's one input is unlocked.
#[derive(Clone)]
enum Unlock {
    Bytes(Vec<u8>),
    /// A signature over the subject by `KEY` with this hash type, then
    /// `then` (pushed after the signature).
    Sig {
        hash_type: u8,
        high_s: bool,
        then: Vec<u8>,
    },
    /// A well-formed signature over another message, hash type `0x41`.
    WrongSig,
    /// These bytes, then the unlock.
    Prefixed(Vec<u8>, Box<Unlock>),
}

#[derive(Clone)]
struct Case {
    row: &'static str,
    rule: &'static str,
    version: u32,
    coin: Coin,
    lock: Vec<u8>,
    unlock: Unlock,
    /// The subject's own outputs' locking scripts.
    pays: Vec<Vec<u8>>,
    /// The subject carries a proof of its own.
    subject_proven: bool,
    /// The subject's lock time and its one input's sequence.
    lock_time: u32,
    sequence: u32,
}

fn key() -> PrivateKey {
    PrivateKey::from_bytes(&[0x11; 32]).unwrap()
}

fn pubkey() -> Vec<u8> {
    key().public_key().to_compressed().to_vec()
}

/// `<pubkey> OP_CHECKSIG`.
fn p2pk() -> Vec<u8> {
    let mut s = vec![33];
    s.extend_from_slice(&pubkey());
    s.push(0xac);
    s
}

/// `<pubkey> OP_CHECKSIG OP_NOT`.
fn p2pk_not() -> Vec<u8> {
    let mut s = p2pk();
    s.push(0x91);
    s
}

fn push(data: &[u8]) -> Vec<u8> {
    let mut s = Vec::new();
    match data.len() {
        n if n < 0x4c => s.push(n as u8),
        n if n <= 0xff => s.extend_from_slice(&[0x4c, n as u8]),
        n if n <= 0xffff => {
            s.push(0x4d);
            s.extend_from_slice(&(n as u16).to_le_bytes());
        }
        n => {
            s.push(0x4e);
            s.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
    s.extend_from_slice(data);
    s
}

fn raw_tx(version: u32, inputs: &[([u8; 32], u32, Vec<u8>)], outputs: &[Vec<u8>]) -> Vec<u8> {
    raw_tx_at(version, inputs, outputs, u32::MAX, 0)
}

/// A transaction whose every input has `sequence`, with `lock_time`.
fn raw_tx_at(
    version: u32,
    inputs: &[([u8; 32], u32, Vec<u8>)],
    outputs: &[Vec<u8>],
    sequence: u32,
    lock_time: u32,
) -> Vec<u8> {
    let mut o = version.to_le_bytes().to_vec();
    varint(inputs.len() as u64, &mut o);
    for (txid, vout, unlock) in inputs {
        o.extend_from_slice(txid);
        o.extend_from_slice(&vout.to_le_bytes());
        varint(unlock.len() as u64, &mut o);
        o.extend_from_slice(unlock);
        o.extend_from_slice(&sequence.to_le_bytes());
    }
    varint(outputs.len() as u64, &mut o);
    for lock in outputs {
        o.extend_from_slice(&SATS.to_le_bytes());
        varint(lock.len() as u64, &mut o);
        o.extend_from_slice(lock);
    }
    o.extend_from_slice(&lock_time.to_le_bytes());
    o
}

/// The secp256k1 order, big-endian.
const N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

fn n_minus(s: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = N[i] as i16 - s[i] as i16 - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = d as u8;
    }
    out
}

/// The signature's push for the subject's input 0, as `Unlock::Sig` says.
fn signature(
    version: u32,
    at: (u32, u32),
    prev: ([u8; 32], u32),
    lock: &[u8],
    pays: &[Vec<u8>],
    hash_type: u8,
    high_s: bool,
) -> Vec<u8> {
    let inputs = [TxInput {
        txid: prev.0,
        output_index: prev.1,
        script: Vec::new(),
        sequence: at.0,
    }];
    let outputs: Vec<TxOutput> = pays
        .iter()
        .map(|s| TxOutput {
            satoshis: SATS,
            script: s.clone(),
        })
        .collect();
    let digest = compute_sighash_dispatched_for_signing(&SighashParams {
        version: version as i32,
        inputs: &inputs,
        outputs: &outputs,
        locktime: at.1,
        input_index: 0,
        subscript: lock,
        satoshis: SATS,
        scope: u32::from(hash_type),
    });
    let sig = key().sign(&digest).unwrap();
    let s = if high_s { n_minus(sig.s()) } else { *sig.s() };
    let mut der = der(sig.r(), &s);
    der.push(hash_type);
    der
}

/// DER as written, never folded to low S (the library's `to_der` folds).
fn der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let int = |x: &[u8; 32]| {
        let at = x.iter().position(|b| *b != 0).unwrap_or(31);
        let mut v = Vec::new();
        if x[at] & 0x80 != 0 {
            v.push(0);
        }
        v.extend_from_slice(&x[at..]);
        v
    };
    let (r, s) = (int(r), int(s));
    let mut o = vec![0x30, (4 + r.len() + s.len()) as u8, 0x02, r.len() as u8];
    o.extend_from_slice(&r);
    o.extend_from_slice(&[0x02, s.len() as u8]);
    o.extend_from_slice(&s);
    o
}

/// A coin an input spends: its locking script, its proven height, if
/// proven, and whether it is a coinbase's.
type Spent = (Vec<u8>, Option<u32>, bool);

/// A rule of the property: its name, the lock, the unlock, what it pays.
type Template = (&'static str, Vec<u8>, Unlock, Vec<Vec<u8>>);

struct Built {
    bytes: Vec<u8>,
    /// Every unproven transaction, in order, with the coins its inputs spend.
    unproven: Vec<(Vec<u8>, Vec<Spent>)>,
    /// The txid of the subject's parent, in an outpoint's byte order.
    parent: [u8; 32],
    /// The BEEF of the subject's ancestors alone (`processAction`'s stored
    /// input BEEF), and the subject.
    input_beef: Vec<u8>,
    subject: Vec<u8>,
    /// The highest height the bundle proves: the node holds that block, so
    /// its tip is no lower.
    highest: u32,
}

fn build(c: &Case) -> Built {
    let mut bumps = Vec::new();
    let mut entries = Vec::new();
    let mut unproven = Vec::new();
    let (parent_id, parent_height, coinbase) = match &c.coin {
        Coin::Coinbase(h) => {
            let parent = raw_tx(
                1,
                &[([0; 32], u32::MAX, vec![0x03, 0x01, 0x02, 0x03])],
                &[c.lock.clone(), vec![0x51]],
            );
            let pid = id(&parent);
            bumps.push(bump_of(u64::from(*h), pid));
            entries.push(Entry::Proven(0, parent));
            (pid, Some(*h), true)
        }
        Coin::Proven(h) => {
            // A second output, so no proven parent is 64 bytes long (the
            // library takes no 64-byte transaction as proven).
            let parent = raw_tx(
                1,
                &[([0xAB; 32], 0, Vec::new())],
                &[c.lock.clone(), vec![0x51]],
            );
            let pid = id(&parent);
            bumps.push(bump_of(u64::from(*h), pid));
            entries.push(Entry::Proven(0, parent));
            (pid, Some(*h), false)
        }
        Coin::Unproven { grand_lock, unlock } => {
            let grand = raw_tx(
                1,
                &[([0xAB; 32], 0, Vec::new())],
                std::slice::from_ref(grand_lock),
            );
            let gid = id(&grand);
            bumps.push(bump_of(u64::from(NOW), gid));
            entries.push(Entry::Proven(0, grand));
            let parent = raw_tx(
                1,
                &[(gid, 0, unlock.clone())],
                std::slice::from_ref(&c.lock),
            );
            unproven.push((parent.clone(), vec![(grand_lock.clone(), Some(NOW), false)]));
            let pid = id(&parent);
            entries.push(Entry::Raw(parent));
            (pid, None, false)
        }
    };
    let input_beef = beef(V2, &bumps, &entries);
    let unlock = unlock_bytes(c, &c.unlock, parent_id);
    let subject = raw_tx_at(
        c.version,
        &[(parent_id, 0, unlock)],
        &c.pays,
        c.sequence,
        c.lock_time,
    );
    if c.subject_proven {
        bumps.push(bump_of(u64::from(NOW), id(&subject)));
        entries.push(Entry::Proven(bumps.len() as u64 - 1, subject.clone()));
    } else {
        unproven.push((
            subject.clone(),
            vec![(c.lock.clone(), parent_height, coinbase)],
        ));
        entries.push(Entry::Raw(subject.clone()));
    }
    let bundle = beef(V2, &bumps, &entries);
    let highest = match (&c.coin, c.subject_proven) {
        (_, true) | (Coin::Unproven { .. }, _) => NOW,
        (Coin::Proven(h) | Coin::Coinbase(h), false) => *h,
    };
    Built {
        bytes: atomic(id(&subject), &bundle),
        unproven,
        parent: parent_id,
        input_beef,
        subject,
        highest,
    }
}

fn unlock_bytes(c: &Case, u: &Unlock, parent_id: [u8; 32]) -> Vec<u8> {
    match u {
        Unlock::Bytes(b) => b.clone(),
        Unlock::Sig {
            hash_type,
            high_s,
            then,
        } => {
            let mut s = push(&signature(
                c.version,
                (c.sequence, c.lock_time),
                (parent_id, 0),
                &c.lock,
                &c.pays,
                *hash_type,
                *high_s,
            ));
            s.extend_from_slice(then);
            s
        }
        Unlock::WrongSig => {
            let sig = key().sign(&[7u8; 32]).unwrap();
            let mut der = sig.to_der();
            der.push(0x41);
            push(&der)
        }
        Unlock::Prefixed(first, rest) => {
            let mut s = first.clone();
            s.extend_from_slice(&unlock_bytes(c, rest, parent_id));
            s
        }
    }
}

// =============================================================================
// The doors and the node
// =============================================================================

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// The inline door's check, `internalizeAction`'s own, at the chain's tip
/// `tip` (`None`: no tip, as the server calls it).
fn inline(b: &Built, tip: Option<u32>) -> V {
    match block_on(inline_script_check(
        &b.bytes,
        "the subject",
        Some(&EveryRoot),
        Roots::Checked,
        TipFrom::Held(tip_at(tip)),
    )) {
        Ok(()) => V::Taken,
        Err(Error::Refused { data, .. }) => V::of_data(Some(&data)),
        Err(e) => panic!("the inline door: {e}"),
    }
}

/// Headers that carry every root.
struct EveryRoot;

impl HeaderService for EveryRoot {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
        Ok(true)
    }
}

fn tip_at(height: Option<u32>) -> Option<ChainTip> {
    height.map(|h| ChainTip::new(h, MTP))
}

/// The at-rest door, with the chain's tip at `tip` (`None`: no tip).
fn at_rest(b: &Built, tip: Option<u32>) -> (V, String) {
    let source = || Chunked {
        inner: &b.bytes[..],
        size: 64 * 1024,
    };
    match block_on(read_at_rest(
        source,
        Some(&EveryRoot),
        b.bytes.len() as u64,
        Roots::Checked,
        TipFrom::Held(tip_at(tip)),
    )) {
        Ok(_) => (V::Taken, String::new()),
        Err(e) => (V::of_data(e.wire_data().as_ref()), e.to_string()),
    }
}

/// The node's word: each input of every unproven transaction under the
/// library's resolver of the spend's era and the coin's, at `tip`, by the
/// library's one-input door at this server's two budgets.
fn node(b: &Built, tip: Option<u32>) -> V {
    // The node holds every block the bundle proves: its tip is no lower
    // than the highest.
    let tip = tip.map(|t| t.max(b.highest));
    let chain = ChainParams::mainnet();
    let spend_height = tip.map(|t| t + 1);
    for (tx, coins) in &b.unproven {
        let parsed = bsv_sdk::transaction::Transaction::from_binary(tx).unwrap();
        // The node refuses creating an output of the P2SH shape after
        // Genesis (`validation.cpp`, `bad-txns-vout-p2sh`).
        let after_genesis = spend_height.is_none_or(|h| h >= chain.genesis_height);
        if after_genesis
            && parsed.outputs().iter().any(|o| {
                let s = o.locking_script.to_binary();
                s.len() == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87
            })
        {
            return V::Refused;
        }
        // The node's finality (`IsFinalTx`, `validation.cpp`): final when the
        // lock time is 0 or every sequence is final, else when the lock time
        // is under the next block's height (a height lock) or the tip's
        // median time past (a time lock). With no tip it cannot be judged.
        // Its measured source, and the cases none covers: this file's head.
        let lock_time = parsed.lock_time();
        if lock_time != 0 && parsed.inputs().iter().any(|i| i.sequence != u32::MAX) {
            let Some(t) = tip else {
                return V::NotJudged;
            };
            let limit = if lock_time < 500_000_000 { t + 1 } else { MTP };
            if lock_time >= limit {
                return V::NotFinal;
            }
        }
        // A coinbase's output matures 100 blocks on (`COINBASE_MATURITY`,
        // `consensus.h`): spent in the next block, at the tip plus one.
        for (_, height, coinbase) in coins {
            if *coinbase {
                let Some(t) = tip else {
                    return V::NotJudged;
                };
                if (t + 1).saturating_sub(height.unwrap()) < 100 || height.unwrap() > t + 1 {
                    return V::Immature;
                }
            }
        }
        let mut total = 0;
        for (i, (lock, height, _)) in coins.iter().enumerate() {
            let Ok(word) = chain.word_for_input(Word::Standard, spend_height, *height) else {
                return V::NotJudged;
            };
            let rules = InputRules::under(word)
                .unwrap()
                .with_memory_limit(MEMORY_BUDGET)
                .with_work_limit(WORK_BUDGET.per_input.unwrap());
            match verify_input(lock, SATS, tx, i, &rules) {
                Ok(done) => {
                    if WORK_BUDGET
                        .charge(&mut total, i as u32, done.work_spent)
                        .is_err()
                    {
                        return V::NotJudged;
                    }
                }
                Err(InputRefusal::Declined(_)) => return V::NotJudged,
                Err(_) => return V::Refused,
            }
        }
    }
    V::Taken
}

// =============================================================================
// The rows
// =============================================================================

fn sig(hash_type: u8) -> Unlock {
    Unlock::Sig {
        hash_type,
        high_s: false,
        then: Vec::new(),
    }
}

fn case(
    row: &'static str,
    rule: &'static str,
    version: u32,
    coin: Coin,
    lock: Vec<u8>,
    unlock: Unlock,
) -> Case {
    Case {
        row,
        rule,
        version,
        coin,
        lock,
        unlock,
        pays: vec![vec![0x51]],
        subject_proven: false,
        lock_time: 0,
        sequence: u32::MAX,
    }
}

/// The P2SH shape over `HASH160(0x00)`.
fn p2sh_of_zero() -> Vec<u8> {
    let mut s = vec![0xa9, 0x14];
    s.extend_from_slice(&hash160(&[0x00]));
    s.push(0x87);
    s
}

/// The rows: ten rules of the node's word, then further rules on which the
/// library's default mode and its word differ (`flags.rs`, the migration
/// page's rows of the default mode). Each at a coin proven after Chronicle
/// unless the row is about the coin's age.
fn rows() -> Vec<Case> {
    let p = Coin::Proven(NOW);
    let mut big_number = push(&[0x01; 10_001]);
    big_number.extend_from_slice(&[0x8b, 0x75, 0x51]); // OP_1ADD OP_DROP OP_1
                                                       // One element past the memory budget, then true.
    let mut nine_mb = vec![0x51];
    push_num(&mut nine_mb, 9_000_000);
    nine_mb.extend_from_slice(&[0x80, 0x75, 0x51]);
    vec![
        case(
            "control",
            "a signature with the fork-id bit, v1",
            1,
            p.clone(),
            p2pk(),
            sig(0x41),
        ),
        case(
            "control",
            "a signature with the fork-id bit, v2",
            2,
            p.clone(),
            p2pk(),
            sig(0x41),
        ),
        case("1", "no fork-id bit, v1", 1, p.clone(), p2pk(), sig(0x01)),
        case("1", "no fork-id bit, v2", 2, p.clone(), p2pk(), sig(0x01)),
        case(
            "2",
            "NULLFAIL, v1",
            1,
            p.clone(),
            p2pk_not(),
            Unlock::WrongSig,
        ),
        case(
            "2",
            "NULLFAIL, v0x80000000",
            0x8000_0000,
            p.clone(),
            p2pk_not(),
            Unlock::WrongSig,
        ),
        case(
            "3",
            "high S, v0x80000000",
            0x8000_0000,
            p.clone(),
            p2pk(),
            Unlock::Sig {
                hash_type: 0x41,
                high_s: true,
                then: Vec::new(),
            },
        ),
        case(
            "3",
            "unlocking not push-only, v0x80000000",
            0x8000_0000,
            p.clone(),
            vec![0x51, 0x87],
            Unlock::Bytes(vec![0x00, 0x8b]),
        ),
        case(
            "4",
            "MINIMALDATA, v1",
            1,
            p.clone(),
            vec![0x51, 0x87],
            Unlock::Bytes(vec![0x01, 0x01]),
        ),
        case(
            "4",
            "CLEANSTACK, v1",
            1,
            p.clone(),
            vec![0x51, 0x51],
            Unlock::Bytes(Vec::new()),
        ),
        case(
            "4",
            "NULLDUMMY, v1",
            1,
            p.clone(),
            {
                let mut s = vec![0x51];
                s.extend_from_slice(&push(&pubkey()));
                s.extend_from_slice(&[0x51, 0xae]);
                s
            },
            Unlock::Prefixed(vec![0x51], Box::new(sig(0x41))),
        ),
        case(
            "5",
            "SIGHASH_CHRONICLE, v1",
            1,
            p.clone(),
            p2pk(),
            sig(0x61),
        ),
        case(
            "6",
            "0xb3 on a coin after Chronicle, v1",
            1,
            p.clone(),
            vec![0xb3, 0x51],
            Unlock::Bytes(Vec::new()),
        ),
        case(
            "6",
            "0xb7 count 2^31 on a coin after Chronicle, v2",
            2,
            p.clone(),
            vec![0x51, 0x05, 0, 0, 0, 0x80, 0, 0xb7],
            Unlock::Bytes(Vec::new()),
        ),
        case(
            "7",
            "a five-byte multisig count, v2",
            2,
            p.clone(),
            vec![0x05, 0, 0, 0, 0, 0, 0xae],
            Unlock::Bytes(vec![0x00, 0x00]),
        ),
        case(
            "8",
            "lone-zero DER R and S, v2",
            2,
            p.clone(),
            p2pk_not(),
            Unlock::Bytes(push(&[
                0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x41,
            ])),
        ),
        case(
            "9",
            "a P2SH coin from before Genesis",
            1,
            Coin::Proven(600_000),
            p2sh_of_zero(),
            Unlock::Bytes(push(&[0x00])),
        ),
        case(
            "9",
            "OP_RETURN on a coin from before Genesis",
            1,
            Coin::Proven(600_000),
            vec![0x51, 0x6a],
            Unlock::Bytes(Vec::new()),
        ),
        Case {
            pays: vec![p2sh_of_zero()],
            ..case(
                "9",
                "paying a P2SH output after Genesis",
                1,
                p.clone(),
                vec![0x51],
                Unlock::Bytes(Vec::new()),
            )
        },
        case(
            "10",
            "an unproven parent that spends nothing",
            1,
            Coin::Unproven {
                grand_lock: vec![0x00],
                unlock: Vec::new(),
            },
            vec![0x51],
            Unlock::Bytes(Vec::new()),
        ),
        // The same, its subject paying 100 KB of data after it: the at-rest
        // door reaches the refusal before the object's end, and answers it.
        Case {
            pays: vec![{
                let mut data = vec![0x00, 0x6a];
                data.extend_from_slice(&push(&vec![0x5a; 100_000]));
                data
            }],
            ..case(
                "10",
                "an unproven parent that spends nothing, 100 KB after it",
                1,
                Coin::Unproven {
                    grand_lock: vec![0x00],
                    unlock: Vec::new(),
                },
                vec![0x51],
                Unlock::Bytes(Vec::new()),
            )
        },
        case(
            "10",
            "a 9 MB stack, v2",
            2,
            p.clone(),
            nine_mb,
            Unlock::Bytes(Vec::new()),
        ),
        // Further rules on which the default mode and the word differ.
        case(
            "+",
            "SIGHASH_CHRONICLE, v0x80000000",
            0x8000_0000,
            p.clone(),
            p2pk(),
            sig(0x61),
        ),
        case(
            "+",
            "MINIMALDATA, v0x80000000",
            0x8000_0000,
            p.clone(),
            vec![0x51, 0x87],
            Unlock::Bytes(vec![0x01, 0x01]),
        ),
        case(
            "+",
            "CLEANSTACK, v0x80000000",
            0x8000_0000,
            p.clone(),
            vec![0x51, 0x51],
            Unlock::Bytes(Vec::new()),
        ),
        case(
            "+",
            "CLEANSTACK, v2",
            2,
            p.clone(),
            vec![0x51, 0x51],
            Unlock::Bytes(Vec::new()),
        ),
        case(
            "+",
            "OP_2MUL on a coin before Chronicle, v1",
            1,
            Coin::Proven(900_000),
            vec![0x51, 0x8d, 0x52, 0x88, 0x51],
            Unlock::Bytes(Vec::new()),
        ),
        case(
            "+",
            "OP_2MUL on a coin before Chronicle, v2",
            2,
            Coin::Proven(900_000),
            vec![0x51, 0x8d, 0x52, 0x88, 0x51],
            Unlock::Bytes(Vec::new()),
        ),
        case(
            "+",
            "an upgradable NOP, v2",
            2,
            p.clone(),
            vec![0xb0, 0x51],
            Unlock::Bytes(Vec::new()),
        ),
        case(
            "+",
            "a 10,001-byte number, v2",
            2,
            p.clone(),
            big_number,
            Unlock::Bytes(Vec::new()),
        ),
        // The rule's own clauses: a subject with its own proof is not run;
        // each budget is named in both doors' calls (a run at the budget is
        // judged, one past it is not judged).
        Case {
            subject_proven: true,
            ..case(
                "b",
                "a subject with its own proof, a false script",
                2,
                p.clone(),
                vec![0x00],
                Unlock::Bytes(Vec::new()),
            )
        },
        case(
            "b",
            "a stack at the memory budget, then false",
            2,
            p.clone(),
            element_then_false(MEMORY_BUDGET - STACK_ELEMENT_OVERHEAD),
            Unlock::Bytes(Vec::new()),
        ),
        case(
            "b",
            "a stack one byte past the memory budget",
            2,
            p.clone(),
            element_then_false(MEMORY_BUDGET - STACK_ELEMENT_OVERHEAD + 1),
            Unlock::Bytes(Vec::new()),
        ),
    ]
}

/// What one stack element costs beyond its bytes (the node's count).
const STACK_ELEMENT_OVERHEAD: usize = 32;

/// A minimal push of a positive script number.
fn push_num(script: &mut Vec<u8>, n: usize) {
    let mut bytes = n.to_le_bytes().to_vec();
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    if bytes.last().is_some_and(|b| b & 0x80 != 0) {
        bytes.push(0);
    }
    script.push(bytes.len() as u8);
    script.extend_from_slice(&bytes);
}

/// `OP_1 <size> OP_NUM2BIN OP_DROP OP_0`: one element of `size` bytes, then
/// false.
fn element_then_false(size: usize) -> Vec<u8> {
    let mut lock = vec![0x51];
    push_num(&mut lock, size);
    lock.extend_from_slice(&[0x80, 0x75, 0x00]);
    lock
}

// =============================================================================
// The work budget: the stack's figure at every door
// =============================================================================

/// The element the budget's rows hash: an element and its copy sit inside
/// the memory budget.
const HASHED: usize = 1 << 21;

/// A lock that hashes [`HASHED`] `times` times, then passes (the library's
/// unit: one per opcode reached, plus each byte hashed).
fn hashed(times: usize) -> Vec<u8> {
    let mut lock = vec![0x51];
    push_num(&mut lock, HASHED);
    lock.push(0x80);
    for _ in 0..times {
        lock.extend_from_slice(&[0x76, 0xa8, 0x75]);
    }
    lock.extend_from_slice(&[0x75, 0x51]);
    lock
}

/// A payment whose two inputs each spend a proven coin locked by
/// `hashed(times)`, unlocked by nothing.
fn two_inputs(times: usize) -> Built {
    let lock = hashed(times);
    let parent = raw_tx(
        1,
        &[([0xAB; 32], 0, Vec::new())],
        &[lock.clone(), lock.clone(), vec![0x51]],
    );
    let pid = id(&parent);
    let bumps = vec![bump_of(u64::from(NOW), pid)];
    let mut entries = vec![Entry::Proven(0, parent)];
    let input_beef = beef(V2, &bumps, &entries);
    let subject = raw_tx(
        2,
        &[(pid, 0, Vec::new()), (pid, 1, Vec::new())],
        &[vec![0x51]],
    );
    entries.push(Entry::Raw(subject.clone()));
    Built {
        bytes: atomic(id(&subject), &beef(V2, &bumps, &entries)),
        unproven: vec![(
            subject.clone(),
            vec![(lock.clone(), Some(NOW), false), (lock, Some(NOW), false)],
        )],
        parent: pid,
        input_beef,
        subject,
        highest: NOW,
    }
}

/// The inline door's verdict and its words.
fn inline_words(b: &Built) -> (V, String) {
    match block_on(inline_script_check(
        &b.bytes,
        "the subject",
        Some(&EveryRoot),
        Roots::Checked,
        TipFrom::Held(None),
    )) {
        Ok(()) => (V::Taken, String::new()),
        Err(Error::Refused { data, message }) => (V::of_data(Some(&data)), message),
        Err(e) => panic!("the inline door: {e}"),
    }
}

/// `processAction`'s judgment (as [`process`]) and its words.
fn process_words(b: &Built) -> (V, String) {
    use rust_wallet_infra::storage::tracker_rule::{judgment_before_send, SendJudgment};
    match block_on(judgment_before_send(
        &b.input_beef,
        &b.subject,
        &NodeWord::at(None),
        Some(&EveryRoot),
    )) {
        Some(SendJudgment::Taken) => (V::Taken, String::new()),
        Some(SendJudgment::Refused(Error::Refused { data, message })) => {
            (V::of_data(Some(&data)), message)
        }
        Some(SendJudgment::NotJudged(words)) => (V::NotJudged, words),
        other => panic!("processAction: {other:?}"),
    }
}

/// A row of the work budget: its name, the payment, the verdict every door
/// and the node give, and the words a refusal must hold and must not.
type BudgetRow<'a> = (&'a str, Built, V, Option<(&'a str, Option<&'a str>)>);

/// The work budget at both payment doors and at `processAction`'s check is
/// the stack's: 2^31 units an input (a spend within it taken, one past it
/// not judged by the per-input bound, stopped as it runs), and 2^31 units
/// for a transaction's total (two inputs each within it, together past it,
/// not judged by the transaction's bound). Each refusal's words name the
/// bound that stopped it and its figure, so a door that drops either bound,
/// or names another figure, fails here.
#[test]
fn the_work_budget_is_the_stacks_figure() {
    // The per-input bound's words name the figure but not the transaction's
    // bound; the transaction's bound names itself and the figure.
    let figure = format!("budget {STACK_WORK}");
    let per_tx = format!("exceeded transaction work budget {STACK_WORK} units");
    let per_input = (figure.as_str(), Some("transaction work budget"));
    let total = (per_tx.as_str(), None);
    let rows: Vec<BudgetRow> = vec![
        (
            "one input within the per-input bound of 2^31 units",
            build(&case(
                "w",
                "",
                2,
                Coin::Proven(NOW),
                hashed(1023),
                Unlock::Bytes(Vec::new()),
            )),
            V::Taken,
            None,
        ),
        (
            "one input past the per-input bound of 2^31 units",
            build(&case(
                "w",
                "",
                2,
                Coin::Proven(NOW),
                hashed(1024),
                Unlock::Bytes(Vec::new()),
            )),
            V::NotJudged,
            Some(per_input),
        ),
        (
            "two inputs each within the per-input bound, together past the transaction's 2^31 units",
            two_inputs(600),
            V::NotJudged,
            Some(total),
        ),
    ];
    let mut wrong = Vec::new();
    for (row, b, want, words) in &rows {
        let n = node(b, None);
        let (r, r_words) = at_rest(b, None);
        let sites = [
            ("inline", inline_words(b)),
            ("at rest", (r, r_words)),
            ("processAction", process_words(b)),
        ];
        println!("WORK {row:<66} | node {}", n.word());
        if n != *want {
            wrong.push(format!("{row}: the node {}", n.word()));
        }
        for (site, (v, said)) in &sites {
            println!(
                "WORK {row:<66} | {site:<13} {:<10} | {}",
                v.word(),
                said.chars().take(160).collect::<String>()
            );
            let named = words.is_none_or(|(has, lacks)| {
                said.contains(has) && lacks.is_none_or(|l| !said.contains(l))
            });
            if v != want || !named {
                wrong.push(format!("{row}: {site} {} ({said})", v.word()));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "the work budget is not the stack's: {wrong:#?}"
    );
}

#[test]
fn the_rows_through_both_doors() {
    let mut differ = Vec::new();
    for c in rows() {
        let b = build(&c);
        let i = inline(&b, None);
        let (r, why) = at_rest(&b, None);
        let n = node(&b, None);
        println!(
            "ROW {:<7} | {:<48} | inline {:<10} | at rest {:<10} | node {:<10} | {}",
            c.row,
            c.rule,
            i.word(),
            r.word(),
            n.word(),
            why.chars().take(120).collect::<String>()
        );
        if i != n || r != n {
            differ.push(format!("{} {}", c.row, c.rule));
        }
    }
    assert!(
        differ.is_empty(),
        "a payment door does not say the node's word: {differ:?}"
    );
}

// =============================================================================
// The property: both payment doors say the node's word
// =============================================================================

/// `<count> OP_CHECKMULTISIG` with `nSigs` and the dummy from the unlock:
/// a zero key count written `width` bytes wide (`width` 0: `OP_0`).
fn multisig_count(width: usize) -> Vec<u8> {
    let mut s = if width == 0 {
        vec![0x00]
    } else {
        push(&vec![0; width])
    };
    s.push(0xae);
    s
}

/// One-of-one multisig on the key.
fn one_of_one() -> Vec<u8> {
    let mut s = vec![0x51];
    s.extend_from_slice(&push(&pubkey()));
    s.extend_from_slice(&[0x51, 0xae]);
    s
}

/// `<2> <count> op <expect> OP_EQUAL`, where the result decides.
fn shift(op: u8, count: &[u8], expect: &[u8]) -> Vec<u8> {
    let mut s = vec![0x52];
    s.extend_from_slice(&push(count));
    s.push(op);
    s.extend_from_slice(&push(expect));
    s.push(0x87);
    s
}

/// Every rule of the property, as (rule, lock, unlock, pays).
fn templates() -> Vec<Template> {
    let one = vec![vec![0x51]];
    let b = |v: &[u8]| Unlock::Bytes(v.to_vec());
    let mut t = vec![
        ("hash type 0x41", p2pk(), sig(0x41), one.clone()),
        ("hash type 0x01", p2pk(), sig(0x01), one.clone()),
        ("hash type 0x61", p2pk(), sig(0x61), one.clone()),
        ("hash type 0x21", p2pk(), sig(0x21), one.clone()),
        ("hash type 0xc1", p2pk(), sig(0xc1), one.clone()),
        ("hash type 0x43", p2pk(), sig(0x43), one.clone()),
        ("hash type 0x44", p2pk(), sig(0x44), one.clone()),
        (
            "high S",
            p2pk(),
            Unlock::Sig {
                hash_type: 0x41,
                high_s: true,
                then: Vec::new(),
            },
            one.clone(),
        ),
        ("NULLFAIL", p2pk_not(), Unlock::WrongSig, one.clone()),
        (
            "an empty failing signature",
            p2pk_not(),
            b(&[0x00]),
            one.clone(),
        ),
        (
            "lone-zero DER",
            p2pk_not(),
            b(&push(&[
                0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x41,
            ])),
            one.clone(),
        ),
        ("a minimal push", vec![0x51, 0x87], b(&[0x51]), one.clone()),
        (
            "a non-minimal push",
            vec![0x51, 0x87],
            b(&[0x01, 0x01]),
            one.clone(),
        ),
        (
            "a PUSHDATA1 of one byte",
            vec![0x51, 0x87],
            b(&[0x4c, 0x01, 0x01]),
            one.clone(),
        ),
        ("a clean stack", vec![0x51], b(&[]), one.clone()),
        ("an unclean stack", vec![0x51, 0x51], b(&[]), one.clone()),
        (
            "a null dummy",
            one_of_one(),
            Unlock::Prefixed(vec![0x00], Box::new(sig(0x41))),
            one.clone(),
        ),
        (
            "a non-null dummy",
            one_of_one(),
            Unlock::Prefixed(vec![0x51], Box::new(sig(0x41))),
            one.clone(),
        ),
        (
            "an unlock not push-only",
            vec![0x51, 0x87],
            b(&[0x00, 0x8b]),
            one.clone(),
        ),
        ("P2SH coin", p2sh_of_zero(), b(&push(&[0x00])), one.clone()),
        (
            "P2SH coin, a true redeem",
            {
                let mut s = vec![0xa9, 0x14];
                s.extend_from_slice(&hash160(&[0x51]));
                s.push(0x87);
                s
            },
            b(&push(&[0x51])),
            one.clone(),
        ),
        (PAYS_SCRIPT_HASH, vec![0x51], b(&[]), vec![p2sh_of_zero()]),
        (
            "OP_RETURN after a true",
            vec![0x51, 0x6a],
            b(&[]),
            one.clone(),
        ),
        ("an upgradable NOP", vec![0xb0, 0x51], b(&[]), one.clone()),
        (
            "OP_2MUL",
            vec![0x51, 0x8d, 0x52, 0x88, 0x51],
            b(&[]),
            one.clone(),
        ),
        (
            "OP_VER",
            vec![0x62, 0x75, 0x51, 0x51, 0x87],
            b(&[]),
            one.clone(),
        ),
        (
            "a 10,001-byte number",
            {
                let mut s = push(&[0x01; 10_001]);
                s.extend_from_slice(&[0x8b, 0x75, 0x51]);
                s
            },
            b(&[]),
            one.clone(),
        ),
    ];
    for op in 0xb3..=0xb7u8 {
        let name: &'static str = match op {
            0xb3 => "0xb3 alone",
            0xb4 => "0xb4 alone",
            0xb5 => "0xb5 alone",
            0xb6 => "0xb6 alone",
            _ => "0xb7 alone",
        };
        t.push((name, vec![op, 0x51], b(&[]), one.clone()));
    }
    // OP_SUBSTR, OP_LEFT, OP_RIGHT on their operands.
    t.push((
        "0xb3 OP_SUBSTR",
        vec![0x02, 0xaa, 0xbb, 0x51, 0x51, 0xb3, 0x01, 0xbb, 0x87],
        b(&[]),
        one.clone(),
    ));
    t.push((
        "0xb4 OP_LEFT",
        vec![0x02, 0xaa, 0xbb, 0x51, 0xb4, 0x01, 0xaa, 0x87],
        b(&[]),
        one.clone(),
    ));
    t.push((
        "0xb5 OP_RIGHT",
        vec![0x02, 0xaa, 0xbb, 0x51, 0xb5, 0x01, 0xbb, 0x87],
        b(&[]),
        one.clone(),
    ));
    for (name, op, count, expect) in [
        ("0xb6 small count", 0xb6u8, vec![0x01], vec![0x04]),
        ("0xb7 small count", 0xb7, vec![0x01], vec![0x01]),
        ("0xb6 count 2^31", 0xb6, vec![0, 0, 0, 0x80, 0], vec![]),
        ("0xb7 count 2^31", 0xb7, vec![0, 0, 0, 0x80, 0], vec![]),
        ("0xb6 count -1", 0xb6, vec![0x81], vec![0x01]),
        ("0xb7 count -1", 0xb7, vec![0x81], vec![0x04]),
        (
            "OP_LSHIFT count 2^63",
            0x98,
            vec![0, 0, 0, 0, 0, 0, 0, 0x80, 0],
            vec![0x00],
        ),
        ("OP_RSHIFT count -1", 0x99, vec![0x81], vec![0x02]),
    ] {
        t.push((name, shift(op, &count, &expect), b(&[]), one.clone()));
    }
    for (width, name) in [
        (0, "multisig count 0 bytes"),
        (1, "multisig count 1 byte"),
        (2, "multisig count 2 bytes"),
        (4, "multisig count 4 bytes"),
        (5, "multisig count 5 bytes"),
    ] {
        t.push((name, multisig_count(width), b(&[0x00, 0x00]), one.clone()));
    }
    t
}

const VERSIONS: [u32; 6] = [0, 1, 2, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff];

/// The coins: proven on both sides of each boundary, and unproven.
fn coins() -> Vec<Option<u32>> {
    vec![
        Some(600_000),
        Some(GENESIS - 1),
        Some(GENESIS),
        Some(CHRONICLE - 1),
        Some(CHRONICLE),
        Some(NOW),
        None,
    ]
}

/// The tips: the spend (tip + 1) on both sides of each boundary, and none.
fn tips() -> Vec<Option<u32>> {
    vec![
        Some(GENESIS - 2),
        Some(GENESIS - 1),
        Some(CHRONICLE - 2),
        Some(CHRONICLE - 1),
        Some(NOW),
        None,
    ]
}

/// The rule whose output only a block before Genesis may hold: a payment over
/// a coin proven there can itself be of such a block, so the doors do not judge
/// it.
const PAYS_SCRIPT_HASH: &str = "paying a P2SH output";

/// The cases where a payment door's verdict is not the node's word. Empty:
/// a case added here fails the property.
const DOORS_DIFFER: &[&str] = &[];

#[test]
fn both_payment_doors_say_the_nodes_word() {
    use std::collections::BTreeMap;
    let mut per_rule: BTreeMap<&str, [usize; 4]> = BTreeMap::new();
    let (mut cases, mut not_judged) = (0, 0);
    let mut differ: Vec<String> = Vec::new();
    for (rule, lock, unlock, pays) in templates() {
        for version in VERSIONS {
            for coin in coins() {
                for tip in tips() {
                    // A coin is not proven above the chain's tip.
                    if let (Some(c), Some(t)) = (coin, tip) {
                        if c > t {
                            continue;
                        }
                    }
                    let c = Case {
                        row: "",
                        rule,
                        version,
                        coin: match coin {
                            Some(h) => Coin::Proven(h),
                            None => Coin::Unproven {
                                grand_lock: vec![0x51],
                                unlock: Vec::new(),
                            },
                        },
                        lock: lock.clone(),
                        unlock: unlock.clone(),
                        pays: pays.clone(),
                        subject_proven: false,
                        lock_time: 0,
                        sequence: u32::MAX,
                    };
                    let b = build(&c);
                    let n = match coin {
                        Some(h) if rule == PAYS_SCRIPT_HASH && h < GENESIS => V::NotJudged,
                        _ => node(&b, tip),
                    };
                    let (r, _) = at_rest(&b, tip);
                    let i = inline(&b, tip);
                    let e = per_rule.entry(rule).or_default();
                    cases += 1;
                    e[0] += 1;
                    if n == V::NotJudged {
                        not_judged += 1;
                        e[3] += 1;
                    }
                    if r != n {
                        e[1] += 1;
                    }
                    if i != n {
                        e[2] += 1;
                    }
                    if r != n || i != n {
                        differ.push(format!(
                            "{rule} v{version:#x} coin {coin:?} tip {tip:?}: inline {} at rest {} node {}",
                            i.word(),
                            r.word(),
                            n.word()
                        ));
                    }
                }
            }
        }
    }
    let heights: std::collections::BTreeSet<_> = coins()
        .into_iter()
        .flatten()
        .chain(tips().into_iter().flatten().map(|t| t + 1))
        .collect();
    println!("PROPERTY rule | cases | at rest differs | inline differs | the node: not judged");
    for (rule, [c, r, i, d]) in &per_rule {
        println!("PROPERTY {rule} | {c} | {r} | {i} | {d}");
    }
    println!(
        "PROPERTY TOTAL cases {cases} rules {} versions {} coins {} tips {} heights {} | differ {} | not judged {not_judged}",
        per_rule.len(),
        VERSIONS.len(),
        coins().len(),
        tips().len(),
        heights.len(),
        differ.len(),
    );
    let first: Vec<_> = differ.iter().take(12).collect();
    assert_eq!(differ.len(), DOORS_DIFFER.len(), "first cases: {first:#?}");
    assert!(
        DOORS_DIFFER.is_empty(),
        "the table of differences is not empty"
    );
}

// =============================================================================
// The Worker's cases: the same bytes, in `tests/fixtures/payment_doors.json`
// =============================================================================

const FIXTURES: &str = "tests/fixtures/payment_doors.json";

/// Rows 1, 3, 4, 6, 7 and 10 as `tests/worker_beef_at_rest.mjs` sends them:
/// the AtomicBEEF, the height and root (display hex) of its one BUMP, and
/// the node's word for it.
fn worker_fixtures() -> String {
    let mut lines = Vec::new();
    for c in rows() {
        let wanted = matches!(
            (c.row, c.rule),
            ("1", "no fork-id bit, v1")
                | ("3", "high S, v0x80000000")
                | ("4" | "6" | "7" | "10", _)
        );
        if !wanted {
            continue;
        }
        let b = build(&c);
        // The one BUMP has one leaf: its root is the txid it proves, the
        // parent's, or the grandparent's when the parent is unproven.
        let (height, mut root) = match &c.coin {
            Coin::Proven(h) | Coin::Coinbase(h) => (*h, b.parent),
            Coin::Unproven { grand_lock, .. } => {
                let grand = raw_tx(
                    1,
                    &[([0xAB; 32], 0, Vec::new())],
                    std::slice::from_ref(grand_lock),
                );
                (NOW, id(&grand))
            }
        };
        root.reverse();
        lines.push(format!(
            "  {{\"row\": \"{}\", \"rule\": \"{}\", \"height\": {}, \"root\": \"{}\", \"node\": \"{}\", \"beef\": \"{}\"}}",
            c.row,
            c.rule,
            height,
            hex::encode(root),
            node(&b, None).word(),
            hex::encode(&b.bytes)
        ));
    }
    format!("[\n{}\n]\n", lines.join(",\n"))
}

#[test]
fn the_worker_fixtures_are_these_payments() {
    let built = worker_fixtures();
    if std::env::var_os("WRITE_PAYMENT_DOOR_FIXTURES").is_some() {
        std::fs::write(FIXTURES, &built).unwrap();
    }
    assert_eq!(std::fs::read_to_string(FIXTURES).unwrap(), built);
}

// =============================================================================
// The mining tip: finality and a coinbase's maturity at every door
// =============================================================================

/// `processAction`'s judgment of the same transaction, signed, with its
/// ancestors as its stored input BEEF, as it is about to send it
/// (`tracker_rule::judgment_before_send`), under the word at `tip`. Its
/// verdict, before what the call does with it: not judged is sent.
fn process(b: &Built, tip: Option<u32>) -> V {
    use rust_wallet_infra::storage::tracker_rule::{judgment_before_send, SendJudgment};
    let word = NodeWord::at(tip_at(tip));
    match block_on(judgment_before_send(
        &b.input_beef,
        &b.subject,
        &word,
        Some(&EveryRoot),
    )) {
        Some(SendJudgment::Taken) => V::Taken,
        Some(SendJudgment::Refused(Error::Refused { data, .. })) => V::of_data(Some(&data)),
        Some(SendJudgment::NotJudged(_)) => V::NotJudged,
        other => panic!("processAction: {other:?}"),
    }
}

/// A payment of the key's coin, signed, with `lock_time` and `sequence`.
fn mining_case(rule: &'static str, coin: Coin, lock_time: u32, sequence: u32) -> Case {
    Case {
        lock_time,
        sequence,
        ..case("m", rule, 1, coin, p2pk(), sig(0x41))
    }
}

/// The cases of the mining tip at the chain's tip `NOW`, each with the
/// node's word at that tip and with none.
fn mining_rows() -> Vec<(Case, V, V)> {
    let not_final = 0xFFFF_FFFE;
    let coin = Coin::Proven(NOW - 500);
    vec![
        (
            mining_case(
                "a height lock above the tip, one sequence not final",
                coin.clone(),
                NOW + 1,
                not_final,
            ),
            V::NotFinal,
            V::NotJudged,
        ),
        (
            mining_case(
                "a time lock at the median time past, one sequence not final",
                coin.clone(),
                MTP,
                not_final,
            ),
            V::NotFinal,
            V::NotJudged,
        ),
        (
            mining_case(
                "an honest lock time: the tip's height, one sequence not final",
                coin.clone(),
                NOW,
                not_final,
            ),
            V::Taken,
            V::NotJudged,
        ),
        (
            mining_case(
                "lock time 0, every sequence final",
                coin.clone(),
                0,
                u32::MAX,
            ),
            V::Taken,
            V::Taken,
        ),
        (
            mining_case(
                "lock time 0, sequence 0xFFFFFFFE",
                coin.clone(),
                0,
                not_final,
            ),
            V::Taken,
            V::Taken,
        ),
        (
            mining_case(
                "every sequence final, a lock time ahead",
                coin.clone(),
                NOW + 1_000,
                u32::MAX,
            ),
            V::Taken,
            V::Taken,
        ),
        (
            mining_case(
                "a coinbase output spent at depth 99",
                Coin::Coinbase(NOW + 1 - 99),
                0,
                u32::MAX,
            ),
            V::Immature,
            V::NotJudged,
        ),
        (
            mining_case(
                "a coinbase output spent at depth 100",
                Coin::Coinbase(NOW + 1 - 100),
                0,
                u32::MAX,
            ),
            V::Taken,
            V::NotJudged,
        ),
    ]
}

/// `processAction`'s one judgment takes its tip as the payment doors take
/// theirs: never below the highest height its input bundle proves. A coin
/// proven a block above the held tip, spent with that block's height as the
/// lock time and one sequence not final: final for the next block, taken at
/// every door and by the signer.
#[test]
fn the_signers_tip_is_never_below_its_bundles_proofs() {
    let c = mining_case(
        "a lock time at the height the bundle proves, a block above the held tip",
        Coin::Proven(NOW + 1),
        NOW + 1,
        0xFFFF_FFFE,
    );
    let b = build(&c);
    assert_eq!(inline(&b, Some(NOW)), V::Taken, "the inline door");
    assert_eq!(at_rest(&b, Some(NOW)).0, V::Taken, "the at-rest door");
    assert_eq!(process(&b, Some(NOW)), V::Taken, "processAction");
}

#[test]
fn the_mining_tip_cases_at_every_door() {
    let mut differ = Vec::new();
    for (c, with_tip, without) in mining_rows() {
        let b = build(&c);
        for (tip, expected) in [(Some(NOW), with_tip), (None, without)] {
            let i = inline(&b, tip);
            let (r, why) = at_rest(&b, tip);
            let p = process(&b, tip);
            let n = node(&b, tip);
            println!(
                "MINING {:<64} | tip {:<8} | inline {:<17} | at rest {:<17} | processAction {:<17} | node {:<17} | row {:<17} | {}",
                c.rule,
                tip.map_or("none".to_string(), |t| t.to_string()),
                i.word(),
                r.word(),
                p.word(),
                n.word(),
                expected.word(),
                why.chars().take(110).collect::<String>()
            );
            if i != n || r != n || p != n || n != expected {
                differ.push(format!("{} at tip {tip:?}", c.rule));
            }
        }
    }
    assert!(
        differ.is_empty(),
        "a door does not say the node's word: {differ:#?}"
    );
}

/// Each refusal of the mining tip's cases as a caller meets it at both doors
/// and at `processAction` (which sends what it does not judge): the code,
/// `-32602`, `parameter: "tx"`, and the member that tells it apart.
#[test]
fn the_three_refusals_are_told_apart_by_a_member() {
    use rust_wallet_infra::door::errors::rpc_error;
    let rows = mining_rows();
    let words = [
        (
            &rows[0].0,
            Some(NOW),
            "ERR_NOT_FINAL",
            "lockTime",
            serde_json::json!(NOW + 1),
        ),
        (
            &rows[6].0,
            Some(NOW),
            "ERR_IMMATURE_COINBASE",
            "coinbaseHeight",
            serde_json::json!(NOW + 1 - 99),
        ),
        (
            &rows[2].0,
            None,
            "ERR_NOT_JUDGED",
            "cause",
            serde_json::json!("needsTip"),
        ),
    ];
    for (c, tip, code, member, value) in words {
        let b = build(c);
        let inline_err = block_on(inline_script_check(
            &b.bytes,
            "s",
            Some(&EveryRoot),
            Roots::Checked,
            TipFrom::Held(tip_at(tip)),
        ))
        .unwrap_err();
        let source = || Chunked {
            inner: &b.bytes[..],
            size: 64 * 1024,
        };
        let rest_err: Error = block_on(read_at_rest(
            source,
            Some(&EveryRoot),
            b.bytes.len() as u64,
            Roots::Checked,
            TipFrom::Held(tip_at(tip)),
        ))
        .unwrap_err()
        .into();
        use rust_wallet_infra::storage::tracker_rule::{judgment_before_send, SendJudgment};
        let mut refusals = vec![("inline", inline_err), ("at rest", rest_err)];
        // At `processAction` a spend not judged is no verdict: it is sent.
        match block_on(judgment_before_send(
            &b.input_beef,
            &b.subject,
            &NodeWord::at(tip_at(tip)),
            Some(&EveryRoot),
        )) {
            Some(SendJudgment::Refused(e)) => refusals.push(("processAction", e)),
            Some(SendJudgment::NotJudged(_)) if code == "ERR_NOT_JUDGED" => {}
            other => panic!("processAction: {other:?}"),
        }
        for (door, e) in refusals {
            let wire = rpc_error(serde_json::json!(1), &e);
            println!("WIRE {door:<13} {code:<22} {}", wire["error"]);
            assert_eq!(wire["error"]["code"], -32602, "{door}: {wire}");
            assert_eq!(wire["error"]["data"]["code"], code, "{door}: {wire}");
            assert_eq!(wire["error"]["data"][member], value, "{door}: {wire}");
            assert_eq!(wire["error"]["parameter"], "tx", "{door}: {wire}");
        }
    }
}

/// The property's mining dimension: lock times on both sides of each tip's
/// height and of the median time past, three sequences, a coin proven, an
/// unproven one and coinbases on both sides of maturity, a script the node
/// takes and one it refuses, at tips on both sides and none.
#[test]
fn both_payment_doors_say_the_nodes_word_on_finality_and_maturity() {
    let tips = [Some(NOW - 1), Some(NOW), Some(NOW + 1), None];
    let locks = [
        0,
        NOW - 1,
        NOW,
        NOW + 1,
        NOW + 2,
        499_999_999,
        500_000_000,
        MTP - 1,
        MTP,
        MTP + 1,
    ];
    let sequences = [u32::MAX, 0xFFFF_FFFE, 0];
    let mut coins = vec![
        Coin::Proven(NOW - 500),
        Coin::Unproven {
            grand_lock: vec![0x51],
            unlock: Vec::new(),
        },
    ];
    for depth in [98, 99, 100, 101] {
        coins.push(Coin::Coinbase(NOW + 1 - depth));
    }
    let scripts: [(&str, Vec<u8>); 2] = [("p2pk", p2pk()), ("p2pk then OP_NOT", p2pk_not())];
    let (mut cases, mut tally) = (0, std::collections::BTreeMap::<&str, usize>::new());
    let mut differ = Vec::new();
    for tip in tips {
        for lock_time in locks {
            for sequence in sequences {
                for coin in &coins {
                    if let (Coin::Coinbase(h) | Coin::Proven(h), Some(t)) = (coin, tip) {
                        if *h > t {
                            continue;
                        }
                    }
                    for (name, lock) in &scripts {
                        let c = Case {
                            lock: lock.clone(),
                            ..mining_case(name, coin.clone(), lock_time, sequence)
                        };
                        let b = build(&c);
                        let n = node(&b, tip);
                        let i = inline(&b, tip);
                        let (r, _) = at_rest(&b, tip);
                        cases += 1;
                        *tally.entry(n.word()).or_default() += 1;
                        if i != n || r != n {
                            differ.push(format!(
                                "{name} lock {lock_time} seq {sequence:#x} tip {tip:?}: inline {} at rest {} node {}",
                                i.word(),
                                r.word(),
                                n.word()
                            ));
                        }
                    }
                }
            }
        }
    }
    println!(
        "PROPERTY MINING cases {cases} | the node: {tally:?} | differ {}",
        differ.len()
    );
    let first: Vec<_> = differ.iter().take(12).collect();
    assert_eq!(differ.len(), DOORS_DIFFER.len(), "first cases: {first:#?}");
}

// =============================================================================
// The Worker's mining cases, in `tests/fixtures/mining_tip.json`
// =============================================================================

const MINING_FIXTURES: &str = "tests/fixtures/mining_tip.json";

/// The eleven headers that end at `NOW`, each linked to the one before, their
/// times about `MTP` (their median), as the header service serves them; the
/// tip's hash in display order.
fn header_chain() -> (String, String) {
    use bsv_sdk::block::BlockHeader;
    let mut prev = [0u8; 32];
    let mut bytes = Vec::new();
    let mut hash = String::new();
    for k in 0..11u32 {
        let h = BlockHeader {
            version: 0x2000_0000,
            prev_hash: prev,
            merkle_root: [k as u8; 32],
            time: MTP - 5 + k,
            bits: 0x1d00_ffff,
            nonce: k,
        };
        bytes.extend_from_slice(&h.to_binary());
        prev = h.hash();
        hash = h.id();
    }
    (hex::encode(bytes), hash)
}

/// Two cases in the Worker runtime: a height lock above the tip, and the
/// honest lock time at the tip's height; each with its BUMP's height and
/// root, the node's word with the tip and with none, and the tip's headers.
fn mining_fixtures() -> String {
    let (headers, hash) = header_chain();
    let mut lines = Vec::new();
    for (c, with_tip, without) in mining_rows()
        .into_iter()
        .take(3)
        .filter(|(c, ..)| c.lock_time != MTP)
    {
        let b = build(&c);
        let Coin::Proven(height) = c.coin else {
            unreachable!()
        };
        let mut root = b.parent;
        root.reverse();
        lines.push(format!(
            "  {{\"rule\": \"{}\", \"height\": {height}, \"root\": \"{}\", \"withTip\": \"{}\", \"withoutTip\": \"{}\", \"lockTime\": {}, \"beef\": \"{}\"}}",
            c.rule,
            hex::encode(root),
            with_tip.word(),
            without.word(),
            c.lock_time,
            hex::encode(&b.bytes)
        ));
    }
    format!(
        "{{\"tip\": {{\"height\": {NOW}, \"hash\": \"{hash}\", \"headers\": \"{headers}\"}},\n\"cases\": [\n{}\n]}}\n",
        lines.join(",\n")
    )
}

#[test]
fn the_worker_mining_fixtures_are_these_payments() {
    let built = mining_fixtures();
    if std::env::var_os("WRITE_PAYMENT_DOOR_FIXTURES").is_some() {
        std::fs::write(MINING_FIXTURES, &built).unwrap();
    }
    assert_eq!(std::fs::read_to_string(MINING_FIXTURES).unwrap(), built);
}

/// The tip the header service's chain makes, by the server's own reading.
#[test]
fn the_header_chain_makes_the_tip() {
    let (headers, hash) = header_chain();
    let t = rust_wallet_infra::services::chaintracker::TipHeaders {
        height: NOW,
        hash,
        headers: rust_wallet_infra::services::chaintracker::headers_of_hex(&headers).unwrap(),
    };
    assert_eq!(
        rust_wallet_infra::node_word::tip_of(&t),
        Some(ChainTip::new(NOW, MTP))
    );
}

/// The cases of `processAction`'s judgment of what it sends, at the tip
/// `NOW`: a send with a lock time ahead of the tip and a P2SH output; a coin
/// its input BEEF proves before Chronicle, locked by `OP_2 OP_2MUL OP_4
/// OP_EQUAL`; a coin proven before Genesis.
fn signer_cases() -> [(&'static str, Case); 3] {
    let spend =
        |rule, coin, lock: Vec<u8>| case("s", rule, 1, coin, lock, Unlock::Bytes(Vec::new()));
    [
        (
            "a lock time ahead of the tip and a P2SH output",
            Case {
                lock_time: NOW + 10,
                sequence: 0xFFFF_FFFE,
                pays: vec![p2sh_of_zero()],
                ..spend(
                    "p2sh output, not final",
                    Coin::Proven(NOW - 500),
                    vec![0x51],
                )
            },
        ),
        (
            "a coin proven before Chronicle, OP_2MUL",
            spend(
                "OP_2MUL, a coin before Chronicle",
                Coin::Proven(CHRONICLE - 1),
                vec![0x52, 0x8d, 0x54, 0x87],
            ),
        ),
        (
            "a coin proven before Genesis",
            spend("a coin before Genesis", Coin::Proven(600_000), vec![0x51]),
        ),
    ]
}

/// `processAction`'s one judgment of what it sends, with its input BEEF:
/// the payment doors' own judgment, every answer kept. The P2SH output is
/// refused though the lock time is also ahead of the tip (the first refusal
/// the judgment reaches decides, and either refuses); a coin's era is the
/// height its input BEEF proves, whatever a stored row says of it; a coin
/// from before Genesis is not judged, and the call sends it.
#[test]
fn process_actions_one_judgment_keeps_every_answer() {
    use rust_wallet_infra::storage::tracker_rule::{judgment_before_send, SendJudgment};
    let word = NodeWord::at(tip_at(Some(NOW)));
    let [shaped, era, old] = signer_cases().map(|(_, c)| build(&c));
    for (name, b, want) in [
        (
            "a P2SH output, not final",
            &shaped,
            Some("ERR_SPEND_REFUSED"),
        ),
        (
            "OP_2MUL, a coin before Chronicle",
            &era,
            Some("ERR_SPEND_REFUSED"),
        ),
        ("a coin before Genesis", &old, None),
    ] {
        let got = block_on(judgment_before_send(
            &b.input_beef,
            &b.subject,
            &word,
            Some(&EveryRoot),
        ));
        println!("SIGNER {name}: {got:?}");
        match (got, want) {
            (Some(SendJudgment::Refused(Error::Refused { data, .. })), Some(code)) => {
                assert_eq!(data["code"], code, "{name}")
            }
            (Some(SendJudgment::NotJudged(words)), None) => {
                assert!(words.contains("before Genesis"), "{name}: {words}")
            }
            (other, _) => panic!("{name}: {other:?}"),
        }
    }
    // Without the P2SH output the same lock time is not final.
    let late = build(&Case {
        pays: vec![vec![0x51]],
        ..signer_cases()[0].1.clone()
    });
    match block_on(judgment_before_send(
        &late.input_beef,
        &late.subject,
        &word,
        Some(&EveryRoot),
    )) {
        Some(SendJudgment::Refused(Error::Refused { data, .. })) => {
            assert_eq!(data["code"], "ERR_NOT_FINAL")
        }
        other => panic!("not final: {other:?}"),
    }
}
