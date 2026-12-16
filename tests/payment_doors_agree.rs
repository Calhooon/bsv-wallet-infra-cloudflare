//! One payment through both of this server's payment doors, beside the
//! node's word for it (the stack's rule 22: every live door judges a
//! payment's scripts under the node's word of the spend's era).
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
//!   at this server's two budgets (8,000,000 bytes of stack, 64,000,000 units
//!   of work per input), a spend or a coin from before Genesis and a run past
//!   a budget not judged, an output of the pay-to-script-hash shape refused
//!   after Genesis (the node's transaction check), and a transaction the BEEF
//!   proves not run.
//!
//! Each door's verdict is one of three: taken, refused (`ERR_SPEND_REFUSED`)
//! or not judged (`ERR_NOT_JUDGED`). `the_rows_through_both_doors` asserts the
//! three verdicts of each row equal; the property
//! `both_payment_doors_say_the_nodes_word` runs every rule at heights on both
//! sides of each era boundary the library names and asserts the same.

use bsv_sdk::block::ChainParams;
use bsv_sdk::primitives::bsv::sighash::{
    compute_sighash_dispatched_for_signing, SighashParams, TxInput, TxOutput,
};
use bsv_sdk::primitives::ec::PrivateKey;
use bsv_sdk::primitives::hash::hash160;
use bsv_sdk::script::Word;
use bsv_sdk::transaction::beef_stream::ChainTip;
use bsv_sdk::transaction::{verify_input, InputRefusal, InputRules};
use rust_wallet_infra::beef_at_rest::{read_at_rest, NOT_JUDGED_CODE, SPEND_REFUSED_CODE};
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
/// The owner's stack-memory figure for both payment doors (2026-12-09).
const MEMORY_BUDGET: usize = 8_000_000;
/// The work figure both payment doors name, per input.
const WORK_BUDGET: u64 = 64_000_000;

// =============================================================================
// Verdicts
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum V {
    Taken,
    /// The node's word refuses a spend.
    Refused,
    /// Not judged (a spend or a coin before Genesis, a budget passed):
    /// refused as such, never taken.
    NotJudged,
}

impl V {
    fn word(self) -> &'static str {
        match self {
            V::Taken => "taken",
            V::Refused => "refused",
            V::NotJudged => "not judged",
        }
    }

    /// A door's refusal by its `data.code`.
    fn of_data(data: Option<&serde_json::Value>) -> Self {
        match data.and_then(|d| d["code"].as_str()) {
            Some(c) if c == NOT_JUDGED_CODE => V::NotJudged,
            Some(c) if c == SPEND_REFUSED_CODE => V::Refused,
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
    let mut o = version.to_le_bytes().to_vec();
    varint(inputs.len() as u64, &mut o);
    for (txid, vout, unlock) in inputs {
        o.extend_from_slice(txid);
        o.extend_from_slice(&vout.to_le_bytes());
        varint(unlock.len() as u64, &mut o);
        o.extend_from_slice(unlock);
        o.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    varint(outputs.len() as u64, &mut o);
    for lock in outputs {
        o.extend_from_slice(&SATS.to_le_bytes());
        varint(lock.len() as u64, &mut o);
        o.extend_from_slice(lock);
    }
    o.extend_from_slice(&0u32.to_le_bytes());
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
        sequence: u32::MAX,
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
        locktime: 0,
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

/// A coin an input spends: its locking script and its proven height, if
/// proven.
type Spent = (Vec<u8>, Option<u32>);

/// A rule of the property: its name, the lock, the unlock, what it pays.
type Template = (&'static str, Vec<u8>, Unlock, Vec<Vec<u8>>);

struct Built {
    bytes: Vec<u8>,
    /// Every unproven transaction, in order, with the coins its inputs spend.
    unproven: Vec<(Vec<u8>, Vec<Spent>)>,
    /// The txid of the subject's parent, in an outpoint's byte order.
    parent: [u8; 32],
}

fn build(c: &Case) -> Built {
    let mut bumps = Vec::new();
    let mut entries = Vec::new();
    let mut unproven = Vec::new();
    let (parent_id, parent_height) = match &c.coin {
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
            (pid, Some(*h))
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
            unproven.push((parent.clone(), vec![(grand_lock.clone(), Some(NOW))]));
            let pid = id(&parent);
            entries.push(Entry::Raw(parent));
            (pid, None)
        }
    };
    let unlock = unlock_bytes(c, &c.unlock, parent_id);
    let subject = raw_tx(c.version, &[(parent_id, 0, unlock)], &c.pays);
    if c.subject_proven {
        bumps.push(bump_of(u64::from(NOW), id(&subject)));
        entries.push(Entry::Proven(bumps.len() as u64 - 1, subject.clone()));
    } else {
        unproven.push((subject.clone(), vec![(c.lock.clone(), parent_height)]));
        entries.push(Entry::Raw(subject.clone()));
    }
    let bundle = beef(V2, &bumps, &entries);
    Built {
        bytes: atomic(id(&subject), &bundle),
        unproven,
        parent: parent_id,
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
        &NodeWord::at(tip_at(tip)),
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
    let mut source = Chunked {
        inner: &b.bytes[..],
        size: 64 * 1024,
    };
    match block_on(read_at_rest(
        &mut source,
        &EveryRoot,
        b.bytes.len() as u64,
        &NodeWord::at(tip_at(tip)),
    )) {
        Ok(_) => (V::Taken, String::new()),
        Err(e) => (V::of_data(e.wire_data().as_ref()), e.to_string()),
    }
}

/// The node's word: each input of every unproven transaction under the
/// library's resolver of the spend's era and the coin's, at `tip`, by the
/// library's one-input door at this server's two budgets.
fn node(b: &Built, tip: Option<u32>) -> V {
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
        for (i, (lock, height)) in coins.iter().enumerate() {
            let Ok(word) = chain.word_for_input(Word::Standard, spend_height, *height) else {
                return V::NotJudged;
            };
            let rules = InputRules::under(word)
                .unwrap()
                .with_memory_limit(MEMORY_BUDGET)
                .with_work_limit(WORK_BUDGET);
            match verify_input(lock, SATS, tx, i, &rules) {
                Ok(_) => {}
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
    }
}

/// The P2SH shape over `HASH160(0x00)`.
fn p2sh_of_zero() -> Vec<u8> {
    let mut s = vec![0xa9, 0x14];
    s.extend_from_slice(&hash160(&[0x00]));
    s.push(0x87);
    s
}

/// The rows: the second reader's ten, then further rules on which the
/// library's default mode and its word differ (`flags.rs`, the migration
/// page's rows of the default mode). Each at a coin proven after Chronicle
/// unless the row is about the coin's age.
fn rows() -> Vec<Case> {
    let p = Coin::Proven(NOW);
    let mut big_number = push(&[0x01; 10_001]);
    big_number.extend_from_slice(&[0x8b, 0x75, 0x51]); // OP_1ADD OP_DROP OP_1
                                                       // `OP_1 <9,000,000> OP_NUM2BIN OP_DROP OP_1`: one element of 9 MB, then
                                                       // true; a few hundred bytes, so the inline door's payment figure takes it.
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
        case(
            "b",
            "63 MB hashed, within the work budget",
            2,
            p.clone(),
            hashing(63),
            Unlock::Bytes(Vec::new()),
        ),
        case(
            "b",
            "64 MB hashed, past the work budget",
            2,
            p.clone(),
            hashing(64),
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

/// `<1,000,000 bytes> (OP_DUP OP_SHA256 OP_DROP) x megabytes OP_DROP OP_1`:
/// `megabytes` million bytes hashed, then true.
fn hashing(megabytes: usize) -> Vec<u8> {
    let mut lock = push(&vec![0x42; 1_000_000]);
    for _ in 0..megabytes {
        lock.extend_from_slice(&[0x76, 0xa8, 0x75]);
    }
    lock.extend_from_slice(&[0x75, 0x51]);
    lock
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
        (
            "paying a P2SH output",
            vec![0x51],
            b(&[]),
            vec![p2sh_of_zero()],
        ),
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
                    };
                    let b = build(&c);
                    let n = node(&b, tip);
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
            Coin::Proven(h) => (*h, b.parent),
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
