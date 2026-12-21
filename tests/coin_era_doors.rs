//! A coin's era at both payment doors: the interval of heights its creator
//! can have, and every era that interval touches.
//!
//! Each payment is built as a real AtomicBEEF and judged by both doors (the
//! inline door's script check and the at-rest door's reading). The node's
//! side is the library's one-input door at the coin's true height (its
//! creator's block, or the tip plus one where it is not mined), the spend at
//! the tip plus one.
//!
//! - `the_stacks_coin_era_vectors_through_both_doors`: every row of the
//!   stack's coin-era vectors (`tests/fixtures/coin-era-vectors.json`) built
//!   as a BEEF of the row's shape with a lock that passes under the row's
//!   eras, each door's answer against the row's verdict;
//! - the named rows: a parent proven before Chronicle carried without its
//!   proof under a lock only the newer era runs; the same with its proof; an
//!   honest chain over a coin proven after Chronicle; an honest parent over
//!   old coins paying to a public key hash;
//! - `a_lock_that_passes_for_an_older_coin_only`: `OP_0 OP_IF OP_VERIF
//!   OP_ENDIF OP_1`, at both doors and at `processAction`'s judgment of what
//!   it sends;
//! - `a_coin_of_any_true_height_in_its_interval`: the property over the
//!   coin's true height on both sides of each boundary, with and without a
//!   newer proven coin under its creator, with its proven creator's BUMP
//!   named by its entry or not, at both doors and at `processAction`'s
//!   judgment of what it sends.

use bsv_sdk::block::ChainParams;
use bsv_sdk::primitives::bsv::sighash::{
    compute_sighash_dispatched_for_signing, SighashParams, TxInput, TxOutput,
};
use bsv_sdk::primitives::ec::PrivateKey;
use bsv_sdk::primitives::hash::hash160;
use bsv_sdk::script::Word;
use bsv_sdk::transaction::beef_stream::ChainTip;
use bsv_sdk::transaction::{verify_input, InputRefusal, InputRules};
use rust_wallet_infra::error::Error;
use rust_wallet_infra::services::chaintracker::HeaderService;

#[path = "support/beef_shapes.rs"]
mod beef_shapes;
mod support;
use beef_shapes::{atomic, beef, bump_of, id, varint, Entry, V2};
use support::beef_chain::Chunked;

#[path = "coin_era_doors/doors.rs"]
mod doors;

const GENESIS: u32 = 620_538;
const CHRONICLE: u32 = 943_816;
const NOW: u32 = 967_896;
const SATS: u64 = 10_000;
pub const MTP: u32 = 1_700_000_000;

/// `OP_2 OP_2MUL OP_4 OP_EQUAL`: runs only for a coin after Chronicle (the
/// opcode is disabled for an older coin).
const NEWER_ONLY: [u8; 4] = [0x52, 0x8d, 0x54, 0x87];
/// `OP_TRUE`: passes in every era a door runs.
const ANY_ERA: [u8; 1] = [0x51];
/// `OP_0 OP_IF OP_VERIF OP_ENDIF OP_1`: passes only for a coin after Genesis
/// and before Chronicle (the older era skips `OP_VERIF` in a branch not
/// run; the newer one opens a branch with it that is never closed).
const OLDER_ONLY: [u8; 5] = [0x00, 0x63, 0x65, 0x68, 0x51];

// =============================================================================
// Verdicts
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum V {
    Taken,
    Refused,
    NotJudged(String),
    /// Any other refusal, by its code.
    Other(String),
}

impl V {
    pub fn of_error(e: &Error) -> Self {
        match e {
            Error::Refused { data, .. } => match data["code"].as_str() {
                Some("ERR_SPEND_REFUSED") => V::Refused,
                Some("ERR_NOT_JUDGED") => {
                    V::NotJudged(data["cause"].as_str().unwrap_or("").to_string())
                }
                Some(other) => V::Other(other.to_string()),
                None => panic!("a refusal with no code: {e}"),
            },
            other => panic!("a door's error this test does not expect: {other}"),
        }
    }

    fn short(&self) -> String {
        match self {
            V::Taken => "taken".into(),
            V::Refused => "refused".into(),
            V::NotJudged(c) => format!("not judged ({c})"),
            V::Other(c) => c.clone(),
        }
    }
}

// =============================================================================
// Payments
// =============================================================================

fn key() -> PrivateKey {
    PrivateKey::from_bytes(&[0x22; 32]).unwrap()
}

fn p2pkh() -> Vec<u8> {
    let h = hash160(&key().public_key().to_compressed());
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(&h);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

fn push(data: &[u8]) -> Vec<u8> {
    let mut s = vec![data.len() as u8];
    s.extend_from_slice(data);
    s
}

/// A transaction of version 1, every sequence final, lock time 0; its
/// first output `SATS`, any other none.
fn raw_tx(inputs: &[([u8; 32], u32, Vec<u8>)], outputs: &[Vec<u8>]) -> Vec<u8> {
    let mut o = 1u32.to_le_bytes().to_vec();
    varint(inputs.len() as u64, &mut o);
    for (txid, vout, unlock) in inputs {
        o.extend_from_slice(txid);
        o.extend_from_slice(&vout.to_le_bytes());
        varint(unlock.len() as u64, &mut o);
        o.extend_from_slice(unlock);
        o.extend_from_slice(&u32::MAX.to_le_bytes());
    }
    varint(outputs.len() as u64, &mut o);
    for (k, lock) in outputs.iter().enumerate() {
        let sats = if k == 0 { SATS } else { 0 };
        o.extend_from_slice(&sats.to_le_bytes());
        varint(lock.len() as u64, &mut o);
        o.extend_from_slice(lock);
    }
    o.extend_from_slice(&0u32.to_le_bytes());
    o
}

/// One transaction of a shape: the creators of its inputs (a position in
/// the BEEF, or `None`: a coin the BEEF does not carry), and the height of
/// its proof, if it carries one.
#[derive(Clone, Debug)]
pub struct Tx {
    pub inputs: Vec<Option<usize>>,
    pub proven: Option<u32>,
}

pub struct Built {
    pub bytes: Vec<u8>,
    /// The bundle without the subject, its transactions in the shape's
    /// order: the input BEEF of the subject as the signer holds it.
    pub input_beef: Vec<u8>,
    /// The judged spend: the subject, its one input spending `coin`'s output
    /// 0 locked by `lock`.
    pub subject: Vec<u8>,
    pub lock: Vec<u8>,
}

/// A BEEF of `shape`, every transaction's output 0 locked by `ANY_ERA` but
/// `coin`'s, locked by `lock`; the subject spends `coin`'s output 0 and is
/// unproven. A transaction with no input spends a coin from outside the
/// BEEF (it is then proven by the shapes that build it). Its transactions
/// are written in the shape's order, the subject last.
pub fn build(shape: &[Tx], coin: usize, lock: &[u8]) -> Built {
    let wire: Vec<usize> = (0..=shape.len()).collect();
    build_wire(shape, coin, lock, &wire)
}

/// [`build`] with its transactions written in the order `wire` names: a
/// position in the shape, or `shape.len()` for the subject; a position named
/// twice is the same transaction written twice.
pub fn build_wire(shape: &[Tx], coin: usize, lock: &[u8], wire: &[usize]) -> Built {
    build_named(shape, coin, lock, wire, &[])
}

/// [`build_wire`] with each proven transaction at a position of `unnamed`
/// written without naming its BUMP (the BUMP is still carried).
pub fn build_named(
    shape: &[Tx],
    coin: usize,
    lock: &[u8],
    wire: &[usize],
    unnamed: &[usize],
) -> Built {
    let mut bumps = Vec::new();
    let mut entries = Vec::new();
    let mut ids: Vec<[u8; 32]> = Vec::new();
    for (k, t) in shape.iter().enumerate() {
        let inputs: Vec<([u8; 32], u32, Vec<u8>)> = if t.inputs.is_empty() {
            vec![([0xA0 + k as u8; 32], 0, Vec::new())]
        } else {
            t.inputs
                .iter()
                .enumerate()
                .map(|(j, i)| match i {
                    Some(p) => (ids[*p], 0, Vec::new()),
                    None => ([0xA0 + k as u8; 32], j as u32, Vec::new()),
                })
                .collect()
        };
        let out = if k == coin {
            lock.to_vec()
        } else {
            ANY_ERA.to_vec()
        };
        // A second output keeps every transaction off 64 bytes.
        let raw = raw_tx(&inputs, &[out, ANY_ERA.to_vec()]);
        let txid = id(&raw);
        match t.proven {
            Some(h) => {
                bumps.push(bump_of(u64::from(h), txid));
                if unnamed.contains(&k) {
                    entries.push(Entry::Raw(raw));
                } else {
                    entries.push(Entry::Proven(bumps.len() as u64 - 1, raw));
                }
            }
            None => entries.push(Entry::Raw(raw)),
        }
        ids.push(txid);
    }
    let unlock = if lock == p2pkh().as_slice() {
        sign_p2pkh(ids[coin], lock)
    } else {
        Vec::new()
    };
    let subject = raw_tx(&[(ids[coin], 0, unlock)], &[ANY_ERA.to_vec()]);
    let input_beef = beef(V2, &bumps, &entries);
    entries.push(Entry::Raw(subject.clone()));
    let written: Vec<Entry> = wire.iter().map(|k| entries[*k].clone()).collect();
    let bundle = beef(V2, &bumps, &written);
    Built {
        bytes: atomic(id(&subject), &bundle),
        input_beef,
        subject,
        lock: lock.to_vec(),
    }
}

/// Every order of `0..n`.
pub fn orders(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut all = Vec::new();
    for rest in orders(n - 1) {
        for at in 0..=rest.len() {
            let mut o = rest.clone();
            o.insert(at, n - 1);
            all.push(o);
        }
    }
    all
}

/// `order`, then every transaction of it but the last written again: a
/// repeat of the payment's prefix once its coins are spent.
pub fn prefix_again(order: &[usize]) -> Vec<usize> {
    let mut wire = order.to_vec();
    wire.extend_from_slice(&order[..order.len() - 1]);
    wire
}

/// `order` with each transaction but the last written a second time, right
/// after its first copy.
pub fn repeated(order: &[usize]) -> Vec<usize> {
    let mut wire = Vec::new();
    for (k, t) in order.iter().enumerate() {
        wire.push(*t);
        if k + 1 < order.len() {
            wire.push(*t);
        }
    }
    wire
}

/// The unlock of a P2PKH coin `prev:0` by the subject (one input, one
/// `ANY_ERA` output).
fn sign_p2pkh(prev: [u8; 32], lock: &[u8]) -> Vec<u8> {
    let inputs = [TxInput {
        txid: prev,
        output_index: 0,
        script: Vec::new(),
        sequence: u32::MAX,
    }];
    let outputs = [TxOutput {
        satoshis: SATS,
        script: ANY_ERA.to_vec(),
    }];
    let digest = compute_sighash_dispatched_for_signing(&SighashParams {
        version: 1,
        inputs: &inputs,
        outputs: &outputs,
        locktime: 0,
        input_index: 0,
        subscript: lock,
        satoshis: SATS,
        scope: 0x41,
    });
    let mut der = key().sign(&digest).unwrap().to_der();
    der.push(0x41);
    let mut s = push(&der);
    s.extend_from_slice(&push(&key().public_key().to_compressed()));
    s
}

pub fn tip_at(height: Option<u32>) -> Option<ChainTip> {
    height.map(|h| ChainTip::new(h, MTP))
}

/// Headers that carry every root, and serve no tip of their own.
pub struct EveryRoot;

impl HeaderService for EveryRoot {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
        Ok(true)
    }
}

pub fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

pub fn chunked(bytes: &[u8]) -> Chunked<&[u8]> {
    Chunked {
        inner: bytes,
        size: 64 * 1024,
    }
}

/// The node: the subject's input judged by the library's one-input door
/// with the coin at its true height `coin_height` (`None`: not mined, the
/// node's tip plus one), the spend at the node's tip plus one.
fn node(b: &Built, coin_height: Option<u32>, node_tip: u32) -> bool {
    let chain = ChainParams::mainnet();
    let spend = node_tip + 1;
    let Ok(word) = chain.word_for_input(
        Word::Standard,
        Some(spend),
        Some(coin_height.unwrap_or(spend)),
    ) else {
        return false;
    };
    let rules = InputRules::under(word).unwrap();
    match verify_input(&b.lock, SATS, &b.subject, 0, &rules) {
        Ok(_) => true,
        Err(InputRefusal::Invalid(_)) => false,
        Err(e) => panic!("the node's door: {e}"),
    }
}

fn both(b: &Built, tip: Option<u32>) -> (V, V) {
    (doors::inline(b, tip, true), doors::at_rest(b, tip))
}

/// `processAction`'s answer a door's answer maps to: what every reading
/// refuses is refused before the send, what a door does not judge is sent.
fn signer_of(door: &V) -> V {
    match door {
        V::NotJudged(_) => V::Other("sent".into()),
        other => other.clone(),
    }
}

// =============================================================================
// The stack's coin-era vectors
// =============================================================================

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("fixtures/coin-era-vectors.json")).unwrap()
}

/// A lock that passes under exactly the eras of `judgment` a door runs
/// (before Genesis is never run), if the standard word has one.
fn lock_for(judgment: &[&str]) -> Option<Vec<u8>> {
    let ag = judgment.contains(&"after_genesis");
    let ac = judgment.contains(&"after_chronicle");
    match (ag, ac) {
        (true, true) => Some(ANY_ERA.to_vec()),
        (false, true) => Some(NEWER_ONLY.to_vec()),
        (true, false) => Some(OLDER_ONLY.to_vec()),
        _ => None,
    }
}

/// The row's verdict as a door's answer: the rule's `eras_differ` is the
/// wire's `coinEraUnsettled`.
fn expected(row: &serde_json::Value) -> V {
    let v = &row["rule_verdict"];
    match v["verdict"].as_str().unwrap() {
        "taken" => V::Taken,
        "refused" => V::Refused,
        "not_judged" => V::NotJudged(
            match v["cause"].as_str().unwrap() {
                "eras_differ" => "coinEraUnsettled",
                "before_genesis" => "beforeGenesis",
                other => panic!("a cause this test does not name: {other}"),
            }
            .to_string(),
        ),
        other => panic!("a verdict this test does not name: {other}"),
    }
}

/// The rule alone: this server's floor, interval, readings and verdict for
/// each row's shape at the row's tip, with no other rule applied, equal the
/// row's.
#[test]
fn the_rule_itself_on_every_row_of_the_stacks_coin_era_vectors() {
    use rust_wallet_infra::coin_era::{self, Creator, Era};
    let chain = ChainParams::mainnet();
    let era = |name: &str| match name {
        "before_genesis" => Era::BeforeGenesis,
        "after_genesis" => Era::AfterGenesis,
        "after_chronicle" => Era::AfterChronicle,
        other => panic!("an era this test does not name: {other}"),
    };
    let file = vectors();
    let rows = file["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 10);
    let mut wrong = Vec::new();
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let shape = row["beef"].as_array().unwrap();
        let highest = shape
            .iter()
            .filter_map(|t| t["checked_height"].as_u64())
            .max()
            .map(|h| h as u32);
        // Each transaction's creator, in order: proven at its checked height,
        // or unproven with the floor its inputs' creators give.
        let mut creators: Vec<Creator> = Vec::new();
        for t in shape {
            let creator = match t["checked_height"].as_u64() {
                Some(h) => Creator::Proven(h as u32),
                None => Creator::Unproven {
                    floor: coin_era::floor_of(
                        t["inputs"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|i| i.as_u64().map(|p| creators[p as usize])),
                    ),
                },
            };
            creators.push(creator);
        }
        let coin = creators[row["coin"].as_u64().unwrap() as usize];
        let tip = row["door_tip"].as_u64().map(|t| t as u32);
        let spend = coin_era::spend_height(tip, highest, &chain);
        if u64::from(spend) != row["spend_height"].as_u64().unwrap() {
            wrong.push(format!(
                "{name}: spend height {spend}, the row's {}",
                row["spend_height"]
            ));
        }
        let interval = coin_era::interval(coin, spend);
        let readings = coin_era::readings(interval, &chain);
        let judgment: Vec<Era> = row["judgment"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| era(e.as_str().unwrap()))
            .collect();
        let verdict = coin_era::verdict(&readings, |e| judgment.contains(&e));
        let ours = (
            match coin {
                Creator::Proven(h) => Some(h),
                Creator::Unproven { floor } => floor,
            },
            interval.low,
            interval.high,
            readings.clone(),
            match verdict {
                coin_era::Verdict::Taken => ("taken", None),
                coin_era::Verdict::Refused => ("refused", None),
                coin_era::Verdict::NotJudged(c) if c == coin_era::COIN_ERA_UNSETTLED => {
                    ("not_judged", Some("eras_differ"))
                }
                coin_era::Verdict::NotJudged(_) => ("not_judged", Some("before_genesis")),
            },
        );
        let theirs = (
            row["floor"].as_u64().map(|f| f as u32),
            row["low_end"].as_u64().unwrap() as u32,
            row["high_end"].as_u64().unwrap() as u32,
            row["readings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| era(e.as_str().unwrap()))
                .collect::<Vec<_>>(),
            (
                row["rule_verdict"]["verdict"].as_str().unwrap(),
                row["rule_verdict"]["cause"].as_str(),
            ),
        );
        println!("{name}: {ours:?}");
        if ours != theirs {
            wrong.push(format!("{name}: ours {ours:?}, the row's {theirs:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_stacks_coin_era_vectors_through_both_doors() {
    let file = vectors();
    let rows = file["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 10);
    let mut report = Vec::new();
    let mut wrong = Vec::new();
    for row in rows {
        let name = row["name"].as_str().unwrap();
        assert_eq!(row["genesis"].as_u64(), Some(u64::from(GENESIS)));
        assert_eq!(row["chronicle"].as_u64(), Some(u64::from(CHRONICLE)));
        let shape: Vec<Tx> = row["beef"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| Tx {
                inputs: t["inputs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| i.as_u64().map(|p| p as usize))
                    .collect(),
                proven: t["checked_height"].as_u64().map(|h| h as u32),
            })
            .collect();
        let coin = row["coin"].as_u64().unwrap() as usize;
        let judgment: Vec<&str> = row["judgment"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap())
            .collect();
        let tip = row["door_tip"].as_u64().map(|t| t as u32);
        let hypothesis = row["hypothesis"].as_bool().unwrap();
        let Some(lock) = lock_for(&judgment) else {
            panic!("{name}: the row's judgment {judgment:?} cannot be built")
        };
        // An ancestry with no checked height: the shape's first transaction
        // has no input and no proof. It is built proven, and judged by the
        // inline door with its root check off, where no height feeds a
        // floor; every root at rest is checked, so the shape is not a BEEF
        // that door can read.
        let no_floor = shape.iter().all(|t| t.proven.is_none());
        let shape = if no_floor {
            let mut s = shape.clone();
            s[0].proven = Some(CHRONICLE + 1);
            s
        } else {
            shape
        };
        // A row whose hypothesis is false is replayed for the rule's verdict
        // alone; the door never answers the held tip's verdict where the
        // payment's own proofs lift the spend above it.
        let want = expected(row);
        let mut answers = Vec::new();
        for wire in orders(shape.len() + 1) {
            let b = build_wire(&shape, coin, &lock, &wire);
            let inline = doors::inline(&b, tip, !no_floor);
            let rest = if no_floor {
                None
            } else {
                Some(doors::at_rest(&b, tip))
            };
            for (door, got) in [("inline", Some(&inline)), ("at rest", rest.as_ref())] {
                let Some(got) = got else { continue };
                if *got != want {
                    wrong.push(format!(
                        "{name} {door} order {wire:?}: {} where {} is wanted",
                        got.short(),
                        want.short()
                    ));
                }
                if hypothesis && row["node_verdict"] == "fail" && *got == V::Taken {
                    wrong.push(format!(
                        "{name} {door} order {wire:?}: taken where the node fails"
                    ));
                }
            }
            answers.push((inline, rest));
        }
        let (inline, rest) = &answers[0];
        report.push(format!(
            "{name}: rule {}; inline {}; at rest {}; node {}; {} orders",
            expected(row).short(),
            inline.short(),
            rest.as_ref()
                .map_or("(not a BEEF at rest)".into(), V::short),
            row["node_verdict"],
            answers.len()
        ));
    }
    println!("{}", report.join("\n"));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// =============================================================================
// The named rows
// =============================================================================

/// A parent whose every input is proven before Chronicle, carried without
/// its own proof, its output passing only under the newer era: not judged
/// at both doors, the cause naming the cure; with the parent's proof at its
/// true height, refused; the node, at the parent's true height, refuses it.
#[test]
fn an_unproven_parent_over_old_coins_with_a_newer_only_lock() {
    let shape = [
        Tx {
            inputs: vec![None],
            proven: Some(900_000),
        },
        Tx {
            inputs: vec![None],
            proven: Some(905_000),
        },
        Tx {
            inputs: vec![Some(0), Some(1)],
            proven: None,
        },
    ];
    let b = build(&shape, 2, &NEWER_ONLY);
    assert!(
        !node(&b, Some(910_000), NOW),
        "the node refuses it at the parent's true height"
    );
    let unsettled = V::NotJudged("coinEraUnsettled".into());
    assert_eq!(both(&b, Some(NOW)), (unsettled.clone(), unsettled.clone()));
    assert_eq!(both(&b, None), (unsettled.clone(), unsettled));
    let mut proven = shape.clone();
    proven[2].proven = Some(910_000);
    let b = build(&proven, 2, &NEWER_ONLY);
    assert_eq!(both(&b, Some(NOW)), (V::Refused, V::Refused));
}

/// `OP_0 OP_IF OP_VERIF OP_ENDIF OP_1`, which passes only for a coin after
/// Genesis and before Chronicle: a coin proven in the older era is taken at
/// both doors and sent by `processAction`; one proven in the newer era is
/// refused at all three; one whose creator is unproven over a coin proven
/// in the older era is not judged at both doors (the readings differ) and
/// sent by `processAction`, where the network judges it.
#[test]
fn a_lock_that_passes_for_an_older_coin_only() {
    let proven = |h| {
        [Tx {
            inputs: vec![None],
            proven: Some(h),
        }]
    };
    let older = build(&proven(700_000), 0, &OLDER_ONLY);
    assert!(node(&older, Some(700_000), NOW));
    assert_eq!(both(&older, Some(NOW)), (V::Taken, V::Taken));
    assert_eq!(doors::signer(&older, Some(NOW)), V::Taken);
    let newer = build(&proven(950_000), 0, &OLDER_ONLY);
    assert!(!node(&newer, Some(950_000), NOW));
    assert_eq!(both(&newer, Some(NOW)), (V::Refused, V::Refused));
    assert_eq!(doors::signer(&newer, Some(NOW)), V::Refused);
    let shape = [
        Tx {
            inputs: vec![None],
            proven: Some(700_000),
        },
        Tx {
            inputs: vec![Some(0)],
            proven: None,
        },
    ];
    let unproven = build(&shape, 1, &OLDER_ONLY);
    assert!(
        node(&unproven, Some(700_001), NOW),
        "mined in the older era"
    );
    assert!(!node(&unproven, None, NOW), "not mined");
    let unsettled = V::NotJudged("coinEraUnsettled".into());
    for tip in [Some(NOW), None] {
        assert_eq!(both(&unproven, tip), (unsettled.clone(), unsettled.clone()));
        assert_eq!(doors::signer(&unproven, tip), V::Other("sent".into()));
    }
}

/// An honest chain: the unproven parent spends a coin proven after
/// Chronicle and makes an output only the newer era runs: one reading,
/// taken.
#[test]
fn an_honest_chain_over_a_newer_coin_is_taken() {
    let shape = [
        Tx {
            inputs: vec![None],
            proven: Some(CHRONICLE + 5_000),
        },
        Tx {
            inputs: vec![Some(0)],
            proven: None,
        },
    ];
    let b = build(&shape, 1, &NEWER_ONLY);
    assert!(node(&b, None, NOW));
    assert_eq!(both(&b, Some(NOW)), (V::Taken, V::Taken));
}

/// An honest parent over old coins only, paying to a public key hash, which
/// reads the same in every era: taken.
#[test]
fn an_honest_parent_over_old_coins_paying_to_a_key_hash_is_taken() {
    let shape = [
        Tx {
            inputs: vec![None],
            proven: Some(700_000),
        },
        Tx {
            inputs: vec![Some(0)],
            proven: None,
        },
    ];
    let b = build(&shape, 1, &p2pkh());
    assert!(node(&b, Some(700_010), NOW));
    assert_eq!(both(&b, Some(NOW)), (V::Taken, V::Taken));
    assert_eq!(both(&b, None), (V::Taken, V::Taken));
}

/// The same payment whatever the order of its transactions on the wire: a
/// parent mined before Chronicle carried without its proof, over a coin
/// proven before Chronicle, its output passing only under the newer era.
/// Written in every order (the subject ahead of its parent, the parent
/// ahead of its own proven parent), each door answers as for the bytes
/// written parent first: not judged, the readings differ.
#[test]
fn a_payment_is_judged_alike_whatever_the_order_of_its_transactions() {
    let shape = [
        Tx {
            inputs: vec![None],
            proven: Some(900_000),
        },
        Tx {
            inputs: vec![Some(0)],
            proven: None,
        },
    ];
    let unsettled = V::NotJudged("coinEraUnsettled".into());
    assert!(!node(&build(&shape, 1, &NEWER_ONLY), Some(900_001), NOW));
    let mut wrong = Vec::new();
    for wire in orders(3) {
        let b = build_wire(&shape, 1, &NEWER_ONLY, &wire);
        for tip in [Some(NOW), None] {
            let got = both(&b, tip);
            if got != (unsettled.clone(), unsettled.clone()) {
                wrong.push(format!("order {wire:?} tip {tip:?}: {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A transaction written twice is one transaction: what the doors know of
/// a creator is never dropped or replaced by a repeat. The library takes a
/// repeat's first copy and runs it once; the doors read the payment the
/// same way. A coin proven before Chronicle with two outputs, a child
/// spending one written twice, an unproven parent spending the other and
/// the child, its output passing only under the newer era: not judged, as
/// the same bytes without the repeat.
#[test]
fn a_transaction_carried_twice_changes_nothing() {
    let p = raw_tx(
        &[([0xA0; 32], 0, Vec::new())],
        &[ANY_ERA.to_vec(), ANY_ERA.to_vec()],
    );
    let t1 = raw_tx(
        &[(id(&p), 0, Vec::new())],
        &[ANY_ERA.to_vec(), ANY_ERA.to_vec()],
    );
    let u = raw_tx(
        &[(id(&p), 1, Vec::new()), (id(&t1), 0, Vec::new())],
        &[NEWER_ONLY.to_vec(), ANY_ERA.to_vec()],
    );
    let s = raw_tx(&[(id(&u), 0, Vec::new())], &[ANY_ERA.to_vec()]);
    let bumps = [bump_of(700_000, id(&p))];
    let at = |entries: &[Entry]| Built {
        bytes: atomic(id(&s), &beef(V2, &bumps, entries)),
        input_beef: Vec::new(),
        subject: s.clone(),
        lock: NEWER_ONLY.to_vec(),
    };
    let proven = Entry::Proven(0, p.clone());
    let once = at(&[
        proven.clone(),
        Entry::Raw(t1.clone()),
        Entry::Raw(u.clone()),
        Entry::Raw(s.clone()),
    ]);
    let twice = at(&[
        proven,
        Entry::Raw(t1.clone()),
        Entry::Raw(t1),
        Entry::Raw(u),
        Entry::Raw(s.clone()),
    ]);
    assert!(!node(&once, Some(700_001), NOW), "the node refuses it");
    let unsettled = V::NotJudged("coinEraUnsettled".into());
    for tip in [Some(NOW), None] {
        assert_eq!(both(&once, tip), (unsettled.clone(), unsettled.clone()));
        assert_eq!(both(&twice, tip), both(&once, tip), "tip {tip:?}");
    }
}

// The heavy lock is sized on the LIBRARY's accounting of a straddling
// input's work (bsv-rs's), not on this crate's budget. Up to bsv-rs 0.9.14
// the library charges an unproven coin's input one run, in the spend's era;
// from 0.9.15 (Calhooon/bsv-rs#1793) it runs the input in every era the
// coin's height can lie in and charges the sum. This crate's requirement
// admits both lines, so the lock's hash count is pinned per line, each sized
// so that one input's charge fits 2^31 and two inputs' pass it. The earlier
// line's figure is removed when this repository's bsv-rs requirement moves
// to 0.9.15 or later.

/// The heavy lock's hash count up to bsv-rs 0.9.14: one run of about
/// 1.2e9 units per input (300 hashes of 3,999,900 bytes).
const HEAVY_HASHES_TO_0_9_14: usize = 300;
/// The heavy lock's hash count from bsv-rs 0.9.15: an input whose coin
/// straddles Chronicle is charged two runs of about 0.6e9 units each.
const HEAVY_HASHES_FROM_0_9_15: usize = 150;

/// A lock that passes in every era a door runs; on the library's line, one
/// input of it is charged inside a transaction's total of 2^31 and two of
/// them pass it.
fn heavy_lock() -> Vec<u8> {
    let hashes = if support::library_line::judges_every_era() {
        HEAVY_HASHES_FROM_0_9_15
    } else {
        HEAVY_HASHES_TO_0_9_14
    };
    let mut s = vec![0x51, 0x03];
    s.extend_from_slice(&3_999_900u32.to_le_bytes()[..3]);
    s.push(0x80);
    for _ in 0..hashes {
        s.extend_from_slice(&[0x76, 0xa8, 0x75]);
    }
    s.extend_from_slice(&[0x75, 0x51]);
    s
}

/// A payment whose subject spends `n` outputs locked by [`heavy_lock`]
/// (lock time `lock_time`, every sequence `sequence`).
fn heavy_payment(n: usize, lock_time: u32, sequence: u32) -> Built {
    let g = raw_tx(
        &[([0xA0; 32], 0, Vec::new())],
        &[ANY_ERA.to_vec(), ANY_ERA.to_vec()],
    );
    let p = raw_tx(&[(id(&g), 0, Vec::new())], &vec![heavy_lock(); n]);
    let mut x = 1u32.to_le_bytes().to_vec();
    varint(n as u64, &mut x);
    for vout in 0..n as u32 {
        x.extend_from_slice(&id(&p));
        x.extend_from_slice(&vout.to_le_bytes());
        x.push(0);
        x.extend_from_slice(&sequence.to_le_bytes());
    }
    varint(1, &mut x);
    x.extend_from_slice(&1_000u64.to_le_bytes());
    varint(1, &mut x);
    x.push(0x51);
    x.extend_from_slice(&lock_time.to_le_bytes());
    let bumps = [bump_of(900_000, id(&g))];
    let entries = [Entry::Proven(0, g), Entry::Raw(p), Entry::Raw(x.clone())];
    Built {
        bytes: atomic(id(&x), &beef(V2, &bumps, &entries)),
        input_beef: Vec::new(),
        subject: x,
        lock: heavy_lock(),
    }
}

fn timed(b: &Built) -> ((V, V), std::time::Duration) {
    let t = std::time::Instant::now();
    let v = both(b, Some(NOW));
    (v, t.elapsed())
}

/// The other readings of a transaction are inside its work budget, and run
/// only for a payment the verifier's own pass has not refused: a
/// transaction past its total is not judged, and one not final is refused
/// for that, no reading run.
#[test]
fn the_other_readings_are_inside_the_transactions_work_budget() {
    let budget = V::NotJudged("workBudget".into());
    let (one, t_one) = timed(&heavy_payment(1, 0, u32::MAX));
    assert_eq!(one, (V::Taken, V::Taken));
    let (six, t_six) = timed(&heavy_payment(6, 0, u32::MAX));
    assert_eq!(six, (budget.clone(), budget));
    let (late, t_late) = timed(&heavy_payment(6, NOW + 100, 0xFFFF_FFFE));
    println!("one input {t_one:?}; six inputs {t_six:?}; six, not final {t_late:?}");
    assert!(
        matches!(&late.0, V::Other(c) if c == "ERR_NOT_FINAL")
            && matches!(&late.1, V::Other(c) if c == "ERR_NOT_FINAL"),
        "{late:?}"
    );
    assert!(
        t_six < t_one * 2,
        "six inputs past the total cost {t_six:?}, one input {t_one:?}"
    );
    assert!(
        t_late < t_one / 2,
        "a transaction not final cost {t_late:?}, one heavy input {t_one:?}"
    );
}

// =============================================================================
// The property
// =============================================================================

/// An unproven parent over a coin proven at `floor` (and, with `newer`, a
/// second coin proven at that height), its true height anywhere in its
/// interval on both sides of each boundary, at tips on both sides of each
/// boundary: a door never takes what the node, at the true height, refuses;
/// never answers "refused" for what the node takes at some height in the
/// interval; and takes every case whose interval touches one era where the
/// node takes it. `processAction`'s judgment of the same spend refuses it
/// where a door refuses it and sends what a door does not judge. Each case
/// is also written in every order of its transactions, with each written
/// twice, and with its prefix written again: the verdict never moves.
/// Without a newer coin, each case is also built with its floor given by a
/// transaction a BUMP carries over the coin proven at `floor`, written with
/// its BUMP named and without, in every order, the at-rest door also read
/// 13 bytes at a time: the verdict never moves; `processAction` answers as
/// a door answers the bundle it judges (cut to the subject's ancestry by
/// the library, which keeps no BUMP an entry does not name).
#[test]
fn a_coin_of_any_true_height_in_its_interval() {
    let chain = ChainParams::mainnet();
    let floors = [
        GENESIS,
        GENESIS + 1,
        CHRONICLE - 2,
        CHRONICLE - 1,
        CHRONICLE,
        CHRONICLE + 1,
    ];
    let newers = [
        None,
        Some(CHRONICLE - 1),
        Some(CHRONICLE),
        Some(CHRONICLE + 3),
    ];
    let tips = [CHRONICLE - 2, CHRONICLE - 1, CHRONICLE, NOW];
    let locks: [(&str, Vec<u8>); 4] = [
        ("newer only", NEWER_ONLY.to_vec()),
        ("older only", OLDER_ONLY.to_vec()),
        ("any era", ANY_ERA.to_vec()),
        ("key hash", p2pkh()),
    ];
    let mut cases = 0;
    let mut orders_run = 0;
    let mut wrong = Vec::new();
    for floor in floors {
        for newer in newers {
            let mut shape = vec![Tx {
                inputs: vec![None],
                proven: Some(floor),
            }];
            if let Some(n) = newer {
                shape.push(Tx {
                    inputs: vec![None],
                    proven: Some(n),
                });
            }
            let low = floor.max(newer.unwrap_or(0));
            shape.push(Tx {
                inputs: (0..shape.len()).map(Some).collect(),
                proven: None,
            });
            let coin = shape.len() - 1;
            for tip in tips {
                if tip < low {
                    continue;
                }
                for (lname, lock) in &locks {
                    let b = build(&shape, coin, lock);
                    // The coin's true heights: both sides of each boundary
                    // inside [low, tip], and not mined (the node's tip
                    // plus one).
                    let mut heights: Vec<Option<u32>> =
                        [low, GENESIS, CHRONICLE - 1, CHRONICLE, tip]
                            .into_iter()
                            .filter(|h| (low..=tip).contains(h))
                            .map(Some)
                            .collect();
                    heights.push(None);
                    let node_says: Vec<bool> = heights.iter().map(|h| node(&b, *h, tip)).collect();
                    let one_era =
                        (low >= chain.chronicle_height) == (tip + 1 >= chain.chronicle_height);
                    let in_order = both(&b, Some(tip));
                    // Every order of the payment's transactions, and the
                    // payment with each one written twice: one verdict.
                    let n = shape.len() + 1;
                    let mut wires = orders(n);
                    wires.push(repeated(&(0..n).collect::<Vec<_>>()));
                    wires.push(repeated(&(0..n).rev().collect::<Vec<_>>()));
                    wires.push(prefix_again(&(0..n).collect::<Vec<_>>()));
                    for wire in &wires {
                        orders_run += 1;
                        let other = both(&build_wire(&shape, coin, lock, wire), Some(tip));
                        if other != in_order {
                            wrong.push(format!(
                                "floor {floor} newer {newer:?} tip {tip} lock {lname}: \
                                 order {wire:?} {other:?}, in order {in_order:?}"
                            ));
                        }
                    }
                    let signed = doors::signer(&b, Some(tip));
                    if signed != signer_of(&in_order.1) {
                        wrong.push(format!(
                            "floor {floor} newer {newer:?} tip {tip} lock {lname}: \
                             processAction {signed:?}, the doors {in_order:?}"
                        ));
                    }
                    // The floor through a transaction a BUMP carries, its
                    // BUMP named by its entry and not, over a coin proven a
                    // block before it (after Genesis: run where unnamed).
                    if newer.is_none() && floor > GENESIS {
                        let carried = [
                            Tx {
                                inputs: vec![None],
                                proven: Some(floor - 1),
                            },
                            Tx {
                                inputs: vec![Some(0)],
                                proven: Some(floor),
                            },
                            Tx {
                                inputs: vec![Some(1)],
                                proven: None,
                            },
                        ];
                        let all: Vec<usize> = (0..4).collect();
                        for unnamed in [&[][..], &[1][..]] {
                            let mut wires = orders(4);
                            wires.push(prefix_again(&all));
                            for wire in &wires {
                                orders_run += 1;
                                let c = build_named(&carried, 2, lock, wire, unnamed);
                                let other = (
                                    doors::inline(&c, Some(tip), true),
                                    doors::at_rest(&c, Some(tip)),
                                );
                                let small = doors::at_rest_in(&c, Some(tip), 13);
                                if other != in_order || small != in_order.1 {
                                    wrong.push(format!(
                                        "floor {floor} tip {tip} lock {lname}: carried, \
                                         unnamed {unnamed:?} order {wire:?} {other:?}, \
                                         small reads {small:?}, in order {in_order:?}"
                                    ));
                                }
                            }
                            // The signer judges its bundle as the library
                            // cuts it to the subject's ancestry, which keeps
                            // no BUMP an entry does not name: X unnamed is
                            // then unproven there, as at a door.
                            let c = build_named(&carried, 2, lock, &all, unnamed);
                            let signed = doors::signer(&c, Some(tip));
                            let judged = if unnamed.is_empty() {
                                in_order.1.clone()
                            } else {
                                let mut cut = carried.clone();
                                cut[1].proven = None;
                                doors::at_rest(&build(&cut, 2, lock), Some(tip))
                            };
                            if signed != signer_of(&judged) {
                                wrong.push(format!(
                                    "floor {floor} tip {tip} lock {lname}: carried, \
                                     unnamed {unnamed:?}: processAction {signed:?}, \
                                     at rest on its bundle {judged:?}"
                                ));
                            }
                        }
                    }
                    for (door, got) in [("inline", in_order.0), ("at rest", in_order.1)] {
                        cases += 1;
                        let at =
                            format!("floor {floor} newer {newer:?} tip {tip} lock {lname} {door}");
                        if got == V::Taken && node_says.iter().any(|t| !t) {
                            wrong.push(format!(
                                "{at}: taken where the node refuses at a true height"
                            ));
                        }
                        if got == V::Refused && node_says.iter().any(|t| *t) {
                            wrong.push(format!(
                                "{at}: refused where the node takes at a true height"
                            ));
                        }
                        if one_era && node_says.iter().all(|t| *t) && got != V::Taken {
                            wrong.push(format!(
                                "{at}: one era, the node takes, the door says {}",
                                got.short()
                            ));
                        }
                    }
                }
            }
        }
    }
    println!("{cases} cases; {orders_run} payments written in another order");
    assert!(
        wrong.is_empty(),
        "{} of {cases}:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The seed of the shuffled orders below, named so a run can be repeated.
const ORDER_SEED: u64 = 0x0084_0841_6A5D_C0DE;

/// A payment of many transactions (three proven, all before Chronicle or
/// one after it, eight unproven spending them and each other) written in forty
/// orders shuffled from [`ORDER_SEED`], with each lock: the verdict at
/// each door is the verdict of the bytes written parent first. Then the
/// same with a fourth proven transaction, spending the first, written with
/// its BUMP named and without, in twenty orders each.
#[test]
fn a_payment_of_many_transactions_in_shuffled_orders() {
    let mut state = ORDER_SEED;
    let mut next = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % below as u64) as usize
    };
    let mut shape = Vec::new();
    // Each unproven transaction spends one or two outputs no other spends;
    // the last spends every one left, so each is the subject's ancestor.
    let mut unspent: Vec<usize> = vec![0, 1, 2];
    for k in 3..11 {
        let take = if k == 10 {
            unspent.len()
        } else {
            1 + next(2).min(unspent.len() - 1)
        };
        let mut inputs = Vec::new();
        for _ in 0..take {
            inputs.push(Some(unspent.remove(next(unspent.len()))));
        }
        shape.push(inputs);
        unspent.push(k);
    }
    let mut wrong = Vec::new();
    let mut runs = 0;
    // The proven three all before Chronicle (the coin's readings differ
    // under the newer-only lock), or one after it (one reading).
    for heights in [
        [700_000, 800_000, CHRONICLE - 10],
        [700_000, CHRONICLE - 10, CHRONICLE + 10],
    ] {
        let mut txs: Vec<Tx> = heights
            .iter()
            .map(|h| Tx {
                inputs: vec![None],
                proven: Some(*h),
            })
            .collect();
        txs.extend(shape.iter().map(|inputs| Tx {
            inputs: inputs.clone(),
            proven: None,
        }));
        let coin = txs.len() - 1;
        let n = txs.len() + 1;
        for (lname, lock) in [
            ("newer only", NEWER_ONLY.to_vec()),
            ("any era", ANY_ERA.to_vec()),
        ] {
            for tip in [Some(NOW), Some(CHRONICLE - 1), None] {
                let in_order = both(&build(&txs, coin, &lock), tip);
                for _ in 0..40 {
                    let mut wire: Vec<usize> = (0..n).collect();
                    for i in (1..n).rev() {
                        wire.swap(i, next(i + 1));
                    }
                    runs += 1;
                    let got = both(&build_wire(&txs, coin, &lock, &wire), tip);
                    if got != in_order {
                        wrong.push(format!(
                            "proven {heights:?} lock {lname} tip {tip:?} order {wire:?}: \
                             {got:?}, in order {in_order:?}"
                        ));
                    }
                }
                println!("proven {heights:?} lock {lname} tip {tip:?}: {in_order:?}");
            }
        }
    }
    // A fourth proven transaction a BUMP carries, spending the first's
    // output, written with its BUMP named and without: the unproven ones
    // spend it in the first's place. Each shuffle at both doors and at rest
    // read 13 bytes at a time, as the bytes written parent first and named.
    let mut carried_shape = Vec::new();
    let mut unspent: Vec<usize> = vec![3, 1, 2];
    for k in 4..12 {
        let take = if k == 11 {
            unspent.len()
        } else {
            1 + next(2).min(unspent.len() - 1)
        };
        let mut inputs = Vec::new();
        for _ in 0..take {
            inputs.push(Some(unspent.remove(next(unspent.len()))));
        }
        carried_shape.push(inputs);
        unspent.push(k);
    }
    for heights in [
        [700_000, 800_000, CHRONICLE - 10],
        [700_000, CHRONICLE - 10, CHRONICLE + 10],
    ] {
        let mut txs: Vec<Tx> = heights
            .iter()
            .map(|h| Tx {
                inputs: vec![None],
                proven: Some(*h),
            })
            .collect();
        txs.push(Tx {
            inputs: vec![Some(0)],
            proven: Some(heights[0] + 1_000),
        });
        txs.extend(carried_shape.iter().map(|inputs| Tx {
            inputs: inputs.clone(),
            proven: None,
        }));
        let coin = txs.len() - 1;
        let n = txs.len() + 1;
        for (lname, lock) in [
            ("newer only", NEWER_ONLY.to_vec()),
            ("older only", OLDER_ONLY.to_vec()),
            ("any era", ANY_ERA.to_vec()),
        ] {
            for tip in [Some(NOW), Some(CHRONICLE - 1), None] {
                let in_order = both(&build(&txs, coin, &lock), tip);
                for _ in 0..20 {
                    let mut wire: Vec<usize> = (0..n).collect();
                    for i in (1..n).rev() {
                        wire.swap(i, next(i + 1));
                    }
                    for unnamed in [&[][..], &[3][..]] {
                        runs += 1;
                        let b = build_named(&txs, coin, &lock, &wire, unnamed);
                        let got = both(&b, tip);
                        let small = doors::at_rest_in(&b, tip, 13);
                        if got != in_order || small != in_order.1 {
                            wrong.push(format!(
                                "carried, proven {heights:?} lock {lname} tip {tip:?} \
                                 unnamed {unnamed:?} order {wire:?}: {got:?}, small reads \
                                 {small:?}, in order {in_order:?}"
                            ));
                        }
                    }
                }
                println!("carried, proven {heights:?} lock {lname} tip {tip:?}: {in_order:?}");
            }
        }
    }
    println!("{runs} shuffled orders, seed {ORDER_SEED:#x}");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
