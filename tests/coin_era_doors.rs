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
//! - `a_coin_of_any_true_height_in_its_interval`: the property over the
//!   coin's true height on both sides of each boundary, with and without a
//!   newer proven coin under its creator.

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

// =============================================================================
// Verdicts
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum V {
    Taken,
    Refused,
    NotJudged(String),
}

impl V {
    pub fn of_error(e: &Error) -> Self {
        match e {
            Error::Refused { data, .. } => match data["code"].as_str() {
                Some("ERR_SPEND_REFUSED") => V::Refused,
                Some("ERR_NOT_JUDGED") => {
                    V::NotJudged(data["cause"].as_str().unwrap_or("").to_string())
                }
                other => panic!("a refusal this test does not expect: {other:?} ({e})"),
            },
            other => panic!("a door's error this test does not expect: {other}"),
        }
    }

    fn short(&self) -> String {
        match self {
            V::Taken => "taken".into(),
            V::Refused => "refused".into(),
            V::NotJudged(c) => format!("not judged ({c})"),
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
    /// The judged spend: the subject, its one input spending `coin`'s output
    /// 0 locked by `lock`.
    pub subject: Vec<u8>,
    pub lock: Vec<u8>,
}

/// A BEEF of `shape`, every transaction's output 0 locked by `ANY_ERA` but
/// `coin`'s, locked by `lock`; the subject spends `coin`'s output 0 and is
/// unproven. A transaction with no input spends a coin from outside the
/// BEEF (it is then proven by the shapes that build it).
pub fn build(shape: &[Tx], coin: usize, lock: &[u8]) -> Built {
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
                entries.push(Entry::Proven(bumps.len() as u64 - 1, raw));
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
    entries.push(Entry::Raw(subject.clone()));
    let bundle = beef(V2, &bumps, &entries);
    Built {
        bytes: atomic(id(&subject), &bundle),
        subject,
        lock: lock.to_vec(),
    }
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
        // A lock that passes for a coin after Genesis and fails for one
        // after Chronicle: under the standard word every opcode the newer
        // era adds is refused, or a discouraged NOP, for an older coin, so
        // no lock passes only for the older coin.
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
    assert_eq!(rows.len(), 9);
    let mut wrong = Vec::new();
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let shape = row["beef"].as_array().unwrap();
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
        let interval = coin_era::interval(coin, tip, &chain);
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

/// What the doors answer for the three rows whose hypothesis does not hold
/// (the door's held tip behind the node's), with the tip never older than
/// the payment's own proofs.
fn pinned(name: &str) -> V {
    match name {
        // The proof at Chronicle's height lifts the door's tip to it: one
        // reading, after Chronicle, as the node's.
        "coin-era-c2-tip-lag" => V::Taken,
        // The door's tip is the payment's own proof's height; the node's is
        // past Chronicle. One reading at the door, before Chronicle.
        "lag-taken" => V::Taken,
        "lag-refused" => V::Refused,
        other => panic!("not a row outside the hypothesis: {other}"),
    }
}

#[test]
fn the_stacks_coin_era_vectors_through_both_doors() {
    let file = vectors();
    let rows = file["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 9);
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
        let (lock, built_as) = match lock_for(&judgment) {
            Some(l) => (l, "exact"),
            // `lag-taken` alone: its one reading at the door is after
            // Genesis, so a lock that passes there and after Chronicle
            // reads the same at the door; the node's verdict differs.
            None if name == "lag-taken" => (ANY_ERA.to_vec(), "after Genesis and after"),
            None => panic!("{name}: the row's judgment {judgment:?} cannot be built"),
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
        let b = build(&shape, coin, &lock);
        let inline = doors::inline(&b, tip, !no_floor);
        let rest = if no_floor {
            None
        } else {
            Some(doors::at_rest(&b, tip))
        };
        let want = if hypothesis {
            expected(row)
        } else {
            pinned(name)
        };
        report.push(format!(
            "{name}: lock {built_as}; rule {}; inline {}; at rest {}; node {}",
            expected(row).short(),
            inline.short(),
            rest.as_ref()
                .map_or("(not a BEEF at rest)".into(), V::short),
            row["node_verdict"]
        ));
        for (door, got) in [("inline", Some(&inline)), ("at rest", rest.as_ref())] {
            let Some(got) = got else { continue };
            if *got != want {
                wrong.push(format!(
                    "{name} {door}: {} where {} is wanted",
                    got.short(),
                    want.short()
                ));
            }
            if hypothesis
                && row["node_verdict"] == "fail"
                && *got == V::Taken
                && built_as == "exact"
            {
                wrong.push(format!("{name} {door}: taken where the node fails"));
            }
        }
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

// =============================================================================
// The property
// =============================================================================

/// An unproven parent over a coin proven at `floor` (and, with `newer`, a
/// second coin proven at that height), its true height anywhere in its
/// interval on both sides of each boundary, at tips on both sides of each
/// boundary: a door never takes what the node, at the true height, refuses;
/// never answers "refused" for what the node takes at some height in the
/// interval; and takes every case whose interval touches one era where the
/// node takes it.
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
    let locks: [(&str, Vec<u8>); 3] = [
        ("newer only", NEWER_ONLY.to_vec()),
        ("any era", ANY_ERA.to_vec()),
        ("key hash", p2pkh()),
    ];
    let mut cases = 0;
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
                    for (door, got) in [
                        ("inline", doors::inline(&b, Some(tip), true)),
                        ("at rest", doors::at_rest(&b, Some(tip))),
                    ] {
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
    println!("{cases} cases");
    assert!(
        wrong.is_empty(),
        "{} of {cases}:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
