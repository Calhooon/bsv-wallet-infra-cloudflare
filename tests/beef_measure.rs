//! A BEEF is measured before it is parsed (`door::beef_measure`).
//!
//! A counting global allocator charges every block its size plus 16 bytes (at
//! least what a wasm32 block costs its allocator; a native type is at least as
//! large as its wasm32 form), and these tests hold:
//!
//! 1. the estimate at or over the measured heap of `Beef::from_binary` and
//!    `Beef::sort_txs` on every family of `support/beef_shapes.rs` at sizes
//!    from 10 KB to 1.5 MB and at the payment figure, the BUMP families at
//!    the sizes between, on random valid BEEFs (V1, V2, AtomicBEEF), on a
//!    pair merged as processAction merges it, and just past each growth of
//!    the reader's tables on BEEFs of many BUMPs and of one (their leaves
//!    hashes, txids or duplicates) and of many minimal transactions, with the
//!    largest of each shape the door admits;
//! 2. each door's request under the ceiling, through the steps the Worker takes
//!    for it: the body, the JSON-RPC parse, the argument's clone and decode,
//!    then, for `internalizeAction`, the measure, the parse, its clone and
//!    `verify_valid`, and the Extended Format conversion of the broadcast; for
//!    `processAction`, the measure, the signed transaction's parse, the merge
//!    into the stored BEEF and the conversion. Each family at the body bound,
//!    the largest one the measure admits, and the largest one the measure
//!    admits within the payment figure;
//! 3. the refusal's wire shape, the same as a BEEF the parser refuses;
//! 4. with `BEEF_MEASURE_ROWS` naming a JSONL file of stored requests
//!    (`txid`, `raw_tx`, `input_beef` in hex), every row admitted as each
//!    caller builds it, and the estimate over the measured parse;
//! 5. every varint read at the decoder's 64 bits, and every BEEF the library
//!    reads (generated and mutated) read whole by the measure, its estimate
//!    over the parse;
//! 6. every answer that carries bytes (`createAction`'s, filled and not,
//!    `listOutputs`', `findProvenTxReqs`', `processAction`'s,
//!    `internalizeAction`'s, and the text-carrying `listActions`' and
//!    `getBeefForTxid`'s) under the ceiling at the response bound, from the
//!    method's result to the signed response; the sign-later answer's own
//!    cases;
//! 7. processAction's reading of a signed transaction's outputs reserves no
//!    more than its bytes back, and reads every stored transaction.
//!
//! Each thread keeps its own counters, so a measurement counts its own
//! thread's blocks alone, never the harness's or another test's.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use bsv_sdk::transaction::{Beef, Transaction};
use rust_wallet_infra::beef_at_rest::{parse_internalize_params, InternalizeParams};
use rust_wallet_infra::dispatch::{answer, create_action_answer, MAX_FILLED_RESPONSE_BYTES};
use rust_wallet_infra::door::beef_measure::{
    admit_beef, estimate, estimate_tx, measure, measure_tx, BEEF_TOO_LARGE, BEEF_UNREADABLE,
    PARSE_BUDGET, TX_TOO_LARGE,
};
use rust_wallet_infra::door::bounds::{bound_response, MAX_JSON_BODY_BYTES, MAX_RESPONSE_BYTES};
use rust_wallet_infra::door::errors::{public_parts, rpc_error};
use rust_wallet_infra::door::payment::DEFAULT_MAX_PAYMENT_BYTES;
use rust_wallet_infra::json_rpc::{raw, JsonRpcRequest};
use rust_wallet_infra::services::arcade::beef_to_ef_batch;
use rust_wallet_infra::storage::internalize_action::parse_inline_beef;
use rust_wallet_infra::storage::process_action::{admit_signed_tx, parse_output_scripts};
use rust_wallet_infra::types::{
    StorageCreateActionResult, StorageCreateTransactionInput, StorageProcessActionArgs,
};
use serde_json::json;

#[path = "support/beef_shapes.rs"]
mod shapes;
use shapes::*;

thread_local! {
    // This thread's live heap and its peak (signed: a thread may free a block
    // another allocated).
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

/// Charge `delta` bytes to this thread's live heap and raise its peak.
fn charge(delta: isize) {
    let _ = LIVE.try_with(|live| {
        let now = live.get() + delta;
        live.set(now);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
    });
}

/// What each block is charged over its size.
const BLOCK_OVERHEAD: usize = 16;

struct Counting;

// SAFETY: every call forwards to `System` with the caller's own layout and pointer; the
// counters are only arithmetic beside it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as is.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            charge((layout.size() + BLOCK_OVERHEAD) as isize);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: forwarded as is.
        unsafe { System.dealloc(p, layout) };
        charge(-((layout.size() + BLOCK_OVERHEAD) as isize));
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The peak growth of this thread's live heap while `f` runs, over the level
/// at its entry.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.with(Cell::get);
    PEAK.with(|peak| peak.set(base));
    let out = f();
    (out, (PEAK.with(Cell::get) - base) as usize)
}

fn mib(n: impl Into<u64>) -> f64 {
    n.into() as f64 / (1024.0 * 1024.0)
}

/// The heap of the parse the estimate bounds.
fn parse_peak(bytes: &[u8]) -> (bool, usize) {
    peak_of(|| match Beef::from_binary(bytes) {
        Ok(mut beef) => {
            beef.sort_txs();
            true
        }
        Err(_) => false,
    })
}

/// The heap of processAction's merge: the stored BEEF parsed, the signed
/// transaction merged in, the whole sorted.
fn merge_peak(stored: &[u8], raw: &[u8]) -> usize {
    peak_of(|| {
        let mut beef = Beef::from_binary(stored).expect("the stored BEEF parses");
        beef.merge_raw_tx(raw.to_vec(), None)
            .expect("the signed transaction merges");
        beef.sort_txs();
    })
    .1
}

/// The families made of BUMPs (`support/beef_shapes.rs`).
const BUMP_FAMILIES: [usize; 8] = [7, 8, 14, 17, 18, 19, 20, 21];

/// Hold the estimate of `bytes` at or over its parse's heap; the estimate
/// over the heap.
fn bounded(name: &str, bytes: &[u8]) -> f64 {
    let m = measure(bytes);
    assert!(m.readable, "{name}: the measure reads the whole BEEF");
    let (parsed, peak) = parse_peak(bytes);
    assert!(parsed, "{name}: the BEEF parses");
    let est = estimate(&m.counts);
    println!(
        "{name} ({} bytes): parse {:.2} MiB, estimate {:.2} MiB ({:.2}x)",
        bytes.len(),
        mib(peak as u64),
        mib(est),
        est as f64 / peak as f64
    );
    assert!(
        est >= peak as u64,
        "{name} at {} bytes: the estimate {est} and the parse's {peak}",
        bytes.len()
    );
    est as f64 / peak as f64
}

/// The estimate is at or over the parse's heap on every family and size.
#[test]
fn the_estimate_bounds_the_parse() {
    let mut worst = f64::MAX;
    let mut target = 10_000f64;
    while target < 1_600_000.0 {
        for (name, bytes) in families(target as usize) {
            worst = worst.min(bounded(name, &bytes));
        }
        target *= 1.7;
    }
    // Each family as large as the payment figure holds, and the BUMP families
    // at the sizes between.
    let figure = DEFAULT_MAX_PAYMENT_BYTES as usize;
    for k in 0..FAMILIES {
        let (name, bytes) = family_within(k, figure);
        worst = worst.min(bounded(name, &bytes));
    }
    for k in BUMP_FAMILIES {
        for target in [100_000, 200_000, 262_144, 400_000, 500_000] {
            let (name, bytes) = family(k, target);
            if bytes.len() <= figure {
                worst = worst.min(bounded(name, &bytes));
            }
        }
    }
    let mut rng = Rng(0x00be_ef00);
    for k in 0..300 {
        let bytes = random_beef(&mut rng, if k % 5 == 0 { 2_000 } else { 150 });
        let m = measure(&bytes);
        assert!(m.readable, "random BEEF {k}: the measure reads it");
        let (parsed, peak) = parse_peak(&bytes);
        assert!(parsed, "random BEEF {k} parses");
        let est = estimate(&m.counts);
        assert!(
            est >= peak as u64,
            "random BEEF {k} ({} bytes): the estimate {est} is under the parse's {peak}",
            bytes.len()
        );
        worst = worst.min(est as f64 / peak as f64);
    }
    // processAction's pair: a stored BEEF and a signed transaction of each shape.
    let parent = root(&[25; 600], 0);
    let pid = id(&parent);
    let stored = beef(V2, &[bump_of(1, pid)], &[Entry::Proven(0, parent)]);
    let signed: Vec<Vec<u8>> = vec![
        tx(
            &(0..600)
                .map(|k| In {
                    txid: pid,
                    vout: k,
                    script: 107,
                })
                .collect::<Vec<_>>(),
            &[25],
            0,
        ),
        tx(
            &[In {
                txid: pid,
                vout: 0,
                script: 107,
            }],
            &vec![0; 50_000],
            0,
        ),
        tx(
            &[In {
                txid: pid,
                vout: 0,
                script: 300_000,
            }],
            &[25],
            0,
        ),
    ];
    for raw in &signed {
        let est = estimate(&measure(&stored).counts.with_tx(measure_tx(raw).0));
        let peak = merge_peak(&stored, raw);
        assert!(
            est >= peak as u64,
            "a merged pair: the estimate {est} is under the merge's {peak}"
        );
        worst = worst.min(est as f64 / peak as f64);
    }
    println!("the estimate over the parse: at least {worst:.2}x");
}

/// The JSON-RPC body of `internalizeAction` with `tx` as hex, or as an array of bytes.
fn internalize_body(beef: &[u8], as_array: bool) -> Vec<u8> {
    let tx = if as_array {
        json!(beef)
    } else {
        json!(hex::encode(beef))
    };
    serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "method": "internalizeAction", "id": 1,
        "params": [{"identityKey": "02aa"}, {
            "tx": tx,
            "outputs": [{"outputIndex": 0, "protocol": "basket insertion", "insertionRemittance": {"basket": "b"}}],
            "description": "a payment"
        }]
    }))
    .unwrap()
}

/// The JSON-RPC body of `processAction` with the signed transaction as an array of bytes.
fn process_body(raw: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "method": "processAction", "id": 1,
        "params": [{"identityKey": "02aa"}, {
            "isNewTx": true, "isSendWith": false, "isNoSend": false, "isDelayed": false,
            "reference": "r", "txid": hex::encode(id(raw).iter().rev().copied().collect::<Vec<u8>>()),
            "rawTx": raw, "sendWith": []
        }]
    }))
    .unwrap()
}

/// What a door did with the request.
#[derive(Debug, PartialEq)]
enum Outcome {
    Refused(String),
    Parsed,
}

/// The peak of `internalizeAction`'s inline door on `body`.
fn internalize_peak(body: &[u8]) -> (Outcome, usize) {
    peak_of(|| {
        let request_body = body.to_vec(); // the body as the BRC-31 layer hands it over
        let rpc: JsonRpcRequest = serde_json::from_slice(&request_body).expect("the body parses");
        let params = rpc.params;
        let InternalizeParams::Inline(args) =
            parse_internalize_params(&params).expect("the args parse")
        else {
            panic!("an inline BEEF")
        };
        let outcome = match parse_inline_beef(&args.tx) {
            Err(e) => Outcome::Refused(public_parts(&e).1),
            Ok(beef) => {
                let mut clone = beef.clone();
                let _ = clone.verify_valid(false);
                drop((clone, beef));
                // The broadcast: Arcade's Extended Format conversion of the same bytes.
                let _ = beef_to_ef_batch(&hex::encode(&args.tx));
                Outcome::Parsed
            }
        };
        drop((request_body, params, args));
        outcome
    })
}

/// The peak of `processAction` on `body`, `stored` the BEEF createAction stored.
fn process_peak(body: &[u8], stored: &[u8]) -> (Outcome, usize) {
    peak_of(|| {
        let request_body = body.to_vec();
        let stored_hex = hex::encode(stored); // the row's `hex(input_beef)`
        let rpc: JsonRpcRequest = serde_json::from_slice(&request_body).expect("the body parses");
        let params = rpc.params;
        let args: StorageProcessActionArgs =
            serde_json::from_value(params[1].clone()).expect("the args parse");
        let raw = args.raw_tx.as_deref().expect("a signed transaction");
        let input_beef = hex::decode(&stored_hex).unwrap();
        let outcome = match admit_signed_tx(raw, Some(&input_beef)) {
            Err(e) => Outcome::Refused(public_parts(&e).1),
            Ok(()) => {
                // The local script check's parse, then the merge and the conversion.
                drop(Transaction::from_binary(raw));
                let mut beef = Beef::from_binary(&input_beef).expect("the stored BEEF parses");
                beef.merge_raw_tx(raw.to_vec(), None)
                    .expect("the signed transaction merges");
                let merged = hex::encode(beef.to_binary().expect("the merged BEEF is written"));
                drop(beef);
                let _ = beef_to_ef_batch(&merged);
                Outcome::Parsed
            }
        };
        drop((request_body, stored_hex, params, args, input_beef));
        outcome
    })
}

/// The ceiling a request's peak is held under (native, every block charged its
/// overhead): the isolate's 128 MB less what the runtime, the module and the
/// body's own JavaScript copy hold.
const REQUEST_CEILING: usize = 96 * 1024 * 1024;

/// The largest BEEF of a family the measure admits: a search on the family's size.
fn largest_admitted(family_k: usize, wrap: impl Fn(&[u8]) -> Vec<u8>) -> Option<Vec<u8>> {
    let admitted = |target: usize| -> Option<Vec<u8>> {
        let bytes = wrap(&family(family_k, target).1);
        admit_beef(&bytes).ok().map(|_| bytes)
    };
    let (mut lo, mut hi) = (2_000usize, 2 * 1024 * 1024);
    admitted(lo)?;
    while hi - lo > lo / 50 {
        let mid = (lo + hi) / 2;
        if admitted(mid).is_some() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    admitted(lo)
}

/// An AtomicBEEF of `beef` (its subject a placeholder: the measure and the parse do not look).
fn atomic_of(beef: &[u8]) -> Vec<u8> {
    if beef.starts_with(&ATOMIC.to_le_bytes()) {
        return beef.to_vec();
    }
    atomic([0x11; 32], beef)
}

/// internalizeAction: each family at the body bound is refused before its
/// parse (or, made of few large elements, parsed), and the largest each family
/// admits is parsed, all under the ceiling.
#[test]
fn the_inline_door_holds_its_request_under_the_ceiling() {
    let at_bound = (MAX_JSON_BODY_BYTES as usize - 1024) / 2;
    let mut worst_admitted = 0usize;
    for k in 0..FAMILIES {
        // The family filled as near the body bound as it goes.
        let mut target = at_bound;
        let (name, bytes, body) = loop {
            let (name, bytes) = family(k, target);
            let bytes = atomic_of(&bytes);
            let body = internalize_body(&bytes, false);
            if body.len() as u64 <= MAX_JSON_BODY_BYTES {
                break (name, bytes, body);
            }
            target -= target / 100;
        };
        let (outcome, peak) = internalize_peak(&body);
        println!(
            "internalize, {name} at the body bound ({} bytes): {outcome:?}, peak {:.1} MiB",
            bytes.len(),
            mib(peak as u64)
        );
        // Refused before its parse, or (a family of few large elements) parsed:
        // either way within the ceiling.
        assert!(
            outcome == Outcome::Refused(BEEF_TOO_LARGE.to_string()) || outcome == Outcome::Parsed,
            "{name}: {outcome:?}"
        );
        assert!(
            peak <= REQUEST_CEILING,
            "{name}: the request held {:.1} MiB",
            mib(peak as u64)
        );

        let largest = largest_admitted(k, atomic_of).expect("a small one is admitted");
        for as_array in [false, true] {
            if as_array && largest.len() > 1_000_000 {
                continue; // the array form carries at most a million bytes
            }
            let (outcome, peak) = internalize_peak(&internalize_body(&largest, as_array));
            println!(
                "internalize, {name}, the largest admitted ({} bytes, estimate {:.1} MiB{}): {outcome:?}, peak {:.1} MiB",
                largest.len(),
                mib(estimate(&measure(&largest).counts)),
                if as_array { ", tx as an array" } else { "" },
                mib(peak as u64)
            );
            assert_eq!(outcome, Outcome::Parsed);
            assert!(
                peak <= REQUEST_CEILING,
                "{name}: an admitted request held {:.1} MiB",
                mib(peak as u64)
            );
            worst_admitted = worst_admitted.max(peak);
        }
    }
    println!(
        "internalize: the largest admitted request held {:.1} MiB",
        mib(worst_admitted as u64)
    );
}

/// A payment a door reads is at most the payment figure. Each family as large
/// as the figure and the measure admit is parsed through internalizeAction's
/// steps, `tx` as hex and as an array of bytes, under the ceiling.
#[test]
fn the_largest_payment_the_doors_admit_stays_under_the_ceiling() {
    let figure = DEFAULT_MAX_PAYMENT_BYTES as usize;
    let (mut worst, mut worst_name) = (0usize, "");
    for k in 0..FAMILIES {
        // The family at the figure where the measure admits it there, else
        // the largest the measure admits.
        let (name, at_figure) = family_within(k, figure - 36);
        let at_figure = atomic_of(&at_figure);
        assert!(at_figure.len() <= figure);
        let largest = if admit_beef(&at_figure).is_ok() {
            at_figure
        } else {
            largest_admitted(k, atomic_of).expect("a small one is admitted")
        };
        assert!(largest.len() <= figure, "{name}: {} bytes", largest.len());
        let est = estimate(&measure(&largest).counts);
        assert!(est <= PARSE_BUDGET);
        for as_array in [false, true] {
            let (outcome, peak) = internalize_peak(&internalize_body(&largest, as_array));
            println!(
                "internalize within the payment figure, {name} ({} bytes, estimate {:.1} MiB{}): {outcome:?}, peak {:.1} MiB",
                largest.len(),
                mib(est),
                if as_array { ", tx as an array" } else { "" },
                mib(peak as u64)
            );
            assert_eq!(outcome, Outcome::Parsed);
            assert!(
                peak <= REQUEST_CEILING,
                "{name}: an admitted request held {:.1} MiB",
                mib(peak as u64)
            );
            if peak > worst {
                (worst, worst_name) = (peak, name);
            }
        }
    }
    println!(
        "internalize within the payment figure: the largest admitted request held {:.1} MiB ({worst_name}), the ceiling {:.0} MiB",
        mib(worst as u64),
        mib(REQUEST_CEILING as u64)
    );
}

/// processAction: a signed transaction of each shape at the body bound is
/// refused before its parse; the largest admitted is parsed under the ceiling.
#[test]
fn the_process_door_holds_its_request_under_the_ceiling() {
    // The array form: a million items at most (`door::bounds::MAX_ARRAY_ITEMS`).
    let at_bound = 1_000_000 - 512;
    // The BEEF createAction stores for 1,000 inputs, each of its own parent
    // mined in its own block (a BUMP of 20 levels each).
    let mut bumps = Vec::new();
    let mut parents = Vec::new();
    let mut entries = Vec::new();
    for k in 0..1_000u64 {
        let p = root(&[25, 25], k as u32);
        parents.push(id(&p));
        bumps.push(bump(800_000 + k, &path_of(id(&p), 20, &mut Rng(k + 1))));
        entries.push(Entry::Proven(k, p));
    }
    let stored = beef(V2, &bumps, &entries);
    let parents: &'static [[u8; 32]] = Box::leak(parents.into_boxed_slice());
    let spend = move |vout: u32, script: usize| In {
        txid: parents[vout as usize % 1_000],
        vout: 0,
        script,
    };
    type Shape = (&'static str, Box<dyn Fn(usize) -> Vec<u8>>);
    let shapes: Vec<Shape> = vec![
        (
            "many outputs",
            Box::new(move |n| tx(&[spend(0, 0)], &vec![0; n / 9], 0)),
        ),
        (
            "many inputs",
            Box::new(move |n| {
                tx(
                    &(0..n / 41).map(|k| spend(k as u32, 0)).collect::<Vec<_>>(),
                    &[0],
                    0,
                )
            }),
        ),
        (
            "one large unlock",
            Box::new(move |n| tx(&[spend(0, n.saturating_sub(64))], &[0], 0)),
        ),
        (
            "one large lock",
            Box::new(move |n| tx(&[spend(0, 0)], &[n.saturating_sub(64)], 0)),
        ),
    ];
    // The stored BEEF createAction builds: the 1,000 parents above, or the
    // stored BEEF of an earlier payment being spent (a chain of tiny
    // transactions the inline door admitted, estimated near 20 MiB).
    let earlier = family(1, 290_000).1;
    let stored_beefs = [
        ("1,000 parents", stored),
        ("an earlier payment's chain", earlier),
    ];
    let mut worst_admitted = 0usize;
    for (stored_name, stored) in &stored_beefs {
        println!(
            "stored: {stored_name}, {} bytes, estimate {:.1} MiB",
            stored.len(),
            mib(estimate(&measure(stored).counts))
        );
        for (name, make) in &shapes {
            let raw = make(at_bound);
            let (outcome, peak) = process_peak(&process_body(&raw), stored);
            println!(
                "processAction, {name} at the bound ({} bytes): {outcome:?}, peak {:.1} MiB",
                raw.len(),
                mib(peak as u64)
            );
            let refused = outcome == Outcome::Refused(TX_TOO_LARGE.to_string());
            assert!(
                refused || peak <= REQUEST_CEILING,
                "{name}: {:.1} MiB",
                mib(peak as u64)
            );
            // The largest the measure admits.
            let (mut lo, mut hi) = (64usize, at_bound);
            if admit_signed_tx(&make(lo), Some(stored)).is_err() {
                continue;
            }
            if admit_signed_tx(&make(hi), Some(stored)).is_ok() {
                lo = hi;
            }
            while hi - lo > lo / 50 {
                let mid = (lo + hi) / 2;
                if admit_signed_tx(&make(mid), Some(stored)).is_ok() {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let raw = make(lo);
            let (outcome, peak) = process_peak(&process_body(&raw), stored);
            println!("processAction, {name}, the largest admitted ({} bytes): {outcome:?}, peak {:.1} MiB", raw.len(), mib(peak as u64));
            assert_eq!(outcome, Outcome::Parsed);
            assert!(
                peak <= REQUEST_CEILING,
                "{name}: an admitted request held {:.1} MiB",
                mib(peak as u64)
            );
            worst_admitted = worst_admitted.max(peak);
        }
    }
    println!(
        "processAction: the largest admitted request held {:.1} MiB",
        mib(worst_admitted as u64)
    );
}

/// The refusal is the storage's refusal of a BEEF it cannot take: the same
/// JSON-RPC shape and code as a BEEF the parser refuses, its own message.
#[test]
fn the_refusal_is_the_storages_refusal_of_a_beef() {
    let over = atomic_of(&family(0, 400_000).1);
    let refused = rpc_error(json!(7), &parse_inline_beef(&over).unwrap_err());
    let malformed = rpc_error(
        json!(7),
        &parse_inline_beef(&[0xEF, 0xBE, 0x00]).unwrap_err(),
    );
    assert_eq!(
        refused,
        json!({"jsonrpc": "2.0", "error": {"code": -32602, "message": BEEF_TOO_LARGE, "isError": true, "name": "WERR_INVALID_PARAMETER"}, "id": 7})
    );
    assert_eq!(malformed["error"]["code"], refused["error"]["code"]);
    let keys = |v: &serde_json::Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&malformed), keys(&refused));
    assert_eq!(keys(&malformed["error"]), keys(&refused["error"]));
    assert!(malformed["error"]["message"]
        .as_str()
        .unwrap()
        .starts_with("Failed to parse AtomicBEEF"));

    // A BEEF the measure cannot read to its end is refused as unparsable,
    // in the parser's refusal's shape, without reaching the parser.
    let small = atomic_of(&family(1, 20_000).1);
    let cut = &small[..small.len() - 3];
    assert!(!measure(cut).readable);
    let unreadable = rpc_error(json!(7), &parse_inline_beef(cut).unwrap_err());
    assert_eq!(unreadable["error"]["message"], BEEF_UNREADABLE);
    assert!(BEEF_UNREADABLE.starts_with("Failed to parse AtomicBEEF"));
    assert_eq!(unreadable["error"]["code"], refused["error"]["code"]);
    assert_eq!(keys(&unreadable["error"]), keys(&refused["error"]));
    // ... as too large where what it read is already over the budget.
    let cut = &over[..over.len() - 3];
    assert!(!measure(cut).readable);
    assert!(parse_inline_beef(cut)
        .unwrap_err()
        .to_string()
        .contains(BEEF_TOO_LARGE));

    // processAction's refusal, the same shape.
    let raw = tx(
        &[In {
            txid: [1; 32],
            vout: 0,
            script: 0,
        }],
        &vec![0; 110_000],
        0,
    );
    let e = admit_signed_tx(&raw, None).unwrap_err();
    assert_eq!(
        rpc_error(json!(7), &e),
        json!({"jsonrpc": "2.0", "error": {"code": -32602, "message": TX_TOO_LARGE, "isError": true, "name": "WERR_INVALID_PARAMETER"}, "id": 7})
    );
    println!("the budget: {:.0} MiB", mib(PARSE_BUDGET));
}

/// Stored requests, as each caller builds its BEEF: internalizeAction's
/// AtomicBEEF as it came, processAction's and the monitor's stored BEEF with
/// the signed transaction merged in, a transaction stored without a BEEF.
#[test]
fn stored_requests_pass_the_measure() {
    let Ok(file) = std::env::var("BEEF_MEASURE_ROWS") else {
        println!("BEEF_MEASURE_ROWS is not set: skipped");
        return;
    };
    let text = std::fs::read_to_string(file).expect("the rows file reads");
    let (mut rows, mut with_beef, mut worst, mut worst_txid, mut least) =
        (0, 0, 0u64, String::new(), f64::MAX);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).expect("a JSON row");
        let txid = row["txid"].as_str().unwrap_or_default().to_string();
        let raw = hex::decode(row["raw_tx"].as_str().unwrap_or_default()).expect("raw_tx is hex");
        let stored =
            hex::decode(row["input_beef"].as_str().unwrap_or_default()).expect("input_beef is hex");
        rows += 1;
        let spans =
            parse_output_scripts(&raw).unwrap_or_else(|e| panic!("{txid}, its outputs: {e}"));
        let outs = Transaction::from_binary(&raw).map(|t| t.outputs().to_vec());
        let outs = outs.unwrap_or_else(|e| panic!("{txid}: {e}"));
        assert_eq!(spans.len(), outs.len(), "{txid}: the outputs");
        for (s, o) in spans.iter().zip(&outs) {
            assert_eq!(
                &raw[s.offset..s.offset + s.length],
                o.locking_script.to_binary().as_slice(),
                "{txid}: an output's script"
            );
        }
        let mut note = |est: u64, peak: usize| {
            assert!(
                est >= peak as u64,
                "{txid}: the estimate {est} is under the parse's {peak}"
            );
            least = least.min(est as f64 / peak as f64);
            if est > worst {
                worst = est;
                worst_txid = txid.clone();
            }
        };
        if stored.is_empty() {
            admit_signed_tx(&raw, None).unwrap_or_else(|e| panic!("{txid}: {e}"));
            let est = estimate_tx(&measure_tx(&raw).0);
            note(est, peak_of(|| Transaction::from_binary(&raw).is_ok()).1);
            continue;
        }
        with_beef += 1;
        let m = measure(&stored);
        assert!(m.readable, "{txid}: the measure reads the stored BEEF");
        admit_signed_tx(&raw, Some(&stored)).unwrap_or_else(|e| panic!("{txid}, merged: {e}"));
        note(
            estimate(&m.counts.with_tx(measure_tx(&raw).0)),
            merge_peak(&stored, &raw),
        );
        if stored.starts_with(&[1, 1, 1, 1]) {
            admit_beef(&stored).unwrap_or_else(|e| panic!("{txid}, as it came: {e}"));
            note(estimate(&m.counts), parse_peak(&stored).1);
        }
    }
    println!(
        "{rows} rows, {with_beef} with a BEEF: all admitted; the largest estimate {:.2} MiB ({worst_txid}), {:.1}% of the budget; the estimate at least {least:.2}x the parse",
        mib(worst),
        100.0 * worst as f64 / PARSE_BUDGET as f64
    );
}

/// A BEEF whose BUMP is 33 levels tall, its txid at level 0's offset
/// `2^32 + 2 * at` (a varint of 64 bits), `more` duplicate leaves at level 0
/// below it, the block height `height`, and the one transaction it proves.
fn wide_beef(at: u64, more: u64, height: u64) -> Vec<u8> {
    let t = root(&[25], 7);
    let offset = (1u64 << 32) + 2 * at;
    let mut level0 = vec![(offset, 2u8, id(&t)), (offset + 1, 1u8, [0u8; 32])];
    level0.extend((0..more).map(|k| (k, 1u8, [0u8; 32])));
    let mut levels = vec![level0];
    for l in 1..33u32 {
        levels.push(vec![((offset >> l) ^ 1, 1u8, [0u8; 32])]);
    }
    beef(V2, &[bump(height, &levels)], &[Entry::Proven(0, t)])
}

/// The measure reads every varint at the decoder's width (64 bits, on every
/// target): a BUMP offset past 32 bits is read and the estimate is at or
/// over the parse's heap; a block height past 32 bits, which the decoder
/// reads before the library refuses it, is read to the end too.
#[test]
fn the_measure_reads_varints_at_the_decoders_width() {
    for (at, more) in [(0, 0), (0, 65_535), (77_777, 20_000)] {
        let bytes = wide_beef(at, more, 900_000);
        let (parsed, _) = parse_peak(&bytes);
        assert!(parsed, "the library reads a BUMP of {more} leaves");
        bounded("a BUMP with 64-bit varints", &bytes);
    }
    for height in [(1u64 << 32) + 5, u64::MAX] {
        assert!(measure(&wide_beef(0, 3, height)).readable);
    }
}

/// Mutate `bytes` at random: a byte changed, bytes cut, inserted or doubled,
/// a varint written at 64 bits.
fn mutate(rng: &mut Rng, bytes: &[u8]) -> Vec<u8> {
    let mut o = bytes.to_vec();
    let at = rng.below(o.len() as u64) as usize;
    match rng.below(6) {
        0 => o[at] = rng.next() as u8,
        1 => o.truncate(at),
        2 => {
            let n = 1 + rng.below(40) as usize;
            o.splice(at..at, (0..n).map(|_| rng.next() as u8));
        }
        3 => {
            let end = (at + 1 + rng.below(200) as usize).min(o.len());
            let piece = o[at..end].to_vec();
            o.splice(end..end, piece);
        }
        4 => o[at] ^= 1 << rng.below(8),
        _ => {
            let mut wide = vec![0xFF];
            wide.extend_from_slice(&(rng.next() | (1 << 32)).to_le_bytes());
            o.splice(at..(at + 1).min(o.len()), wide);
        }
    }
    o
}

/// Wherever the library's `Beef::from_binary` reads the bytes, the measure
/// reads them to the end and its estimate is at or over the parse's heap:
/// on generated BEEFs, on BEEFs with 64-bit varints, and on mutations of each.
#[test]
fn the_measure_reads_whatever_the_library_reads() {
    let mut rng = Rng(0x0064_b175);
    let (mut tried, mut read, mut worst) = (0u64, 0u64, f64::MAX);
    for k in 0..400u64 {
        let seed = match k % 4 {
            0 => {
                let height = match rng.below(3) {
                    0 => rng.next(),
                    1 => rng.below(1 << 40),
                    _ => rng.below(900_000),
                };
                wide_beef(rng.below(1 << 20), rng.below(300), height)
            }
            _ => random_beef(&mut rng, if k % 7 == 0 { 400 } else { 40 }),
        };
        let mut cases = vec![seed.clone()];
        for _ in 0..8 {
            let once = mutate(&mut rng, &seed);
            cases.push(mutate(&mut rng, &once));
            cases.push(once);
        }
        for bytes in cases {
            tried += 1;
            let (parsed, peak) = parse_peak(&bytes);
            if !parsed {
                continue;
            }
            read += 1;
            let m = measure(&bytes);
            assert!(
                m.readable,
                "case {tried}: the library reads {} bytes the measure does not ({})",
                bytes.len(),
                hex::encode(&bytes[..bytes.len().min(96)])
            );
            let est = estimate(&m.counts);
            assert!(
                est >= peak as u64,
                "case {tried} ({} bytes): the estimate {est} is under the parse's {peak}",
                bytes.len()
            );
            assert!(admit_beef(&bytes).is_ok() || est > PARSE_BUDGET);
            worst = worst.min(est as f64 / peak as f64);
        }
    }
    println!("{tried} BEEFs, {read} read by the library, each read whole by the measure; the estimate at least {worst:.2}x the parse");
    assert!(
        read > 1_000,
        "the property was tried on {read} BEEFs the library reads"
    );
}

/// A transaction of one output whose script is `n` zero bytes (each written
/// `0,` in JSON: the most JSON values per byte of response), its lock time `k`.
fn zeros_tx(n: usize, k: u32) -> Vec<u8> {
    let mut o = tx(
        &[In {
            txid: [0xAB; 32],
            vout: 0,
            script: 0,
        }],
        &[n],
        k,
    );
    let end = o.len() - 4;
    o[end - n..end].fill(0);
    o
}

/// createAction's result: `inputs` inputs, the k-th spending `sources[k %
/// sources.len()]`, the input BEEF holding each source once.
fn create_result(sources: &[Vec<u8>], inputs: usize) -> StorageCreateActionResult {
    let entries: Vec<Entry> = sources.iter().map(|t| Entry::Raw(t.clone())).collect();
    StorageCreateActionResult {
        input_beef: Some(beef(V2, &[], &entries)),
        inputs: (0..inputs)
            .map(|k| StorageCreateTransactionInput {
                vin: k as u32,
                source_txid: hex::encode(
                    id(&sources[k % sources.len()])
                        .iter()
                        .rev()
                        .copied()
                        .collect::<Vec<u8>>(),
                ),
                source_vout: 0,
                source_satoshis: 1,
                source_locking_script: "00".into(),
                unlocking_script_length: 107,
                input_type: "P2PKH".into(),
                ..Default::default()
            })
            .collect(),
        derivation_prefix: "cHJlZml4".into(),
        reference: "cmVmZXJlbmNl".into(),
        ..Default::default()
    }
}

/// The response path from a method's answer to the signed response, as the
/// Worker takes it: the response's text written (`build`), the response
/// bound read on it, and the text signed as the BRC-31 layer signs it,
/// borrowed as JSON (`json_rpc::raw`): the body it writes, the body's copy
/// in the signed payload, the payload (three copies of the text). The
/// status, the text and the peak.
fn response_peak(build: impl FnOnce() -> String) -> ((u16, String), usize) {
    peak_of(move || {
        let text = build();
        let (status, text) = bound_response(text, &json!(7), "createAction");
        let body = serde_json::to_vec(&raw(&text).unwrap()).unwrap();
        let in_payload = body.clone();
        let mut payload = Vec::with_capacity(body.len() + 64);
        payload.extend_from_slice(&in_payload);
        assert_eq!(body, text.as_bytes(), "the text goes out as it stands");
        drop((body, in_payload, payload));
        (status, text)
    })
}

/// Whether every input of `createAction`'s response carries its source
/// transaction.
fn filled(text: &str) -> bool {
    let response: serde_json::Value = serde_json::from_str(text).unwrap();
    response["result"]["inputs"]
        .as_array()
        .is_some_and(|i| i.iter().all(|i| i["sourceTransaction"].is_array()))
}

/// The peak of createAction's answer path on `result`, its source
/// transactions asked for (`dispatch::create_action_answer`): whether it was
/// filled, the response's length, and the peak.
fn answer_peak(result: StorageCreateActionResult) -> (bool, usize, usize) {
    let ((status, text), peak) =
        response_peak(move || create_action_answer(result, true, &json!(7)).expect("the answer"));
    assert_eq!(status, 200);
    (filled(&text), text.len(), peak)
}

/// The sign-later answer stays under the request ceiling: many inputs
/// sharing one large source transaction, filled and past the fill's bound,
/// and the largest filled response the bound admits, each byte of it a zero.
#[test]
fn the_sign_later_answer_stays_under_the_ceiling() {
    let mut worst = 0usize;
    let mut check = |name: &str, result: StorageCreateActionResult, want_filled: bool| {
        let (filled, len, peak) = answer_peak(result);
        println!(
            "createAction, {name}: filled {filled}, response {len} bytes ({:.2} MiB), peak {:.1} MiB",
            mib(len as u64),
            mib(peak as u64)
        );
        assert_eq!(filled, want_filled, "{name}");
        assert!(len as u64 <= MAX_RESPONSE_BYTES, "{name}");
        if filled {
            assert!(len as u64 <= MAX_FILLED_RESPONSE_BYTES, "{name}");
        }
        assert!(
            peak <= REQUEST_CEILING,
            "{name}: the answer held {:.1} MiB",
            mib(peak as u64)
        );
        worst = worst.max(peak);
    };
    let big = zeros_tx(500_000, 0);
    check(
        "20 inputs sharing one 500,000-byte transaction",
        create_result(std::slice::from_ref(&big), 20),
        false,
    );
    check(
        "3 inputs sharing one 150,000-byte transaction",
        create_result(&[zeros_tx(150_000, 0)], 3),
        true,
    );
    // The largest filled response the fill's bound admits: one input, its
    // transaction as large as fits (each byte written twice, in the input
    // BEEF and in the input), found on the filled answer's own length.
    let filled_len = |n: usize| {
        create_action_answer(filled_result(n), false, &json!(7))
            .unwrap()
            .len()
    };
    let lo = at_the_bound(filled_len, 4, MAX_FILLED_RESPONSE_BYTES);
    check(
        "the largest filled, one input",
        create_result(&[zeros_tx(lo, 0)], 1),
        true,
    );
    check(
        "one byte past the fill's bound, one input",
        create_result(&[zeros_tx(lo + 1, 0)], 1),
        false,
    );
    let many: Vec<Vec<u8>> = (0..1_500).map(|k| zeros_tx(150, k)).collect();
    check(
        "1,500 inputs of their own",
        create_result(&many, 1_500),
        true,
    );
    println!(
        "createAction, sign-later: the largest answer held {:.1} MiB, the ceiling {:.0} MiB",
        mib(worst as u64),
        mib(REQUEST_CEILING as u64)
    );
}

/// processAction's reading of a signed transaction's outputs reserves no more
/// than its bytes back: for an output count far past what they hold, the
/// heap grows by no more than the bytes' own size, with 4 KiB over it for the
/// refusal's words and the harness's own blocks.
#[test]
fn an_output_count_reserves_no_more_than_the_bytes_hold() {
    for (count, pad) in [
        (4_000_000u32, 0usize),
        (4_000_000, 65_536),
        (u32::MAX, 65_536),
    ] {
        let mut raw = 1u32.to_le_bytes().to_vec();
        raw.push(0x00); // no inputs
        raw.push(0xFE);
        raw.extend_from_slice(&count.to_le_bytes());
        raw.extend_from_slice(&[0u8; 8]); // the first output's satoshis
        raw.push(0xFE);
        raw.extend_from_slice(&u32::MAX.to_le_bytes()); // its script, past the end
        raw.extend(std::iter::repeat_n(0u8, pad));
        let (out, peak) = peak_of(|| parse_output_scripts(&raw));
        assert!(
            out.is_err(),
            "{count} outputs in {} bytes: refused",
            raw.len()
        );
        assert!(
            peak <= raw.len() + 4096,
            "{count} outputs in {} bytes: the heap grew {peak}",
            raw.len()
        );
    }
}

/// What a BUMP's level-0 leaves are, past the first (a txid): a hash (flag
/// 0), a txid (flag 2) or a duplicate (flag 1). The reader keeps a hash and
/// a txid alike, a path leaf and an entry in its table of the txids the
/// BUMPs prove; a duplicate, a path leaf alone.
#[derive(Clone, Copy, Debug)]
enum LeafKind {
    Hash,
    Txid,
    Duplicate,
}

/// One BUMP at `height` whose level 0 is `n` leaves in a row from offset 0,
/// the first a txid (`first`, where given) and the rest of `kind`, each hash
/// of its own, as tall as the offsets need. A row of hashes is climbed whole
/// (where a level's row is odd, the duplicate that pairs its last node); a
/// row of duplicates leaves the first leaf's path alone, its sibling at each
/// level a duplicate.
fn leaf_row(height: u64, n: u64, first: Option<[u8; 32]>, kind: LeafKind) -> Vec<u8> {
    let flag = match kind {
        LeafKind::Hash => 0u8,
        LeafKind::Txid => 2,
        LeafKind::Duplicate => 1,
    };
    let first_flag = if flag == 1 { 2 } else { flag };
    let mut level0: Vec<(u64, u8, [u8; 32])> = (0..n)
        .map(|k| {
            let mut h = [0x5Au8; 32];
            h[..8].copy_from_slice(&height.to_le_bytes());
            h[8..16].copy_from_slice(&k.to_le_bytes());
            match k {
                0 => (0, first_flag, first.unwrap_or(h)),
                _ => (k, flag, h),
            }
        })
        .collect();
    let tall = 64 - n.saturating_sub(1).leading_zeros();
    let mut levels = Vec::new();
    if let LeafKind::Duplicate = kind {
        levels.push(level0);
        for _ in 1..tall {
            levels.push(vec![(1u64, 1u8, [0u8; 32])]);
        }
        return bump(height, &levels);
    }
    if n > 1 && n % 2 == 1 {
        level0.push((n, 1, [0u8; 32]));
    }
    levels.push(level0);
    let mut row = n;
    for _ in 1..tall {
        row = row.div_ceil(2);
        levels.push(if row % 2 == 1 && row > 1 {
            vec![(row, 1u8, [0u8; 32])]
        } else {
            Vec::new()
        });
    }
    bump(height, &levels)
}

/// A BEEF of `leaves` level-0 leaves of `kind`, `per_bump` to a BUMP (the
/// last BUMP the rest), each BUMP at a height of its own, over one proven
/// transaction whose txid is the first leaf; the BEEF and its BUMPs.
fn leaves_beef(leaves: u64, per_bump: u64, kind: LeafKind) -> (Vec<u8>, u64) {
    let r = root(&[0], 0);
    let bumps: Vec<Vec<u8>> = (0..leaves.div_ceil(per_bump))
        .map(|b| {
            let n = per_bump.min(leaves - b * per_bump);
            leaf_row(1 + b, n, (b == 0).then(|| id(&r)), kind)
        })
        .collect();
    let count = bumps.len() as u64;
    (beef(V2, &bumps, &[Entry::Proven(0, r)]), count)
}

/// `n` minimal transactions (one input, one output, no script byte), each
/// spending the one before it, the first proven by a BUMP of its own.
fn minimal_chain(n: usize) -> Vec<Vec<u8>> {
    let mut txs = vec![root(&[0], 0)];
    while txs.len() < n {
        let spent = In {
            txid: id(&txs[txs.len() - 1]),
            vout: 0,
            script: 0,
        };
        txs.push(tx(&[spent], &[0], 0));
    }
    txs
}

/// A BEEF of the transactions of `chain`, in order.
fn chain_beef(chain: &[Vec<u8>]) -> Vec<u8> {
    let entries: Vec<Entry> = chain
        .iter()
        .enumerate()
        .map(|(k, t)| match k {
            0 => Entry::Proven(0, t.clone()),
            _ => Entry::Raw(t.clone()),
        })
        .collect();
    beef(V2, &[bump_of(1, id(&chain[0]))], &entries)
}

/// One measured case: the estimate and the parse's heap, kept to be judged
/// once every case is measured.
struct Case {
    shape: String,
    name: String,
    bytes: usize,
    read_whole: bool,
    est: u64,
    peak: u64,
    largest: bool,
}

impl Case {
    fn ratio(&self) -> f64 {
        self.est as f64 / self.peak as f64
    }
}

/// A line of the growth cases, written past the test harness's capture so
/// that a passing run shows it too.
fn report(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// Measure and parse `bytes`, print the case, and keep it.
fn growth_case(shape: &str, name: String, bytes: &[u8], largest: bool) -> Case {
    let m = measure(bytes);
    let (parsed, peak) = parse_peak(bytes);
    let c = Case {
        shape: shape.to_string(),
        name,
        bytes: bytes.len(),
        read_whole: m.readable && parsed,
        est: estimate(&m.counts),
        peak: peak as u64,
        largest,
    };
    report(&format!(
        "growth case: {}, {}, {} bytes, estimate {} ({:.2} MiB), parse {} ({:.2} MiB), {:.3}x{}",
        c.shape,
        c.name,
        c.bytes,
        c.est,
        mib(c.est),
        c.peak,
        mib(c.peak),
        c.ratio(),
        if c.read_whole { "" } else { ", NOT READ WHOLE" }
    ));
    c
}

/// The most units whose BEEF (`make`) the door admits: a search between one,
/// which it admits, and `hi`, which it refuses.
fn most_admitted(hi: u64, make: impl Fn(u64) -> Vec<u8>) -> u64 {
    let (mut lo, mut hi) = (1u64, hi);
    assert!(admit_beef(&make(lo)).is_ok() && admit_beef(&make(hi)).is_err());
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if admit_beef(&make(mid)).is_ok() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Judge the cases once every one is measured: print each shape's least
/// ratio and its largest admitted case, then hold the estimate at or over
/// the parse's heap, and, where the estimate is within the budget, the
/// parse within it too.
fn judge(cases: &[Case]) {
    let mut shapes: Vec<&str> = Vec::new();
    for c in cases {
        if !shapes.contains(&c.shape.as_str()) {
            shapes.push(&c.shape);
        }
    }
    for s in shapes {
        let of: Vec<&Case> = cases.iter().filter(|c| c.shape == s).collect();
        let least = of.iter().map(|c| c.ratio()).fold(f64::MAX, f64::min);
        let big = of
            .iter()
            .filter(|c| c.largest)
            .max_by_key(|c| c.peak)
            .expect("a largest admitted case");
        report(&format!(
            "growth shape: {s}: {} cases, the estimate over the parse at least {least:.3}x; the largest admitted ({}): estimate {:.2} MiB, parse {:.2} MiB, the budget {:.0} MiB",
            of.len(),
            big.name,
            mib(big.est),
            mib(big.peak),
            mib(PARSE_BUDGET)
        ));
    }
    let least = cases.iter().map(Case::ratio).fold(f64::MAX, f64::min);
    report(&format!(
        "growth cases: {} cases, the estimate over the parse at least {least:.3}x",
        cases.len()
    ));
    for c in cases {
        let at = format!("{}, {}, at {} bytes", c.shape, c.name, c.bytes);
        assert!(
            c.read_whole,
            "{at}: the measure and the library read it whole"
        );
        assert!(
            c.est >= c.peak,
            "{at}: the estimate {} and the parse's {}",
            c.est,
            c.peak
        );
        if c.est <= PARSE_BUDGET {
            assert!(
                c.peak <= PARSE_BUDGET,
                "{at}: the estimate {} within the budget, the parse's {} over it",
                c.est,
                c.peak
            );
        }
        assert!(!c.largest || c.est <= PARSE_BUDGET, "{at}: admitted");
    }
}

/// The reader indexes each distinct level-0 hash once, and each transaction
/// once, in tables that grow when their entries pass seven eighths of their
/// 2^k buckets. Just past each growth for k from 12 to 17, and at 449 x 256:
/// leaves 2, 16, 256 and 4,096 to a BUMP and all in one BUMP, of hashes, of
/// txids and of duplicates; and as many minimal transactions. In each shape
/// also the largest BEEF the door admits. Every case is measured before any
/// is judged: the estimate at or over the parse's heap, and where the
/// estimate is within the budget, so is the parse.
#[test]
fn the_estimate_bounds_the_parse_just_past_each_table_growth() {
    let mut totals: Vec<u64> = (12..=17u32).map(|k| (7u64 << (k - 3)) + 1).collect();
    totals.push(449 * 256);
    let mut cases = Vec::new();
    for kind in [LeafKind::Txid, LeafKind::Hash, LeafKind::Duplicate] {
        for per_bump in [Some(2u64), Some(16), Some(256), Some(4_096), None] {
            let shape = match per_bump {
                Some(p) => format!("{kind:?} leaves, {p} a BUMP"),
                None => format!("{kind:?} leaves, all in one BUMP"),
            };
            for &leaves in &totals {
                if per_bump.is_some_and(|p| p >= leaves) {
                    continue; // the one-BUMP shape's case
                }
                let (bytes, bumps) = leaves_beef(leaves, per_bump.unwrap_or(leaves), kind);
                let name = format!("leaves {leaves}, BUMPs {bumps}");
                cases.push(growth_case(&shape, name, &bytes, false));
            }
            let make = |n: u64| leaves_beef(n, per_bump.unwrap_or(n), kind).0;
            let hi: u64 = match kind {
                LeafKind::Duplicate => 1 << 20,
                _ => 1 << 18,
            };
            let most = most_admitted(hi, make);
            let name = format!("the largest admitted, leaves {most}");
            cases.push(growth_case(&shape, name, &make(most), true));
        }
    }
    let longest = *totals.iter().max().unwrap();
    let chain = minimal_chain(longest as usize);
    let shape = "minimal transactions";
    for &n in &totals {
        let bytes = chain_beef(&chain[..n as usize]);
        cases.push(growth_case(
            shape,
            format!("transactions {n}"),
            &bytes,
            false,
        ));
    }
    let most = most_admitted(20_000, |n| chain_beef(&chain[..n as usize]));
    let bytes = chain_beef(&chain[..most as usize]);
    let name = format!("the largest admitted, transactions {most}");
    cases.push(growth_case(shape, name, &bytes, true));

    judge(&cases);
}

/// The parse holds every transaction's bytes until it returns, not the
/// largest one's alone: K transactions each carrying an S-byte script, as a
/// lock and as an unlock, chained and each over a parent of its own, for K
/// from 1 to 100 and S from 8,000 to 285,000 bytes (to 12 MB a BEEF), and in
/// each shape the largest BEEF the door admits for K of 1, 3, 10, 40 and 100.
/// Every case is measured before any is judged.
#[test]
fn the_estimate_bounds_the_parse_of_many_large_scripts() {
    let mut cases = Vec::new();
    for (place, chained) in [
        (Script::Lock, true),
        (Script::Lock, false),
        (Script::Unlock, true),
        (Script::Unlock, false),
    ] {
        let shape = format!(
            "large {}, {}",
            match place {
                Script::Lock => "locks",
                Script::Unlock => "unlocks",
            },
            if chained {
                "chained"
            } else {
                "each its own parent"
            }
        );
        for k in [1u64, 3, 10, 30, 40, 60, 100] {
            for s in [8_000u64, 40_000, 60_000, 120_000, 285_000] {
                if k * s > 12_000_000 {
                    continue;
                }
                let bytes = large_scripts(k, s as usize, place, chained, true);
                cases.push(growth_case(&shape, format!("{k} x {s}"), &bytes, false));
            }
        }
        for k in [1u64, 3, 10, 40, 100] {
            let make = |s: u64| large_scripts(k, s as usize, place, chained, false);
            let most = most_admitted(13_000_000 / k, make);
            let bytes = large_scripts(k, most as usize, place, chained, true);
            let name = format!("the largest admitted, {k} x {most}");
            cases.push(growth_case(&shape, name, &bytes, true));
        }
    }
    judge(&cases);
}

// =============================================================================
// Every answer that carries bytes, at the response bound.
// =============================================================================

/// The largest `n` whose response `len(n)` is within `bound`, each step of
/// `n` adding about `step` bytes of text (a zero byte is `0,`).
fn at_the_bound(len: impl Fn(usize) -> usize, step: usize, bound: u64) -> usize {
    let n0 = 100_000;
    let l0 = len(n0);
    let mut n = n0 + (bound as usize - l0) / step;
    // A length's own digits move a few bytes as `n` grows.
    while len(n) > bound as usize {
        n -= 1;
    }
    n
}

fn list_outputs_result(n: usize) -> rust_wallet_infra::storage::readers::ListOutputsResult {
    rust_wallet_infra::storage::readers::ListOutputsResult {
        total_outputs: 0,
        outputs: vec![],
        beef: Some(vec![0; n]),
    }
}

fn proven_tx_reqs(n: usize) -> Vec<rust_wallet_infra::entities::TableProvenTxReq> {
    let mut req: rust_wallet_infra::entities::TableProvenTxReq =
        serde_json::from_value(json!({})).unwrap();
    req.raw_tx = Some(vec![0; n / 2]);
    req.input_beef = Some(vec![0; n - n / 2]);
    vec![req]
}

fn review(n: usize) -> Vec<rust_wallet_infra::types::ReviewActionResult> {
    vec![rust_wallet_infra::types::ReviewActionResult {
        txid: "aa".repeat(32),
        status: rust_wallet_infra::types::ReviewActionResultStatus::DoubleSpend,
        competing_txs: Some(vec!["bb".repeat(32)]),
        competing_beef: Some(vec![0; n]),
    }]
}

fn process_result(n: usize) -> rust_wallet_infra::types::StorageProcessActionResults {
    rust_wallet_infra::types::StorageProcessActionResults {
        send_with_results: Some(vec![]),
        not_delayed_results: Some(review(n)),
        log: None,
    }
}

fn internalize_result(n: usize) -> rust_wallet_infra::types::StorageInternalizeActionResult {
    rust_wallet_infra::types::StorageInternalizeActionResult {
        accepted: true,
        is_merge: false,
        txid: "aa".repeat(32),
        satoshis: 1000,
        send_with_results: None,
        not_delayed_results: Some(review(n)),
        merge_results: None,
        noop: None,
    }
}

/// `listActions`' answer: one action of one output carrying `n` tags of one
/// letter (`"a",`: the most values a byte of response for a text member).
fn list_actions_result(n: usize) -> rust_wallet_infra::storage::readers::ListActionsResult {
    use rust_wallet_infra::storage::readers::{ActionItem, ActionOutputItem, ListActionsResult};
    ListActionsResult {
        total_actions: 1,
        actions: vec![ActionItem {
            txid: "aa".repeat(32),
            satoshis: 1000,
            status: "completed".into(),
            is_outgoing: false,
            description: "an action".into(),
            labels: Some(vec![]),
            version: 1,
            lock_time: 0,
            outputs: Some(vec![ActionOutputItem {
                satoshis: 1000,
                spendable: true,
                output_index: 0,
                output_description: "an output".into(),
                basket: "default".into(),
                tags: vec!["a".into(); n],
                locking_script: None,
                custom_instructions: None,
            }]),
        }],
    }
}

/// `getBeefForTxid`'s answer for a transaction of `n` zero bytes and no proof.
fn beef_for_txid(n: usize) -> Option<rust_wallet_infra::storage::create_action::BeefForTxid> {
    Some(rust_wallet_infra::storage::create_action::BeefForTxid {
        txid: "aa".repeat(32),
        raw_tx: hex::encode(vec![0u8; n]),
        merkle_path: None,
        proven: false,
        beef: None,
    })
}

/// The same with the bundle it rests on, `n` bytes beside `n` of its own.
fn beef_for_txid_with_its_bundle(
    n: usize,
) -> Option<rust_wallet_infra::storage::create_action::BeefForTxid> {
    beef_for_txid(n).map(
        |held| rust_wallet_infra::storage::create_action::BeefForTxid {
            beef: Some(hex::encode(vec![0u8; n])),
            ..held
        },
    )
}

/// `createAction`'s result with its input's source transaction already in
/// it: the result a fill makes.
fn filled_result(n: usize) -> StorageCreateActionResult {
    let source = zeros_tx(n, 0);
    let mut result = create_result(std::slice::from_ref(&source), 1);
    result.inputs[0].source_transaction = Some(source);
    result
}

/// One answer at the response bound: `make(n)` the method's result, `step`
/// the text each step of `n` adds, `respond` the method's answer. The
/// response's length and the peak from the result to the signed response.
fn at_bound_peak<T>(
    make: impl Fn(usize) -> T,
    step: usize,
    respond: impl Fn(T) -> String + Copy,
) -> (usize, usize) {
    let n = at_the_bound(|n| respond(make(n)).len(), step, MAX_RESPONSE_BYTES);
    let result = make(n);
    let ((status, text), peak) = response_peak(move || respond(result));
    assert_eq!(status, 200);
    (text.len(), peak)
}

fn answered<T: serde::Serialize>(result: T) -> String {
    answer(&json!(7), &result).unwrap()
}

/// Every answer that carries bytes, the largest the response bound admits
/// with each byte a zero (the most values a byte of response), stays under
/// the request ceiling from the method's result to the signed response: an
/// answer's peak memory is bounded by a small multiple of its length.
#[test]
fn every_answer_that_carries_bytes_stays_under_the_ceiling() {
    let mut worst = 0usize;
    let mut failed = Vec::new();
    let mut run = |name: &str, (len, peak): (usize, usize)| {
        println!(
            "{name}: response {len} bytes ({:.2} MiB), peak {:.1} MiB",
            mib(len as u64),
            mib(peak as u64)
        );
        assert!(len as u64 <= MAX_RESPONSE_BYTES, "{name}");
        assert!(len as u64 + 16 > MAX_RESPONSE_BYTES, "{name}: at the bound");
        if peak > REQUEST_CEILING {
            failed.push(format!("{name}: {:.1} MiB", mib(peak as u64)));
        }
        worst = worst.max(peak);
    };
    run(
        "listOutputs, entire transactions",
        at_bound_peak(list_outputs_result, 2, answered),
    );
    run(
        "findProvenTxReqs",
        at_bound_peak(proven_tx_reqs, 2, answered),
    );
    run(
        "processAction, a competing BEEF",
        at_bound_peak(process_result, 2, answered),
    );
    run(
        "internalizeAction, a competing BEEF",
        at_bound_peak(internalize_result, 2, answered),
    );
    run(
        "listActions, one-letter tags",
        at_bound_peak(list_actions_result, 4, answered),
    );
    run("getBeefForTxid", at_bound_peak(beef_for_txid, 2, answered));
    run(
        "getBeefForTxid, with its bundle",
        at_bound_peak(beef_for_txid_with_its_bundle, 4, answered),
    );
    run(
        "createAction, unfilled",
        at_bound_peak(
            |n| create_result(&[zeros_tx(n, 0)], 1),
            2,
            |r| create_action_answer(r, false, &json!(7)).unwrap(),
        ),
    );
    run(
        "createAction, filled",
        at_bound_peak(filled_result, 4, |r| {
            create_action_answer(r, false, &json!(7)).unwrap()
        }),
    );
    // The fill itself at the bound: the input BEEF parsed, the transaction
    // taken from it, the answer written twice (unfilled, then filled).
    let n = at_the_bound(
        |n| {
            create_action_answer(filled_result(n), false, &json!(7))
                .unwrap()
                .len()
        },
        4,
        MAX_FILLED_RESPONSE_BYTES,
    );
    let result = create_result(&[zeros_tx(n, 0)], 1);
    let ((status, text), peak) =
        response_peak(move || create_action_answer(result, true, &json!(7)).unwrap());
    assert_eq!(status, 200);
    assert!(filled(&text), "filled at the fill's bound");
    run("createAction, filled by the fill", (text.len(), peak));

    println!(
        "every answer that carries bytes: the largest held {:.1} MiB, the ceiling {:.0} MiB",
        mib(worst as u64),
        mib(REQUEST_CEILING as u64)
    );
    assert!(failed.is_empty(), "past the ceiling: {failed:?}");
}

/// Each answer that carries bytes is the text written before 0.8.1, byte
/// for byte, when the result was a JSON value first: every object's members
/// in key order, every byte a number.
#[test]
fn every_answer_is_the_text_written_before() {
    use rust_wallet_infra::storage::readers::{OutpointItem, OutputItem};
    fn before<T: serde::Serialize>(result: &T) -> String {
        let id = json!({"b": 1, "a": "x"});
        let result = serde_json::to_value(result).unwrap();
        serde_json::to_string(&json!({"jsonrpc": "2.0", "result": result, "id": id})).unwrap()
    }
    fn now<T: serde::Serialize>(result: &T) -> String {
        answer(&json!({"b": 1, "a": "x"}), result).unwrap()
    }
    let mut outputs = list_outputs_result(300);
    outputs.beef = Some((0..=255).collect());
    outputs.outputs = vec![OutputItem {
        satoshis: 5,
        spendable: true,
        outpoint: OutpointItem {
            txid: "cc".repeat(32),
            vout: 1,
        },
        custom_instructions: Some("{\"k\":\"é\"}".into()),
        tags: Some(vec!["t".into()]),
        labels: None,
        locking_script: Some("76a9".into()),
    }];
    assert_eq!(now(&outputs), before(&outputs), "listOutputs");
    let reqs = proven_tx_reqs(300);
    assert_eq!(now(&reqs), before(&reqs), "findProvenTxReqs");
    let process = process_result(300);
    assert_eq!(now(&process), before(&process), "processAction");
    let mut internalize = internalize_result(300);
    internalize.merge_results = Some(vec![rust_wallet_infra::types::MergeResult {
        output_index: 0,
        merged: false,
    }]);
    internalize.noop = Some(true);
    assert_eq!(now(&internalize), before(&internalize), "internalizeAction");
    let actions = list_actions_result(30);
    assert_eq!(now(&actions), before(&actions), "listActions");
    let beef = beef_for_txid(300);
    assert_eq!(
        now(&beef),
        before(&json!({
            "txid": "aa".repeat(32), "rawTx": "00".repeat(300),
            "merklePath": null, "proven": false
        })),
        "getBeefForTxid, as the storage wrote its value"
    );
    assert_eq!(
        now(&None::<u8>),
        before(&json!(null)),
        "getBeefForTxid, absent"
    );
}
