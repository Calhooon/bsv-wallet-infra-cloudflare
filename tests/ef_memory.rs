//! The Extended Format batch's memory follows the BEEF.
//!
//! `services::arcade::beef_to_ef_batch` writes each input's EF entry from the one output it
//! spends, read in place from the source the BEEF holds. The peak growth of the live heap
//! (a counting global allocator) inside each call is held under a constant multiple of the
//! BEEF's bytes on the widest shapes: one parent of N outputs spent by one child's N inputs
//! (the parent unproven, then proven; one-byte locks and P2PKH-shaped ones), spenders of one
//! output with a large lock, and one transaction carried many times. Every figure is printed
//! before any is judged.
//!
//! Native only: a wasm32 build's heap is not measured here.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use bsv_sdk::script::{LockingScript, UnlockingScript};
use bsv_sdk::transaction::{Beef, MerklePath, MerklePathLeaf, Transaction};
use bsv_sdk::transaction::{TransactionInput, TransactionOutput};
use rust_wallet_infra::services::arcade::beef_to_ef_batch;

thread_local! {
    // This thread's live heap and its peak, so a measurement counts its own
    // thread's blocks alone (signed: a thread may free a block another allocated).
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

struct Counting;

// SAFETY: every call forwards to `System` with the caller's own layout and pointer; the
// counters are only arithmetic beside it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded as is.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            charge(layout.size() as isize);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: forwarded as is.
        unsafe { System.dealloc(p, layout) };
        charge(-(layout.size() as isize));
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

/// The bound: at most this many times the BEEF's bytes, plus a floor for a small BEEF.
const PEAK_PER_BEEF_BYTE: usize = 24;
const PEAK_FLOOR: usize = 64 * 1024;

fn bound(beef: usize) -> usize {
    PEAK_PER_BEEF_BYTE * beef + PEAK_FLOOR
}

fn p2pkh(i: u32) -> LockingScript {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(&[0u8; 16]);
    s.extend_from_slice(&i.to_le_bytes());
    s.extend_from_slice(&[0x88, 0xac]);
    LockingScript::from_binary(&s).unwrap()
}

fn one_byte(_: u32) -> LockingScript {
    LockingScript::from_binary(&[0x51]).unwrap()
}

/// A signature-and-key shaped push-only unlock (107 bytes), or an empty one.
fn unlock(k: u32, minimal: bool) -> UnlockingScript {
    if minimal {
        return UnlockingScript::from_binary(&[]).unwrap();
    }
    let mut s = vec![0x48];
    s.extend_from_slice(&[0x30; 68]);
    s.extend_from_slice(&k.to_le_bytes());
    s.push(0x21);
    s.extend_from_slice(&[0x02; 33]);
    UnlockingScript::from_binary(&s).unwrap()
}

fn input(source: &str, vout: u32, unlocking: UnlockingScript) -> TransactionInput {
    TransactionInput {
        source_txid: Some(bsv_sdk::Txid::from_hex(source).unwrap()),
        source_output_index: vout,
        unlocking_script: Some(unlocking),
        sequence: u32::MAX,
        ..Default::default()
    }
}

/// A transaction whose one input names a txid the BEEF does not carry.
fn rooted(outputs: impl IntoIterator<Item = TransactionOutput>) -> Transaction {
    let mut tx = Transaction::new();
    tx.inputs_mut()
        .push(input(&"ab".repeat(32), 0, unlock(0, true)));
    tx.outputs_mut().extend(outputs);
    tx
}

/// Merge `tx`, proven by a one-leaf BUMP when `proven`.
fn merge(beef: &mut Beef, tx: &Transaction, proven: bool) {
    let bump = proven.then(|| {
        beef.merge_bump(
            MerklePath::new_unchecked(800_000, vec![vec![MerklePathLeaf::new_txid(0, tx.txid())]])
                .unwrap(),
        )
    });
    beef.merge_raw_tx(tx.to_binary(), bump).unwrap();
}

/// A parent paying `outputs`, merged into `beef`: proven by its own BUMP, or unproven
/// over a proven root it spends.
fn parent(
    beef: &mut Beef,
    outputs: impl IntoIterator<Item = TransactionOutput>,
    proven: bool,
) -> Transaction {
    if proven {
        let parent = rooted(outputs);
        merge(beef, &parent, true);
        return parent;
    }
    let root = rooted([TransactionOutput::new(1, one_byte(0))]);
    merge(beef, &root, true);
    let mut parent = Transaction::new();
    parent
        .inputs_mut()
        .push(input(&root.id(), 0, unlock(0, true)));
    parent.outputs_mut().extend(outputs);
    merge(beef, &parent, false);
    parent
}

/// One parent of `n` outputs (`lock(i)` each), proven or not, and one unproven child
/// spending every one of them.
fn wide_parent(n: u32, lock: fn(u32) -> LockingScript, minimal: bool, proven: bool) -> Vec<u8> {
    let mut beef = Beef::new();
    let pid = parent(
        &mut beef,
        (0..n).map(|i| TransactionOutput::new(1, lock(i))),
        proven,
    )
    .id();
    let mut child = Transaction::new();
    for k in 0..n {
        child.inputs_mut().push(input(&pid, k, unlock(k, minimal)));
    }
    child
        .outputs_mut()
        .push(TransactionOutput::new(1, p2pkh(0)));
    merge(&mut beef, &child, false);
    beef.to_binary().unwrap()
}

/// A lock of `len` bytes (OP_TRUE then OP_NOPs).
fn big_lock(len: usize) -> LockingScript {
    let mut s = vec![0x51u8];
    s.extend(std::iter::repeat_n(0x61u8, len - 1));
    LockingScript::from_binary(&s).unwrap()
}

/// `k` unproven transactions each spending the one output (a `lock_len`-byte lock) of one
/// parent, proven or not.
fn spenders_of_one_output(k: u32, lock_len: usize, proven: bool) -> Vec<u8> {
    let mut beef = Beef::new();
    let pid = parent(
        &mut beef,
        [TransactionOutput::new(1, big_lock(lock_len))],
        proven,
    )
    .id();
    for i in 0..k {
        let mut spender = Transaction::new();
        spender.inputs_mut().push(input(&pid, 0, unlock(i, true)));
        spender
            .outputs_mut()
            .push(TransactionOutput::new(1, one_byte(i)));
        spender.set_lock_time(i);
        merge(&mut beef, &spender, false);
    }
    beef.to_binary().unwrap()
}

/// One unproven transaction spending a `lock_len`-byte lock, carried `k` times.
fn one_spender_carried(k: usize, lock_len: usize) -> Vec<u8> {
    let parent = rooted([TransactionOutput::new(1, big_lock(lock_len))]);
    let mut spender = Transaction::new();
    spender
        .inputs_mut()
        .push(input(&parent.id(), 0, unlock(0, true)));
    spender
        .outputs_mut()
        .push(TransactionOutput::new(1, one_byte(0)));
    let mut beef = Beef::new();
    merge(&mut beef, &parent, true);
    merge(&mut beef, &spender, false);
    // Written by hand: no door of a `Beef` holds one transaction twice.
    let bytes = beef.to_binary().unwrap();
    let bumps: usize = beef
        .bumps()
        .iter()
        .map(|b| b.to_binary().unwrap().len())
        .sum();
    let count = 4 + 1 + bumps;
    assert_eq!(bytes[count], 2, "the parent and the spender");
    let mut entry = bsv_sdk::primitives::Writer::new();
    beef.txs()
        .iter()
        .find(|t| t.txid() == spender.txid())
        .unwrap()
        .to_writer(&mut entry, beef.version)
        .unwrap();
    let entry = entry.into_bytes();
    let mut carried = bsv_sdk::primitives::Writer::new();
    carried.write_bytes(&bytes[..count]);
    carried.write_var_int(1 + k as u64);
    carried.write_bytes(&bytes[count + 1..]);
    for _ in 1..k {
        carried.write_bytes(&entry);
    }
    carried.into_bytes()
}

#[test]
fn ef_batch_memory_follows_the_beef() {
    let mut shapes: Vec<(String, Vec<u8>)> = Vec::new();
    for proven in [false, true] {
        for n in [250u32, 500, 1_000] {
            shapes.push((
                format!("wide parent proven={proven} one-byte N=M={n}"),
                wide_parent(n, one_byte, true, proven),
            ));
            shapes.push((
                format!("wide parent proven={proven} p2pkh N=M={n}"),
                wide_parent(n, p2pkh, false, proven),
            ));
        }
        shapes.push((
            format!("spenders of one output proven={proven} K=500 lock=100000"),
            spenders_of_one_output(500, 100_000, proven),
        ));
    }
    shapes.push((
        "one transaction carried K=500 lock=100000".into(),
        one_spender_carried(500, 100_000),
    ));

    let mut over = Vec::new();
    for (label, beef) in &shapes {
        let beef_hex = hex::encode(beef);
        let (converted, peak) = peak_of(|| beef_to_ef_batch(&beef_hex));
        let outcome = match &converted {
            Ok((efs, _)) => format!(
                "{} EF, {} bytes",
                efs.len(),
                efs.iter().map(|e| e.1.len()).sum::<usize>()
            ),
            Err(e) => format!("refused: {}", &e[..e.len().min(60)]),
        };
        println!(
            "EF {label}: beef={} peak={peak} ({:.1}x) {outcome}",
            beef.len(),
            peak as f64 / beef.len() as f64
        );
        if label.starts_with("wide") && converted.is_err() {
            over.push(format!("{label}: did not convert"));
        }
        if peak > bound(beef.len()) {
            over.push(format!("{label}: {peak} > {}", bound(beef.len())));
        }
    }
    assert!(over.is_empty(), "over the bound: {over:#?}");
}
