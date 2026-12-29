//! What scripts a call has this server run, read from its bytes before any
//! of them runs: the class of a call the count by bytes leaves uncounted
//! (`super::rate::call_binding`).
//!
//! A call's scripts are, for each input this server judges (one of a
//! transaction with no proof, whose spent output is at hand), the unlocking
//! script and the locking script of the output it spends. They are ordinary
//! when every operation of them is on the one list, [`is_ordinary`], and the
//! operations number at most [`UNCOUNTED_MAX_STEPS`] over the whole call.
//! Reading runs nothing and decides nothing of the payment.

use std::collections::{HashMap, HashSet};

use bsv_sdk::transaction::beef_stream::{Hash32, Step, TxBody};
use bsv_sdk::transaction::{BeefDecoder, Element};

/// The most operations the scripts of a call may hold and never be counted,
/// over all its inputs: 1,024. An operation that puts two or three elements on
/// a stack is two or three ([`steps_of`]). A push is not one of them, except in
/// an input that checks a multi-signature, where each push of both scripts is.
pub const UNCOUNTED_MAX_STEPS: u64 = 1_024;

const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_RETURN: u8 = 0x6a;

/// The ordinary operations: the one list. An opcode it does not name is not
/// ordinary.
pub const fn is_ordinary(op: u8) -> bool {
    is_push(op)
        || matches!(
            op,
            // Flow: NOP, VER, IF, NOTIF, VERIF, VERNOTIF, ELSE, ENDIF,
            // VERIFY, RETURN.
            0x61..=0x6a
            // The stacks: TOALTSTACK to TUCK.
            | 0x6b..=0x7d
            // SPLIT; BIN2NUM, SIZE.
            | 0x7f | 0x81 | 0x82
            // INVERT, AND, OR, XOR, EQUAL, EQUALVERIFY.
            | 0x83..=0x88
            // 1ADD, 1SUB; NEGATE, ABS, NOT, 0NOTEQUAL; ADD, SUB.
            | 0x8b | 0x8c | 0x8f..=0x94
            // LSHIFT, RSHIFT.
            | 0x98 | 0x99
            // BOOLAND to WITHIN.
            | 0x9a..=0xa5
            // RIPEMD160 to HASH256, CODESEPARATOR, CHECKSIG to
            // CHECKMULTISIGVERIFY.
            | 0xa6..=0xaf
            // NOP1 to NOP3, SUBSTR, LEFT, RIGHT; NOP9, NOP10.
            | 0xb0..=0xb5 | 0xb8 | 0xb9
        )
}

/// The pushes: the direct ones, PUSHDATA1 to 4, and the small numbers.
const fn is_push(op: u8) -> bool {
    matches!(op, 0x00..=0x4f | 0x51..=0x60)
}

/// What one operation that is no push counts: the elements it puts on a stack
/// where they are more than one, else 1. One that only moves elements is 1.
pub const fn steps_of(op: u8) -> u64 {
    match op {
        // 2DUP, 2OVER; SPLIT.
        0x6e | 0x70 | 0x7f => 2,
        // 3DUP.
        0x6f => 3,
        _ => 1,
    }
}

/// What one script holds, read to the end of what can run.
#[derive(Default)]
struct Walk {
    pushes: u64,
    /// Every other operation, by [`steps_of`].
    others: u64,
    multisig: bool,
}

/// Read `script` operation by operation; `None`: it holds an operation that
/// is not ordinary, or a push of more bytes than it has. What follows an
/// `OP_RETURN` outside every conditional is data the interpreter never runs,
/// and is not read; the conditional's depth is kept by its parser's rule.
fn walk(script: &[u8]) -> Option<Walk> {
    let mut read = Walk::default();
    let mut depth = 0i64;
    let mut at = 0usize;
    while let Some(&op) = script.get(at) {
        at += 1;
        if !is_ordinary(op) {
            return None;
        }
        if is_push(op) {
            read.pushes += 1;
            let width = match op {
                OP_PUSHDATA1 => 1,
                OP_PUSHDATA2 => 2,
                OP_PUSHDATA4 => 4,
                _ => 0,
            };
            let len = match (width, op) {
                (0, 0x01..=0x4b) => usize::from(op),
                (0, _) => 0,
                _ => script
                    .get(at..at + width)?
                    .iter()
                    .rev()
                    .fold(0usize, |n, b| (n << 8) | usize::from(*b)),
            };
            at = at.checked_add(width)?.checked_add(len)?;
            if at > script.len() {
                return None;
            }
            continue;
        }
        read.others += steps_of(op);
        match op {
            0x63..=0x66 => depth += 1,
            0x68 => depth -= 1,
            0xae | 0xaf => read.multisig = true,
            OP_RETURN if depth == 0 => break,
            _ => {}
        }
    }
    Some(read)
}

/// The scripts of one call, read one input after another.
#[derive(Debug)]
pub struct Scripts {
    steps: u64,
    known: bool,
}

impl Default for Scripts {
    fn default() -> Self {
        Self::new()
    }
}

impl Scripts {
    /// A call that runs no script.
    pub fn new() -> Self {
        Self {
            steps: 0,
            known: true,
        }
    }

    /// Whether every script read is ordinary and all of them together are at
    /// most [`UNCOUNTED_MAX_STEPS`] operations.
    pub fn ordinary(&self) -> bool {
        self.known && self.steps <= UNCOUNTED_MAX_STEPS
    }

    /// The operations read so far.
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// One input: its unlocking script and the locking script it spends.
    pub fn input(&mut self, unlock: &[u8], lock: &[u8]) {
        let (Some(unlock), Some(lock)) = (walk(unlock), walk(lock)) else {
            self.known = false;
            return;
        };
        self.steps = self.steps.saturating_add(unlock.others + lock.others);
        if unlock.multisig || lock.multisig {
            self.steps = self.steps.saturating_add(unlock.pushes + lock.pushes);
        }
    }

    /// The scripts the judgment of the BEEF `bytes` can run
    /// (`crate::beef_at_rest::read_at_rest`), each transaction placed as the
    /// verifier places it: one its entry proves is not run; any other is run
    /// once every transaction it spends is placed, whatever their order, and
    /// once however often it is written; one that spends an output not in the
    /// BEEF runs nothing. Bytes that do not read to the BEEF's end are not
    /// ordinary.
    pub fn beef(&mut self, bytes: &[u8]) {
        if !self.beef_begun(bytes) {
            self.known = false;
        }
    }

    /// [`beef`](Self::beef) of a BEEF whose read failed after `bytes`: the
    /// scripts of the transactions they hold whole, and nothing said of the
    /// rest. Whether they read to the BEEF's end.
    pub fn beef_begun(&mut self, bytes: &[u8]) -> bool {
        let mut decoder = BeefDecoder::new();
        let mut input = bytes;
        let mut placed = Placed::default();
        let mut bumps: Vec<HashSet<Hash32>> = Vec::new();
        while self.known {
            match decoder.next(&mut input) {
                Ok(Step::Element(Element::Bump(bump))) => {
                    bumps.push(bump.proven().copied().collect());
                }
                Ok(Step::Element(Element::TxidOnly { txid, .. })) => {
                    // No output of it is read.
                    placed.txs.entry(txid).or_insert(None);
                    self.release(&mut placed);
                }
                Ok(Step::Element(Element::Tx {
                    txid,
                    bump_index,
                    body,
                    ..
                })) => {
                    if matches!(placed.txs.get(&txid), Some(Some(_))) {
                        continue;
                    }
                    let proven = bump_index
                        .and_then(|i| usize::try_from(i).ok())
                        .and_then(|i| bumps.get(i))
                        .is_some_and(|carried| carried.contains(&txid));
                    if proven {
                        placed.held.retain(|(held, _)| *held != txid);
                        placed.txs.insert(txid, Some(body));
                    } else if !placed.held.iter().any(|(held, _)| *held == txid) {
                        placed.held.push((txid, body));
                    }
                    self.release(&mut placed);
                }
                Ok(Step::Done) => return input.is_empty(),
                Ok(Step::NeedMore) | Err(_) => return false,
            }
        }
        false
    }

    /// Read and place every held transaction whose every spent one is placed.
    fn release(&mut self, placed: &mut Placed) {
        while let Some(at) = placed
            .held
            .iter()
            .position(|(_, body)| body.inputs.iter().all(|i| placed.txs.contains_key(&i.prev)))
        {
            let (txid, body) = placed.held.remove(at);
            // With an output it spends not there, none of its scripts is run.
            let locks: Option<Vec<&[u8]>> = body
                .inputs
                .iter()
                .map(|i| {
                    let parent = placed.txs.get(&i.prev)?.as_ref()?;
                    let output = parent.outputs.get(i.vout as usize)?;
                    parent.raw.get(output.script.clone())
                })
                .collect();
            for (i, lock) in body.inputs.iter().zip(locks.unwrap_or_default()) {
                self.input(&body.raw[i.script.clone()], lock);
            }
            placed.txs.insert(txid, Some(body));
        }
    }
}

/// The transactions of a BEEF as its reading goes: those placed (`None`:
/// named by its txid alone), and those that wait for one they spend.
#[derive(Default)]
struct Placed {
    txs: HashMap<Hash32, Option<TxBody>>,
    held: Vec<(Hash32, TxBody)>,
}
