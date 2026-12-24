//! What a payment's bundle says of the payment once its bytes are read to
//! their end.
//!
//! The verifier reads a stream and gives the first word it comes to. Beside it
//! the reading keeps a [`Record`] of every entry, and from the whole of it
//! [`Facts`] answers, whatever the order:
//!
//! - the MEMBERS: the subject and what it rests on;
//! - the MINED: what the bundle's own proofs show to be on the chain.
//!
//! Both words are [`crate::rests_on`]'s, read by its one walk
//! ([`crate::rests_on::reach`]).

use std::collections::{HashMap, HashSet};

use bsv_sdk::transaction::beef_stream::{Hash32, TxBody};

use crate::rests_on::reach;

/// The most transactions and inputs a [`Record`] holds: above every payment of
/// [`crate::door::payment::DEFAULT_MAX_PAYMENT_BYTES`] (a transaction of one
/// input is 61 bytes at least and counts two; each input more is 41), and
/// little beside what the verifier holds of a payment that passes it.
pub const RECORD_BOUND: usize = 32_768;

/// An input: the output it spends.
#[derive(Clone, Copy)]
struct Spend {
    prev: Hash32,
    vout: u32,
}

/// One entry of the bundle as it was read.
struct Entry {
    txid: Hash32,
    /// How many outputs its bytes hold; `None` for an id alone.
    outputs: Option<usize>,
    /// Where its inputs end in the record's.
    spends_to: usize,
    /// It names a proof that carries it: a line ends here.
    proven: bool,
    /// A proof carries it, named or not, and it is not of 64 bytes.
    carried: bool,
}

impl Entry {
    /// Which copy stands for an id written more than once: a proven one, else
    /// one with bytes, else the id alone.
    fn rank(&self) -> u8 {
        match (self.outputs, self.proven) {
            (_, true) => 2,
            (Some(_), false) => 1,
            (None, false) => 0,
        }
    }
}

/// Every entry read so far and what its inputs spend, up to [`RECORD_BOUND`].
#[derive(Default)]
pub struct Record {
    entries: Vec<Entry>,
    spends: Vec<Spend>,
    past: bool,
}

impl Record {
    /// Whether the bundle passed [`RECORD_BOUND`]: nothing is held of it.
    pub fn past(&self) -> bool {
        self.past
    }

    /// Note an entry with its bytes. `proven`: the proof it names carries it;
    /// `carried`: a proof carries it, named or not ([`Entry::carried`]).
    pub fn transaction(&mut self, txid: Hash32, body: &TxBody, proven: bool, carried: bool) {
        let inputs = body.inputs.iter().map(|i| Spend {
            prev: i.prev,
            vout: i.vout,
        });
        self.note(txid, Some(body.outputs.len()), inputs, proven, carried);
    }

    /// Note an entry that is an id alone.
    pub fn id_alone(&mut self, txid: Hash32) {
        self.note(txid, None, std::iter::empty(), false, false);
    }

    fn note(
        &mut self,
        txid: Hash32,
        outputs: Option<usize>,
        inputs: impl ExactSizeIterator<Item = Spend>,
        proven: bool,
        carried: bool,
    ) {
        if self.past {
            return;
        }
        if self.entries.len() + self.spends.len() + 1 + inputs.len() > RECORD_BOUND {
            *self = Record {
                past: true,
                ..Record::default()
            };
            return;
        }
        self.spends.extend(inputs);
        self.entries.push(Entry {
            txid,
            outputs,
            spends_to: self.spends.len(),
            proven,
            carried,
        });
    }

    fn spends_of(&self, at: usize) -> &[Spend] {
        let from = at.checked_sub(1).map_or(0, |n| self.entries[n].spends_to);
        &self.spends[from..self.entries[at].spends_to]
    }
}

/// What the whole record says of the payment of one subject.
pub struct Facts<'r> {
    record: &'r Record,
    /// The entry that stands for each id.
    stands: HashMap<Hash32, usize>,
    members: HashSet<Hash32>,
    mined: HashSet<Hash32>,
}

impl<'r> Facts<'r> {
    /// The facts of `subject`'s payment; `mined` are transactions known to be
    /// mined from outside these bytes. `None` past [`RECORD_BOUND`].
    pub fn of(record: &'r Record, subject: Hash32, mined: &HashSet<Hash32>) -> Option<Self> {
        if record.past {
            return None;
        }
        let mut stands: HashMap<Hash32, usize> = HashMap::with_capacity(record.entries.len());
        for (at, entry) in record.entries.iter().enumerate() {
            let held = stands.entry(entry.txid).or_insert(at);
            if entry.rank() > record.entries[*held].rank() {
                *held = at;
            }
        }
        let parents = |txid: Hash32| {
            let at = *stands.get(&txid)?;
            Some(record.spends_of(at).iter().map(|s| s.prev))
        };
        let members = reach([subject], |txid| {
            let ends = record.entries[*stands.get(&txid)?].proven;
            Some(parents(txid)?.take(if ends { 0 } else { usize::MAX }))
        });
        let carried = record.entries.iter().filter(|e| e.carried).map(|e| e.txid);
        let shown = reach(carried.chain(mined.iter().copied()), parents);
        Some(Facts {
            members: members.into_iter().collect(),
            mined: shown.into_iter().collect(),
            record,
            stands,
        })
    }

    /// Whether the bundle shows `txid` to be mined.
    pub fn is_mined(&self, txid: &Hash32) -> bool {
        self.mined.contains(txid)
    }

    /// The transactions the bundle shows to be mined.
    pub fn into_mined(self) -> HashSet<Hash32> {
        self.mined
    }

    /// Whether the bundle carries an entry the payment does not rest on, or one
    /// written twice.
    pub fn carries_more(&self) -> bool {
        self.members.len() < self.record.entries.len()
    }

    /// Whether the payment can never be mined for the output input `vin` of
    /// `txid` names: among its members and what lies above them, two spend that
    /// output, or one does and its creator does not have it.
    pub fn never_mined(&self, subject: Hash32, txid: Hash32, vin: u32) -> bool {
        let spends = |txid: &Hash32| {
            let at = self.stands.get(txid);
            at.map_or(&[][..], |at| self.record.spends_of(*at))
        };
        let Some(output) = spends(&txid).get(vin as usize) else {
            return false;
        };
        let there = self
            .stands
            .get(&output.prev)
            .and_then(|at| self.record.entries[*at].outputs)
            .is_none_or(|outputs| (output.vout as usize) < outputs);
        let above = reach([subject], |txid| {
            self.stands.get(&txid)?;
            Some(spends(&txid).iter().map(|s| s.prev))
        });
        let takers = above
            .iter()
            .filter(|txid| {
                spends(txid)
                    .iter()
                    .any(|s| (s.prev, s.vout) == (output.prev, output.vout))
            })
            .count();
        takers >= if there { 2 } else { 1 }
    }
}
