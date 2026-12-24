//! What a payment's bundle says of the payment once its bytes are read to
//! their end.
//!
//! The verifier reads a stream and gives the first word it comes to. Beside it
//! the reading keeps a [`Record`] of every entry, and from the whole of it
//! [`Facts`] answers, whatever the order:
//!
//! - the MEMBERS: the subject and what it rests on;
//! - the OUTSIDERS: every other transaction the bundle carries;
//! - the MINED: what the bundle's own proofs show to be on the chain;
//! - the coins two of them spend.
//!
//! Members and mined are [`crate::rests_on`]'s words, read by its one walk
//! ([`crate::rests_on::reach`]). [`Facts::kept`] is the payment without its
//! outsiders: the bytes as they were written, their entries left out.

use std::collections::hash_map::{self, HashMap};
use std::collections::HashSet;
use std::io;

use bsv_sdk::primitives::{to_var_int, var_int_len};
use bsv_sdk::transaction::beef_stream::{Hash32, TxBody};
use bsv_sdk::transaction::AsyncByteSource;

use crate::rests_on::reach;

/// The most transactions and inputs a [`Record`] holds: above every payment of
/// [`crate::door::payment::DEFAULT_MAX_PAYMENT_BYTES`] (a transaction of one
/// input is 61 bytes at least and counts two; each input more is 41), and
/// little beside what the verifier holds of a payment that passes it.
pub const RECORD_BOUND: usize = 32_768;

/// Where the entries' count stands in an AtomicBEEF of no BUMP: after the
/// prefix, the subject, the version and the BUMPs' count.
const AFTER_NO_BUMP: u64 = 4 + 32 + 4 + 1;

/// An input: the output it spends, and where it stands in the stream.
#[derive(Clone, Copy)]
struct Spend {
    prev: Hash32,
    vout: u32,
    offset: u64,
}

/// One entry of the bundle as it was read.
struct Entry {
    txid: Hash32,
    /// Where its transaction stands in the stream, and where the entry ends.
    offset: u64,
    end: u64,
    /// How many outputs its bytes hold; `None` for an id alone.
    outputs: Option<usize>,
    /// Where its inputs end in the record's.
    spends_to: usize,
    /// It names a proof that carries it: a line ends here.
    proven: bool,
    /// The height of the first proof that carries it, named or not; none for
    /// one of 64 bytes.
    height: Option<u32>,
}

impl Entry {
    /// Its bytes are here, and a proof carries it.
    fn carried(&self) -> bool {
        self.outputs.is_some() && self.height.is_some()
    }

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
pub struct Record {
    /// Where the last BUMP ends: the entries' count follows.
    bumps_end: u64,
    entries: Vec<Entry>,
    spends: Vec<Spend>,
    past: bool,
}

impl Default for Record {
    fn default() -> Self {
        Record {
            bumps_end: AFTER_NO_BUMP,
            entries: Vec::new(),
            spends: Vec::new(),
            past: false,
        }
    }
}

impl Record {
    /// Whether the bundle passed [`RECORD_BOUND`]: no entry is held of it.
    pub fn past(&self) -> bool {
        self.past
    }

    /// Note that a BUMP ends at `end`.
    pub fn bump(&mut self, end: u64) {
        self.bumps_end = end;
    }

    /// Whether `offset` stands ahead of the entries.
    pub fn is_ahead_of_the_entries(&self, offset: u64) -> bool {
        offset < self.bumps_end
    }

    /// Note an entry with its bytes, from `offset` to `end`. `proven`: the
    /// proof it names carries it; `height`: that of the first proof that
    /// carries it, named or not, none for one of 64 bytes.
    pub fn transaction(
        &mut self,
        txid: Hash32,
        body: &TxBody,
        (offset, end): (u64, u64),
        proven: bool,
        height: Option<u32>,
    ) {
        let inputs = body.inputs.iter().map(|i| Spend {
            prev: i.prev,
            vout: i.vout,
            offset: i.at,
        });
        let entry = Entry {
            txid,
            offset,
            end,
            outputs: Some(body.outputs.len()),
            spends_to: 0,
            proven,
            height,
        };
        self.note(entry, inputs);
    }

    /// Note an entry that is an id alone, from `offset` to `end`, `height`
    /// that of the first proof that carries it.
    pub fn id_alone(&mut self, txid: Hash32, (offset, end): (u64, u64), height: Option<u32>) {
        let entry = Entry {
            txid,
            offset,
            end,
            outputs: None,
            spends_to: 0,
            proven: false,
            height,
        };
        self.note(entry, std::iter::empty());
    }

    fn note(&mut self, mut entry: Entry, inputs: impl ExactSizeIterator<Item = Spend>) {
        if self.past {
            return;
        }
        if self.entries.len() + self.spends.len() + 1 + inputs.len() > RECORD_BOUND {
            self.past = true;
            self.entries = Vec::new();
            self.spends = Vec::new();
            return;
        }
        self.spends.extend(inputs);
        entry.spends_to = self.spends.len();
        self.entries.push(entry);
    }

    fn spends_of(&self, at: usize) -> &[Spend] {
        let from = at.checked_sub(1).map_or(0, |n| self.entries[n].spends_to);
        &self.spends[from..self.entries[at].spends_to]
    }

    /// Where the entry at `at` begins: the first after the entries' count,
    /// any other where the one before it ends.
    fn begins(&self, at: usize) -> u64 {
        match at.checked_sub(1) {
            Some(before) => self.entries[before].end,
            None => self.bumps_end + var_int_len(self.entries.len() as u64) as u64,
        }
    }
}

/// An input of a transaction the bundle carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Input {
    pub txid: Hash32,
    pub vin: u32,
    pub offset: u64,
}

/// What the whole record says of the payment of one subject.
pub struct Facts<'r> {
    record: &'r Record,
    /// The entry that stands for each id.
    stands: HashMap<Hash32, usize>,
    members: HashSet<Hash32>,
    mined: HashSet<Hash32>,
    /// The inputs of each output that more than one transaction spends.
    rivals: Vec<Vec<Input>>,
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
        let carried = record
            .entries
            .iter()
            .filter(|e| e.carried())
            .map(|e| e.txid);
        let shown = reach(carried.chain(mined.iter().copied()), parents);
        Some(Facts {
            members: members.into_iter().collect(),
            mined: shown.into_iter().collect(),
            rivals: rivals(record, &stands),
            record,
            stands,
        })
    }

    /// Whether the bundle shows `txid` to be mined.
    pub fn is_mined(&self, txid: &Hash32) -> bool {
        self.mined.contains(txid)
    }

    /// Whether the payment rests on `txid`, or is it.
    pub fn is_member(&self, txid: &Hash32) -> bool {
        self.members.contains(txid)
    }

    /// Whether the bundle carries an entry the payment does not rest on, one
    /// written twice, or a proof of none it rests on: `carried` names each
    /// transaction a proof carries with that proof's place among the `proofs`.
    pub fn carries_more(&self, carried: &HashSet<(Hash32, usize)>, proofs: usize) -> bool {
        let used: HashSet<usize> = carried
            .iter()
            .filter(|(txid, _)| self.is_member(txid))
            .map(|(_, at)| *at)
            .collect();
        self.members.len() < self.record.entries.len() || used.len() < proofs
    }

    /// Whether `txid`, not mined by what the bundle shows, can be of a block
    /// below `height`: no transaction its inputs reach, each line ended at the
    /// first a proof carries, is of a block at or above it. Whatever form its
    /// parents are carried in, and whatever the order.
    pub fn can_be_below(&self, height: u32, txid: Hash32) -> bool {
        let proven = |of: &Hash32| self.record.entries[*self.stands.get(of)?].height;
        let reached = reach([txid], |of| {
            let at = *self.stands.get(&of)?;
            let ends = of != txid && proven(&of).is_some();
            let spends = self.record.spends_of(at).iter().map(|s| s.prev);
            Some(spends.take(if ends { 0 } else { usize::MAX }))
        });
        let mut heights = reached.iter().filter(|of| **of != txid).filter_map(proven);
        heights.all(|of| of < height)
    }

    /// The transaction of the entry whose bytes hold `offset`.
    pub fn entry_holding(&self, offset: u64) -> Option<Hash32> {
        let entries = &self.record.entries;
        let at = entries.partition_point(|e| e.end <= offset);
        (at < entries.len() && self.record.begins(at) <= offset).then(|| entries[at].txid)
    }

    /// The first input, by its transaction's id and its place, of a member not
    /// shown to be mined whose output another, mined, transaction spends, and
    /// the first of those by its id.
    pub fn spent_by_a_mined(&self) -> Option<(Input, Hash32)> {
        self.rivals
            .iter()
            .filter_map(|spenders| {
                let mined = spenders.iter().map(|s| s.txid).filter(|t| self.is_mined(t));
                Some((self.first_not_mined(spenders)?, mined.min()?))
            })
            .min_by_key(|(input, _)| (input.txid, input.vin))
    }

    /// The first input, by its transaction's id and its place, of a member not
    /// shown to be mined that spends an output another member spends too, or
    /// one its creator's bytes, in the bundle, do not hold; with the output's
    /// place.
    pub fn spends_what_is_not_there(&self) -> Option<(Input, u32)> {
        let twice = self.rivals.iter().filter_map(|spenders| {
            let members = spenders.iter().filter(|s| self.is_member(&s.txid)).count();
            (members > 1).then(|| self.first_not_mined(spenders))?
        });
        let absent = self.stands.iter().flat_map(|(txid, at)| {
            let asked = self.is_member(txid) && !self.is_mined(txid);
            let spends = self.record.spends_of(*at).iter().zip(0..);
            spends
                .filter(move |(spend, _)| asked && !self.may_be_there(spend))
                .map(|(spend, vin)| Input {
                    txid: *txid,
                    vin,
                    offset: spend.offset,
                })
        });
        let input = twice.chain(absent).min_by_key(|i| (i.txid, i.vin))?;
        let spends = self.record.spends_of(self.stands[&input.txid]);
        Some((input, spends[input.vin as usize].vout))
    }

    /// The first by its id and its place of `spenders` that is a member not
    /// shown to be mined.
    fn first_not_mined(&self, spenders: &[Input]) -> Option<Input> {
        spenders
            .iter()
            .filter(|s| self.is_member(&s.txid) && !self.is_mined(&s.txid))
            .min_by_key(|s| (s.txid, s.vin))
            .copied()
    }

    /// Whether the bytes of the output's creator hold it, or are not here.
    fn may_be_there(&self, spend: &Spend) -> bool {
        self.stands
            .get(&spend.prev)
            .and_then(|at| self.record.entries[*at].outputs)
            .is_none_or(|outputs| (spend.vout as usize) < outputs)
    }

    /// Whether an outsider spends an output a member spends.
    pub fn is_contested(&self) -> bool {
        self.rivals.iter().any(|spenders| {
            let members = spenders.iter().filter(|s| self.is_member(&s.txid)).count();
            0 < members && members < spenders.len()
        })
    }

    /// The outsider a word on the whole bundle names, and where it stands: one
    /// that spends an output a member spends, else one no other transaction of
    /// the bundle spends, else (what lies above a proven member) any. Of
    /// several, one whose entry proves nothing first, then the first by its id.
    /// So one the payment spends, at any depth, is named only where nothing
    /// else is beside it.
    pub fn outsider(&self) -> Option<(Hash32, u64)> {
        let rivals = self.rivals.iter().filter(|spenders| {
            let member = |s: &Input| self.is_member(&s.txid);
            spenders.iter().any(member) && !spenders.iter().all(member)
        });
        let contests: HashSet<Hash32> = rivals.flatten().map(|s| s.txid).collect();
        let spent: HashSet<Hash32> = self
            .stands
            .values()
            .flat_map(|at| self.record.spends_of(*at))
            .map(|spend| spend.prev)
            .collect();
        self.stands
            .iter()
            .filter(|(txid, _)| !self.is_member(txid))
            .map(|(txid, at)| (&self.record.entries[*at], *txid))
            .min_by_key(|(entry, txid)| {
                let (contests, spent) = (contests.contains(txid), spent.contains(txid));
                (!contests, spent, entry.proven, *txid)
            })
            .map(|(entry, txid)| (txid, entry.offset))
    }

    /// The payment alone: every BUMP, and one entry of each member.
    pub fn kept(&self) -> Kept {
        let mut members: Vec<usize> = self
            .stands
            .iter()
            .filter(|(txid, _)| self.is_member(txid))
            .map(|(_, at)| *at)
            .collect();
        members.sort_unstable();
        Kept {
            bumps_end: self.record.bumps_end,
            count: to_var_int(members.len() as u64),
            entries: members
                .into_iter()
                .map(|at| (self.record.begins(at), self.record.entries[at].end))
                .collect(),
        }
    }
}

/// The inputs of each output that more than one transaction of `stands` spends.
fn rivals(record: &Record, stands: &HashMap<Hash32, usize>) -> Vec<Vec<Input>> {
    let mut first: HashMap<(Hash32, u32), Input> = HashMap::with_capacity(record.spends.len());
    let mut more: HashMap<(Hash32, u32), Vec<Input>> = HashMap::new();
    for (txid, at) in stands {
        for (spend, vin) in record.spends_of(*at).iter().zip(0..) {
            let input = Input {
                txid: *txid,
                vin,
                offset: spend.offset,
            };
            let coin = (spend.prev, spend.vout);
            match first.entry(coin) {
                hash_map::Entry::Vacant(free) => {
                    free.insert(input);
                }
                hash_map::Entry::Occupied(taken) => {
                    let spenders = more.entry(coin).or_insert_with(|| vec![*taken.get()]);
                    spenders.push(input);
                }
            }
        }
    }
    more.into_values().collect()
}

// =============================================================================
// The payment alone
// =============================================================================

/// Which of a bundle's bytes are the payment alone: all of them up to the
/// entries' count, a count of its own, and the entries kept, each as it was
/// written.
#[derive(Debug, PartialEq, Eq)]
pub struct Kept {
    bumps_end: u64,
    count: Vec<u8>,
    /// Where each entry kept begins and ends.
    entries: Vec<(u64, u64)>,
}

impl Kept {
    /// How many bytes it is.
    pub fn size(&self) -> u64 {
        let entries: u64 = self.entries.iter().map(|(from, to)| to - from).sum();
        self.bumps_end + self.count.len() as u64 + entries
    }

    /// Where the byte at `offset` of the payment alone stands in the bundle.
    pub fn in_the_bundle(&self, offset: u64) -> u64 {
        let Some(mut left) = offset.checked_sub(self.bumps_end) else {
            return offset;
        };
        left = match left.checked_sub(self.count.len() as u64) {
            Some(left) => left,
            None => return self.bumps_end,
        };
        for (from, to) in &self.entries {
            if left < to - from {
                return from + left;
            }
            left -= to - from;
        }
        self.entries.last().map_or(self.bumps_end, |(_, to)| *to)
    }

    /// The payment alone, read from the whole bundle's bytes.
    pub fn of<S>(&self, bundle: S) -> Alone<'_, S> {
        Alone {
            kept: self,
            bundle,
            at: 0,
            counted: false,
            next: 0,
        }
    }
}

/// A bundle's source read as the payment alone ([`Kept::of`]).
pub struct Alone<'k, S> {
    kept: &'k Kept,
    bundle: S,
    /// Where in the bundle the next chunk begins.
    at: u64,
    /// The entries' count is written.
    counted: bool,
    /// The first entry kept that does not end before the next chunk.
    next: usize,
}

impl<S: AsyncByteSource> AsyncByteSource for Alone<'_, S> {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        while let Some(chunk) = self.bundle.next_chunk().await? {
            let (from, to) = (self.at, self.at + chunk.len() as u64);
            self.at = to;
            // The part of the chunk from `a` to `b` of the bundle.
            let part = |a: u64, b: u64| {
                let (a, b) = (a.clamp(from, to), b.clamp(from, to));
                &chunk[(a - from) as usize..(b - from) as usize]
            };
            let mut out = part(0, self.kept.bumps_end).to_vec();
            if !self.counted && self.kept.bumps_end <= to {
                self.counted = true;
                out.extend_from_slice(&self.kept.count);
            }
            while let Some((a, b)) = self.kept.entries.get(self.next) {
                out.extend_from_slice(part(*a, *b));
                if *b > to {
                    break;
                }
                self.next += 1;
            }
            if !out.is_empty() {
                return Ok(Some(out));
            }
        }
        Ok(None)
    }
}
