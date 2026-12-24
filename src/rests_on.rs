//! What a transaction rests on inside a bundle, and the one cut every bundle
//! this server writes passes through.
//!
//! A transaction RESTS ON itself and on what its inputs reach in the bundle,
//! each line back to its first proven transaction and no further (the rule of
//! the BRC-95 closure, `Beef::to_binary_atomic`). So a bundle this server
//! writes:
//!
//! 1. carries nothing more: no transaction its subjects do not rest on, and
//!    nothing above a proven one ([`cut`]);
//! 2. carries nothing less: each direct input's parent by its bytes wherever
//!    the store holds them, never by its id alone in their place, and a
//!    transaction the store holds a proof for with that proof, its line ending
//!    there (`storage/create_action.rs`, `build_input_beef`, where a bundle is
//!    composed; [`with_what_the_store_holds`], where a stored one is sent).
//!
//! A transaction is MINED, by a bundle's own bytes, where a proof of the bundle
//! carries it (its entry names that proof or not; never one of 64 bytes, which
//! no path proves), or where a mined one spends it, at any depth.
//!
//! One thing more is kept: a mined transaction no subject rests on that spends
//! a coin the kept ones, not mined, spend, with what shows it is mined. It is
//! the proof that the payment cannot be mined, and who reads the bundle must
//! still find it.
//!
//! No stored row is rewritten for this but by the monitor's compaction of a
//! completed request, which adds proofs and drops what they end: the bytes are
//! cut where they are written out. What a payment door takes or refuses for given bytes is
//! not decided here ([`crate::beef_at_rest`]): its judgment reads both words by
//! the one walk here ([`reach`]).

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;

use bsv_sdk::transaction::{Beef, BeefTx, MerklePath, Txid};
use serde::Deserialize;
use worker::D1Database;

use crate::error::Result;
use crate::r2::BlobStore;
use crate::services::chaintracker::HeaderService;

/// An output: its transaction and its index.
pub type Outpoint = (Txid, u32);

/// The output each input of `raw`, one transaction's bytes, spends, in the
/// inputs' order; as many as can be read of bytes cut short.
pub fn outpoints(raw: &[u8]) -> Vec<Outpoint> {
    fn varint(raw: &[u8], at: usize) -> Option<(usize, usize)> {
        let (value, size) = bsv_sdk::primitives::from_var_int(raw.get(at..)?).ok()?;
        Some((usize::try_from(value).ok()?, at.checked_add(size)?))
    }
    let mut spent = Vec::new();
    let Some((count, mut at)) = varint(raw, 4) else {
        return spent;
    };
    for _ in 0..count {
        let read = || {
            let prev: [u8; 32] = raw.get(at..at + 32)?.try_into().ok()?;
            let vout: [u8; 4] = raw.get(at + 32..at + 36)?.try_into().ok()?;
            let (script, end) = varint(raw, at + 36)?;
            let next = end.checked_add(script)?.checked_add(4)?;
            Some((Txid::from_wire_bytes(prev), u32::from_le_bytes(vout), next))
        };
        let Some((prev, vout, next)) = read() else {
            break;
        };
        spent.push((prev, vout));
        at = next;
    }
    spent
}

/// Every transaction `from` reaches through its inputs, the nearest first,
/// `from` itself included. `parents` answers the transactions one's inputs
/// name: nothing for one a line ends at, `None` for one the bundle does not
/// carry, which is not reached.
///
/// What a transaction rests on is this walk from it, each line ended at its
/// first proven transaction; what a bundle shows to be mined is this walk from
/// every transaction its proofs carry, no line ended.
pub fn reach<T, P>(
    from: impl IntoIterator<Item = T>,
    mut parents: impl FnMut(T) -> Option<P>,
) -> Vec<T>
where
    T: Copy + Eq + Hash,
    P: IntoIterator<Item = T>,
{
    let mut seen: HashSet<T> = HashSet::new();
    let mut order = Vec::new();
    let mut next: VecDeque<T> = from.into_iter().collect();
    while let Some(at) = next.pop_front() {
        if seen.contains(&at) {
            continue;
        }
        let Some(parents) = parents(at) else {
            continue;
        };
        seen.insert(at);
        order.push(at);
        next.extend(parents);
    }
    order
}

/// What [`cut`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// The bundle carried what its subjects rest on and nothing else: it is
    /// as it was.
    Exact,
    /// Something was dropped.
    Dropped,
    /// A mined transaction no subject rests on spends a coin the others spend:
    /// it is kept, with what shows it is mined, and all else was dropped.
    Contested,
}

/// A bundle read for its lines: the entry that stands for each txid, and
/// which of the entries a proof of the bundle proves.
struct Lines<'b> {
    beef: &'b Beef,
    /// The txids level 0 of each BUMP holds.
    carried: HashSet<(usize, Txid)>,
    /// The one entry read for a txid: a proven copy, else one with bytes,
    /// else the id alone; the last of equals, as the library looks one up.
    stands: HashMap<Txid, usize>,
}

impl<'b> Lines<'b> {
    fn of(beef: &'b Beef) -> Self {
        let mut carried = HashSet::new();
        for (at, bump) in beef.bumps().iter().enumerate() {
            for leaf in bump.path.first().into_iter().flatten() {
                if let Some(hash) = leaf.hash() {
                    carried.insert((at, Txid::from_wire_bytes(*hash.as_wire_bytes())));
                }
            }
        }
        let mut lines = Lines {
            beef,
            carried,
            stands: HashMap::new(),
        };
        for (at, entry) in beef.txs().iter().enumerate() {
            let txid = entry.txid();
            let better = lines
                .stands
                .get(&txid)
                .is_none_or(|&held| lines.rank(entry, txid) >= lines.rank(&beef.txs()[held], txid));
            if better {
                lines.stands.insert(txid, at);
            }
        }
        lines
    }

    fn rank(&self, entry: &BeefTx, txid: Txid) -> u8 {
        match entry {
            e if e.is_txid_only() => 0,
            e if !self.proves(e, txid) => 1,
            _ => 2,
        }
    }

    /// Whether `entry`'s own proof ends its line: it names a BUMP that
    /// carries it, and it is not of the 64-byte length no path proves.
    fn proves(&self, entry: &BeefTx, txid: Txid) -> bool {
        entry
            .bump_index()
            .is_some_and(|bump| self.carried.contains(&(bump, txid)))
    }

    fn entry(&self, txid: Txid) -> Option<(usize, &'b BeefTx)> {
        let at = *self.stands.get(&txid)?;
        Some((at, &self.beef.txs()[at]))
    }

    /// The transactions `txid`'s inputs name, `None` for one the bundle does
    /// not carry.
    fn parents(&self, txid: Txid) -> Option<Vec<Txid>> {
        let (_, entry) = self.entry(txid)?;
        let spends = outpoints(entry.raw_tx().unwrap_or_default());
        Some(spends.into_iter().map(|(prev, _)| prev).collect())
    }

    /// What `from` rests on ([`reach`]): a line ends at a proven transaction,
    /// and at one of `ends` that is not of `from`.
    fn reached(&self, from: &[Txid], ends: &HashSet<Txid>) -> Vec<Txid> {
        reach(from.iter().copied(), |txid| {
            let (_, entry) = self.entry(txid)?;
            let ended = ends.contains(&txid) && !from.contains(&txid);
            if ended || self.proves(entry, txid) {
                return Some(Vec::new());
            }
            self.parents(txid)
        })
    }

    /// The transactions the bundle shows to be mined.
    fn mined(&self) -> HashSet<Txid> {
        let carried = self.carried.iter().map(|(_, txid)| *txid).filter(|txid| {
            let raw = self.entry(*txid).and_then(|(_, entry)| entry.raw_tx());
            raw.is_some_and(|raw| raw.len() != 64)
        });
        reach(carried, |txid| self.parents(txid))
            .into_iter()
            .collect()
    }

    /// The BUMPs that carry one of `kept`, named by its entry or not: a reader
    /// takes a coin's height from either.
    fn bumps_of(&self, kept: &[Txid]) -> HashSet<usize> {
        let kept: HashSet<&Txid> = kept.iter().collect();
        self.carried
            .iter()
            .filter(|(_, txid)| kept.contains(txid))
            .map(|(bump, _)| *bump)
            .collect()
    }

    /// The outputs `txid`'s inputs spend.
    fn spent_by(&self, txid: Txid) -> Vec<Outpoint> {
        let raw = self.entry(txid).and_then(|(_, entry)| entry.raw_tx());
        outpoints(raw.unwrap_or_default())
    }

    /// The mined transactions outside `kept` that spend a coin that one of
    /// `kept` that is not mined spends, or one of `spends`.
    fn rivals(&self, kept: &HashSet<Txid>, spends: &[Outpoint]) -> Vec<Txid> {
        if self.stands.keys().all(|txid| kept.contains(txid)) {
            return Vec::new();
        }
        let mined = self.mined();
        let mut coins: HashSet<Outpoint> = spends.iter().copied().collect();
        coins.extend(
            kept.difference(&mined)
                .flat_map(|txid| self.spent_by(*txid)),
        );
        let spends_one = |txid: &&Txid| {
            let spent = self.spent_by(**txid);
            spent.iter().any(|coin| coins.contains(coin))
        };
        mined.difference(kept).filter(spends_one).copied().collect()
    }

    /// What shows the mined `rivals` to be so: each of them, and each mined
    /// transaction that spends one, at any depth.
    fn shown_by(&self, rivals: &[Txid]) -> Vec<Txid> {
        let mut children: HashMap<Txid, Vec<Txid>> = HashMap::new();
        for txid in self.mined() {
            for (prev, _) in self.spent_by(txid) {
                children.entry(prev).or_default().push(txid);
            }
        }
        reach(rivals.iter().copied(), |txid| {
            Some(children.get(&txid).cloned().unwrap_or_default())
        })
    }

    /// The first BUMP that carries `txid`, whose height is its coin's.
    fn first_bump_of(&self, txid: Txid) -> Option<usize> {
        let of = self.carried.iter().filter(|(_, carried)| *carried == txid);
        of.map(|(bump, _)| *bump).min()
    }
}

/// Cut `beef` to what `subjects` rest on: each of them and its ancestry, a
/// line ending at its first proven transaction; and the BUMPs that carry one
/// of those kept. `spends` names the coins a transaction not in the bundle
/// will spend (an action not signed yet). A kept entry's bytes and proof do
/// not move; a txid written twice is written once.
///
/// Every reader that takes the whole takes the cut: what is dropped is on no
/// line a subject needs. The one thing another transaction can say of the
/// payment, that it is mined and spent its coin, is kept with what shows it
/// ([`Cut::Contested`]).
pub fn cut(beef: &mut Beef, subjects: &[Txid], spends: &[Outpoint]) -> Cut {
    let lines = Lines::of(beef);
    let kept = lines.reached(subjects, &HashSet::new());
    let used = lines.bumps_of(&kept);
    let kept: HashSet<Txid> = kept.into_iter().collect();
    if kept.len() == beef.txs().len() && used.len() == beef.bumps().len() {
        return Cut::Exact;
    }
    let rivals = lines.rivals(&kept, spends);
    let (kept, used, done) = if rivals.is_empty() {
        (kept, used, Cut::Dropped)
    } else {
        let mut from = subjects.to_vec();
        from.extend(lines.shown_by(&rivals));
        let kept = lines.reached(&from, &HashSet::new());
        let used = lines.bumps_of(&kept);
        (kept.into_iter().collect(), used, Cut::Contested)
    };
    let stays: Vec<bool> = beef
        .txs()
        .iter()
        .enumerate()
        .map(|(at, entry)| {
            let txid = entry.txid();
            kept.contains(&txid) && lines.stands.get(&txid) == Some(&at)
        })
        .collect();
    let mut stays = stays.into_iter();
    beef.retain_txs(|_| stays.next().unwrap_or(true));
    beef.retain_bumps(|at, _| used.contains(&at));
    done
}

/// Whether `beef` carries what `subjects` rest on and nothing else.
pub fn is_exact(beef: &Beef, subjects: &[Txid]) -> bool {
    let lines = Lines::of(beef);
    let kept = lines.reached(subjects, &HashSet::new());
    kept.len() == beef.txs().len() && lines.bumps_of(&kept).len() == beef.bumps().len()
}

/// `beef` from its `subjects`, the walk stopped at each transaction of
/// `known` too, which is written by its id alone (`listOutputs`'s
/// `knownTxids`). A subject is always whole. A contested bundle names none by
/// its id ([`cut`]).
pub fn cut_at_known(
    beef: &mut Beef,
    subjects: &[Txid],
    known: &HashSet<Txid>,
) -> bsv_sdk::Result<Cut> {
    if cut(beef, subjects, &[]) == Cut::Contested {
        return Ok(Cut::Contested);
    }
    let lines = Lines::of(beef);
    let kept = lines.reached(subjects, known);
    let mut short = Beef::new();
    let mut by_id = Vec::new();
    for txid in kept {
        let Some((_, entry)) = lines.entry(txid) else {
            continue;
        };
        match entry.raw_tx() {
            Some(raw) if !known.contains(&txid) || subjects.contains(&txid) => {
                let bump = entry
                    .bump_index()
                    .and_then(|at| beef.bumps().get(at))
                    .cloned();
                let at = bump.map(|bump| short.merge_bump(bump));
                short.merge_raw_tx(raw.to_vec(), at)?;
            }
            _ => by_id.push(txid),
        }
    }
    for txid in by_id {
        short.merge_txid_only(txid);
    }
    short.sort_txs();
    *beef = short;
    Ok(Cut::Dropped)
}

/// `beef` as an AtomicBEEF of `subject`: the BRC-95 prefix, then its bytes.
pub fn atomic_bytes(beef: &mut Beef, subject: Txid) -> bsv_sdk::Result<Vec<u8>> {
    let body = beef.to_binary()?;
    let mut bytes =
        Vec::with_capacity(crate::broadcast_at_rest::ATOMIC_PREFIX_LEN as usize + body.len());
    bytes.extend_from_slice(&[1, 1, 1, 1]);
    bytes.extend_from_slice(subject.as_wire_bytes());
    bytes.extend_from_slice(&body);
    Ok(bytes)
}

/// A stored input BEEF with the signed transaction it is for.
pub struct Outgoing {
    beef: Beef,
    txid: Txid,
    /// The highest height the stored BEEF proves, whether or not an entry the
    /// cut keeps names that proof.
    pub highest: Option<u32>,
    /// The transactions the stored BEEF shows to be mined, those the cut
    /// drops the evidence of included, each id in wire order.
    pub mined: HashSet<[u8; 32]>,
}

impl Outgoing {
    /// The stored `input_beef` with the signed `raw_tx` merged.
    pub fn of(input_beef: &[u8], raw_tx: &[u8]) -> bsv_sdk::Result<Self> {
        let mut beef = Beef::from_binary(input_beef)?;
        let highest = beef.bumps().iter().map(|b| b.block_height).max();
        let txid = beef.merge_raw_tx(raw_tx.to_vec(), None)?.txid();
        let mined = Lines::of(&beef).mined();
        Ok(Self {
            beef,
            txid,
            highest,
            mined: mined.iter().map(|txid| *txid.as_wire_bytes()).collect(),
        })
    }

    /// The signed transaction's id.
    pub fn txid(&self) -> Txid {
        self.txid
    }

    /// The AtomicBEEF `processAction` judges before it sends: the library's
    /// own cut to the transaction and what it rests on.
    pub fn judged(&mut self) -> bsv_sdk::Result<Vec<u8>> {
        self.beef.to_binary_atomic(self.txid)
    }

    /// The parents of the transaction's own inputs the stored BEEF gives by
    /// their id alone in any of its rows, whatever the rows' order.
    pub fn own_parents_by_id(&self) -> HashSet<Txid> {
        let raw = self.beef.find_txid(self.txid).and_then(BeefTx::raw_tx);
        let own: HashSet<Txid> = outpoints(raw.unwrap_or_default())
            .into_iter()
            .map(|(prev, _)| prev)
            .collect();
        self.beef
            .txs()
            .iter()
            .filter(|entry| entry.is_txid_only())
            .map(BeefTx::txid)
            .filter(|txid| own.contains(txid))
            .collect()
    }

    /// The proofs a refusal of `txid` rests on, each its height and the root it
    /// computes: of its input `vin`, or of the whole of it. `conflict`: the
    /// refusal is of an output not there to spend.
    ///
    /// - A coin another transaction, mined, spent: the proofs that show that
    ///   one to be mined. One no transaction shows mined spent, or its
    ///   creator does not have, rests on none: the bytes say it.
    /// - Else the coin's height, or the transaction's own where the refusal
    ///   is of the whole of it: the proof of each creator, or where it has
    ///   none, those its height is no lower than, each line ended at its first
    ///   proof.
    ///
    /// `None` where one of them computes no root.
    pub fn grounds(
        &self,
        txid: Txid,
        vin: Option<u32>,
        conflict: bool,
    ) -> Option<Vec<(u32, String)>> {
        let lines = Lines::of(&self.beef);
        let spent = lines.spent_by(txid);
        let spent: Vec<Outpoint> = match vin {
            Some(vin) => spent.get(vin as usize).copied().into_iter().collect(),
            None => spent,
        };
        let bumps: HashSet<usize> = if conflict {
            let mined = lines.mined().into_iter().filter(|rival| *rival != txid);
            let rivals: Vec<Txid> = mined
                .filter(|rival| lines.spent_by(*rival).iter().any(|c| spent.contains(c)))
                .collect();
            let shown = lines.shown_by(&rivals);
            let first = shown.into_iter().filter_map(|t| lines.first_bump_of(t));
            first.collect()
        } else {
            let from = spent.into_iter().map(|(prev, _)| prev);
            let reached = reach(from, |of| {
                let (_, entry) = lines.entry(of)?;
                match lines.first_bump_of(of) {
                    Some(_) => Some(Vec::new()),
                    None if entry.is_txid_only() => Some(Vec::new()),
                    None => lines.parents(of),
                }
            });
            let first = reached.into_iter().filter_map(|t| lines.first_bump_of(t));
            first.collect()
        };
        let bumps = bumps.into_iter().map(|at| &self.beef.bumps()[at]);
        bumps
            .map(|bump| Some((bump.block_height, bump.compute_root(None).ok()?.to_string())))
            .collect()
    }

    /// The bundle to send, a plain BEEF: what the transaction rests on
    /// ([`cut`]).
    pub fn cut_to_send(mut self) -> bsv_sdk::Result<Vec<u8>> {
        cut(&mut self.beef, &[self.txid], &[]);
        self.beef.to_binary()
    }
}

/// The bundle this server's own sends post for the signed `raw_tx`: what
/// `processAction` judges ([`Outgoing::judged`]), with the bytes and the
/// proofs the store holds for what it carries without them
/// ([`with_what_the_store_holds`]).
pub async fn to_send<H: HeaderService>(
    input_beef: &[u8],
    raw_tx: &[u8],
    store: &Store<'_, H>,
) -> bsv_sdk::Result<Vec<u8>> {
    let mut outgoing = Outgoing::of(input_beef, raw_tx)?;
    with_what_the_store_holds(&mut outgoing.beef, outgoing.txid, store).await;
    outgoing.cut_to_send()
}

/// What a stored bundle is completed from: this server's proofs, and the
/// header service that confirms each before it is written.
pub struct Store<'s, H> {
    pub db: &'s D1Database,
    pub blobs: &'s worker::Bucket,
    pub headers: Option<&'s H>,
}

/// The most transactions of one bundle whose stored proofs are looked up as
/// it is sent, those nearest the subject first: three statements of D1's 100
/// bound parameters. A proof near the subject ends the line, so what lies
/// past the figure is seldom needed; it is written as the bundle holds it.
pub const STORED_PROOFS_A_BUNDLE: usize = 300;

/// The proofs `proven_txs` holds for `n` txids.
pub(crate) fn proven_proofs_sql(n: usize) -> String {
    format!(
        "SELECT proven_tx_id, txid, height, hex(merkle_path) as merkle_path_hex \
         FROM proven_txs WHERE txid IN ({})",
        crate::d1::chunks::placeholders(n)
    )
}

/// A row of [`proven_proofs_sql`].
#[derive(Debug, Deserialize)]
pub(crate) struct ProvenTxProofRow {
    pub proven_tx_id: Option<f64>,
    pub txid: Option<String>,
    /// The row's own word on its proof's height: what to ask of the header
    /// service ahead, never what a proof is held to.
    pub height: Option<f64>,
    pub merkle_path_hex: Option<String>,
}

/// Give `beef` what the store holds of `subject`'s lines and it does not
/// carry: a transaction with no proof named takes its stored proof, and a
/// parent of `subject`'s own inputs given by its id alone takes its bytes
/// with their proof. A proof is written only where the header service
/// confirms the root its path computes from the transaction's own id at its
/// height; one it denies, or a service that does not answer, leaves the entry
/// as it was, as does a read that fails: nothing here fails a send.
pub async fn with_what_the_store_holds<H: HeaderService>(
    beef: &mut Beef,
    subject: Txid,
    store: &Store<'_, H>,
) {
    if let Err(e) = complete(beef, subject, store).await {
        worker::console_log!("BEEF of {}: sent as it is held: {}", subject, e);
    }
}

async fn complete<H: HeaderService>(
    beef: &mut Beef,
    subject: Txid,
    store: &Store<'_, H>,
) -> Result<()> {
    let Some(headers) = store.headers else {
        return Ok(());
    };
    let lines = Lines::of(beef);
    let own: HashSet<Txid> = lines
        .entry(subject)
        .map(|(_, entry)| outpoints(entry.raw_tx().unwrap_or_default()))
        .unwrap_or_default()
        .into_iter()
        .map(|(prev, _)| prev)
        .collect();
    let wanted: Vec<String> = lines
        .reached(&[subject], &HashSet::new())
        .into_iter()
        .filter(|txid| *txid != subject)
        .filter(|txid| {
            lines.entry(*txid).is_some_and(|(_, entry)| {
                if entry.is_txid_only() {
                    own.contains(txid)
                } else {
                    // No path proves a transaction of 64 bytes.
                    entry.raw_tx().is_some_and(|raw| raw.len() != 64) && !lines.proves(entry, *txid)
                }
            })
        })
        .take(STORED_PROOFS_A_BUNDLE)
        .map(|txid| txid.to_string())
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let rows: Vec<ProvenTxProofRow> =
        crate::d1::chunks::fetch_all_chunked(store.db, &wanted, proven_proofs_sql).await?;
    let mut held: HashMap<String, ProvenTxProofRow> = rows
        .into_iter()
        .filter_map(|row| Some((row.txid.clone()?, row)))
        .collect();
    if held.is_empty() {
        return Ok(());
    }
    let heights: Vec<u32> = held
        .values()
        .filter_map(|row| row.height)
        .map(|height| height as u32)
        .collect();
    headers.gather(&heights).await;
    let blobs = BlobStore::new(store.blobs);
    // One walk from the subject, each line ended where a proof is found.
    let mut found: Vec<(Txid, StoredProof, Option<Vec<u8>>)> = Vec::new();
    let mut seen = HashSet::new();
    let mut next = VecDeque::from([subject]);
    while let Some(txid) = next.pop_front() {
        let Some((_, entry)) = lines.entry(txid) else {
            continue;
        };
        if !seen.insert(txid) || lines.proves(entry, txid) {
            continue;
        }
        if let Some(row) = held.remove(&txid.to_string()) {
            let id = row.proven_tx_id.unwrap_or(0.0) as i64;
            let proof = StoredProof::read(&blobs, id, row.merkle_path_hex, txid).await?;
            let raw = match (&proof, entry.is_txid_only()) {
                (Some(_), true) => stored_bytes(store.db, &blobs, id, txid).await?,
                _ => None,
            };
            if let Some(proof) = proof.filter(|_| raw.is_some() || !entry.is_txid_only()) {
                match proof.confirmed(headers).await {
                    Some(true) => {
                        found.push((txid, proof, raw));
                        continue;
                    }
                    Some(false) => {}
                    // It does not answer: it is not asked again for this bundle.
                    None => break,
                }
            }
        }
        next.extend(
            outpoints(entry.raw_tx().unwrap_or_default())
                .into_iter()
                .map(|(prev, _)| prev),
        );
    }
    for (txid, proof, raw) in found {
        let bump = beef.merge_bump(proof.path);
        let written = match raw {
            Some(raw) => beef.merge_raw_tx(raw, Some(bump)).map(|_| ()),
            None => beef.set_bump_index(txid, Some(bump)),
        };
        if let Err(e) = written {
            worker::console_log!("BEEF of {}: {} is left as it is: {}", subject, txid, e);
        }
    }
    Ok(())
}

/// The bytes of `txid` as its proven row holds them, bound to the id by
/// their hash.
async fn stored_bytes(
    db: &D1Database,
    blobs: &BlobStore<'_>,
    proven_tx_id: i64,
    txid: Txid,
) -> Result<Option<Vec<u8>>> {
    #[derive(Deserialize)]
    struct Row {
        raw_tx: Option<String>,
    }
    let row: Option<Row> = crate::d1::Query::new(
        "SELECT hex(raw_tx) AS raw_tx FROM proven_txs WHERE proven_tx_id = ?",
    )
    .bind(proven_tx_id)
    .fetch_optional(db)
    .await?;
    let inline = row
        .and_then(|r| hex::decode(r.raw_tx?).ok())
        .filter(|raw| !raw.is_empty());
    let raw = match inline {
        Some(raw) => Some(raw),
        None => {
            blobs
                .get("proven_txs", proven_tx_id, "raw_tx", None)
                .await?
        }
    };
    Ok(raw.filter(|raw| is_of(raw, txid)))
}

/// Whether `raw` hashes to `txid`.
pub fn is_of(raw: &[u8], txid: Txid) -> bool {
    Txid::from_wire_bytes(bsv_sdk::sha256d(raw)) == txid
}

/// A stored proof of one transaction: its path, and the root that path
/// computes from the transaction's own id. The row's own columns for the
/// height and the root are not read.
pub struct StoredProof {
    pub path: MerklePath,
    pub root: String,
}

impl StoredProof {
    /// The proof a `proven_txs` row holds for `txid`, inline (`path_hex`) or
    /// in the bucket; `None` where it holds none that computes a root from
    /// `txid`.
    pub async fn read(
        blobs: &BlobStore<'_>,
        proven_tx_id: i64,
        path_hex: Option<String>,
        txid: Txid,
    ) -> Result<Option<Self>> {
        let inline = path_hex
            .and_then(|h| hex::decode(h).ok())
            .filter(|path| !path.is_empty());
        let bytes = match inline {
            Some(bytes) => Some(bytes),
            None => {
                blobs
                    .get("proven_txs", proven_tx_id, "merkle_path", None)
                    .await?
            }
        };
        Ok(bytes.and_then(|bytes| Self::of(&bytes, txid)))
    }

    /// The proof in `path`'s bytes, where it computes a root from `txid`.
    pub fn of(path: &[u8], txid: Txid) -> Option<Self> {
        let path = MerklePath::from_binary(path).ok()?;
        if !path.contains(txid) {
            return None;
        }
        let root = path.compute_root(Some(txid)).ok()?.to_string();
        Some(Self { path, root })
    }

    /// Whether the header service holds this root at the path's height;
    /// `None` where it does not answer.
    pub async fn confirmed<H: HeaderService>(&self, headers: &H) -> Option<bool> {
        headers
            .is_valid_root_for_height(&self.root, self.path.block_height)
            .await
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One transaction of version `n` (its own bytes) spending `coins`, two
    /// outputs of `OP_TRUE`.
    fn tx(n: u32, coins: &[(&[u8], u32)]) -> Vec<u8> {
        let mut raw = n.to_le_bytes().to_vec();
        raw.push(coins.len().max(1) as u8);
        let outside: &[(&[u8], u32)] = &[(&[], n)];
        for (parent, vout) in if coins.is_empty() { outside } else { coins } {
            raw.extend_from_slice(&bsv_sdk::sha256d(parent));
            raw.extend_from_slice(&vout.to_le_bytes());
            raw.push(0);
            raw.extend_from_slice(&u32::MAX.to_le_bytes());
        }
        raw.push(2);
        for _ in 0..2 {
            raw.extend_from_slice(&1000u64.to_le_bytes());
            raw.extend_from_slice(&[1, 0x51]);
        }
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw
    }

    fn id(raw: &[u8]) -> Txid {
        Txid::from_wire_bytes(bsv_sdk::sha256d(raw))
    }

    /// `raw` alone in the block at `height`.
    fn bump(raw: &[u8], height: u32) -> MerklePath {
        let mut path = vec![0xfe];
        path.extend_from_slice(&height.to_le_bytes());
        path.extend_from_slice(&[1, 1, 0, 2]);
        path.extend_from_slice(&bsv_sdk::sha256d(raw));
        MerklePath::from_binary(&path).expect("a path")
    }

    /// A bundle of `txs`, each with whether its proof is carried.
    fn bundle(txs: &[(&[u8], bool)]) -> Beef {
        let mut beef = Beef::new();
        for (n, (raw, proven)) in txs.iter().enumerate() {
            let at = proven.then(|| beef.merge_bump(bump(raw, 800_000 + n as u32)));
            beef.merge_raw_tx(raw.to_vec(), at).expect("a transaction");
        }
        beef
    }

    fn ids(beef: &Beef) -> HashSet<Txid> {
        beef.txs().iter().map(BeefTx::txid).collect()
    }

    /// A line ends at its first proven transaction, and what is on no line
    /// goes with its proof.
    #[test]
    fn a_cut_keeps_each_line_to_its_first_proof() {
        let above = tx(1, &[]);
        let mined = tx(2, &[(&above, 0)]);
        let parent = tx(3, &[(&mined, 0)]);
        let beside = tx(4, &[(&mined, 1)]);
        let subject = tx(5, &[(&parent, 0)]);
        let mut beef = bundle(&[
            (&above, true),
            (&mined, true),
            (&parent, false),
            (&beside, false),
            (&subject, false),
        ]);
        assert!(!is_exact(&beef, &[id(&subject)]));
        assert_eq!(cut(&mut beef, &[id(&subject)], &[]), Cut::Dropped);
        assert_eq!(
            ids(&beef),
            HashSet::from([id(&mined), id(&parent), id(&subject)])
        );
        assert_eq!(beef.bumps().len(), 1);
        assert!(beef.verify_valid(false).valid);
        assert!(is_exact(&beef, &[id(&subject)]));
        assert_eq!(cut(&mut beef, &[id(&subject)], &[]), Cut::Exact);
    }

    /// A mined transaction that spends a coin the kept ones spend, or one the
    /// action will spend, is kept with what shows it is mined: its own proof,
    /// or one that spends it and is proven. All else no subject rests on is
    /// dropped, and so is a spend nothing shows to be mined.
    #[test]
    fn a_cut_never_drops_a_mined_conflict() {
        let mined = tx(2, &[]);
        let parent = tx(3, &[(&mined, 0)]);
        let subject = tx(5, &[(&parent, 0)]);
        let rival = tx(6, &[(&parent, 0)]);
        let after = tx(7, &[(&rival, 0)]);
        let (other, beside) = (tx(8, &[]), tx(9, &[]));
        let of = |rival_proven, after_proven| {
            bundle(&[
                (&mined, true),
                (&parent, false),
                (&subject, false),
                (&rival, rival_proven),
                (&after, after_proven),
                (&other, true),
                (&beside, false),
            ])
        };
        for (name, beef, want, left, proofs) in [
            ("the rival proven", of(true, false), Cut::Contested, 4, 2),
            ("its child proven", of(false, true), Cut::Contested, 5, 2),
            ("neither proven", of(false, false), Cut::Dropped, 3, 1),
        ] {
            let mut cut_beef = beef.clone();
            assert_eq!(cut(&mut cut_beef, &[id(&subject)], &[]), want, "{name}");
            let kept = (cut_beef.txs().len(), cut_beef.bumps().len());
            assert_eq!(kept, (left, proofs), "{name}");
        }
        // The rival's proof is carried and its entry names none.
        let mut beef = of(false, false);
        beef.merge_bump(bump(&rival, 850_000));
        beef.set_bump_index(id(&rival), None).expect("an entry");
        assert_eq!(
            cut(&mut beef, &[id(&subject)], &[]),
            Cut::Contested,
            "the rival's proof carried"
        );
        // An action not signed yet, over the parent's outputs.
        let held = bundle(&[(&mined, true), (&parent, false), (&rival, true)]);
        for (vout, want) in [(0, Cut::Contested), (1, Cut::Dropped)] {
            let mut beef = held.clone();
            let spends = [(id(&parent), vout)];
            assert_eq!(cut(&mut beef, &[id(&parent)], &spends), want, "{vout}");
        }
    }

    /// The parents an own action names by their id alone: whatever the order
    /// of the id and the bytes, and never one its inputs do not spend.
    #[test]
    fn an_own_parent_given_by_its_id_is_seen_in_either_order() {
        let (parent, other) = (tx(1, &[]), tx(2, &[]));
        let subject = tx(5, &[(&parent, 0)]);
        let by_id = |raw: &[u8]| {
            let mut entry = vec![2];
            entry.extend_from_slice(&bsv_sdk::sha256d(raw));
            entry
        };
        let bytes = [&[0u8][..], &parent].concat();
        for (entries, want) in [
            (vec![by_id(&parent)], 1),
            (vec![by_id(&parent), bytes.clone()], 1),
            (vec![bytes.clone(), by_id(&parent)], 1),
            (vec![bytes.clone(), by_id(&other)], 0),
        ] {
            let mut stored = 0xefbe_0002u32.to_le_bytes().to_vec();
            stored.extend_from_slice(&[0, entries.len() as u8]);
            entries.iter().for_each(|e| stored.extend_from_slice(e));
            let outgoing = Outgoing::of(&stored, &subject).expect("a bundle");
            assert_eq!(outgoing.own_parents_by_id().len(), want);
        }
    }

    /// Bytes cut short give the outpoints read before the end.
    #[test]
    fn the_outpoints_of_bytes_cut_short_are_those_read() {
        let parent = tx(1, &[]);
        let raw = tx(2, &[(&parent, 0), (&parent, 1)]);
        assert_eq!(outpoints(&raw), vec![(id(&parent), 0), (id(&parent), 1)]);
        assert_eq!(outpoints(&raw[..60]), vec![(id(&parent), 0)]);
        assert_eq!(outpoints(&[]), vec![]);
    }
}
