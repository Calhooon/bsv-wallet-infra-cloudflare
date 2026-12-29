//! A one-time look at the received rows that read `failed`.
//!
//! Behind the setting `RECEIVED_RECOVERY`: `off` (the default) does nothing,
//! `dry` looks, checks and writes only its own record, `on` writes. A run
//! takes at most [`TXIDS_A_RUN`] transactions. One a network source calls
//! mined is completed only when every check of [`judge`] passes: its proof's
//! root is the header service's own at that height, [`DEPTH`] blocks or more
//! below the header service's own tip, its bytes hash to its txid, each held
//! output is in them, and no source says one is spent. Any other row is left
//! exactly as it is.
//!
//! The record is one `monitor_events` row for each transactions row, written
//! in the same batch as what it records. A row with no answer is asked again
//! on later runs, [`LOOKS`] times in all. When nothing is left one end record
//! is written, and a run after it is one read.

use std::collections::HashMap;

use chrono::Utc;
use serde::Deserialize;
use worker::{console_error, console_log, Bucket, D1Database};

use super::by_proof::{self, recoverable, Write};
use super::deep_reorg::{gate_proof_for_store, PathFacts, StoreGate};
use crate::d1::{QVal, Query};
use crate::error::Result;
use crate::services::chaintracker::HeaderService;
use crate::services::{ProofResult, ProofService, SpentStatus};

/// The setting's name.
pub const SETTING: &str = "RECEIVED_RECOVERY";

/// The transactions of one run; with the control, one bulk status call.
const TXIDS_A_RUN: i64 = 19;

/// How far below the header service's tip a proof's block must be.
const DEPTH: u32 = 100;

/// How often a row with no answer is asked about before it is closed.
const LOOKS: i64 = 3;

/// The setting, read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Off,
    Dry,
    On,
}

impl Mode {
    /// The mode of a setting's value, and the line to log where the value is
    /// none of the three: it is read as `off`.
    pub fn from_setting(value: Option<&str>) -> (Self, Option<String>) {
        match value.map(str::trim) {
            None | Some("") | Some("off") => (Mode::Off, None),
            Some("dry") => (Mode::Dry, None),
            Some("on") => (Mode::On, None),
            Some(_) => (
                Mode::Off,
                Some(format!(
                    "setting.malformed {SETTING} is none of off, dry, on; read as off"
                )),
            ),
        }
    }

    /// The kind of this mode's records.
    fn kind(self) -> &'static str {
        match self {
            Mode::On => "received_recovery",
            _ => "received_recovery_dry",
        }
    }

    /// The kind of this mode's end record.
    fn end_kind(self) -> &'static str {
        match self {
            Mode::On => "received_recovery_end",
            _ => "received_recovery_dry_end",
        }
    }
}

// =============================================================================
// Statements
// =============================================================================

/// Whether an event of the kind stands. Binds: kind.
const STANDS_SQL: &str = "SELECT 1 AS one FROM monitor_events WHERE event = ? LIMIT 1";

/// The transactions of a run: those of received rows that read `failed`, not
/// written in the last day and not closed in this mode's record; those not
/// asked about yet first. Binds: kind, kind, the most of them.
const PAGE_SQL: &str = "SELECT t.txid AS txid FROM transactions t \
     WHERE t.status = 'failed' AND t.is_outgoing = 0 AND t.txid IS NOT NULL AND t.txid != '' \
       AND datetime(t.updated_at) < datetime('now', '-1 day') \
       AND t.transaction_id NOT IN (SELECT json_extract(details, '$.transactionId') \
             FROM monitor_events WHERE event = ? AND json_extract(details, '$.closed') = 1) \
     GROUP BY t.txid \
     ORDER BY MAX(t.transaction_id IN (SELECT json_extract(details, '$.transactionId') \
             FROM monitor_events WHERE event = ? AND json_extract(details, '$.closed') = 0)), \
           MIN(t.transaction_id) \
     LIMIT ?";

/// How often each transaction not closed was asked about. Binds: kind.
const LOOKS_SQL: &str = "SELECT json_extract(details, '$.txid') AS txid, \
            MAX(json_extract(details, '$.looks')) AS looks \
     FROM monitor_events WHERE event = ? AND json_extract(details, '$.closed') = 0 \
     GROUP BY json_extract(details, '$.txid')";

/// The control: a transaction whose proof is stored, at least as deep as a
/// row's must be. Binds: the greatest height.
const CONTROL_SQL: &str = "SELECT txid FROM proven_txs \
     WHERE height <= ? AND block_hash != '' ORDER BY height DESC LIMIT 1";

/// Where the bytes of a transaction's `failed` rows are. Binds: txid.
const ROW_BYTES_SQL: &str = "SELECT transaction_id AS id, hex(raw_tx) AS raw_tx \
     FROM transactions WHERE txid = ? AND status = 'failed'";

/// The bytes its request keeps. Binds: txid.
const REQ_BYTES_SQL: &str = "SELECT proven_tx_req_id AS id, hex(raw_tx) AS raw_tx \
     FROM proven_tx_reqs WHERE txid = ?";

/// The outputs the recovery would offer. Binds: txid.
const HELD_SQL: &str = concat!(
    "SELECT o.output_id AS output_id, o.vout AS vout, o.satoshis AS satoshis, \
            hex(o.locking_script) AS script \
     FROM transactions t JOIN outputs o ON o.transaction_id = t.transaction_id \
     WHERE t.txid = ? AND t.status = 'failed' AND ",
    recoverable!()
);

/// This mode's standing records of the transaction's `failed` rows, taken out
/// before they are written anew. Binds: kind, txid.
const RECORD_CLEAR_SQL: &str = "DELETE FROM monitor_events \
     WHERE event = ? AND json_extract(details, '$.transactionId') IN \
       (SELECT transaction_id FROM transactions WHERE txid = ? AND status = 'failed')";

/// The record: one row for each received row of the transaction that reads
/// `failed` and, where it is recovered, for an own row completed with it. The
/// outputs' `after` is what the offer of the same batch leaves.
/// Binds: kind, verdict, why, height, root, when, looks, closed, txid.
const RECORD_SQL: &str = concat!(
    "INSERT INTO monitor_events (event, details, created_at, updated_at) \
     SELECT ?1, json_object( \
        'transactionId', t.transaction_id, 'userId', t.user_id, 'txid', t.txid, \
        'isOutgoing', t.is_outgoing, 'verdict', ?2, 'why', ?3, \
        'height', CAST(?4 AS INTEGER), 'root', ?5, 'when', ?6, \
        'looks', CAST(?7 AS INTEGER), 'closed', CAST(?8 AS INTEGER), \
        'heldSatoshis', (SELECT COALESCE(SUM(o.satoshis), 0) FROM outputs o \
            WHERE o.transaction_id = t.transaction_id AND ",
    recoverable!(),
    "), \
        'offeredSatoshis', (SELECT COALESCE(SUM(o.satoshis), 0) FROM outputs o \
            WHERE o.transaction_id = t.transaction_id AND ?2 = 'recovered' AND ",
    recoverable!(),
    "), \
        'outputs', json((SELECT json_group_array(json_object( \
            'outputId', o.output_id, 'satoshis', o.satoshis, 'before', o.spendable, \
            'after', CASE WHEN ?2 = 'recovered' AND ",
    recoverable!(),
    " THEN 1 ELSE o.spendable END)) \
            FROM outputs o WHERE o.transaction_id = t.transaction_id))), \
        CURRENT_TIMESTAMP, CURRENT_TIMESTAMP \
     FROM transactions t \
     WHERE t.txid = ?9 AND t.status = 'failed' AND (t.is_outgoing = 0 OR ?2 = 'recovered')"
);

/// The proof, while a received row of the transaction reads `failed`; one
/// that is stored stands. Binds: txid, height, idx, block_hash, merkle_root,
/// merkle_path, raw_tx, created_at, updated_at, txid.
const PROOF_SQL: &str = "INSERT INTO proven_txs \
        (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx, created_at, updated_at) \
     SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? \
     WHERE EXISTS (SELECT 1 FROM transactions \
             WHERE txid = ? AND is_outgoing = 0 AND status = 'failed') \
     ON CONFLICT(txid) DO NOTHING";

/// The request, when one stands. Binds: txid, updated_at, txid, txid.
const REQ_DONE_SQL: &str = "UPDATE proven_tx_reqs SET status = 'completed', \
        proven_tx_id = (SELECT proven_tx_id FROM proven_txs WHERE txid = ?), updated_at = ? \
     WHERE txid = ? AND EXISTS (SELECT 1 FROM transactions \
             WHERE txid = ? AND is_outgoing = 0 AND status = 'failed')";

/// The rows, last. Binds: txid, updated_at, txid.
const ROWS_DONE_SQL: &str = "UPDATE transactions SET status = 'completed', \
        proven_tx_id = (SELECT proven_tx_id FROM proven_txs WHERE txid = ?), updated_at = ? \
     WHERE txid = ? AND status = 'failed'";

/// The records by verdict, received rows and own rows apart. Binds: kind.
const SUMS_SQL: &str = "SELECT json_extract(details, '$.isOutgoing') AS own, \
        json_extract(details, '$.verdict') AS verdict, COUNT(*) AS n, \
        SUM(json_extract(details, '$.heldSatoshis')) AS held, \
        SUM(json_extract(details, '$.offeredSatoshis')) AS offered \
     FROM monitor_events WHERE event = ? GROUP BY 1, 2";

/// The end record, once. Binds: end kind, details, end kind.
const END_SQL: &str = "INSERT INTO monitor_events (event, details, created_at, updated_at) \
     SELECT ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP \
     WHERE NOT EXISTS (SELECT 1 FROM monitor_events WHERE event = ?)";

// =============================================================================
// The judgment
// =============================================================================

/// What a look at one transaction found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Recovered,
    UnknownToTheChain,
    NotMinedYet,
    NoCheckedProof,
    TooShallow,
    BytesDoNotMatch,
    SpentElsewhere,
}

impl Verdict {
    fn name(self) -> &'static str {
        match self {
            Verdict::Recovered => "recovered",
            Verdict::UnknownToTheChain => "unknownToTheChain",
            Verdict::NotMinedYet => "notMinedYet",
            Verdict::NoCheckedProof => "noCheckedProof",
            Verdict::TooShallow => "tooShallow",
            Verdict::BytesDoNotMatch => "bytesDoNotMatch",
            Verdict::SpentElsewhere => "spentElsewhere",
        }
    }

    /// Whether a later look may find otherwise: asked again, `LOOKS` in all.
    fn asked_again(self) -> bool {
        matches!(
            self,
            Verdict::NotMinedYet | Verdict::NoCheckedProof | Verdict::TooShallow
        )
    }
}

/// A verdict, its words, and the checked path's height and root once there is
/// one.
#[derive(Debug, Clone, PartialEq)]
struct Finding {
    verdict: Verdict,
    why: Option<String>,
    path: Option<PathFacts>,
}

impl Finding {
    fn new(verdict: Verdict, why: impl Into<String>) -> Self {
        Self {
            verdict,
            why: Some(why.into()),
            path: None,
        }
    }

    fn at(mut self, path: &PathFacts) -> Self {
        self.path = Some(path.clone());
        self
    }
}

/// An output the recovery would offer, as stored.
#[derive(Debug, Clone)]
struct Held {
    vout: u32,
    satoshis: u64,
    script: Option<Vec<u8>>,
}

/// What this server stores of a transaction: each copy of its bytes, and the
/// outputs the recovery would offer.
#[derive(Debug, Default, Clone)]
struct Stored {
    bytes: Vec<Vec<u8>>,
    held: Vec<Held>,
}

/// A transaction that passed every check, and what its completion writes.
struct Proven {
    facts: PathFacts,
    proof: ProofResult,
    raw_tx: Vec<u8>,
}

fn hashes_to(raw: &[u8], txid: &str) -> bool {
    super::raw_tx_matches_txid(&Some(hex::encode(raw)), txid) == Some(true)
}

/// The transaction's bytes: a stored copy that hashes to the txid, else a
/// provider's that does.
async fn bytes_of<P: ProofService>(
    proofs: &P,
    txid: &str,
    stored: &Stored,
) -> std::result::Result<Vec<u8>, Finding> {
    if let Some(raw) = stored.bytes.iter().find(|raw| hashes_to(raw, txid)) {
        return Ok(raw.clone());
    }
    match proofs.get_raw_tx(txid).await {
        Ok(Some(raw)) if hashes_to(&raw, txid) => Ok(raw),
        Err(e) => Err(Finding::new(
            Verdict::NoCheckedProof,
            format!("its bytes were not read: {e}"),
        )),
        Ok(None) if stored.bytes.is_empty() => Err(Finding::new(
            Verdict::NoCheckedProof,
            "its bytes are not at hand",
        )),
        Ok(_) => Err(Finding::new(
            Verdict::BytesDoNotMatch,
            "no bytes at hand hash to the txid",
        )),
    }
}

/// Whether each held output is in the transaction's bytes, with the same
/// satoshis and script.
fn outputs_match(raw: &[u8], held: &[Held]) -> std::result::Result<(), String> {
    let tx = bsv_sdk::transaction::Transaction::from_binary(raw)
        .map_err(|e| format!("its bytes are not read: {e:?}"))?;
    for output in held {
        let vout = output.vout;
        let made = tx
            .outputs()
            .get(vout as usize)
            .ok_or_else(|| format!("it has no output {vout}"))?;
        if made.satoshis != Some(output.satoshis) {
            return Err(format!("output {vout} has other satoshis"));
        }
        if output.script.as_deref() != Some(made.locking_script.to_binary().as_slice()) {
            return Err(format!("output {vout} has another script"));
        }
    }
    Ok(())
}

/// Every check of a transaction a network source calls mined. `headers` is the
/// header service alone, and `tip` its tip.
async fn judge<P: ProofService, H: HeaderService>(
    proofs: &P,
    headers: &H,
    tip: u32,
    txid: &str,
    stored: &Stored,
) -> std::result::Result<Proven, Finding> {
    let none = |why: String| Finding::new(Verdict::NoCheckedProof, why);
    let proof = match proofs.get_proof(txid).await {
        Ok(Some(proof)) => proof,
        Ok(None) => return Err(none("no provider gave a proof".to_string())),
        Err(e) => return Err(none(format!("no provider answered: {e}"))),
    };
    let facts = match gate_proof_for_store(headers, txid, &proof).await {
        StoreGate::Store(facts) => facts,
        StoreGate::Hold(e) => return Err(none(format!("the header service did not answer: {e}"))),
        StoreGate::Reject(why) => return Err(none(why)),
    };
    if tip < facts.height || tip - facts.height < DEPTH {
        return Err(Finding::new(
            Verdict::TooShallow,
            format!("fewer than {DEPTH} blocks below the tip {tip}"),
        )
        .at(&facts));
    }
    let raw_tx = bytes_of(proofs, txid, stored)
        .await
        .map_err(|f| f.at(&facts))?;
    if raw_tx.len() == 64 {
        return Err(Finding::new(Verdict::BytesDoNotMatch, "64 bytes long").at(&facts));
    }
    outputs_match(&raw_tx, &stored.held)
        .map_err(|why| Finding::new(Verdict::BytesDoNotMatch, why).at(&facts))?;
    let mut vouts: Vec<u32> = stored.held.iter().map(|o| o.vout).collect();
    vouts.sort_unstable();
    vouts.dedup();
    for vout in vouts {
        match proofs.get_spent_status(txid, vout).await {
            Ok(SpentStatus::Unspent) => {}
            Ok(SpentStatus::Spent { spending_txid }) => {
                return Err(Finding::new(
                    Verdict::SpentElsewhere,
                    format!("output {vout} is called spent by {spending_txid}"),
                )
                .at(&facts))
            }
            Ok(SpentStatus::Unsupported) => {
                return Err(none(format!("whether output {vout} is spent is not known")).at(&facts))
            }
            Err(e) => {
                return Err(none(format!(
                    "whether output {vout} is spent was not answered: {e}"
                ))
                .at(&facts))
            }
        }
    }
    Ok(Proven {
        facts,
        proof,
        raw_tx,
    })
}

// =============================================================================
// The writes
// =============================================================================

/// The record of one look, the `look`th at this transaction.
fn record_writes(mode: Mode, now: &str, txid: &str, finding: &Finding, look: i64) -> Vec<Write> {
    let text = |s: &str| QVal::Text(s.to_string());
    let closed = !finding.verdict.asked_again() || look >= LOOKS;
    vec![
        (RECORD_CLEAR_SQL, vec![text(mode.kind()), text(txid)]),
        (
            RECORD_SQL,
            vec![
                text(mode.kind()),
                text(finding.verdict.name()),
                finding.why.clone().into(),
                finding.path.as_ref().map(|p| p.height).into(),
                finding.path.as_ref().map(|p| p.root.clone()).into(),
                text(now),
                QVal::Int(look),
                QVal::Int(closed as i64),
                text(txid),
            ],
        ),
    ]
}

/// The writes of a recovery, after the marks of its inputs: the proof, the
/// record, the offer, the label, the request and, last, the rows.
fn recovery_writes(now: &str, txid: &str, proven: &Proven, look: i64) -> Vec<Write> {
    let text = |s: &str| QVal::Text(s.to_string());
    let finding = Finding {
        verdict: Verdict::Recovered,
        why: None,
        path: Some(proven.facts.clone()),
    };
    let mut writes = vec![(
        PROOF_SQL,
        vec![
            text(txid),
            QVal::Int(proven.facts.height as i64),
            QVal::Int(proven.facts.idx as i64),
            text(&proven.proof.block_hash),
            text(&proven.facts.root),
            QVal::Blob(proven.proof.merkle_path_binary.clone()),
            QVal::Blob(proven.raw_tx.clone()),
            text(now),
            text(now),
            text(txid),
        ],
    )];
    writes.extend(record_writes(Mode::On, now, txid, &finding, look));
    writes.extend(by_proof::before_completion(now, txid));
    writes.push((
        REQ_DONE_SQL,
        vec![text(txid), text(now), text(txid), text(txid)],
    ));
    writes.push((ROWS_DONE_SQL, vec![text(txid), text(now), text(txid)]));
    writes
}

/// The batches of one look: the marks of a recovery's inputs, and the rest.
fn writes_of(
    mode: Mode,
    now: &str,
    txid: &str,
    judged: &std::result::Result<Proven, Finding>,
    look: i64,
) -> (Vec<Write>, Vec<Write>) {
    match judged {
        Err(finding) => (Vec::new(), record_writes(mode, now, txid, finding, look)),
        Ok(proven) if mode == Mode::On => (
            by_proof::input_marks(now, txid, &Some(hex::encode(&proven.raw_tx))),
            recovery_writes(now, txid, proven, look),
        ),
        Ok(proven) => {
            let finding = Finding {
                verdict: Verdict::Recovered,
                why: None,
                path: Some(proven.facts.clone()),
            };
            (Vec::new(), record_writes(mode, now, txid, &finding, look))
        }
    }
}

/// One group of records (`SUMS_SQL`).
#[derive(Debug, Deserialize)]
struct SumRow {
    own: Option<f64>,
    verdict: Option<String>,
    n: Option<f64>,
    held: Option<f64>,
    offered: Option<f64>,
}

/// The end record: the received rows by verdict, and how many read `failed`
/// and what they hold and offer, before and after; own rows completed beside
/// them apart.
fn end_details(sums: &[SumRow], now: &str) -> String {
    let whole = |v: Option<f64>| v.unwrap_or(0.0) as i64;
    let mut verdicts = serde_json::Map::new();
    let (mut rows, mut recovered, mut held, mut offered) = (0, 0, 0, 0);
    let (mut own_rows, mut own_offered) = (0, 0);
    for sum in sums {
        if whole(sum.own) != 0 {
            own_rows += whole(sum.n);
            own_offered += whole(sum.offered);
            continue;
        }
        let verdict = sum.verdict.clone().unwrap_or_default();
        if verdict == Verdict::Recovered.name() {
            recovered += whole(sum.n);
        }
        rows += whole(sum.n);
        held += whole(sum.held);
        offered += whole(sum.offered);
        verdicts.insert(verdict, whole(sum.n).into());
    }
    serde_json::json!({
        "when": now,
        "rows": rows,
        "verdicts": verdicts,
        "before": { "failed": rows, "heldSatoshis": held, "offeredSatoshis": 0 },
        "after": { "failed": rows - recovered, "heldSatoshis": held - offered, "offeredSatoshis": offered },
        "ownRowsCompleted": { "rows": own_rows, "offeredSatoshis": own_offered },
    })
    .to_string()
}

// =============================================================================
// The run
// =============================================================================

#[derive(Deserialize)]
struct TxidRow {
    txid: String,
}

#[derive(Deserialize)]
struct LooksRow {
    txid: String,
    looks: f64,
}

#[derive(Deserialize)]
struct BytesRow {
    id: f64,
    raw_tx: Option<String>,
}

#[derive(Deserialize)]
struct HeldRow {
    output_id: f64,
    vout: f64,
    satoshis: f64,
    script: Option<String>,
}

/// A column's bytes, from the row or, where the row holds none, the bucket.
async fn blob(
    store: &crate::r2::BlobStore<'_>,
    table: &str,
    id: f64,
    column: &str,
    in_row: Option<String>,
) -> Result<Option<Vec<u8>>> {
    let in_row = in_row
        .filter(|h| !h.is_empty())
        .and_then(|h| hex::decode(h).ok());
    store.get(table, id as i64, column, in_row).await
}

/// What this server stores of the transaction.
async fn read_stored(db: &D1Database, blobs: &Bucket, txid: &str) -> Result<Stored> {
    let store = crate::r2::BlobStore::new(blobs);
    let mut stored = Stored::default();
    for (sql, table) in [
        (ROW_BYTES_SQL, "transactions"),
        (REQ_BYTES_SQL, "proven_tx_reqs"),
    ] {
        let rows: Vec<BytesRow> = Query::new(sql).bind(txid).fetch_all(db).await?;
        for row in rows {
            stored
                .bytes
                .extend(blob(&store, table, row.id, "raw_tx", row.raw_tx).await?);
        }
    }
    let held: Vec<HeldRow> = Query::new(HELD_SQL).bind(txid).fetch_all(db).await?;
    for row in held {
        stored.held.push(Held {
            vout: row.vout as u32,
            satoshis: row.satoshis as u64,
            script: blob(
                &store,
                "outputs",
                row.output_id,
                "locking_script",
                row.script,
            )
            .await?,
        });
    }
    Ok(stored)
}

/// Whether the text is a txid as the store writes one.
fn is_txid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// What the bulk status answer says of a transaction before its proof is
/// asked for; `None`: a source calls it mined.
fn by_status(status: Option<&str>) -> Option<Finding> {
    match status {
        Some("mined") => None,
        Some("unknown") => Some(Finding {
            verdict: Verdict::UnknownToTheChain,
            why: None,
            path: None,
        }),
        Some("known") => Some(Finding {
            verdict: Verdict::NotMinedYet,
            why: None,
            path: None,
        }),
        _ => Some(Finding::new(
            Verdict::NoCheckedProof,
            "its status was not answered",
        )),
    }
}

/// One run. `headers` is this server's header service and nothing behind it.
/// A run whose header service gives no tip, or whose control is not answered
/// as mined, ends with nothing written.
pub async fn run<P: ProofService, H: HeaderService>(
    db: &D1Database,
    blobs: &Bucket,
    proofs: &P,
    headers: &H,
    mode: Mode,
) -> Result<()> {
    if mode == Mode::Off {
        return Ok(());
    }
    let ended: Option<serde_json::Value> = Query::new(STANDS_SQL)
        .bind(mode.end_kind())
        .fetch_optional(db)
        .await?;
    if ended.is_some() {
        return Ok(());
    }

    let page: Vec<TxidRow> = Query::new(PAGE_SQL)
        .bind(mode.kind())
        .bind(mode.kind())
        .bind(TXIDS_A_RUN)
        .fetch_all(db)
        .await?;
    if page.is_empty() {
        let sums: Vec<SumRow> = Query::new(SUMS_SQL).bind(mode.kind()).fetch_all(db).await?;
        let details = end_details(&sums, &Utc::now().to_rfc3339());
        console_log!("{}: {}", mode.end_kind(), details);
        Query::new(END_SQL)
            .bind(mode.end_kind())
            .bind(details)
            .bind(mode.end_kind())
            .execute(db)
            .await?;
        return Ok(());
    }

    let tip = match headers.tip_headers().await {
        Ok(tip) => tip.height,
        Err(e) => {
            console_log!("{}: no tip, nothing asked: {}", mode.kind(), e);
            return Ok(());
        }
    };
    let control: Option<TxidRow> = Query::new(CONTROL_SQL)
        .bind(tip.saturating_sub(DEPTH))
        .fetch_optional(db)
        .await?;
    let Some(control) = control else {
        console_log!("{}: no stored proof to control by", mode.kind());
        return Ok(());
    };
    let mut asked: Vec<String> = page
        .iter()
        .filter(|row| is_txid(&row.txid))
        .map(|row| row.txid.clone())
        .collect();
    asked.push(control.txid.clone());
    let statuses: HashMap<String, String> = match proofs.get_status_for_txids(&asked).await {
        Ok(answer) => answer.into_iter().map(|s| (s.txid, s.status)).collect(),
        Err(e) => {
            console_log!("{}: no status answered: {}", mode.kind(), e);
            return Ok(());
        }
    };
    if statuses.get(&control.txid).map(String::as_str) != Some("mined") {
        console_log!(
            "{}: the control is not answered as mined, nothing written",
            mode.kind()
        );
        return Ok(());
    }

    let looks: HashMap<String, i64> = Query::new(LOOKS_SQL)
        .bind(mode.kind())
        .fetch_all::<LooksRow>(db)
        .await?
        .into_iter()
        .map(|row| (row.txid, row.looks as i64))
        .collect();
    for TxidRow { txid } in &page {
        let judged = if !is_txid(txid) {
            Err(Finding::new(Verdict::UnknownToTheChain, "not a txid"))
        } else if let Some(finding) = by_status(statuses.get(txid).map(String::as_str)) {
            Err(finding)
        } else {
            let judged = match read_stored(db, blobs, txid).await {
                Ok(stored) => judge(proofs, headers, tip, txid, &stored).await,
                Err(e) => Err(Finding::new(
                    Verdict::NoCheckedProof,
                    format!("what is stored was not read: {e}"),
                )),
            };
            // The providers' own pace, as the recovery's sweep keeps it.
            worker::Delay::from(std::time::Duration::from_millis(500)).await;
            judged
        };
        let look = looks.get(txid).copied().unwrap_or(0) + 1;
        let now = Utc::now().to_rfc3339();
        let (marks, rest) = writes_of(mode, &now, txid, &judged, look);
        if let Err(e) = by_proof::write_with_marks(db, marks, rest).await {
            console_error!("{}: {}: not written: {}", mode.kind(), txid, e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::by_proof::tests::{
        binds, db, labelled, one, output, plan, raw_tx, run as write, spendable, tables,
        transaction, Row, LONG_AGO, NOW,
    };
    use super::*;
    use bsv_sdk::transaction::{MerklePath, MerklePathLeaf};
    use rusqlite::Connection;
    use std::cell::RefCell;

    const HEIGHT: u32 = 900_000;

    /// A path that proves `txid` at `HEIGHT`, and its root.
    fn path(txid: &str) -> (Vec<u8>, String) {
        let leaf = bsv_sdk::Txid::from_hex(txid).unwrap();
        let level = vec![
            MerklePathLeaf::new_txid(0, leaf),
            MerklePathLeaf::new(
                1,
                bsv_sdk::transaction::MerkleHash::from_hex(&"5a".repeat(32)).unwrap(),
            ),
        ];
        let path = MerklePath::new(HEIGHT, vec![level]).unwrap();
        let root = path.compute_root(Some(leaf)).unwrap().to_string();
        (path.to_binary().unwrap(), root)
    }

    /// The network's sources: a path (or none), bytes (or none), and what is
    /// said of a spend; the spends asked for are kept.
    struct Sources {
        path: std::result::Result<Option<Vec<u8>>, String>,
        raw: std::result::Result<Option<Vec<u8>>, String>,
        spent: std::result::Result<SpentStatus, String>,
        asked: RefCell<Vec<u32>>,
    }

    impl ProofService for Sources {
        async fn get_proof(&self, txid: &str) -> std::result::Result<Option<ProofResult>, String> {
            Ok(self.path.clone()?.map(|path| ProofResult {
                txid: txid.to_string(),
                merkle_path_binary: path,
                block_height: HEIGHT,
                block_hash: "bb".repeat(32),
                merkle_root: String::new(),
                provider: "arc",
            }))
        }
        async fn get_raw_tx(&self, _: &str) -> std::result::Result<Option<Vec<u8>>, String> {
            self.raw.clone()
        }
        async fn get_chain_height(&self) -> std::result::Result<u32, String> {
            Err("not asked here".to_string())
        }
        async fn get_spent_status(
            &self,
            _: &str,
            vout: u32,
        ) -> std::result::Result<SpentStatus, String> {
            self.asked.borrow_mut().push(vout);
            self.spent.clone()
        }
    }

    /// The header service: the root it carries at `HEIGHT`; `None`, no answer.
    struct Headers(Option<String>);
    impl HeaderService for Headers {
        async fn is_valid_root_for_height(
            &self,
            root: &str,
            height: u32,
        ) -> std::result::Result<bool, String> {
            let carried = self.0.as_ref().ok_or("503")?;
            Ok(height == HEIGHT && carried == root)
        }
    }

    /// A payment of 1,000 satoshis that every source and the header service
    /// carry, and what is stored of it.
    fn payment() -> (Vec<u8>, String, Sources, Headers, Stored) {
        let (raw, txid) = raw_tx(0x22, 1000);
        let (path, root) = path(&txid);
        let sources = Sources {
            path: Ok(Some(path)),
            raw: Ok(None),
            spent: Ok(SpentStatus::Unspent),
            asked: RefCell::default(),
        };
        let stored = Stored {
            bytes: vec![raw.clone()],
            held: vec![Held {
                vout: 0,
                satoshis: 1000,
                script: Some(vec![0x51]),
            }],
        };
        (raw, txid, sources, Headers(Some(root)), stored)
    }

    const TIP: u32 = HEIGHT + DEPTH;

    #[test]
    fn the_setting_is_off_unless_it_reads_dry_or_on() {
        for value in [None, Some(""), Some("off"), Some(" off ")] {
            assert_eq!(Mode::from_setting(value), (Mode::Off, None), "{value:?}");
        }
        assert_eq!(Mode::from_setting(Some("dry")), (Mode::Dry, None));
        assert_eq!(Mode::from_setting(Some("on")), (Mode::On, None));
        for value in ["On", "ON", "true", "1", "dry-run", "onn"] {
            let (mode, line) = Mode::from_setting(Some(value));
            assert_eq!(mode, Mode::Off, "{value}");
            assert!(line.unwrap().contains(SETTING));
        }
    }

    #[tokio::test]
    async fn a_payment_that_passes_every_check_is_proven() {
        let (raw, txid, sources, headers, stored) = payment();
        let proven = judge(&sources, &headers, TIP, &txid, &stored)
            .await
            .map_err(|f| format!("{f:?}"))
            .unwrap_or_else(|f| panic!("{f}"));
        assert_eq!((proven.facts.height, proven.raw_tx), (HEIGHT, raw));
        assert_eq!(*sources.asked.borrow(), [0]);
    }

    #[tokio::test]
    async fn a_payment_that_fails_one_check_is_left_under_that_check_s_name() {
        use Verdict::*;
        type Change = fn(&mut Sources, &mut Headers, &mut Stored, &mut u32);
        let cases: [(&str, Verdict, bool, Change); 17] = [
            ("no proof", NoCheckedProof, false, |s, _, _, _| {
                s.path = Ok(None)
            }),
            ("no provider", NoCheckedProof, false, |s, _, _, _| {
                s.path = Err("503".into())
            }),
            (
                "the header service does not answer",
                NoCheckedProof,
                false,
                |_, h, _, _| h.0 = None,
            ),
            (
                "a root that is not ours",
                NoCheckedProof,
                false,
                |_, h, _, _| h.0 = Some("ee".repeat(32)),
            ),
            (
                "a path of another transaction",
                NoCheckedProof,
                false,
                |s, _, _, _| s.path = Ok(Some(path(&"77".repeat(32)).0)),
            ),
            ("99 blocks deep", TooShallow, false, |_, _, _, tip| {
                *tip -= 1
            }),
            ("above the tip", TooShallow, false, |_, _, _, tip| {
                *tip = HEIGHT - 1
            }),
            ("a wrong amount", BytesDoNotMatch, true, |_, _, st, _| {
                st.held[0].satoshis += 1
            }),
            ("a wrong script", BytesDoNotMatch, true, |_, _, st, _| {
                st.held[0].script = Some(vec![0x52])
            }),
            ("no script", BytesDoNotMatch, true, |_, _, st, _| {
                st.held[0].script = None
            }),
            ("no such output", BytesDoNotMatch, true, |_, _, st, _| {
                st.held[0].vout = 1
            }),
            (
                "bytes of another transaction",
                BytesDoNotMatch,
                true,
                |_, _, st, _| st.bytes = vec![raw_tx(0x33, 1000).0],
            ),
            ("no bytes at hand", NoCheckedProof, false, |_, _, st, _| {
                st.bytes.clear()
            }),
            (
                "its bytes not answered",
                NoCheckedProof,
                false,
                |s, _, st, _| {
                    st.bytes.clear();
                    s.raw = Err("503".into())
                },
            ),
            ("called spent", SpentElsewhere, true, |s, _, _, _| {
                s.spent = Ok(SpentStatus::Spent {
                    spending_txid: "dd".repeat(32),
                })
            }),
            (
                "its spend not answered",
                NoCheckedProof,
                false,
                |s, _, _, _| s.spent = Err("503".into()),
            ),
            (
                "its spend not known",
                NoCheckedProof,
                false,
                |s, _, _, _| s.spent = Ok(SpentStatus::Unsupported),
            ),
        ];
        for (name, verdict, closed, change) in cases {
            let (_, txid, mut sources, mut headers, mut stored) = payment();
            let mut tip = TIP;
            change(&mut sources, &mut headers, &mut stored, &mut tip);
            let finding = judge(&sources, &headers, tip, &txid, &stored)
                .await
                .err()
                .unwrap_or_else(|| panic!("{name}: passed"));
            assert_eq!(finding.verdict, verdict, "{name}: {finding:?}");
            assert_eq!(!finding.verdict.asked_again(), closed, "{name}");
            assert!(finding.why.is_some(), "{name}");
        }
    }

    #[tokio::test]
    async fn a_transaction_of_64_bytes_is_not_recovered() {
        let mut raw = vec![1, 0, 0, 0, 1];
        raw.extend([0x22; 32]);
        raw.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
        raw.extend(1000u64.to_le_bytes());
        raw.extend([4, 0x51, 0x51, 0x51, 0x51, 0, 0, 0, 0]);
        assert_eq!(raw.len(), 64);
        let mut id = bsv_sdk::sha256d(&raw).to_vec();
        id.reverse();
        let txid = hex::encode(id);
        let (path, root) = path(&txid);
        let (_, _, mut sources, _, mut stored) = payment();
        sources.path = Ok(Some(path));
        stored.bytes = vec![raw];
        stored.held[0].script = Some(vec![0x51; 4]);
        let finding = judge(&sources, &Headers(Some(root)), TIP, &txid, &stored)
            .await
            .err()
            .unwrap();
        assert_eq!(finding.verdict, Verdict::BytesDoNotMatch);
    }

    #[tokio::test]
    async fn bytes_not_stored_are_a_provider_s_that_hash_to_the_txid() {
        let (raw, txid, mut sources, headers, mut stored) = payment();
        stored.bytes = vec![raw_tx(0x33, 1000).0];
        sources.raw = Ok(Some(raw.clone()));
        let proven = judge(&sources, &headers, TIP, &txid, &stored).await;
        assert_eq!(proven.ok().map(|p| p.raw_tx), Some(raw));
    }

    #[test]
    fn a_status_leads_to_a_proof_only_where_it_says_mined() {
        assert_eq!(by_status(Some("mined")), None);
        for (status, verdict) in [
            (Some("unknown"), Verdict::UnknownToTheChain),
            (Some("known"), Verdict::NotMinedYet),
            (Some("error"), Verdict::NoCheckedProof),
            (None, Verdict::NoCheckedProof),
        ] {
            assert_eq!(by_status(status).unwrap().verdict, verdict, "{status:?}");
        }
    }

    /// The payment's received rows of two users and its payer's own row, each
    /// `failed`, its request refused; the outputs of each.
    fn store(raw: &[u8], txid: &str) -> (Connection, [i64; 5]) {
        let conn = db();
        let row = |id, user, outgoing| Row {
            id,
            user,
            status: "failed",
            outgoing,
            txid,
            raw_tx: raw,
        };
        let rows = [row(1, 1, false), row(2, 2, false), row(3, 1, true)];
        for r in &rows {
            transaction(&conn, r);
        }
        let ids = [
            output(&conn, &rows[0], 0, "payment"),
            output(&conn, &rows[0], 1, "given up"),
            output(&conn, &rows[1], 0, "insertion"),
            output(&conn, &rows[2], 1, "change"),
            output(&conn, &rows[2], 0, "to someone else"),
        ];
        conn.execute(
            "INSERT INTO proven_tx_reqs (txid, status, raw_tx, updated_at) VALUES (?, 'invalid', ?, ?)",
            rusqlite::params![txid, raw, LONG_AGO],
        )
        .unwrap();
        (conn, ids)
    }

    fn records(conn: &Connection, kind: &str) -> Vec<serde_json::Value> {
        conn.prepare("SELECT details FROM monitor_events WHERE event = ? ORDER BY event_id")
            .unwrap()
            .query_map([kind], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|d| serde_json::from_str(&d.unwrap()).unwrap())
            .collect()
    }

    async fn proven() -> (Vec<u8>, String, std::result::Result<Proven, Finding>) {
        let (raw, txid, sources, headers, stored) = payment();
        let judged = judge(&sources, &headers, TIP, &txid, &stored).await;
        (raw, txid, judged)
    }

    fn all(writes: (Vec<Write>, Vec<Write>)) -> Vec<Write> {
        writes.0.into_iter().chain(writes.1).collect()
    }

    #[tokio::test]
    async fn a_recovery_is_one_batch_and_the_same_batch_again_changes_nothing() {
        let (raw, txid, judged) = proven().await;
        let (mut conn, ids) = store(&raw, &txid);
        let writes = all(writes_of(Mode::On, NOW, &txid, &judged, 1));
        assert_eq!(writes.last().unwrap().0, ROWS_DONE_SQL);
        write(&mut conn, &writes).unwrap();

        assert_eq!(ids.map(|id| spendable(&conn, id)), [1, 0, 1, 1, 0]);
        assert_eq!(labelled(&conn), [1, 2, 3]);
        assert_eq!(
            one::<i64>(&conn, "SELECT COUNT(*) FROM transactions t JOIN proven_txs p ON p.proven_tx_id = t.proven_tx_id AND p.txid = t.txid WHERE t.status = 'completed'"),
            3
        );
        assert_eq!(
            one::<String>(
                &conn,
                "SELECT status FROM proven_tx_reqs WHERE proven_tx_id IS NOT NULL"
            ),
            "completed"
        );
        let seen = records(&conn, "received_recovery");
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0]["transactionId"], 1);
        assert_eq!(seen[0]["userId"], 1);
        assert_eq!(seen[0]["txid"], txid.as_str());
        assert_eq!(seen[0]["verdict"], "recovered");
        assert_eq!(seen[0]["height"], HEIGHT);
        assert_eq!(seen[0]["closed"], 1);
        assert_eq!(seen[0]["when"], NOW);
        assert_eq!(seen[0]["offeredSatoshis"], 1000);
        assert_eq!(
            seen[0]["outputs"],
            serde_json::json!([
                { "outputId": ids[0], "satoshis": 1000, "before": 0, "after": 1 },
                { "outputId": ids[1], "satoshis": 1000, "before": 0, "after": 0 },
            ])
        );
        // What each record says is what the store holds.
        for record in &seen {
            for o in record["outputs"].as_array().unwrap() {
                assert_eq!(
                    o["after"],
                    spendable(&conn, o["outputId"].as_i64().unwrap())
                );
            }
        }

        // The coin is spent; the same batch again.
        conn.execute(
            "UPDATE outputs SET spendable = 0 WHERE output_id = ?",
            [ids[0]],
        )
        .unwrap();
        let before = tables(&conn);
        write(&mut conn, &writes).unwrap();
        assert_eq!(tables(&conn), before);
        assert_eq!(records(&conn, "received_recovery"), seen);
    }

    #[tokio::test]
    async fn a_batch_that_fails_at_any_statement_leaves_the_rows_and_the_record() {
        let (raw, txid, judged) = proven().await;
        let writes = all(writes_of(Mode::On, NOW, &txid, &judged, 1));
        for stop in 0..=writes.len() {
            let (mut conn, _) = store(&raw, &txid);
            let before = tables(&conn);
            let mut broken = all(writes_of(Mode::On, NOW, &txid, &judged, 1));
            broken.insert(
                stop,
                (
                    "INSERT INTO users (user_id, identity_key) VALUES (1, 'x')",
                    vec![],
                ),
            );
            assert!(write(&mut conn, &broken).is_err());
            assert_eq!(tables(&conn), before, "at {stop}");
            assert_eq!(records(&conn, "received_recovery").len(), 0, "at {stop}");
        }
    }

    #[tokio::test]
    async fn dry_writes_its_own_record_alone_and_says_what_on_then_does() {
        let (raw, txid, judged) = proven().await;
        let (mut conn, _) = store(&raw, &txid);
        let before = tables(&conn);
        write(
            &mut conn,
            &all(writes_of(Mode::Dry, NOW, &txid, &judged, 1)),
        )
        .unwrap();
        assert_eq!(tables(&conn), before);
        let dry = records(&conn, "received_recovery_dry");
        assert_eq!(records(&conn, "received_recovery").len(), 0);
        write(&mut conn, &all(writes_of(Mode::On, NOW, &txid, &judged, 1))).unwrap();
        assert_eq!(dry, records(&conn, "received_recovery"));
    }

    #[tokio::test]
    async fn a_row_another_road_completed_first_is_not_written_and_not_recorded() {
        let (raw, txid, judged) = proven().await;
        let (mut conn, ids) = store(&raw, &txid);
        write(&mut conn, &by_proof::before_completion(NOW, &txid)).unwrap();
        conn.execute("UPDATE transactions SET status = 'completed'", [])
            .unwrap();
        // Credited once, and spent since.
        conn.execute(
            "UPDATE outputs SET spendable = 0 WHERE output_id = ?",
            [ids[0]],
        )
        .unwrap();
        let before = tables(&conn);
        write(&mut conn, &writes_of(Mode::On, NOW, &txid, &judged, 1).1).unwrap();
        assert_eq!(tables(&conn), before);
        assert_eq!(records(&conn, "received_recovery").len(), 0);
    }

    /// The transactions of the next page of `mode`.
    fn page(conn: &Connection, mode: Mode) -> Vec<String> {
        conn.prepare(PAGE_SQL)
            .unwrap()
            .query_map(
                rusqlite::params![mode.kind(), mode.kind(), TXIDS_A_RUN],
                |r| r.get(0),
            )
            .unwrap()
            .map(|t| t.unwrap())
            .collect()
    }

    #[test]
    fn a_row_with_no_answer_is_asked_three_times_and_then_closed_by_name() {
        let mut conn = db();
        for (id, txid) in [(1, "aa"), (2, "bb")] {
            transaction(
                &conn,
                &Row {
                    id,
                    user: 1,
                    status: "failed",
                    outgoing: false,
                    txid,
                    raw_tx: &[],
                },
            );
        }
        let before = tables(&conn);
        let finding = Finding::new(Verdict::NoCheckedProof, "no provider gave a proof");
        for look in 1..=3 {
            // Not asked about yet comes first.
            assert_eq!(
                page(&conn, Mode::On),
                if look == 1 {
                    ["aa", "bb"]
                } else {
                    ["bb", "aa"]
                }
            );
            let looks: Option<f64> = conn
                .query_row(LOOKS_SQL, ["received_recovery"], |r| r.get(1))
                .ok();
            assert_eq!(looks.unwrap_or(0.0) as i64 + 1, look);
            write(
                &mut conn,
                &record_writes(Mode::On, NOW, "aa", &finding, look),
            )
            .unwrap();
            let seen = records(&conn, "received_recovery");
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0]["looks"], look);
            assert_eq!(seen[0]["closed"], (look == 3) as i64);
            assert_eq!(seen[0]["verdict"], "noCheckedProof");
        }
        assert_eq!(page(&conn, Mode::On), ["bb"]);
        assert_eq!(page(&conn, Mode::Dry), ["aa", "bb"]);
        assert_eq!(tables(&conn), before);
    }

    #[test]
    fn a_page_is_nineteen_failed_received_transactions_not_written_in_a_day() {
        let conn = db();
        let row = |id, status, outgoing, txid| Row {
            id,
            user: 1,
            status,
            outgoing,
            txid,
            raw_tx: &[],
        };
        let txids: Vec<String> = (1..=30).map(|id| format!("{id:064}")).collect();
        for (id, txid) in (1..).zip(&txids) {
            transaction(&conn, &row(id, "failed", false, txid));
        }
        transaction(&conn, &row(31, "completed", false, "c"));
        transaction(&conn, &row(32, "failed", true, "o"));
        transaction(&conn, &row(33, "failed", false, ""));
        conn.execute("UPDATE transactions SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE transaction_id = 1", [])
            .unwrap();
        let first = page(&conn, Mode::On);
        assert_eq!(first.len(), 19);
        assert_eq!(first[0], format!("{:064}", 2));
        conn.execute(
            "DELETE FROM transactions WHERE transaction_id BETWEEN 2 AND 30",
            [],
        )
        .unwrap();
        assert!(page(&conn, Mode::On).is_empty());
    }

    #[tokio::test]
    async fn the_end_record_s_sums_are_the_store_s() {
        let (raw, txid, judged) = proven().await;
        let (mut conn, _) = store(&raw, &txid);
        transaction(
            &conn,
            &Row {
                id: 4,
                user: 1,
                status: "failed",
                outgoing: false,
                txid: "aa",
                raw_tx: &[],
            },
        );
        let unknown = by_status(Some("unknown")).unwrap();
        let held = "SELECT COALESCE(SUM(o.satoshis), 0) FROM outputs o JOIN transactions t USING (transaction_id) \
                    WHERE t.is_outgoing = 0 AND o.basket_id IS NOT NULL AND o.spendable = ";
        let failed =
            "SELECT COUNT(*) FROM transactions WHERE status = 'failed' AND is_outgoing = 0";
        let (rows, holding) = (
            one::<i64>(&conn, failed),
            one::<i64>(&conn, &format!("{held}0")),
        );
        write(&mut conn, &all(writes_of(Mode::On, NOW, &txid, &judged, 1))).unwrap();
        write(&mut conn, &record_writes(Mode::On, NOW, "aa", &unknown, 1)).unwrap();
        assert!(page(&conn, Mode::On).is_empty());
        let sums: Vec<SumRow> = conn
            .prepare(SUMS_SQL)
            .unwrap()
            .query_map(["received_recovery"], |r| {
                Ok(SumRow {
                    own: r.get(0)?,
                    verdict: r.get(1)?,
                    n: r.get(2)?,
                    held: r.get(3)?,
                    offered: r.get(4)?,
                })
            })
            .unwrap()
            .map(|s| s.unwrap())
            .collect();
        let end: serde_json::Value = serde_json::from_str(&end_details(&sums, NOW)).unwrap();
        assert_eq!(end["rows"], rows);
        assert_eq!(
            end["verdicts"],
            serde_json::json!({ "recovered": 2, "unknownToTheChain": 1 })
        );
        assert_eq!(
            end["before"],
            serde_json::json!({ "failed": rows, "heldSatoshis": holding, "offeredSatoshis": 0 })
        );
        assert_eq!(end["after"]["failed"], one::<i64>(&conn, failed));
        assert_eq!(
            end["after"]["heldSatoshis"],
            one::<i64>(&conn, &format!("{held}0"))
        );
        assert_eq!(
            end["after"]["offeredSatoshis"],
            one::<i64>(&conn, &format!("{held}1"))
        );
        assert_eq!(
            end["ownRowsCompleted"],
            serde_json::json!({ "rows": 1, "offeredSatoshis": 1000 })
        );
        // The end is written once.
        let end_row = vec![
            QVal::from("received_recovery_end"),
            QVal::from("{}"),
            QVal::from("received_recovery_end"),
        ];
        let insert = |conn: &Connection| {
            conn.execute(END_SQL, rusqlite::params_from_iter(binds(&end_row)))
                .unwrap()
        };
        assert_eq!([insert(&conn), insert(&conn)], [1, 0]);
    }

    #[test]
    fn no_statement_reads_the_whole_of_a_large_table() {
        // The foreign keys' own checks are the next test's.
        let conn = db();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        for sql in [
            STANDS_SQL,
            PAGE_SQL,
            LOOKS_SQL,
            CONTROL_SQL,
            ROW_BYTES_SQL,
            REQ_BYTES_SQL,
            HELD_SQL,
            RECORD_CLEAR_SQL,
            RECORD_SQL,
            PROOF_SQL,
            REQ_DONE_SQL,
            ROWS_DONE_SQL,
            SUMS_SQL,
            END_SQL,
        ] {
            let steps = plan(&conn, sql);
            if std::env::var("SHOW_PLANS").is_ok() {
                println!("{sql}\n  {}", steps.join("\n  "));
            }
            for step in steps {
                let table = [
                    "monitor_events",
                    "transactions",
                    "outputs",
                    "proven_txs",
                    "proven_tx_reqs",
                ];
                assert!(
                    !step.starts_with("SCAN") || !table.iter().any(|t| step.contains(t)),
                    "{step}: {sql}"
                );
                assert!(!step.contains("idx_outputs_spendable"), "{step}: {sql}");
            }
        }
    }

    // The plan of a proof's insert names the tables that refer to it, for the
    // foreign keys' check: SQLite reads them only while a violation stands.
    #[test]
    fn a_proof_s_insert_steps_through_no_table() {
        let conn = db();
        conn.execute(
            "INSERT INTO users (user_id, identity_key) VALUES (77, 'many')",
            [],
        )
        .unwrap();
        for n in 0..500 {
            conn.execute(
                "INSERT INTO transactions (user_id, reference, status, is_outgoing, description, txid) \
                 VALUES (77, ?1, 'failed', 0, 'd', ?1)",
                [format!("t{n}")],
            )
            .unwrap();
        }
        let mut insert = conn.prepare(PROOF_SQL).unwrap();
        let bytes = vec![0u8];
        let written = insert
            .execute(rusqlite::params![
                "t7", 1, 0, "b", "r", bytes, bytes, NOW, NOW, "t7"
            ])
            .unwrap();
        assert_eq!(written, 1);
        assert_eq!(
            insert.get_status(rusqlite::StatementStatus::FullscanStep),
            0
        );
    }
}
