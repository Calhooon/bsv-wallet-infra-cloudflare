//! A one-time look at the received rows that read `failed`.
//!
//! Behind the setting `RECEIVED_RECOVERY`: `off` (the default) does nothing,
//! `dry` looks, checks and writes only its own record, `on` writes. A run
//! takes at most [`TXIDS_A_RUN`] transactions. One a network source calls
//! mined is completed only when every check of [`judge`] passes: its proof's
//! root is the header service's own at that height, [`DEPTH`] blocks or more
//! below the header service's own tip, its bytes hash to its txid, every
//! output of the rows it would complete is in them, every received one it
//! would offer holds what it is signed with (`missing!`), the last write of
//! every one it would offer is its own row's (`by_another_write!`), and no
//! source says that one it would offer, or one that reads offered, is spent.
//! Any other row is left exactly as it is. What was judged is what is written:
//! a batch whose rows are not as they were read writes nothing ([`GUARD_SQL`]).
//!
//! A recovery is one batch: the marks of the coins the transaction spends, its
//! proof, the record, the offer, the label ([`LABEL_SQL`]), the request and,
//! last, the rows. Each statement asks what the rows read now, so the same
//! batch run again changes nothing. Never offered: an output in no basket, an
//! output with a spender recorded, and an own transaction's output that is
//! neither change nor carries instructions.
//!
//! The record is one `monitor_events` row for each transactions row, written
//! in the same batch as what it records. A row with no answer, or whose batch
//! failed, is asked again on later runs, [`LOOKS`] times in all and
//! [`HOURS_BETWEEN_LOOKS`] hours apart. When nothing is left one end record is
//! written, and a run after it is one read.

use std::collections::HashMap;

use chrono::Utc;
use serde::Deserialize;
use worker::{console_error, console_log, Bucket, D1Database};

use super::deep_reorg::{gate_proof_for_store, PathFacts, StoreGate};
use crate::d1::batch::BatchCollector;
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

/// How long after one look at a row the next may be: its three looks span a
/// day.
const HOURS_BETWEEN_LOOKS: i64 = 12;

/// The most bytes of a stored transaction one read answers: as hex they are
/// twice that, inside what D1 answers in a row.
const PART: usize = 250_000;

/// The most outpoints one statement marks: their text stays inside what D1
/// binds, and the marks of any transaction this server reads, with the rest
/// of a recovery, inside one batch.
const MARKS_A_STATEMENT: usize = 10_000;

/// One statement of a batch and its binds.
type Write = (&'static str, Vec<QVal>);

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
/// written in the last day, not closed in this mode's record and not looked at
/// since the given time; those not asked about yet first.
/// Binds: kind, the time, kind, the most of them.
const PAGE_SQL: &str = "SELECT t.txid AS txid FROM transactions t \
     WHERE t.status = 'failed' AND t.is_outgoing = 0 AND t.txid IS NOT NULL AND t.txid != '' \
       AND datetime(t.updated_at) < datetime('now', '-1 day') \
       AND t.transaction_id NOT IN (SELECT json_extract(details, '$.transactionId') \
             FROM monitor_events WHERE event = ? AND (json_extract(details, '$.closed') = 1 \
               OR datetime(json_extract(details, '$.when')) > datetime(?))) \
     GROUP BY t.txid \
     ORDER BY MAX(t.transaction_id IN (SELECT json_extract(details, '$.transactionId') \
             FROM monitor_events WHERE event = ? AND json_extract(details, '$.closed') = 0)), \
           MIN(t.transaction_id) \
     LIMIT ?";

/// Whether a row still waits for a look. Binds: kind.
const WAITING_SQL: &str = "SELECT 1 AS one FROM monitor_events \
     WHERE event = ? AND json_extract(details, '$.closed') = 0 LIMIT 1";

/// The records of rows that another road took out of `failed`: closed under
/// that name, with what of the outputs they held is offered now or spent
/// since. Binds: kind.
const TAKEN_ELSEWHERE_SQL: &str = "UPDATE monitor_events SET updated_at = CURRENT_TIMESTAMP, \
        details = json_set(details, '$.verdict', 'noLongerFailed', '$.closed', 1, \
            '$.offeredSatoshis', (SELECT COALESCE(SUM(o.satoshis), 0) \
                FROM json_each(monitor_events.details, '$.heldOutputs') h \
                CROSS JOIN outputs o ON o.output_id = h.value \
                WHERE o.spendable = 1 OR o.spent_by IS NOT NULL)) \
     WHERE event = ? AND json_extract(details, '$.verdict') NOT IN ('recovered', 'noLongerFailed') \
       AND NOT EXISTS (SELECT 1 FROM transactions t \
             WHERE t.transaction_id = json_extract(details, '$.transactionId') \
               AND t.status = 'failed')";

/// How often each transaction not closed was asked about. Binds: kind.
const LOOKS_SQL: &str = "SELECT json_extract(details, '$.txid') AS txid, \
            MAX(json_extract(details, '$.looks')) AS looks \
     FROM monitor_events WHERE event = ? AND json_extract(details, '$.closed') = 0 \
     GROUP BY json_extract(details, '$.txid')";

/// The control: a transaction whose proof is stored, at least as deep as a
/// row's must be. Binds: the greatest height.
const CONTROL_SQL: &str = "SELECT txid FROM proven_txs \
     WHERE height <= ? AND block_hash != '' ORDER BY height DESC LIMIT 1";

/// The `failed` rows of a transaction and whose each is. Binds: txid.
const ROWS_SQL: &str = "SELECT transaction_id AS id, is_outgoing AS own \
     FROM transactions WHERE txid = ? AND status = 'failed'";

/// Its request. Binds: txid.
const REQ_SQL: &str = "SELECT proven_tx_req_id AS id, 0 AS own FROM proven_tx_reqs WHERE txid = ?";

/// A part of the bytes such a row keeps. Binds: from, length, transaction_id.
const ROW_BYTES_SQL: &str =
    "SELECT hex(substr(raw_tx, ?, ?)) AS part FROM transactions WHERE transaction_id = ?";

/// A part of the bytes its request keeps. Binds: from, length,
/// proven_tx_req_id.
const REQ_BYTES_SQL: &str =
    "SELECT hex(substr(raw_tx, ?, ?)) AS part FROM proven_tx_reqs WHERE proven_tx_req_id = ?";

/// The outputs of a `failed` row that its completion offers, over an output's
/// own columns and the `is_outgoing` of its row: held, not spent, in a basket;
/// of a received row what it received, of an own row its change and what
/// carries instructions. (`+spendable` keeps the read on the row's own
/// outputs, by the table's unique key.)
macro_rules! recoverable {
    () => {
        "+spendable = 0 AND spent_by IS NULL AND basket_id IS NOT NULL \
         AND CASE is_outgoing WHEN 0 THEN purpose = 'receive' \
             ELSE (change = 1 OR custom_instructions IS NOT NULL) END"
    };
}

/// Whether an output's (`o`) last write is another than its own row's (`t`):
/// neither the one that wrote it nor the one that failed the row, which stamps
/// the row and its outputs alike.
macro_rules! by_another_write {
    () => {
        "o.updated_at != t.updated_at AND o.updated_at != o.created_at"
    };
}

/// Which of the columns a received output is signed with an output (`o`) does
/// not hold, absent or empty: their names, a comma after each.
macro_rules! missing {
    () => {
        "(CASE WHEN COALESCE(length(o.sender_identity_key), 0) = 0 \
               THEN 'sender_identity_key,' ELSE '' END \
          || CASE WHEN COALESCE(length(o.derivation_prefix), 0) = 0 \
               THEN 'derivation_prefix,' ELSE '' END \
          || CASE WHEN COALESCE(length(o.derivation_suffix), 0) = 0 \
               THEN 'derivation_suffix,' ELSE '' END)"
    };
}

/// Every output of the transaction's `failed` rows; `live`, whether it reads
/// offered or the recovery would offer it; `missing`, of a received one in a
/// basket, what it is signed with and does not hold; `of_another`, whether it
/// is one the recovery would offer and another write holds. Binds: txid.
const OUTPUTS_SQL: &str = concat!(
    "SELECT o.output_id AS output_id, o.vout AS vout, o.satoshis AS satoshis, \
            hex(o.locking_script) AS script, (o.spendable = 1 OR (",
    recoverable!(),
    ")) AS live, t.transaction_id AS of_row, \
            CASE WHEN t.is_outgoing = 0 AND o.purpose = 'receive' \
                      AND o.basket_id IS NOT NULL THEN ",
    missing!(),
    " ELSE '' END AS missing, (",
    recoverable!(),
    " AND ",
    by_another_write!(),
    ") AS of_another \
     FROM transactions t JOIN outputs o ON o.transaction_id = t.transaction_id \
     WHERE t.txid = ? AND t.status = 'failed'"
);

/// The `failed` rows of the transaction `?1` and their outputs, as one text:
/// everything a judgment rests on, with the time of each one's last write.
macro_rules! as_stored {
    () => {
        concat!(
            "(SELECT json_group_array(json(one)) FROM ( \
            SELECT json_array(t.transaction_id, t.user_id, t.is_outgoing, t.updated_at, \
                o.output_id, o.vout, o.satoshis, o.spendable, o.spent_by, o.basket_id, \
                o.purpose, o.change, o.custom_instructions IS NULL, o.created_at, o.updated_at, ",
            missing!(),
            ") AS one \
            FROM transactions t LEFT JOIN outputs o ON o.transaction_id = t.transaction_id \
            WHERE t.txid = ?1 AND t.status = 'failed' ORDER BY t.transaction_id, o.output_id))"
        )
    };
}

/// That text, read before anything else of the transaction. Binds: txid.
const STATE_SQL: &str = concat!("SELECT ", as_stored!(), " AS state");

/// The first statement of a recovery's batch, and of its dry record's: where
/// the transaction's `failed` rows are not as they were judged it writes a row
/// `monitor_events` does not take, and the batch writes nothing.
/// Binds: txid, the text judged.
const GUARD_SQL: &str = concat!(
    "INSERT INTO monitor_events (event, details, created_at, updated_at) \
     SELECT NULL, 'not as judged', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP \
     WHERE EXISTS (SELECT 1 FROM transactions WHERE txid = ?1 AND status = 'failed') AND ",
    as_stored!(),
    " IS NOT ?2"
);

/// The offer: every output judged that is held and recoverable.
/// Binds: updated_at, txid.
const OFFER_JUDGED_SQL: &str = concat!(
    "UPDATE outputs SET spendable = 1, updated_at = ? \
     WHERE transaction_id IN (SELECT transaction_id FROM transactions \
             WHERE txid = ? AND status = 'failed') \
       AND EXISTS (SELECT 1 FROM transactions t \
             WHERE t.transaction_id = outputs.transaction_id AND ",
    recoverable!(),
    ")"
);

/// This mode's standing records of the transaction's `failed` rows, taken out
/// before they are written anew. Binds: kind, txid.
const RECORD_CLEAR_SQL: &str = "DELETE FROM monitor_events \
     WHERE event = ? AND json_extract(details, '$.transactionId') IN \
       (SELECT transaction_id FROM transactions WHERE txid = ? AND status = 'failed')";

/// The record: one row for each received row of the transaction that reads
/// `failed` and, where it is recovered, for an own row completed with it. The
/// outputs' `after` is what the offer of the same batch leaves; `heldOutputs`
/// are those held and recoverable; `lists` are what else it says of single
/// outputs.
/// Binds: kind, verdict, why, height, root, when, looks, closed, txid.
macro_rules! record_sql {
    ($($lists:tt)*) => {
        concat!(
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
                'offeredBeforeSatoshis', (SELECT COALESCE(SUM(o.satoshis), 0) FROM outputs o \
                    WHERE o.transaction_id = t.transaction_id AND +o.spendable = 1), \
                'heldOutputs', json((SELECT json_group_array(o.output_id) FROM outputs o \
                    WHERE o.transaction_id = t.transaction_id AND ",
            recoverable!(),
            "))",
            $($lists)*
            "), \
                CURRENT_TIMESTAMP, CURRENT_TIMESTAMP \
             FROM transactions t \
             WHERE t.txid = ?9 AND t.status = 'failed' \
               AND (t.is_outgoing = 0 OR ?2 = 'recovered')"
        )
    };
}

/// The record in full: each output before and after; which of the held and
/// recoverable ones another write than the row's own holds
/// (`heldByAnotherWrite`), and which stay held because a spender is recorded
/// (`spentBy`).
const RECORD_SQL: &str = record_sql!(
    ", 'outputs', json((SELECT json_group_array(json_object( \
            'outputId', o.output_id, 'satoshis', o.satoshis, 'before', o.spendable, \
            'after', CASE WHEN ?2 = 'recovered' AND ",
    recoverable!(),
    " THEN 1 ELSE o.spendable END)) \
            FROM outputs o WHERE o.transaction_id = t.transaction_id)), \
      'heldByAnotherWrite', json((SELECT json_group_array(o.output_id) FROM outputs o \
            WHERE o.transaction_id = t.transaction_id AND ",
    by_another_write!(),
    " AND ",
    recoverable!(),
    ")), \
      'spentBy', json((SELECT json_group_array(json_object( \
            'outputId', o.output_id, 'transactionId', o.spent_by)) \
            FROM outputs o WHERE o.transaction_id = t.transaction_id \
              AND o.spent_by IS NOT NULL))",
);

/// The record of a batch that failed: without the lists of the full one, so
/// that no size of them keeps it from being written.
const RECORD_SHORT_SQL: &str = record_sql!();

/// The marks of the coins the transaction spends, every user's row at each
/// outpoint, read by the key of the transaction that made it: one that is
/// offered, and one that is held and could be offered. `spent_by` is filled
/// only with that user's own row for the spender, and a coin another
/// transaction is recorded to spend is left. The stamp ([`mark_stamp`]) says
/// that the coin's own row did not write it last.
/// Binds: spender txid, updated_at, the outpoints (`[[txid, vout], ...]`).
const MARK_SPENT_SQL: &str = "UPDATE outputs SET spendable = 0, \
        spent_by = COALESCE(spent_by, \
            (SELECT t.transaction_id FROM transactions t \
             WHERE t.txid = ?1 AND t.user_id = outputs.user_id)), \
        updated_at = ?2 \
     WHERE output_id IN (SELECT o.output_id FROM json_each(?3) i \
             CROSS JOIN transactions m ON m.txid = json_extract(i.value, '$[0]') \
             CROSS JOIN outputs o ON o.transaction_id = m.transaction_id \
               AND o.vout = json_extract(i.value, '$[1]')) \
       AND (spent_by IS NULL OR (+spendable = 1 AND spent_by = \
            (SELECT t.transaction_id FROM transactions t \
             WHERE t.txid = ?1 AND t.user_id = outputs.user_id))) \
       AND (+spendable = 1 OR (basket_id IS NOT NULL \
            AND (change = 1 OR custom_instructions IS NOT NULL OR purpose = 'receive')))";

/// The label of a recovered row, for each user whose row of the transaction
/// reads `failed`. Binds: created_at, updated_at, txid.
const LABEL_SQL: &str = "INSERT INTO tx_labels (user_id, label, created_at, updated_at) \
     SELECT DISTINCT t.user_id, 'recovered by its proof', ?, ? FROM transactions t \
     WHERE t.txid = ? AND t.status = 'failed' \
     ON CONFLICT(label, user_id) DO UPDATE \
       SET is_deleted = 0, updated_at = excluded.updated_at WHERE is_deleted != 0";

/// The label on each such row. Binds: created_at, updated_at, txid.
const LABEL_ROWS_SQL: &str =
    "INSERT INTO tx_labels_map (tx_label_id, transaction_id, created_at, updated_at) \
     SELECT l.tx_label_id, t.transaction_id, ?, ? FROM transactions t \
     JOIN tx_labels l ON l.user_id = t.user_id \
       AND l.label = 'recovered by its proof' AND l.is_deleted = 0 \
     WHERE t.txid = ? AND t.status = 'failed' \
     ON CONFLICT(tx_label_id, transaction_id) DO UPDATE \
       SET is_deleted = 0, updated_at = excluded.updated_at WHERE is_deleted != 0";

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
        SUM(json_extract(details, '$.offeredSatoshis')) AS offered, \
        SUM(json_extract(details, '$.offeredBeforeSatoshis')) AS standing \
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
    LacksSigningData,
    HeldByAnotherWrite,
    SpentElsewhere,
    NotWritten,
}

/// The verdict `TAKEN_ELSEWHERE_SQL` closes a record under.
const NO_LONGER_FAILED: &str = "noLongerFailed";

impl Verdict {
    fn name(self) -> &'static str {
        match self {
            Verdict::Recovered => "recovered",
            Verdict::UnknownToTheChain => "unknownToTheChain",
            Verdict::NotMinedYet => "notMinedYet",
            Verdict::NoCheckedProof => "noCheckedProof",
            Verdict::TooShallow => "tooShallow",
            Verdict::BytesDoNotMatch => "bytesDoNotMatch",
            Verdict::LacksSigningData => "lacksSigningData",
            Verdict::HeldByAnotherWrite => "heldByAnotherWrite",
            Verdict::SpentElsewhere => "spentElsewhere",
            Verdict::NotWritten => "notWritten",
        }
    }

    /// Whether a later look may find otherwise: asked again, `LOOKS` in all.
    fn asked_again(self) -> bool {
        matches!(
            self,
            Verdict::NotMinedYet
                | Verdict::NoCheckedProof
                | Verdict::TooShallow
                | Verdict::NotWritten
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

/// An output of a row the recovery would complete, as stored; `live`, whether
/// it reads offered once the row is completed; `missing`, the columns it is
/// signed with that it does not hold (`missing!`); `of_another`, whether the
/// recovery would offer it and another write holds it (`by_another_write!`).
#[derive(Debug, Clone)]
struct Held {
    row: i64,
    vout: u32,
    satoshis: u64,
    script: Option<Vec<u8>>,
    live: bool,
    missing: String,
    of_another: bool,
}

/// What this server stores of a transaction: each copy of its bytes, every
/// output of its `failed` rows, and the text of them all (`STATE_SQL`).
#[derive(Debug, Default, Clone)]
struct Stored {
    bytes: Vec<Vec<u8>>,
    held: Vec<Held>,
    state: String,
}

/// A transaction that passed every check, what its completion writes, and the
/// rows as they were judged.
struct Proven {
    state: String,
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

/// Whether each stored output is in the transaction's bytes, with the same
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

/// The received outputs a recovery would leave offered without what they are
/// signed with: the row, the output and the names of the columns.
fn unsigned(held: &[Held]) -> Option<String> {
    let lacking = held.iter().filter(|o| o.live && !o.missing.is_empty());
    let named: Vec<String> = lacking
        .map(|o| {
            let columns = o.missing.trim_end_matches(',').replace(',', ", ");
            format!("row {} output {} lacks {columns}", o.row, o.vout)
        })
        .collect();
    (!named.is_empty()).then(|| named.join("; "))
}

/// The outputs a recovery would offer that another write than their own row's
/// holds: the row and the output of each.
fn held_by_another(held: &[Held]) -> Option<String> {
    let named: Vec<String> = held
        .iter()
        .filter(|o| o.of_another)
        .map(|o| format!("row {} output {}", o.row, o.vout))
        .collect();
    (!named.is_empty()).then(|| named.join("; "))
}

/// Every check of a transaction a network source calls mined. `headers` is the
/// header service alone, and `tip` its tip. What the store alone answers comes
/// first: no later look finds it otherwise.
async fn judge<P: ProofService, H: HeaderService>(
    proofs: &P,
    headers: &H,
    tip: u32,
    txid: &str,
    stored: &Stored,
) -> std::result::Result<Proven, Finding> {
    if let Some(why) = unsigned(&stored.held) {
        return Err(Finding::new(Verdict::LacksSigningData, why));
    }
    if let Some(why) = held_by_another(&stored.held) {
        return Err(Finding::new(Verdict::HeldByAnotherWrite, why));
    }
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
    let live = stored.held.iter().filter(|o| o.live);
    let mut vouts: Vec<u32> = live.map(|o| o.vout).collect();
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
        state: stored.state.clone(),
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
    record_by(RECORD_SQL, mode, now, txid, finding, look)
}

/// The record of a look whose batch failed with `error`: a look like another,
/// and closed under its name after the last.
fn failed_writes(mode: Mode, now: &str, txid: &str, error: &str, look: i64) -> Vec<Write> {
    let why: String = error.chars().take(200).collect();
    let finding = Finding::new(Verdict::NotWritten, why);
    record_by(RECORD_SHORT_SQL, mode, now, txid, &finding, look)
}

fn record_by(
    record: &'static str,
    mode: Mode,
    now: &str,
    txid: &str,
    finding: &Finding,
    look: i64,
) -> Vec<Write> {
    let text = |s: &str| QVal::Text(s.to_string());
    let closed = !finding.verdict.asked_again() || look >= LOOKS;
    vec![
        (RECORD_CLEAR_SQL, vec![text(mode.kind()), text(txid)]),
        (
            record,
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

/// The first write of a judged batch: nothing of it is written where the rows
/// are not as they were judged.
fn guard(txid: &str, proven: &Proven) -> Write {
    let binds = vec![
        QVal::Text(txid.to_string()),
        QVal::Text(proven.state.clone()),
    ];
    (GUARD_SQL, binds)
}

/// The stamp of a mark made at `now`: a microsecond later. Every other write
/// is stamped in whole milliseconds, so no failing write's stamp equals it.
fn mark_stamp(now: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(now)
        .map(|at| (at + chrono::Duration::microseconds(1)).to_rfc3339())
        .unwrap_or_else(|_| now.to_string())
}

/// The marks of the coins a proven transaction spends, read from its own
/// bytes.
fn input_marks(now: &str, txid: &str, raw_tx: &[u8]) -> Vec<Write> {
    let stamp = mark_stamp(now);
    super::outpoints_spent_by(&Some(hex::encode(raw_tx)), txid)
        .chunks(MARKS_A_STATEMENT)
        .map(|outpoints| {
            let binds = vec![
                QVal::Text(txid.to_string()),
                QVal::Text(stamp.clone()),
                QVal::Text(serde_json::json!(outpoints).to_string()),
            ];
            (MARK_SPENT_SQL, binds)
        })
        .collect()
}

/// The writes of a recovery, one batch: the guard, the marks of its inputs,
/// the proof, the record, the offer, the label, the request and, last, the
/// rows.
fn recovery_writes(now: &str, txid: &str, proven: &Proven, look: i64) -> Vec<Write> {
    let text = |s: &str| QVal::Text(s.to_string());
    let finding = Finding {
        verdict: Verdict::Recovered,
        why: None,
        path: Some(proven.facts.clone()),
    };
    let mut writes = vec![guard(txid, proven)];
    writes.extend(input_marks(now, txid, &proven.raw_tx));
    writes.push((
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
    ));
    writes.extend(record_writes(Mode::On, now, txid, &finding, look));
    writes.push((OFFER_JUDGED_SQL, vec![text(now), text(txid)]));
    for label in [LABEL_SQL, LABEL_ROWS_SQL] {
        writes.push((label, vec![text(now), text(now), text(txid)]));
    }
    writes.push((
        REQ_DONE_SQL,
        vec![text(txid), text(now), text(txid), text(txid)],
    ));
    writes.push((ROWS_DONE_SQL, vec![text(txid), text(now), text(txid)]));
    writes
}

/// The writes of one look, one batch.
fn writes_of(
    mode: Mode,
    now: &str,
    txid: &str,
    judged: &std::result::Result<Proven, Finding>,
    look: i64,
) -> Vec<Write> {
    match judged {
        Err(finding) => record_writes(mode, now, txid, finding, look),
        Ok(proven) if mode == Mode::On => recovery_writes(now, txid, proven, look),
        Ok(proven) => {
            let finding = Finding {
                verdict: Verdict::Recovered,
                why: None,
                path: Some(proven.facts.clone()),
            };
            let mut writes = vec![guard(txid, proven)];
            writes.extend(record_writes(mode, now, txid, &finding, look));
            writes
        }
    }
}

/// Runs the writes as one batch: all of them, or none.
async fn write_batch(db: &D1Database, writes: Vec<Write>) -> Result<()> {
    let mut batch = BatchCollector::new(db);
    for (sql, binds) in writes {
        batch.add(sql, binds)?;
    }
    batch.execute().await?;
    Ok(())
}

/// One group of records (`SUMS_SQL`).
#[derive(Debug, Deserialize)]
struct SumRow {
    own: Option<f64>,
    verdict: Option<String>,
    n: Option<f64>,
    held: Option<f64>,
    offered: Option<f64>,
    standing: Option<f64>,
}

/// The end record, from the records: the received rows by verdict, and how
/// many read `failed` and what they hold and offer, before and after; what
/// already read offered on them, and of that what is on a row completed here;
/// own rows completed beside them apart.
fn end_details(sums: &[SumRow], now: &str) -> String {
    let whole = |v: Option<f64>| v.unwrap_or(0.0) as i64;
    let mut verdicts = serde_json::Map::new();
    let (mut rows, mut ended, mut held, mut offered) = (0, 0, 0, 0);
    let (mut standing, mut standing_completed) = (0, 0);
    let (mut own_rows, mut own_offered) = (0, 0);
    for sum in sums {
        if whole(sum.own) != 0 {
            own_rows += whole(sum.n);
            own_offered += whole(sum.offered);
            continue;
        }
        let verdict = sum.verdict.clone().unwrap_or_default();
        if verdict == Verdict::Recovered.name() {
            standing_completed += whole(sum.standing);
        }
        if verdict == Verdict::Recovered.name() || verdict == NO_LONGER_FAILED {
            ended += whole(sum.n);
        }
        standing += whole(sum.standing);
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
        "after": { "failed": rows - ended, "heldSatoshis": held - offered, "offeredSatoshis": offered },
        "offeredBefore": { "satoshis": standing, "onCompletedRows": standing_completed },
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
struct StoreRow {
    id: f64,
    own: f64,
}

#[derive(Deserialize)]
struct StateRow {
    state: String,
}

#[derive(Deserialize)]
struct HeldRow {
    output_id: f64,
    vout: f64,
    satoshis: f64,
    script: Option<String>,
    live: f64,
    of_row: f64,
    missing: String,
    of_another: f64,
}

/// A row's bytes, whatever their length, read by `sql` in parts (its binds:
/// from, length, the row's id). Empty where the row holds none.
async fn read_in_parts(db: &D1Database, sql: &str, id: i64) -> Result<Vec<u8>> {
    #[derive(Deserialize)]
    struct Part {
        part: Option<String>,
    }
    let mut bytes = Vec::new();
    loop {
        let read: Part = Query::new(sql)
            .bind(bytes.len() as i64 + 1)
            .bind(PART as i64)
            .bind(id)
            .fetch_one(db)
            .await?;
        let part = hex::decode(read.part.unwrap_or_default())
            .map_err(|e| crate::error::Error::DatabaseError(e.to_string()))?;
        bytes.extend_from_slice(&part);
        if part.len() < PART {
            return Ok(bytes);
        }
    }
}

/// What this server stores of the transaction; `None` where no received row
/// of it reads `failed` any more.
async fn read_stored(db: &D1Database, blobs: &Bucket, txid: &str) -> Result<Option<Stored>> {
    let store = crate::r2::BlobStore::new(blobs);
    let state: StateRow = Query::new(STATE_SQL).bind(txid).fetch_one(db).await?;
    let mut stored = Stored {
        state: state.state,
        ..Stored::default()
    };
    let rows: Vec<StoreRow> = Query::new(ROWS_SQL).bind(txid).fetch_all(db).await?;
    if rows.iter().all(|row| row.own != 0.0) {
        return Ok(None);
    }
    let reqs: Vec<StoreRow> = Query::new(REQ_SQL).bind(txid).fetch_all(db).await?;
    for (rows, sql, table) in [
        (rows, ROW_BYTES_SQL, "transactions"),
        (reqs, REQ_BYTES_SQL, "proven_tx_reqs"),
    ] {
        for row in rows {
            let id = row.id as i64;
            let copy = match read_in_parts(db, sql, id).await {
                Ok(bytes) => {
                    let in_row = Some(bytes).filter(|b| !b.is_empty());
                    store.get(table, id, "raw_tx", in_row).await
                }
                Err(e) => Err(e),
            };
            match copy {
                Ok(bytes) => stored.bytes.extend(bytes),
                // Another copy, or a provider's, may stand for it.
                Err(e) => console_error!("{}: {} {}: not read: {}", SETTING, table, id, e),
            }
        }
    }
    let held: Vec<HeldRow> = Query::new(OUTPUTS_SQL).bind(txid).fetch_all(db).await?;
    for row in held {
        let in_row = row
            .script
            .filter(|h| !h.is_empty())
            .and_then(|h| hex::decode(h).ok());
        stored.held.push(Held {
            row: row.of_row as i64,
            vout: row.vout as u32,
            satoshis: row.satoshis as u64,
            script: store
                .get("outputs", row.output_id as i64, "locking_script", in_row)
                .await?,
            live: row.live != 0.0,
            missing: row.missing,
            of_another: row.of_another != 0.0,
        });
    }
    Ok(Some(stored))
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

    Query::new(TAKEN_ELSEWHERE_SQL)
        .bind(mode.kind())
        .execute(db)
        .await?;
    let page: Vec<TxidRow> = Query::new(PAGE_SQL)
        .bind(mode.kind())
        .bind(Utc::now() - chrono::Duration::hours(HOURS_BETWEEN_LOOKS))
        .bind(mode.kind())
        .bind(TXIDS_A_RUN)
        .fetch_all(db)
        .await?;
    if page.is_empty() {
        let waiting: Option<serde_json::Value> = Query::new(WAITING_SQL)
            .bind(mode.kind())
            .fetch_optional(db)
            .await?;
        if waiting.is_some() {
            return Ok(());
        }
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
                Ok(Some(stored)) => judge(proofs, headers, tip, txid, &stored).await,
                Ok(None) => continue,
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
        let writes = writes_of(mode, &now, txid, &judged, look);
        if let Err(e) = write_batch(db, writes).await {
            console_error!("{}: {}: not written: {}", mode.kind(), txid, e);
            let counted = failed_writes(mode, &now, txid, &e.to_string(), look);
            if let Err(e) = write_batch(db, counted).await {
                console_error!("{}: {}: not recorded: {}", mode.kind(), txid, e);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_sdk::transaction::{MerklePath, MerklePathLeaf};
    use rusqlite::types::Value;
    use rusqlite::Connection;
    use std::cell::RefCell;

    const HEIGHT: u32 = 900_000;
    const NOW: &str = "2026-12-29T10:00:00.000+00:00";
    const LONG_AGO: &str = "2026-01-02T00:00:00.000+00:00";
    /// The time of a write between the row's last and the look.
    const BETWEEN: &str = "2026-06-01T00:00:00.000+00:00";

    /// The repository's own migrations, two users with a default basket each.
    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        for m in [
            include_str!("../../migrations/0001_initial.sql"),
            include_str!("../../migrations/0002_add_indexes.sql"),
            include_str!("../../migrations/0003_add_output_reservations.sql"),
            include_str!("../../migrations/0004_proven_txs_height_pair_index.sql"),
        ] {
            conn.execute_batch(m).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO users (user_id, identity_key) VALUES (1, '02aa'), (2, '02bb');
             INSERT INTO output_baskets (basket_id, user_id, name) VALUES (1, 1, 'default'), (2, 2, 'default');",
        )
        .unwrap();
        conn
    }

    /// A statement's binds as D1 takes them: a whole number travels as a
    /// double.
    fn binds(values: &[QVal]) -> Vec<Value> {
        values
            .iter()
            .map(|v| match v {
                QVal::Null => Value::Null,
                QVal::Int(i) => Value::Real(*i as f64),
                QVal::Float(f) => Value::Real(*f),
                QVal::Text(s) => Value::Text(s.clone()),
                QVal::Bool(b) => Value::Real(*b as i64 as f64),
                QVal::Blob(b) => Value::Blob(b.clone()),
            })
            .collect()
    }

    /// Runs the writes as D1 runs a batch: all, or none.
    fn write(conn: &mut Connection, writes: &[Write]) -> rusqlite::Result<usize> {
        let batch = conn.transaction()?;
        let mut changed = 0;
        for (sql, values) in writes {
            changed += batch.execute(sql, rusqlite::params_from_iter(binds(values)))?;
        }
        batch.commit()?;
        Ok(changed)
    }

    struct Row<'a> {
        id: i64,
        user: i64,
        status: &'a str,
        outgoing: bool,
        txid: &'a str,
        raw_tx: &'a [u8],
    }

    fn transaction(conn: &Connection, row: &Row) {
        conn.execute(
            "INSERT INTO transactions (transaction_id, user_id, status, reference, is_outgoing, description, txid, raw_tx, updated_at) \
             VALUES (?1, ?2, ?3, 'ref' || ?1, ?4, 'a payment', ?5, ?6, ?7)",
            rusqlite::params![row.id, row.user, row.status, row.outgoing, row.txid, row.raw_tx, LONG_AGO],
        )
        .unwrap();
    }

    /// An output of the row, held; `kind` names what it is.
    fn output(conn: &Connection, of: &Row, vout: i64, kind: &str) -> i64 {
        let (basket, change, instructions, purpose, spent_by) = match kind {
            "payment" => (Some(of.user), 1, None, "receive", None),
            "insertion" => (Some(of.user), 0, None, "receive", None),
            "instructed insertion" => (Some(of.user), 0, Some("i"), "receive", None),
            "given up" => (None, 1, None, "receive", None),
            "spent" => (Some(of.user), 1, None, "receive", Some(900)),
            "change" => (Some(of.user), 1, None, "change", None),
            "instructed" => (Some(of.user), 0, Some("i"), "", None),
            "to someone else" => (Some(of.user), 0, None, "", None),
            other => panic!("{other}"),
        };
        conn.execute(
            "INSERT INTO outputs (user_id, transaction_id, basket_id, spendable, change, vout, satoshis, provided_by, \
               purpose, type, txid, custom_instructions, spent_by, locking_script, created_at, updated_at) \
             VALUES (?1, ?2, ?3, 0, ?4, ?5, 1000, 'storage', ?6, 'P2PKH', ?7, ?8, ?9, X'51', ?10, ?10)",
            rusqlite::params![of.user, of.id, basket, change, vout, purpose, of.txid, instructions, spent_by, LONG_AGO],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    fn one<T: rusqlite::types::FromSql>(conn: &Connection, sql: &str) -> T {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn spendable(conn: &Connection, output_id: i64) -> i64 {
        one(
            conn,
            &format!("SELECT spendable FROM outputs WHERE output_id = {output_id}"),
        )
    }

    /// Every row of the tables a completion may touch.
    fn tables(conn: &Connection) -> Vec<Vec<Value>> {
        let mut all = Vec::new();
        for t in [
            "proven_txs",
            "proven_tx_reqs",
            "transactions",
            "outputs",
            "tx_labels",
            "tx_labels_map",
        ] {
            let mut read = conn.prepare(&format!("SELECT * FROM {t}")).unwrap();
            let n = read.column_count();
            all.extend(
                read.query_map([], |r| (0..n).map(|i| r.get(i)).collect())
                    .unwrap()
                    .map(|row| row.unwrap()),
            );
        }
        all
    }

    /// The transactions rows that carry the label.
    fn labelled(conn: &Connection) -> Vec<i64> {
        conn.prepare(
            "SELECT m.transaction_id FROM tx_labels_map m \
             JOIN tx_labels l ON l.tx_label_id = m.tx_label_id \
             JOIN transactions t ON t.transaction_id = m.transaction_id AND t.user_id = l.user_id \
             WHERE l.label = ? AND l.is_deleted = 0 AND m.is_deleted = 0 ORDER BY 1",
        )
        .unwrap()
        .query_map(["recovered by its proof"], |r| r.get(0))
        .unwrap()
        .map(|id| id.unwrap())
        .collect()
    }

    /// A statement's query plan, one line for each step.
    fn plan(conn: &Connection, sql: &str) -> Vec<String> {
        let mut read = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let n = read.parameter_count();
        read.query_map(
            rusqlite::params_from_iter(std::iter::repeat_n(Value::Null, n)),
            |r| r.get(3),
        )
        .unwrap()
        .map(|step| step.unwrap())
        .collect()
    }

    /// One transaction of one input (`prev`, output 0) and one output.
    fn raw_tx(prev: u8, satoshis: u64) -> (Vec<u8>, String) {
        let mut raw = vec![1, 0, 0, 0, 1];
        raw.extend([prev; 32]);
        raw.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
        raw.extend(satoshis.to_le_bytes());
        raw.extend([1, 0x51, 0, 0, 0, 0]);
        let mut id = bsv_sdk::sha256d(&raw).to_vec();
        id.reverse();
        (raw, hex::encode(id))
    }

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
                row: 1,
                vout: 0,
                satoshis: 1000,
                script: Some(vec![0x51]),
                live: true,
                missing: String::new(),
                of_another: false,
            }],
            state: String::new(),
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

    /// The judgment as made of what `conn` holds now.
    fn of_store(
        mut judged: std::result::Result<Proven, Finding>,
        conn: &Connection,
        txid: &str,
    ) -> std::result::Result<Proven, Finding> {
        if let Ok(proven) = &mut judged {
            proven.state = state(conn, txid);
        }
        judged
    }

    fn state(conn: &Connection, txid: &str) -> String {
        conn.query_row(STATE_SQL, [txid], |r| r.get(0)).unwrap()
    }

    #[tokio::test]
    async fn a_recovery_is_one_batch_and_the_same_batch_again_changes_nothing() {
        let (raw, txid, judged) = proven().await;
        let (mut conn, ids) = store(&raw, &txid);
        let judged = of_store(judged, &conn, &txid);
        let writes = writes_of(Mode::On, NOW, &txid, &judged, 1);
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
        let judged = of_store(judged, &store(&raw, &txid).0, &txid);
        let writes = writes_of(Mode::On, NOW, &txid, &judged, 1);
        for stop in 0..=writes.len() {
            let (mut conn, _) = store(&raw, &txid);
            let before = tables(&conn);
            let mut broken = writes_of(Mode::On, NOW, &txid, &judged, 1);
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
        let judged = of_store(judged, &conn, &txid);
        let before = tables(&conn);
        write(&mut conn, &writes_of(Mode::Dry, NOW, &txid, &judged, 1)).unwrap();
        assert_eq!(tables(&conn), before);
        let dry = records(&conn, "received_recovery_dry");
        assert_eq!(records(&conn, "received_recovery").len(), 0);
        write(&mut conn, &writes_of(Mode::On, NOW, &txid, &judged, 1)).unwrap();
        assert_eq!(dry, records(&conn, "received_recovery"));
    }

    #[tokio::test]
    async fn a_row_another_road_completed_first_is_not_written_and_not_recorded() {
        let (raw, txid, judged) = proven().await;
        let (mut conn, ids) = store(&raw, &txid);
        let judged = of_store(judged, &conn, &txid);
        conn.execute("UPDATE transactions SET status = 'completed'", [])
            .unwrap();
        // Credited there, and spent since.
        conn.execute(
            "UPDATE outputs SET spendable = 0 WHERE output_id = ?",
            [ids[0]],
        )
        .unwrap();
        let before = tables(&conn);
        write(&mut conn, &writes_of(Mode::On, NOW, &txid, &judged, 1)).unwrap();
        assert_eq!(tables(&conn), before);
        assert_eq!(records(&conn, "received_recovery").len(), 0);
    }

    /// The transactions of the next page of `mode`, half a day and more after
    /// the last look.
    fn page(conn: &Connection, mode: Mode) -> Vec<String> {
        page_since(conn, mode, "2099-01-01T00:00:00+00:00")
    }

    /// The same, where a look after `since` is too near.
    fn page_since(conn: &Connection, mode: Mode, since: &str) -> Vec<String> {
        conn.prepare(PAGE_SQL)
            .unwrap()
            .query_map(
                rusqlite::params![mode.kind(), since, mode.kind(), TXIDS_A_RUN],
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
        let judged = of_store(judged, &conn, &txid);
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
        write(&mut conn, &writes_of(Mode::On, NOW, &txid, &judged, 1)).unwrap();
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
                    standing: r.get(5)?,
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

    #[tokio::test]
    async fn an_output_that_reads_offered_is_judged_as_a_held_one_is() {
        use Verdict::*;
        type Change = fn(&mut Held);
        let cases: [(&str, Option<Verdict>, Change); 4] = [
            ("as it is", None, |_| {}),
            ("a wrong amount", Some(BytesDoNotMatch), |o| o.satoshis += 1),
            ("a wrong script", Some(BytesDoNotMatch), |o| {
                o.script = Some(vec![0x52])
            }),
            ("no such output", Some(BytesDoNotMatch), |o| o.vout = 7),
        ];
        // An output that is offered or not once its row is completed: each is
        // in the bytes; only the first is asked about.
        for live in [true, false] {
            for (name, verdict, change) in &cases {
                let (_, txid, sources, headers, mut stored) = payment();
                let mut second = stored.held[0].clone();
                second.live = live;
                change(&mut second);
                stored.held.push(second);
                let judged = judge(&sources, &headers, TIP, &txid, &stored).await;
                assert_eq!(judged.err().map(|f| f.verdict), *verdict, "{name}");
            }
        }
        let (_, txid, mut sources, headers, mut stored) = payment();
        sources.spent = Ok(SpentStatus::Spent {
            spending_txid: "dd".repeat(32),
        });
        stored.held[0].live = false;
        assert!(judge(&sources, &headers, TIP, &txid, &stored).await.is_ok());
        assert!(sources.asked.borrow().is_empty());
    }

    /// The judged outputs of the transaction, as the store's statement tells
    /// them.
    fn held_of(conn: &Connection, txid: &str) -> Vec<Held> {
        conn.prepare(OUTPUTS_SQL)
            .unwrap()
            .query_map([txid], |r| {
                Ok(Held {
                    vout: r.get("vout")?,
                    satoshis: r.get::<_, i64>("satoshis")? as u64,
                    script: Some(hex::decode(r.get::<_, String>("script")?).unwrap()),
                    live: r.get("live")?,
                    row: r.get("of_row")?,
                    missing: r.get("missing")?,
                    of_another: r.get("of_another")?,
                })
            })
            .unwrap()
            .map(|o| o.unwrap())
            .collect()
    }

    /// A received row of outputs 0 and 1, in the bytes both; `lack` is run on
    /// the store, where each holds all it is signed with.
    async fn judged_with(offered: i64, lack: &str) -> (Option<Finding>, usize) {
        let (_, _, mut sources, _, _) = payment();
        let mut raw = vec![1, 0, 0, 0, 1];
        raw.extend([0x22; 32]);
        raw.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 2]);
        for _ in 0..2 {
            raw.extend(1000u64.to_le_bytes());
            raw.extend([1, 0x51]);
        }
        raw.extend([0; 4]);
        let mut id = bsv_sdk::sha256d(&raw).to_vec();
        id.reverse();
        let txid = hex::encode(id);
        let (path, root) = path(&txid);
        sources.path = Ok(Some(path));
        let conn = db();
        let row = Row {
            id: 1,
            user: 1,
            status: "failed",
            outgoing: false,
            txid: &txid,
            raw_tx: &raw,
        };
        transaction(&conn, &row);
        output(&conn, &row, 0, "payment");
        output(&conn, &row, 1, "payment");
        conn.execute_batch(&format!(
            "UPDATE outputs SET sender_identity_key = 'k', derivation_prefix = 'p', \
                 derivation_suffix = 's';
             UPDATE outputs SET spendable = {offered} WHERE vout = 1;
             {lack}"
        ))
        .unwrap();
        let stored = Stored {
            bytes: vec![raw.clone()],
            held: held_of(&conn, &txid),
            state: state(&conn, &txid),
        };
        let judged = judge(&sources, &Headers(Some(root)), TIP, &txid, &stored).await;
        let asked = sources.asked.borrow().len();
        (judged.err(), asked)
    }

    #[tokio::test]
    async fn a_received_output_without_what_it_is_signed_with_leaves_its_row_at_the_first_look() {
        for offered in [0, 1] {
            assert_eq!(judged_with(offered, "").await, (None, 2));
            for column in [
                "sender_identity_key",
                "derivation_prefix",
                "derivation_suffix",
            ] {
                for value in ["NULL", "''"] {
                    let lack = format!("UPDATE outputs SET {column} = {value} WHERE vout = 1");
                    let (finding, asked) = judged_with(offered, &lack).await;
                    let finding = finding.unwrap_or_else(|| panic!("{lack}: passed"));
                    assert_eq!(finding.verdict, Verdict::LacksSigningData, "{lack}");
                    assert_eq!(
                        finding.why.unwrap(),
                        format!("row 1 output 1 lacks {column}")
                    );
                    assert!(!finding.verdict.asked_again());
                    assert_eq!(asked, 0, "{lack}");
                }
            }
        }
        // Every one that lacks something is named, with all it lacks.
        let (finding, _) = judged_with(
            0,
            "UPDATE outputs SET derivation_prefix = NULL;
             UPDATE outputs SET sender_identity_key = '' WHERE vout = 1",
        )
        .await;
        assert_eq!(
            finding.unwrap().why.unwrap(),
            "row 1 output 0 lacks derivation_prefix; \
             row 1 output 1 lacks sender_identity_key, derivation_prefix"
        );
    }

    #[tokio::test]
    async fn an_output_the_look_does_not_offer_is_not_asked_what_it_is_signed_with() {
        let bare = "UPDATE outputs SET sender_identity_key = NULL, derivation_prefix = NULL, \
                        derivation_suffix = NULL WHERE vout = 1;";
        // Given up; spent; an own row's.
        for (change, asked) in [
            ("UPDATE outputs SET basket_id = NULL WHERE vout = 1", 1),
            ("UPDATE outputs SET spent_by = 1 WHERE vout = 1", 1),
            ("UPDATE transactions SET is_outgoing = 1", 2),
        ] {
            let judged = judged_with(0, &format!("{bare} {change}")).await;
            assert_eq!(judged, (None, asked), "{change}");
        }
    }

    #[test]
    fn the_outputs_judged_are_all_of_the_failed_rows_and_the_live_ones_are_told() {
        let (raw, txid) = raw_tx(0x22, 1000);
        let (conn, ids) = store(&raw, &txid);
        conn.execute(
            "UPDATE outputs SET spendable = 1 WHERE output_id = ?",
            [ids[4]],
        )
        .unwrap();
        let mut read: Vec<(i64, i64)> = conn
            .prepare(OUTPUTS_SQL)
            .unwrap()
            .query_map([&txid], |r| Ok((r.get(0)?, r.get(4)?)))
            .unwrap()
            .map(|o| o.unwrap())
            .collect();
        read.sort_unstable();
        let live = [1, 0, 1, 1, 1];
        assert_eq!(read, ids.into_iter().zip(live).collect::<Vec<_>>());
    }

    /// What moves between the reads and the batch, by each writer: nothing of
    /// the batch is written, in `on` and in `dry`.
    #[tokio::test]
    async fn a_batch_whose_rows_are_not_as_they_were_judged_writes_nothing() {
        let moves = [
            "UPDATE outputs SET spendable = 1 WHERE output_id = 1",
            "UPDATE outputs SET spent_by = 3, updated_at = 'x' WHERE output_id = 1",
            "UPDATE outputs SET satoshis = 7 WHERE output_id = 3",
            "UPDATE outputs SET updated_at = 'x' WHERE output_id = 5",
            "UPDATE outputs SET created_at = 'x' WHERE output_id = 1",
            "UPDATE outputs SET basket_id = 1 WHERE output_id = 2",
            "UPDATE outputs SET derivation_suffix = 's' WHERE output_id = 1",
            // The received rows left `failed` and an own row stays.
            "UPDATE transactions SET status = 'unproven' WHERE is_outgoing = 0",
            // Another user's row joins them.
            "INSERT INTO transactions (transaction_id, user_id, status, reference, is_outgoing, description, txid) \
             SELECT 9, 2, 'failed', 'late', 1, 'd', txid FROM transactions WHERE transaction_id = 1",
        ];
        for mode in [Mode::On, Mode::Dry] {
            for change in moves {
                let (raw, txid, judged) = proven().await;
                let (mut conn, _) = store(&raw, &txid);
                let judged = of_store(judged, &conn, &txid);
                conn.execute(change, []).unwrap();
                let before = tables(&conn);
                let writes = writes_of(mode, NOW, &txid, &judged, 1);
                let error = write(&mut conn, &writes).unwrap_err().to_string();
                assert!(error.contains("monitor_events.event"), "{error}");
                assert_eq!(tables(&conn), before, "{change}");
                assert!(records(&conn, mode.kind()).is_empty(), "{change}");
            }
        }
    }

    #[tokio::test]
    async fn a_record_tells_what_reads_offered_what_another_write_holds_and_what_a_spender_does() {
        let (raw, txid, judged) = proven().await;
        let (mut conn, ids) = store(&raw, &txid);
        conn.execute_batch(&format!(
            "UPDATE outputs SET spendable = 1 WHERE output_id = {};
             UPDATE outputs SET spent_by = 3 WHERE output_id = {};",
            ids[0], ids[3]
        ))
        .unwrap();
        let held = Finding::new(Verdict::HeldByAnotherWrite, "w");
        conn.execute(
            "UPDATE outputs SET updated_at = ? WHERE output_id = ?",
            rusqlite::params![BETWEEN, ids[2]],
        )
        .unwrap();
        write(&mut conn, &record_writes(Mode::On, NOW, &txid, &held, 1)).unwrap();
        let seen = records(&conn, "received_recovery");
        assert_eq!(seen[0]["heldByAnotherWrite"], serde_json::json!([]));
        assert_eq!(seen[1]["heldOutputs"], serde_json::json!([ids[2]]));
        assert_eq!(seen[1]["heldByAnotherWrite"], serde_json::json!([ids[2]]));
        assert_eq!(
            (&seen[1]["heldSatoshis"], &seen[1]["offeredSatoshis"]),
            (&1000.into(), &0.into())
        );

        conn.execute("UPDATE outputs SET updated_at = ?", [LONG_AGO])
            .unwrap();
        let judged = of_store(judged, &conn, &txid);
        write(&mut conn, &writes_of(Mode::On, NOW, &txid, &judged, 1)).unwrap();
        let seen = records(&conn, "received_recovery");
        assert_eq!(seen[0]["offeredBeforeSatoshis"], 1000);
        assert_eq!(
            (&seen[0]["heldSatoshis"], &seen[0]["offeredSatoshis"]),
            (&0.into(), &0.into())
        );
        assert_eq!(
            seen[2]["spentBy"],
            serde_json::json!([{ "outputId": ids[3], "transactionId": 3 }])
        );
        assert_eq!(ids.map(|id| spendable(&conn, id)), [1, 0, 1, 0, 0]);
    }

    /// A row is recovered only where every output it would offer was written
    /// last by its own row: when it was made, or by the write that failed the
    /// row. One that any other write wrote last leaves the row at the first
    /// look, and no source is asked about it.
    #[tokio::test]
    async fn an_output_another_write_holds_leaves_its_row_at_the_first_look() {
        let made = format!("UPDATE outputs SET created_at = '{NOW}', updated_at = '{NOW}'");
        let failed = format!("UPDATE outputs SET created_at = '{NOW}'");
        for own in [made, failed] {
            assert_eq!(judged_with(0, &own).await, (None, 2), "{own}");
        }
        let marked = mark_stamp(LONG_AGO);
        for stamp in [BETWEEN, marked.as_str()] {
            let another = format!("UPDATE outputs SET updated_at = '{stamp}' WHERE vout = 1");
            let (finding, asked) = judged_with(0, &another).await;
            let finding = finding.unwrap_or_else(|| panic!("{another}: passed"));
            assert_eq!(finding.verdict, Verdict::HeldByAnotherWrite);
            assert_eq!(finding.why.unwrap(), "row 1 output 1");
            assert!(!finding.verdict.asked_again());
            assert_eq!(asked, 0);
            // One the recovery would not offer: it reads offered, was given
            // up, or its spender is recorded.
            for (set, asked) in [
                ("spendable = 1", 2),
                ("basket_id = NULL", 1),
                ("spent_by = 1", 1),
            ] {
                let left = format!("{another}; UPDATE outputs SET {set} WHERE vout = 1");
                assert_eq!(judged_with(0, &left).await, (None, asked), "{set}");
            }
        }
    }

    /// A coin of each kind that the transaction spends, and what its mark
    /// leaves: whether it is marked, and the spender it names.
    #[test]
    fn a_mark_takes_what_is_offered_and_what_is_held_and_could_be() {
        for (kind, offered, user, marked) in [
            ("payment", 1, 1, true),
            ("payment", 0, 1, true),
            ("payment", 0, 2, true),
            ("insertion", 0, 2, true),
            ("given up", 0, 1, false),
            ("to someone else", 0, 1, false),
        ] {
            let mut conn = db();
            let (raw, spender) = raw_tx(0xaa, 900);
            let coin = "aa".repeat(32);
            let row = |id, user, outgoing, txid| Row {
                id,
                user,
                status: "failed",
                outgoing,
                txid,
                raw_tx: &[],
            };
            let of = row(1, user, false, &coin);
            transaction(&conn, &of);
            transaction(&conn, &row(9, 1, true, &spender));
            let id = output(&conn, &of, 0, kind);
            let other = output(&conn, &of, 1, "payment");
            conn.execute("UPDATE outputs SET spendable = ?", [offered])
                .unwrap();
            let marks = input_marks(NOW, &spender, &raw);
            assert_eq!(marks.len(), 1);
            let changed = write(&mut conn, &marks).unwrap();
            assert_eq!(changed, marked as usize, "{kind} {offered}");
            let read = |id: i64| -> (i64, Option<i64>, String) {
                conn.query_row(
                    "SELECT spendable, spent_by, updated_at FROM outputs WHERE output_id = ?",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap()
            };
            let after = if marked {
                (0, (user == 1).then_some(9), mark_stamp(NOW))
            } else {
                (offered, None, LONG_AGO.to_string())
            };
            assert_eq!(read(id), after, "{kind} {offered}");
            assert_eq!(read(other), (offered, None, LONG_AGO.to_string()));
        }
        assert_eq!(mark_stamp(NOW), "2026-12-29T10:00:00.000001+00:00");
    }

    /// However many inputs a transaction has, its recovery is one batch of D1
    /// (a hundred statements), and rows that moved leave its coins unmarked.
    #[tokio::test]
    async fn the_marks_of_many_inputs_stand_or_fall_with_the_rest() {
        const INPUTS: u16 = 20_001;
        let mut raw = vec![1, 0, 0, 0, 0xfd];
        raw.extend(INPUTS.to_le_bytes());
        for vout in 0..INPUTS {
            raw.extend([0xaa; 32]);
            raw.extend(u32::from(vout).to_le_bytes());
            raw.extend([0, 0xff, 0xff, 0xff, 0xff]);
        }
        raw.push(1);
        raw.extend(1000u64.to_le_bytes());
        raw.extend([1, 0x51, 0, 0, 0, 0]);
        let mut id = bsv_sdk::sha256d(&raw).to_vec();
        id.reverse();
        let txid = hex::encode(id);
        let (_, _, judged) = proven().await;
        let (mut conn, _) = store(&raw, &txid);
        let maker = Row {
            id: 7,
            user: 2,
            status: "completed",
            outgoing: false,
            txid: &"aa".repeat(32),
            raw_tx: &[],
        };
        transaction(&conn, &maker);
        let coins = [0, 9_999, 10_000, 20_000].map(|n| output(&conn, &maker, n, "payment"));
        conn.execute(
            "UPDATE outputs SET spendable = 1 WHERE transaction_id = 7",
            [],
        )
        .unwrap();
        let mut judged = of_store(judged, &conn, &txid);
        judged.as_mut().ok().unwrap().raw_tx = raw;
        let writes = writes_of(Mode::On, NOW, &txid, &judged, 1);
        assert_eq!((writes[0].0, writes[1].0), (GUARD_SQL, MARK_SPENT_SQL));
        assert!(writes.len() <= 100, "{}", writes.len());

        conn.execute("UPDATE outputs SET satoshis = 7 WHERE output_id = 1", [])
            .unwrap();
        let before = tables(&conn);
        assert!(write(&mut conn, &writes).is_err());
        assert_eq!(tables(&conn), before);
        conn.execute("UPDATE outputs SET satoshis = 1000 WHERE output_id = 1", [])
            .unwrap();
        write(&mut conn, &writes).unwrap();
        assert_eq!(coins.map(|id| spendable(&conn, id)), [0; 4]);
    }

    #[tokio::test]
    async fn the_label_a_user_took_away_is_given_again() {
        let (raw, txid, judged) = proven().await;
        let (mut conn, _) = store(&raw, &txid);
        conn.execute(
            "INSERT INTO tx_labels (tx_label_id, user_id, label, is_deleted) VALUES (7, 1, 'recovered by its proof', 1)",
            [],
        )
        .unwrap();
        let judged = of_store(judged, &conn, &txid);
        write(&mut conn, &writes_of(Mode::On, NOW, &txid, &judged, 1)).unwrap();
        assert_eq!(labelled(&conn), [1, 2, 3]);
        assert_eq!(one::<i64>(&conn, "SELECT COUNT(*) FROM tx_labels"), 2);
    }

    /// Bytes are read in parts of `PART`, whatever their length.
    #[test]
    fn stored_bytes_are_read_in_parts() {
        let conn = db();
        let raw: Vec<u8> = (0..2 * PART + 7).map(|n| (n % 251) as u8).collect();
        let row = Row {
            id: 5,
            user: 1,
            status: "failed",
            outgoing: false,
            txid: "p",
            raw_tx: &raw,
        };
        transaction(&conn, &row);
        let mut read = Vec::new();
        loop {
            let part: String = conn
                .query_row(
                    ROW_BYTES_SQL,
                    rusqlite::params![read.len() as i64 + 1, PART as i64, 5],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(part.len() <= 2 * PART);
            read.extend(hex::decode(&part).unwrap());
            if part.len() < 2 * PART {
                break;
            }
        }
        assert_eq!(read, raw);
    }

    #[test]
    fn a_batch_that_fails_is_a_look_and_the_third_closes_its_row_by_name() {
        let (raw, txid) = raw_tx(0x22, 1000);
        let (mut conn, ids) = store(&raw, &txid);
        let before = tables(&conn);
        for look in 1..=3 {
            assert_eq!(page(&conn, Mode::On), [txid.as_str()]);
            write(
                &mut conn,
                &failed_writes(Mode::On, NOW, &txid, "too large", look),
            )
            .unwrap();
            let seen = records(&conn, "received_recovery");
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[0]["verdict"], "notWritten");
            assert_eq!(seen[0]["why"], "too large");
            assert_eq!(seen[0]["looks"], look);
            assert_eq!(seen[0]["closed"], (look == 3) as i64);
            assert!(seen[0].get("outputs").is_none());
        }
        assert!(page(&conn, Mode::On).is_empty());
        assert_eq!(tables(&conn), before);

        // Another road completes the first row and offers its coin.
        conn.execute_batch(&format!(
            "UPDATE transactions SET status = 'completed' WHERE transaction_id = 1;
             UPDATE outputs SET spendable = 1 WHERE output_id = {};",
            ids[0]
        ))
        .unwrap();
        conn.execute(TAKEN_ELSEWHERE_SQL, ["received_recovery"])
            .unwrap();
        let seen = records(&conn, "received_recovery");
        assert_eq!(seen[0]["verdict"], "noLongerFailed");
        assert_eq!(
            (&seen[0]["heldSatoshis"], &seen[0]["offeredSatoshis"]),
            (&1000.into(), &1000.into())
        );
    }

    #[test]
    fn a_row_is_looked_at_again_half_a_day_later_and_the_look_waits_for_it() {
        let mut conn = db();
        let row = Row {
            id: 1,
            user: 1,
            status: "failed",
            outgoing: false,
            txid: "aa",
            raw_tx: &[],
        };
        transaction(&conn, &row);
        let finding = Finding::new(Verdict::TooShallow, "w");
        write(&mut conn, &record_writes(Mode::On, NOW, "aa", &finding, 1)).unwrap();
        let since = |hours: i64| {
            let now = chrono::DateTime::parse_from_rfc3339(NOW).unwrap();
            (now + chrono::Duration::hours(hours - HOURS_BETWEEN_LOOKS)).to_rfc3339()
        };
        assert!(page_since(&conn, Mode::On, &since(11)).is_empty());
        assert_eq!(page_since(&conn, Mode::On, &since(12)), ["aa"]);
        assert_eq!((LOOKS - 1) * HOURS_BETWEEN_LOOKS, 24);
        let waits = |conn: &Connection| {
            conn.prepare(WAITING_SQL)
                .unwrap()
                .exists(["received_recovery"])
                .unwrap()
        };
        assert!(waits(&conn));
        write(&mut conn, &record_writes(Mode::On, NOW, "aa", &finding, 3)).unwrap();
        assert!(!waits(&conn));
    }

    #[test]
    fn a_record_whose_row_another_road_took_out_of_failed_is_closed_with_what_it_offers_now() {
        let (raw, txid) = raw_tx(0x22, 1000);
        let (mut conn, ids) = store(&raw, &txid);
        let finding = Finding::new(Verdict::NoCheckedProof, "w");
        write(&mut conn, &record_writes(Mode::On, NOW, &txid, &finding, 1)).unwrap();
        let close = |conn: &Connection| {
            conn.execute(TAKEN_ELSEWHERE_SQL, ["received_recovery"])
                .unwrap()
        };
        assert_eq!(close(&conn), 0, "both rows read failed");
        conn.execute_batch(&format!(
            "UPDATE transactions SET status = 'completed' WHERE transaction_id = 1;
             UPDATE outputs SET spendable = 1 WHERE output_id = {};",
            ids[0]
        ))
        .unwrap();
        assert_eq!(close(&conn), 1);
        assert_eq!(close(&conn), 0);
        let seen = records(&conn, "received_recovery");
        assert_eq!(
            (&seen[0]["verdict"], &seen[0]["closed"]),
            (&"noLongerFailed".into(), &1.into())
        );
        assert_eq!(seen[0]["offeredSatoshis"], 1000);
        assert_eq!(
            (&seen[1]["verdict"], &seen[1]["closed"]),
            (&"noCheckedProof".into(), &0.into())
        );
        let sum = |verdict: &str, offered: f64| SumRow {
            own: Some(0.0),
            verdict: Some(verdict.into()),
            n: Some(1.0),
            held: Some(1000.0),
            offered: Some(offered),
            standing: Some(0.0),
        };
        let sums = [sum("noLongerFailed", 1000.0), sum("noCheckedProof", 0.0)];
        let end: serde_json::Value = serde_json::from_str(&end_details(&sums, NOW)).unwrap();
        assert_eq!(
            end["after"],
            serde_json::json!({ "failed": 1, "heldSatoshis": 1000, "offeredSatoshis": 1000 })
        );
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
            WAITING_SQL,
            TAKEN_ELSEWHERE_SQL,
            ROWS_SQL,
            REQ_SQL,
            ROW_BYTES_SQL,
            REQ_BYTES_SQL,
            OUTPUTS_SQL,
            STATE_SQL,
            GUARD_SQL,
            MARK_SPENT_SQL,
            LABEL_SQL,
            LABEL_ROWS_SQL,
            OFFER_JUDGED_SQL,
            RECORD_SHORT_SQL,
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
