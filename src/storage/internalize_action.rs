//! Internalize Action Implementation — ported from sqlx to D1.
//!
//! Allows a wallet to take ownership of outputs in a pre-existing transaction.
//! Two output types:
//! - "wallet payment" — adds output value to wallet's change balance in "default" basket
//! - "basket insertion" — custom output in specified basket, no effect on balance
//!
//! D1 adaptation: No SQL transactions. We use individual queries for reads,
//! then batch writes for atomicity. The batch pattern provides all-or-nothing
//! semantics for the write phase.

use crate::beef_at_rest::{AtRestBucket, BeefAtRest};
use crate::d1::Query;
use crate::door::rate::{call_binding, heavy_binding, UNCOUNTED_MAX_BYTES};
use crate::door::scripts::Scripts;
use crate::entities::{TableOutput, TableTransaction, TransactionStatus};
use crate::error::{Error, Result};
use crate::types::{merge_noop, AuthId, MergeResult, StorageInternalizeActionResult};
use bsv_sdk::transaction::{Beef, Txid};
use bsv_sdk::wallet::{BasketInsertion, InternalizeActionArgs, WalletPayment};
use chrono::Utc;
use serde::Deserialize;
use std::collections::HashMap;

use super::StorageD1;

// =============================================================================
// Constants
// =============================================================================

const WALLET_PAYMENT_PROTOCOL: &str = "wallet payment";
const BASKET_INSERTION_PROTOCOL: &str = "basket insertion";

/// A payment at rest small enough for D1 is read into memory to be judged,
/// and those bytes are the ones stored.
const _: () = assert!(crate::r2::THRESHOLD as u64 <= UNCOUNTED_MAX_BYTES);

// =============================================================================
// Spent-input marking SQL (rust-wallet-infra #22 / btc-relay #16)
// =============================================================================
//
// internalizeAction must mark the internalized tx's consumed INPUTS spent —
// otherwise the consumed coins stay spendable=1 and the next listOutputs
// re-serves an already-spent coin to an externally-built tx (the 2026-07-22
// btc-beacon double-spend outage). Reference semantic: ts-stack
// wallet-toolbox `storage/methods/internalizeAction.ts` markUserInputsSpent /
// restoreInputsToSpendable. The consts live at module scope so the rusqlite
// harness below runs the REAL SQL against the REAL migrations (g5 pattern).

/// The internalizing user's own rows at one consumed-input outpoint. A call
/// writes no row of another user: another user's coin at that outpoint is
/// marked where the subject's checked proof is stored, from the proven bytes
/// (`crate::monitor::PROOF_MARK_SPENT_INPUT_SQL`). `user_tx_id` is the
/// subject tx's transaction_id in the user's scope (review H3:
/// transactions.txid is not unique across users).
/// Binds: subject_txid, prev_txid, prev_vout, user_id.
const INTERNALIZE_INPUT_ROWS_SQL: &str = "SELECT o.output_id, o.spendable, o.spent_by, \
        (SELECT t.transaction_id FROM transactions t \
         WHERE t.txid = ? AND t.user_id = o.user_id) AS user_tx_id \
     FROM outputs o WHERE o.txid = ? AND o.vout = ? AND o.user_id = ?";

/// Flip one eligible row of the internalizing user to consumed
/// (internalizeAction.ts:89-93). spent_by uses the
/// COALESCE-with-per-user-scalar-subquery idiom
/// (monitor.rs::remark_inputs_spent): never clobbers an existing link. The
/// row must be the caller's own (`user_id = ?`). NEVER writes
/// spending_description (contrast createAction). The WHERE guard re-checks
/// eligibility write-time: only a live spendable row whose spent_by is NULL
/// or already the subject tx (idempotence; a competing spend is never
/// overwritten, internalizeAction.ts:86-87). Guarded no-ops keep audit
/// Case A (spendable=1 AND spent_by set) unreachable from this path.
/// Binds: subject_txid, updated_at, output_id, user_id, subject_txid.
const INTERNALIZE_MARK_INPUT_SQL: &str = "UPDATE outputs SET spendable = 0, \
        spent_by = COALESCE(spent_by, \
            (SELECT t.transaction_id FROM transactions t \
             WHERE t.txid = ? AND t.user_id = outputs.user_id)), \
        updated_at = ? \
     WHERE output_id = ? AND user_id = ? AND spendable = 1 \
       AND (spent_by IS NULL OR spent_by = \
            (SELECT t.transaction_id FROM transactions t \
             WHERE t.txid = ? AND t.user_id = outputs.user_id))";

/// Restore (broadcast non-success only, internalizeAction.ts:120-128,
/// :626-636) for a transition that SET spent_by: undo exactly what this call
/// wrote. `spent_by = ?` (the value we stamped) means a competing spend
/// recorded since is never clobbered, and a double-restore is a no-op.
/// `basket_id IS NOT NULL` is the repo's standing anti-resurrection guard
/// (abort_action.rs G5): a row relinquished since must stay GONE.
/// Binds: updated_at, output_id, stamped_spent_by.
const INTERNALIZE_RESTORE_SPENT_BY_SQL: &str = "UPDATE outputs \
     SET spendable = 1, spent_by = NULL, updated_at = ? \
     WHERE output_id = ? AND spent_by = ? AND basket_id IS NOT NULL";

/// Restore for a transition that flipped ONLY spendable (foreign rows / rows
/// whose spent_by predated this call). `spent_by IS NULL` refuses to
/// resurrect a row some other actor has since linked to a spend (re-enabling
/// it would mint audit Case A); same relinquish guard as above.
/// Binds: updated_at, output_id.
const INTERNALIZE_RESTORE_SPENDABLE_SQL: &str = "UPDATE outputs \
     SET spendable = 1, updated_at = ? \
     WHERE output_id = ? AND spent_by IS NULL AND basket_id IS NOT NULL";

// =============================================================================
// A refused internalize: the caller's own row, and nothing proven
// =============================================================================

/// The reference's message for an AtomicBEEF that is not valid
/// (`WERR_INVALID_PARAMETER` of `tx`, "valid AtomicBEEF",
/// `internalizeActionCore.ts` validateAtomicBeef, the text of
/// `WERR_errors.ts:105`). Answered here for a subject that carries no proof
/// and names an input whose parent the BEEF does not hold: a
/// `ValidationError`, `-32602` on the wire.
const VALID_ATOMIC_BEEF_TEXT: &str = "The tx parameter must be valid AtomicBEEF";

/// The internalizing call's own transactions row, failed on the network's
/// refusal: never a row that is `completed` or carries a proof.
/// Binds: updated_at, transaction_id, user_id.
const COMPENSATE_FAIL_TX_SQL: &str = "UPDATE transactions SET status = 'failed', updated_at = ? \
     WHERE transaction_id = ? AND user_id = ? \
       AND status != 'completed' AND proven_tx_id IS NULL";

/// The outputs of that row, and only while the row reads `failed`.
/// Binds: updated_at, transaction_id, user_id.
const COMPENSATE_ZERO_OUTPUTS_SQL: &str = concat!(
    "UPDATE outputs SET spendable = 0, updated_at = ? \
     WHERE transaction_id = ? AND user_id = ? \
       AND EXISTS (SELECT 1 FROM transactions t \
             WHERE t.transaction_id = outputs.transaction_id AND t.status = 'failed') AND ",
    crate::monitor::by_proof::taken_back!()
);

/// The canary's request for a refused txid, when none stands (review H2c).
/// Binds: txid, raw_tx, created_at, updated_at, txid.
const COMPENSATE_REQ_SQL: &str = "INSERT INTO proven_tx_reqs ( \
        txid, status, attempts, history, notify, notified, raw_tx, input_beef, created_at, updated_at \
     ) SELECT ?, 'invalid', 0, '{}', '{}', 0, ?, NULL, ?, ? \
       WHERE NOT EXISTS (SELECT 1 FROM proven_tx_reqs WHERE txid = ?)";

/// The request of a `failed` row presented again with a proof: put where the
/// monitor's recovery reads it (`unfail`), written there when none stands. A
/// request in any other state than refused is left as it is. One marked
/// `doubleSpend` with no outcome recorded keeps it as its refusal's outcome,
/// which is what the refusal's detail then reads.
/// Binds: txid, raw_tx, created_at, updated_at.
const LOOK_AGAIN_SQL: &str = "INSERT INTO proven_tx_reqs ( \
        txid, status, attempts, history, notify, notified, raw_tx, input_beef, created_at, updated_at \
     ) VALUES (?, 'unfail', 0, '{}', '{}', 0, ?, NULL, ?, ?) \
     ON CONFLICT(txid) DO UPDATE SET status = 'unfail', updated_at = excluded.updated_at, \
        history = CASE WHEN status = 'doubleSpend' AND json_valid(history) \
             THEN CASE WHEN json_type(history) = 'object' \
                       AND json_extract(history, '$.refusal.outcome') IS NULL \
                  THEN json_set(history, '$.refusal', json_object('outcome', 'doubleSpend')) \
                  ELSE history END \
             ELSE history END \
       WHERE status IN ('invalid', 'doubleSpend')";

/// A refusal held on the request for its txid: the refusal's words, kept
/// under the history's own `refusalHeld` key (the notes, which keep the
/// newest 32, are not where it lives). Never on a `completed` request.
/// Binds: when, answer, txid.
const RECORD_REFUSAL_HELD_SQL: &str = "UPDATE proven_tx_reqs SET history = json_set(\
    CASE WHEN json_valid(history) AND json_type(history) = 'object' THEN history \
         ELSE json_object('previous', history) END, \
    '$.refusalHeld', json_object('when', ?, 'answer', ?)) \
     WHERE txid = ? AND status != 'completed'";

/// What a broadcast request standing for the txid records, read before an
/// incoming payment with no proof is sent: `proven` (completed, or a proof
/// stored for the txid), `refused` (`invalid`, `doubleSpend`), `taken` (a
/// broadcaster's take recorded, `broadcastTaken`, while the request is in
/// flight), else `open`: the call sends the transaction itself.
/// Binds: txid.
const STANDING_REQ_SQL: &str = "SELECT CASE \
    WHEN r.status = 'completed' OR r.proven_tx_id IS NOT NULL \
         OR EXISTS (SELECT 1 FROM proven_txs p WHERE p.txid = r.txid) THEN 'proven' \
    WHEN r.status IN ('invalid', 'doubleSpend') THEN 'refused' \
    WHEN r.status IN ('unmined', 'unknown', 'unconfirmed', 'callback', 'reorg') \
         AND (CASE WHEN json_valid(r.history) THEN json_type(r.history, '$.broadcastTaken') END) = 'object' \
         THEN 'taken' \
    ELSE 'open' END AS standing, r.status AS status \
    FROM proven_tx_reqs r WHERE r.txid = ?";

/// A standing request this call's own send was taken for: in flight now
/// (`send_waiting`'s take, `monitor.rs`). Binds: updated_at, txid.
const STANDING_TAKEN_REQ_SQL: &str =
    "UPDATE proven_tx_reqs SET status = 'unmined', updated_at = ? \
     WHERE txid = ? AND status IN ('nosend', 'unsent', 'sending', 'unprocessed')";

/// The rows of the transaction that were waiting on its send: sent.
/// Binds: updated_at, txid.
const STANDING_TAKEN_TX_SQL: &str = "UPDATE transactions SET status = 'unproven', updated_at = ? \
     WHERE txid = ? AND status IN ('sending', 'nosend', 'unprocessed')";

/// A refused standing request whose transaction the second source says the
/// network holds: in flight. Binds: updated_at, txid.
const STANDING_KNOWN_REQ_SQL: &str =
    "UPDATE proven_tx_reqs SET status = 'unmined', updated_at = ? \
     WHERE txid = ? AND status IN ('invalid', 'doubleSpend')";

/// A standing `nosend` request this call's own send left without a take:
/// queued for the monitor's send. Binds: updated_at, txid.
const STANDING_QUEUED_REQ_SQL: &str =
    "UPDATE proven_tx_reqs SET status = 'unsent', updated_at = ? \
     WHERE txid = ? AND status = 'nosend'";

/// The words of a held refusal, while the request for the txid is not
/// `completed` and the caller's row (bound second) is neither `completed`
/// nor proven. `REFUSAL_HELD_ON_MERGE_SQL` holds while none of that row's
/// outputs is credited; `REFUSAL_HELD_ON_NEW_ROW_SQL`, for a row just
/// written, while no other row's output of the txid is.
/// Binds: txid, transaction_id, transaction_id.
macro_rules! refusal_held_answer_sql {
    ($outputs:literal) => {
        concat!(
            "SELECT json_extract(r.history, '$.refusalHeld.answer') AS answer \
             FROM proven_tx_reqs r \
             WHERE r.txid = ? AND r.status != 'completed' \
               AND json_valid(r.history) AND json_type(r.history, '$.refusalHeld.answer') = 'text' \
               AND NOT EXISTS (SELECT 1 FROM transactions t \
                     WHERE t.transaction_id = ? AND (t.status = 'completed' OR t.proven_tx_id IS NOT NULL)) \
               AND NOT EXISTS (SELECT 1 FROM outputs o \
                     WHERE o.txid = r.txid AND o.spendable = 1 AND o.transaction_id ",
            $outputs,
            " ?) LIMIT 1"
        )
    };
}
const REFUSAL_HELD_ON_MERGE_SQL: &str = refusal_held_answer_sql!("=");
const REFUSAL_HELD_ON_NEW_ROW_SQL: &str = refusal_held_answer_sql!("!=");

/// What the second source says of a txid the broadcaster refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NetworkWord {
    /// Known or mined.
    Knows,
    /// Answered, and not known.
    DoesNotKnow,
    /// No answer (an error): a hold, never "not known".
    Unavailable,
}

pub(crate) fn network_word(
    answer: std::result::Result<Vec<crate::services::TxStatusDetail>, String>,
) -> NetworkWord {
    match answer.ok().and_then(|v| v.into_iter().next()) {
        Some(s) if s.status == "known" || s.status == "mined" => NetworkWord::Knows,
        Some(s) if s.status == "unknown" => NetworkWord::DoesNotKnow,
        _ => NetworkWord::Unavailable,
    }
}

/// A write after a take: its error is logged, never the call's answer (the
/// network holds the transaction, so the caller's inputs stay spent).
fn written_after_take<T>(txid: &str, what: &str, written: Result<T>) -> Option<T> {
    match written {
        Ok(v) => Some(v),
        Err(e) => {
            worker::console_error!(
                "internalize: {} of {} was not written after its take: {}",
                what,
                txid,
                e
            );
            None
        }
    }
}

/// A subject with no proof of its own whose input names a parent the BEEF
/// does not hold (no entry, or a txid alone with no BUMP): the reference's
/// BEEF validity refuses it (`Beef.verifyValid`, missing inputs).
fn unproven_subject_lacks_a_parent(beef: &Beef, txid: Txid, inputs: &[Txid]) -> bool {
    if beef.find_bump(txid).is_some() {
        return false;
    }
    inputs.iter().any(|parent| {
        if parent.is_null() {
            return false; // a coinbase input names no parent
        }
        match beef.find_txid(*parent) {
            None => true,
            Some(entry) => entry.tx().is_none() && beef.find_bump(*parent).is_none(),
        }
    })
}

// =============================================================================
// One row per payment: the subject's rows are written by guarded inserts
// =============================================================================
//
// D1 runs a statement whole, and a call's statements are separate, so calls
// for one transaction meet at the statement. Each insert of the subject's
// rows therefore carries its own condition: the transactions row is inserted
// only when the read that decides "new" or "merge" would still find none
// (the same predicate, inside the statement), and an outputs row or a proof
// request only when the table's own unique key is free. An insert that
// writes nothing (`changes == 0`) says a row stands, and the call goes on as
// the merge it is. So a user holds ONE transactions row for an internalized
// txid and ONE outputs row for an outpoint, in whatever order the statements
// of several calls reach the database, and each of those calls is answered
// as accepted. A call names each output index once (step 4), so an outputs
// row it finds standing is never one it wrote itself. The consts live at
// module scope so the rusqlite harness below runs the REAL SQL against the
// REAL migrations.

/// The reference's message for a call whose `outputs` name one output index
/// more than once: `WERR_INVALID_PARAMETER` of `outputs`, "unique outputIndex
/// values" (`internalizeActionCore.ts:445`, the text of `WERR_errors.ts:105`).
/// Answered as every refusal of that class is here: a `ValidationError`,
/// `-32602` on the wire.
const UNIQUE_OUTPUT_INDEX_TEXT: &str = "The outputs parameter must be unique outputIndex values";

/// A call names each output index once. One named more than once, under
/// whichever protocols and whatever the storage holds, is refused where the
/// specifications are read (step 4): before a row of the transaction, of an
/// output or of a proof request is written, and before anything is announced.
fn require_unique_output_indexes(indexes: impl IntoIterator<Item = u32>) -> Result<()> {
    let mut named = std::collections::HashSet::new();
    for index in indexes {
        if !named.insert(index) {
            return Err(Error::ValidationError(UNIQUE_OUTPUT_INDEX_TEXT.to_string()));
        }
    }
    Ok(())
}

/// The user's row for the subject txid, if one stands: the read that decides
/// "new" or "merge".
/// Binds: user_id, txid.
const INTERNALIZE_FIND_TX_SQL: &str = "SELECT transaction_id, user_id, txid, status, reference, \
        description, satoshis, version, lock_time, is_outgoing, created_at, updated_at \
     FROM transactions WHERE user_id = ? AND txid = ?";

/// The subject's transactions row, inserted only when the read above would
/// still find none: its predicate, word for word, inside the statement.
/// `changes == 0` means a row stands and the call is a merge onto it.
/// raw_tx and input_beef follow by a second statement (the blob store needs
/// the row's id).
/// Binds: user_id, txid, status, reference, description, satoshis, version,
/// lock_time, created_at, updated_at, then the predicate's user_id, txid.
const INTERNALIZE_INSERT_TX_SQL: &str = "INSERT INTO transactions ( \
        user_id, txid, status, reference, description, satoshis, \
        version, lock_time, raw_tx, input_beef, is_outgoing, created_at, updated_at \
     ) SELECT ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0, ?, ? \
     WHERE NOT EXISTS (SELECT 1 FROM transactions WHERE user_id = ? AND txid = ?)";

/// The user's rows for the subject's outputs: what a merge reads to find the
/// row that stands for an output index.
/// Binds: user_id, txid.
const INTERNALIZE_EXISTING_OUTPUTS_SQL: &str = "SELECT output_id, user_id, transaction_id, \
        basket_id, txid, vout, satoshis, script_length, script_offset, type, provided_by, \
        purpose, spendable, change, derivation_prefix, derivation_suffix, \
        sender_identity_key, custom_instructions, spent_by, created_at, updated_at \
     FROM outputs WHERE user_id = ? AND txid = ?";

/// A wallet payment's outputs row. The schema holds one row to
/// (transaction_id, vout, user_id); when one stands the statement writes
/// nothing (`changes == 0`) and the output is merged onto that row. The
/// script follows by a second statement (the blob store needs the row's id).
/// It is written held (spendable 0) when `offer` is 0, offered when 1.
/// Binds: user_id, transaction_id, basket_id, txid, vout, satoshis,
/// script_length, offer, derivation_prefix, derivation_suffix,
/// sender_identity_key, created_at, updated_at.
const INTERNALIZE_INSERT_PAYMENT_OUTPUT_SQL: &str = "INSERT INTO outputs ( \
        user_id, transaction_id, basket_id, txid, vout, satoshis, \
        locking_script, script_length, type, spendable, change, \
        derivation_prefix, derivation_suffix, sender_identity_key, \
        provided_by, purpose, created_at, updated_at \
     ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, 'P2PKH', ?, 1, ?, ?, ?, 'storage', 'receive', ?, ?) \
     ON CONFLICT(transaction_id, vout, user_id) DO NOTHING";

/// A basket insertion's outputs row, under the same key and the same rule;
/// written held (spendable 0) when `offer` is 0, offered when 1.
/// Binds: user_id, transaction_id, basket_id, txid, vout, satoshis,
/// script_length, offer, custom_instructions, created_at, updated_at.
const INTERNALIZE_INSERT_BASKET_OUTPUT_SQL: &str = "INSERT INTO outputs ( \
        user_id, transaction_id, basket_id, txid, vout, satoshis, \
        locking_script, script_length, type, spendable, change, \
        custom_instructions, provided_by, purpose, created_at, updated_at \
     ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, 'custom', ?, 0, \
        ?, 'storage', 'receive', ?, ?) \
     ON CONFLICT(transaction_id, vout, user_id) DO NOTHING";

/// The outputs a call names (a JSON array of their indexes), offered once
/// the network is known to hold their transaction: the rows an internalize
/// wrote held and nothing has written since. Every write that spends or
/// relinquishes a row moves its `updated_at`, so such a row is never offered
/// again here.
/// Binds: updated_at, transaction_id, user_id, the indexes.
const OFFER_HELD_OUTPUTS_SQL: &str = "UPDATE outputs SET spendable = 1, updated_at = ? \
     WHERE transaction_id = ? AND user_id = ? \
       AND vout IN (SELECT value FROM json_each(?)) \
       AND spendable = 0 AND spent_by IS NULL AND basket_id IS NOT NULL \
       AND purpose = 'receive' AND updated_at = created_at";

/// Whether a call answers as its payment's first credit, from what its own
/// offer of the `named` outputs credited: `Some(true)` when it credited every
/// one and nothing of the payment was credited before; `Some(false)` when it
/// credited none (they were credited before it, by another call); `None` when
/// the presentation's own kind answers.
fn first_credit(
    is_merge: bool,
    credited_before: bool,
    named: u64,
    offered: Option<u64>,
) -> Option<bool> {
    match offered {
        _ if named == 0 => None,
        Some(0) => Some(false),
        Some(n) if is_merge && !credited_before && n == named => Some(true),
        _ => None,
    }
}

/// Whether a broadcast request stands for the txid. Binds: txid.
const REQ_STANDS_SQL: &str = "SELECT 1 AS one FROM proven_tx_reqs WHERE txid = ? LIMIT 1";

/// The subject's proof request. `proven_tx_reqs.txid` is unique: when a
/// request stands (another writer's) the statement writes nothing
/// (`changes == 0`) and that request serves this call too. input_beef
/// follows by a second statement (the blob store needs the row's id).
/// Binds: txid, status, raw_tx, created_at, updated_at.
const INTERNALIZE_INSERT_REQ_SQL: &str = "INSERT INTO proven_tx_reqs ( \
        txid, status, attempts, history, notify, notified, raw_tx, input_beef, \
        created_at, updated_at \
     ) VALUES (?, ?, 0, '{}', '{}', 0, ?, NULL, ?, ?) \
     ON CONFLICT(txid) DO NOTHING";

/// What an internalize broadcast left for the caller.
#[derive(Clone, PartialEq, Eq)]
enum PostOutcome {
    /// A node is known to hold it (a broadcaster's status in
    /// `services::NODE_HELD_STATUSES`, a network source's known or mined, or
    /// either recorded on its request) or it is proven: the one outcome that
    /// credits.
    Sent,
    /// No word that the network holds it: the outputs stay held, the payer's
    /// inputs are restored, and the call is answered not judged.
    Transient,
    /// A policy refusal (B5, #50) of a transaction no network source knows:
    /// held and answered as `Transient`, the req queued `unsent` for the
    /// monitor's re-announce.
    PolicyHeld,
    /// A BEEF at rest the second source does not know, or gives no answer
    /// for: never posted from the request, held and answered as `Transient`;
    /// a request this call writes, or a standing `nosend` one, is queued
    /// `unsent` for the monitor's send.
    Queued,
    /// The broadcaster refused it (double-spend or invalid) and the second
    /// source could not be asked (an error): the rows are held, as a
    /// transient fault's are, and the call is refused. The refusal's words,
    /// kept on the request.
    RefusalHeld(String),
    /// The broadcaster refused it (double-spend or invalid) and the second
    /// source answered that it does not know it: the call is refused; the
    /// refusal of this call's own send, when it was one, is recorded on the
    /// request the compensation writes.
    Rejected(Option<OwnRefusal>),
}

/// The broadcaster's refusal of a call's own send: `invalidTx` or
/// `doubleSpend`, and its words.
#[derive(Clone, PartialEq, Eq)]
struct OwnRefusal {
    outcome: &'static str,
    detail: String,
}

/// The subject of an AtomicBEEF, as the storage needs it.
struct Subject {
    txid: String,
    raw_tx: Vec<u8>,
    version: u32,
    lock_time: u32,
    /// Each output's satoshis and locking script.
    outputs: Vec<(u64, Vec<u8>)>,
    /// The BEEF carries a BUMP for the subject itself and the subject is not
    /// 64 bytes long (`crate::beef_at_rest::bump_proves_subject`).
    has_proof: bool,
}

/// Where the whole BEEF is: in the argument, or at rest in R2 (NL-7).
enum BeefBlob<'b> {
    Inline(&'b [u8]),
    AtRest {
        store: &'b AtRestBucket<'b>,
        reference: &'b BeefAtRest,
        /// The signed-in caller, the one the object must name (NL-7c).
        caller: &'b str,
    },
}

// =============================================================================
// D1 Row Types
// =============================================================================

#[derive(Debug, Deserialize)]
struct TransactionRow {
    transaction_id: Option<f64>,
    user_id: Option<f64>,
    txid: Option<String>,
    status: Option<String>,
    reference: Option<String>,
    description: Option<String>,
    satoshis: Option<f64>,
    version: Option<f64>,
    lock_time: Option<f64>,
    is_outgoing: Option<f64>,
    created_at: Option<String>,
    updated_at: Option<String>,
}

impl TransactionRow {
    fn into_table(self) -> TableTransaction {
        TableTransaction {
            transaction_id: self.transaction_id.map(|v| v as i64).unwrap_or(0),
            user_id: self.user_id.map(|v| v as i64).unwrap_or(0),
            txid: self.txid,
            status: self
                .status
                .as_deref()
                .map(TransactionStatus::parse_status)
                .unwrap_or_default(),
            reference: self.reference.unwrap_or_default(),
            description: self.description.unwrap_or_default(),
            satoshis: self.satoshis.map(|v| v as i64).unwrap_or(0),
            version: self.version.map(|v| v as i32).unwrap_or(0),
            lock_time: self.lock_time.map(|v| v as i64).unwrap_or(0),
            raw_tx: None,
            input_beef: None,
            is_outgoing: self.is_outgoing.map(|v| v != 0.0).unwrap_or(false),
            proof_txid: None,
            created_at: super::writers::parse_datetime_pub(&self.created_at),
            updated_at: super::writers::parse_datetime_pub(&self.updated_at),
        }
    }
}

#[derive(Debug, Deserialize)]
struct OutputRow {
    output_id: Option<f64>,
    user_id: Option<f64>,
    transaction_id: Option<f64>,
    basket_id: Option<f64>,
    txid: Option<String>,
    vout: Option<f64>,
    satoshis: Option<f64>,
    script_length: Option<f64>,
    script_offset: Option<f64>,
    #[serde(rename = "type")]
    output_type: Option<String>,
    provided_by: Option<String>,
    purpose: Option<String>,
    spendable: Option<f64>,
    change: Option<f64>,
    derivation_prefix: Option<String>,
    derivation_suffix: Option<String>,
    sender_identity_key: Option<String>,
    custom_instructions: Option<String>,
    spent_by: Option<f64>,
    created_at: Option<String>,
    updated_at: Option<String>,
}

impl OutputRow {
    fn into_table(self) -> TableOutput {
        TableOutput {
            output_id: self.output_id.map(|v| v as i64).unwrap_or(0),
            user_id: self.user_id.map(|v| v as i64).unwrap_or(0),
            transaction_id: self.transaction_id.map(|v| v as i64).unwrap_or(0),
            basket_id: self.basket_id.map(|v| v as i64),
            txid: self.txid.unwrap_or_default(),
            vout: self.vout.map(|v| v as i32).unwrap_or(0),
            satoshis: self.satoshis.map(|v| v as i64).unwrap_or(0),
            locking_script: None, // Not loaded in this query (blob)
            script_length: self.script_length.map(|v| v as i32).unwrap_or(0),
            script_offset: self.script_offset.map(|v| v as i32).unwrap_or(0),
            output_type: self.output_type.unwrap_or_default(),
            provided_by: self.provided_by.unwrap_or_else(|| "you".to_string()),
            purpose: self.purpose,
            output_description: None,
            spent_by: self.spent_by.map(|v| v as i64),
            sequence_number: None,
            spending_description: None,
            spendable: self.spendable.map(|v| v != 0.0).unwrap_or(false),
            change: self.change.map(|v| v != 0.0).unwrap_or(false),
            derivation_prefix: self.derivation_prefix,
            derivation_suffix: self.derivation_suffix,
            sender_identity_key: self.sender_identity_key,
            custom_instructions: self.custom_instructions,
            created_at: super::writers::parse_datetime_pub(&self.created_at),
            updated_at: super::writers::parse_datetime_pub(&self.updated_at),
        }
    }
}

/// One row at a consumed-input outpoint (see INTERNALIZE_INPUT_ROWS_SQL).
#[derive(Debug, Deserialize)]
struct InputOutpointRow {
    output_id: Option<f64>,
    spendable: Option<f64>,
    spent_by: Option<f64>,
    user_tx_id: Option<f64>,
}

// =============================================================================
// Internal Types
// =============================================================================

/// Record of one spent-input flip this internalize call performed — enough
/// state to roll back the EXACT change on broadcast failure
/// (internalizeAction.ts:33-37 SpentInputTransition).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SpentInputTransition {
    output_id: i64,
    /// `Some(tx_id)` when THIS call stamped `spent_by = tx_id` (the subject
    /// tx's transaction_id in the row-owner's scope); `None` when only
    /// `spendable` was flipped. Restore clears spent_by only for `Some`.
    set_spent_by: Option<i64>,
}

/// Per-row eligibility verdict for marking a consumed input spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputMarkDecision {
    /// Row is not eligible — already unspendable (idempotence) or spent by a
    /// DIFFERENT tx (competing spend; never overwritten).
    Skip,
    /// Flip the row; `set_spent_by` is what this call will stamp into
    /// spent_by (None = leave it as-is: either already stamped, or the
    /// row's user has no transactions row for the subject txid).
    Mark { set_spent_by: Option<i64> },
}

#[derive(Debug, Clone)]
struct OutputData {
    vout: u32,
    satoshis: u64,
    locking_script: Vec<u8>,
    protocol: String,
    payment: Option<WalletPayment>,
    insertion: Option<BasketInsertion>,
    existing_output_id: Option<i64>,
    existing_basket_id: Option<i64>,
    existing_is_change: bool,
}

impl OutputData {
    /// The row that stands for this output is change in `basket_id`.
    fn is_change_in(&self, basket_id: i64) -> bool {
        self.existing_basket_id == Some(basket_id) && self.existing_is_change
    }
}

/// The inline door's parse of a caller's AtomicBEEF: measured before it is
/// parsed (`crate::door::beef_measure`), so a BEEF whose parse would pass the
/// budget is refused as too large, and one the measure cannot read to its end
/// is refused as unparsable without reaching the parser.
pub fn parse_inline_beef(tx: &[u8]) -> Result<Beef> {
    crate::door::beef_measure::admit_beef(tx)?;
    Beef::from_binary(tx)
        .map_err(|e| Error::ValidationError(format!("Failed to parse AtomicBEEF: {}", e)))
}

/// The inline door's judgment of the AtomicBEEF `tx` whose subject is
/// `txid`: the one function both payment doors call
/// (`crate::beef_at_rest::read_at_rest`), over the bytes in hand. Under
/// `roots` [`crate::beef_at_rest::Roots::Checked`] each root is asked of
/// `headers` before any judgment and a checked height feeds the coins'
/// eras and the tip; under `Unchecked` (a `BEEF_VERIFICATION` other than
/// strict) none does. A spend the word refuses is refused with `data.code`
/// `ERR_SPEND_REFUSED`; one not judged (a coin or a spend before Genesis, a
/// coin whose era its interval does not settle, a budget passed, a check
/// only a mining tip answers, a parent given by its id alone, an output a
/// transaction the payment does not rest on takes) with
/// `ERR_NOT_JUDGED` and its `data.cause`.
pub async fn inline_script_check<H: crate::services::chaintracker::HeaderService>(
    tx: &[u8],
    txid: &str,
    headers: Option<&H>,
    roots: crate::beef_at_rest::Roots,
    tip: crate::beef_at_rest::TipFrom,
) -> Result<()> {
    let mut source = crate::beef_at_rest::SliceSource(tx);
    match crate::beef_at_rest::read_at_rest(&mut source, headers, tx.len() as u64, roots, tip).await
    {
        Ok(_) => Ok(()),
        Err(e) => {
            let message = format!(
                "internalize: the local script check refuses {txid}: {}",
                e.verdict_words()
            );
            Err(e.into_error(message))
        }
    }
}

/// Whether the scripts the judgment of the BEEF `bytes` runs are ordinary
/// (`crate::door::scripts`).
fn ordinary_beef(bytes: &[u8]) -> bool {
    let mut scripts = Scripts::new();
    scripts.beef(bytes);
    scripts.ordinary()
}

/// A payment at rest of the caller's, held to its reference and read once
/// into memory.
async fn small_in_hand(
    store: &AtRestBucket<'_>,
    reference: &BeefAtRest,
    caller: &str,
) -> Result<crate::beef_at_rest::InHand> {
    let object = crate::beef_at_rest::open(store, reference, caller).await?;
    let mut source = crate::beef_at_rest::body_of(&object)?;
    Ok(crate::beef_at_rest::InHand::read(&mut source, reference.size).await)
}

/// The judgment of a payment at rest, `named` bytes long.
async fn judge_at_rest<S: bsv_sdk::transaction::AsyncByteSource>(
    source: &mut S,
    headers: &crate::services::chaintracker::HeaderProvider,
    named: u64,
) -> Result<crate::beef_at_rest::AtRestReading> {
    Ok(crate::beef_at_rest::read_at_rest(
        source,
        Some(headers),
        named,
        crate::beef_at_rest::Roots::Checked,
        crate::beef_at_rest::TipFrom::Headers,
    )
    .await?)
}

// =============================================================================
// Main Implementation
// =============================================================================

impl<'a, B: crate::services::BroadcastService + crate::services::ProofService> StorageD1<'a, B> {
    /// The caller's user, looked up (and written, when new) before a payment
    /// of `bytes` is judged; `None` for a payment its bytes count
    /// ([`StorageD1::admit_heavy`]), whose user is looked up once it is
    /// judged. Asked after the count, so that a wait writes nothing.
    async fn user_unless_counted(&self, auth: &AuthId, bytes: u64) -> Result<Option<i64>> {
        match heavy_binding(bytes) {
            Some(_) => Ok(None),
            None => Ok(Some(self.resolve_auth(auth).await?.0)),
        }
    }

    /// The subject of the AtomicBEEF `bytes`, read and its roots checked: the
    /// inline door's steps before any script runs. It writes nothing.
    async fn inline_subject(&self, bytes: &[u8]) -> Result<Subject> {
        // Step 1: Parse and validate the AtomicBEEF: at most the payment
        // figure of it (`crate::door::payment`), then measured, then parsed.
        crate::door::payment::admit(bytes.len() as u64, self.payment_budget())?;
        let beef = parse_inline_beef(bytes)?;

        let subject_id = beef.atomic_txid.ok_or_else(|| {
            Error::ValidationError("BEEF is not AtomicBEEF (missing atomic_txid)".to_string())
        })?;
        let txid = subject_id.to_string();

        // Step 1b: BEEF verification (Phase 3)
        // Mode is controlled by the BEEF_VERIFICATION env var:
        //   "strict"   — every root checked; a payment whose root is not
        //                carried is refused (the default, and any word not
        //                named below)
        //   "log_only" — roots checked and a failure logged, never refused
        //   "skip"     — no check here
        // Under either of the last two no height feeds a coin's era, so a
        // spend of an unproven parent's output is not judged.
        {
            let mode = self.beef_verification_mode;
            let provider = self.header_provider;
            let known_txids = std::collections::HashSet::new();
            // beef needs &mut for verify_valid (RefCell internals)
            let mut beef_clone = beef.clone();
            super::beef_verification::verify_beef(&mut beef_clone, provider, mode, &known_txids)
                .await?;
        }

        // Find the target transaction in the BEEF
        let beef_tx = beef.find_txid(subject_id).ok_or_else(|| {
            Error::ValidationError(format!("Could not find transaction {} in AtomicBEEF", txid))
        })?;

        // Extract ALL data from the transaction before any await points.
        // Transaction contains RefCell which is not Send.
        let tx = beef_tx.tx().ok_or_else(|| {
            Error::ValidationError(format!("Transaction {} is txid-only in BEEF", txid))
        })?;

        // A subject that carries no proof of its own is internalized only
        // with the parent of each of its inputs: the reference's BEEF
        // validity (`validateAtomicBeef`) refuses one that lacks a parent,
        // before any write and any broadcast.
        let parents: Vec<Txid> = tx
            .inputs()
            .iter()
            .filter_map(|i| i.get_source_txid().ok())
            .collect();
        if unproven_subject_lacks_a_parent(&beef, subject_id, &parents) {
            return Err(Error::ValidationError(VALID_ATOMIC_BEEF_TEXT.to_string()));
        }

        let raw_tx = tx.to_binary();
        Ok(Subject {
            outputs: tx
                .outputs()
                .iter()
                .map(|o| (o.satoshis.unwrap_or(0), o.locking_script.to_binary()))
                .collect(),
            version: tx.version(),
            lock_time: tx.lock_time(),
            has_proof: crate::beef_at_rest::bump_proves_subject(
                &raw_tx,
                beef.find_bump(subject_id).is_some(),
            ),
            raw_tx,
            txid,
        })
    }

    /// Internalize an external transaction — the core payment acceptance flow.
    pub async fn internalize_action(
        &self,
        auth: &AuthId,
        args: InternalizeActionArgs,
    ) -> Result<StorageInternalizeActionResult> {
        let weight = args.tx.len() as u64;
        let subject = self.inline_subject(&args.tx).await;
        // The count, before the call's first script and its first write, the
        // caller's own user row among them. The scripts, the spent coins'
        // among them, are the payment's own bytes, each output spent once:
        // the count's weight, and what a small payment's class is read from.
        // A payment refused above runs none and is not counted.
        if subject.is_ok() {
            self.admit_heavy(call_binding(weight, || ordinary_beef(&args.tx)))
                .await?;
        }
        let user = self.user_unless_counted(auth, weight).await?;
        let subject = subject?;

        // The local script check (#72, #50), before any write of the payment
        // and any broadcast.
        inline_script_check(
            &args.tx,
            &subject.txid,
            self.header_provider,
            match self.beef_verification_mode {
                crate::types::BeefVerificationMode::Strict => crate::beef_at_rest::Roots::Checked,
                _ => crate::beef_at_rest::Roots::Unchecked,
            },
            crate::beef_at_rest::TipFrom::Headers,
        )
        .await?;

        let user_id = match user {
            Some(user_id) => user_id,
            None => self.resolve_auth(auth).await?.0,
        };
        self.internalize_subject(user_id, &args, subject, BeefBlob::Inline(&args.tx), false)
            .await
    }

    /// Internalize an AtomicBEEF at rest in R2 (NL-7): the object the
    /// reference names, held to its bucket, etag and size, is read as a
    /// stream and verified one element in hand (`crate::beef_at_rest`); the
    /// storage is handed the subject alone, and the BEEF is stored by a
    /// streamed copy. The reference form is verified in full whatever
    /// `BEEF_VERIFICATION` says: the structure, the scripts and every root.
    /// The object is read only for the caller it names (`auth`'s
    /// BRC-31 identity key; NL-7c): another's is refused before its body is
    /// asked for.
    pub async fn internalize_action_at_rest(
        &self,
        auth: &AuthId,
        args: InternalizeActionArgs,
        reference: BeefAtRest,
    ) -> Result<StorageInternalizeActionResult> {
        let caller = auth.identity_key.as_str();
        // A payment its size does not count is read once into memory, its
        // class read from those bytes, and the same bytes judged. It is
        // counted before the call's first write, the caller's own user row
        // among them. One over the payment figure is not read; one that could
        // not be opened runs no script and is not counted; and a read that
        // failed part way is no reason to count. Each ends the call below.
        let by_size = heavy_binding(reference.size);
        let figure = crate::door::payment::admit(reference.size, self.payment_budget());
        let small = match (by_size, &figure, self.beef_at_rest, self.header_provider) {
            (None, Ok(()), Some(store), Some(_)) => {
                Some(small_in_hand(store, &reference, caller).await)
            }
            _ => None,
        };
        if let Some(Ok(read)) = &small {
            let mut scripts = Scripts::new();
            read.read_into(&mut scripts);
            self.admit_heavy(call_binding(reference.size, || scripts.ordinary()))
                .await?;
        }
        let user = self.user_unless_counted(auth, reference.size).await?;
        // At most the payment figure of a payment is read
        // (`crate::door::payment`): the length the reference names, which the
        // object's head must match, is held to it before the object is opened.
        figure?;
        let store = self.beef_at_rest.ok_or_else(|| {
            Error::ValidationError(
                "beefAtRest: no bucket is bound here for bytes at rest (BEEF_AT_REST)".to_string(),
            )
        })?;
        let headers = self.header_provider.ok_or_else(|| {
            Error::InternalError(
                "beefAtRest: no header service is configured to verify the roots".to_string(),
            )
        })?;
        let (reading, bytes) = match small {
            Some(small) => {
                let read = small?;
                let reading = judge_at_rest(&mut read.replay(), headers, reference.size).await?;
                (reading, read.bytes())
            }
            None => {
                // The head is held to the reference, so the size it names is
                // the object's: the count's weight, asked before a byte of
                // the body is read.
                crate::beef_at_rest::hold_head(store, &reference, caller).await?;
                self.admit_heavy(by_size).await?;
                let object = crate::beef_at_rest::open_held(store, &reference, caller).await?;
                let mut source = crate::beef_at_rest::body_of(&object)?;
                let reading = judge_at_rest(&mut source, headers, reference.size).await?;
                (reading, Vec::new())
            }
        };
        let subject = Subject {
            txid: reading.txid,
            raw_tx: reading.raw_tx,
            version: reading.version,
            lock_time: reading.lock_time,
            outputs: reading.outputs,
            has_proof: reading.has_proof,
        };
        let user_id = match user {
            Some(user_id) => user_id,
            None => self.resolve_auth(auth).await?.0,
        };
        if reference.size <= crate::r2::THRESHOLD as u64 {
            // Small enough for D1: the bytes verified above, stored and
            // broadcast the inline way.
            return self
                .internalize_subject(user_id, &args, subject, BeefBlob::Inline(&bytes), false)
                .await;
        }
        self.internalize_subject(
            user_id,
            &args,
            subject,
            BeefBlob::AtRest {
                store,
                reference: &reference,
                caller,
            },
            false,
        )
        .await
    }

    /// Steps 2 to 10 of internalizeAction: the subject, verified, into the
    /// user's storage; `beef` is where the whole BEEF is (inline or at rest).
    /// `again` is set on the one pass a call makes after its insert of the
    /// transactions row wrote nothing (step 7): that pass reads the row that
    /// stands and is the merge.
    async fn internalize_subject(
        &self,
        user_id: i64,
        args: &InternalizeActionArgs,
        subject: Subject,
        beef: BeefBlob<'_>,
        again: bool,
    ) -> Result<StorageInternalizeActionResult> {
        let Subject {
            txid,
            raw_tx,
            version: tx_version,
            lock_time: tx_lock_time,
            outputs: extracted_outputs,
            has_proof,
        } = subject;
        let tx_outputs_count = extracted_outputs.len();
        // Each amount and all together are at most the coin's supply, as both
        // doors' reading of the BEEF holds them: every sum and cast of them
        // below is inside the signed type.
        crate::door::amounts::total(
            "the transaction's output satoshis",
            extracted_outputs.iter().map(|o| o.0),
        )?;

        // Step 2: Get the user's default (change) basket
        let change_basket = self.find_or_create_default_basket(user_id).await?;
        let change_basket_id = change_basket.basket_id;

        // Step 3: Check for existing transaction (READ phase)
        let existing_tx = self.find_existing_transaction(user_id, &txid).await?;
        let is_merge = existing_tx.is_some();

        if let Some(ref etx) = existing_tx {
            match validate_merge_status(&etx.status) {
                // The caller's own row failed: its transaction was refused.
                // A proof in the bundle is a reason for the monitor to look;
                // the answer is the same with it and without it.
                Err(_) if matches!(etx.status, TransactionStatus::Failed) => {
                    let refused = self.tx_refused(&txid).await;
                    if has_proof {
                        self.ask_the_monitor_to_look(&txid, &raw_tx).await;
                    }
                    return Err(refused);
                }
                other => other?,
            }
            // A row held on a refusal, with nothing credited: the call is
            // answered as the presentation that wrote it was, before any
            // write.
            if let Some(answer) = self
                .refusal_held_answer(REFUSAL_HELD_ON_MERGE_SQL, &txid, etx.transaction_id)
                .await?
            {
                return Err(held_refused(&txid, &answer));
            }
        }
        // Step 4: Extract and validate output specifications
        let mut outputs_data: Vec<OutputData> = Vec::new();
        for output_spec in &args.outputs {
            let vout = output_spec.output_index;

            if vout as usize >= tx_outputs_count {
                return Err(Error::ValidationError(format!(
                    "Output index {} is out of range (transaction has {} outputs)",
                    vout, tx_outputs_count
                )));
            }

            let (satoshis, locking_script) = extracted_outputs[vout as usize].clone();

            let (payment, insertion) = match output_spec.protocol.as_str() {
                WALLET_PAYMENT_PROTOCOL => {
                    let p = output_spec.payment_remittance.clone().ok_or_else(|| {
                        Error::ValidationError(format!(
                            "Wallet payment at index {} missing paymentRemittance",
                            vout
                        ))
                    })?;
                    (Some(p), None)
                }
                BASKET_INSERTION_PROTOCOL => {
                    let i = output_spec.insertion_remittance.clone().ok_or_else(|| {
                        Error::ValidationError(format!(
                            "Basket insertion at index {} missing insertionRemittance",
                            vout
                        ))
                    })?;
                    (None, Some(i))
                }
                _ => {
                    return Err(Error::ValidationError(format!(
                        "Unknown protocol: {}",
                        output_spec.protocol
                    )));
                }
            };

            outputs_data.push(OutputData {
                vout,
                satoshis,
                locking_script,
                protocol: output_spec.protocol.clone(),
                payment,
                insertion,
                existing_output_id: None,
                existing_basket_id: None,
                existing_is_change: false,
            });
        }

        // Each output index is named once. Asked when every specification
        // has passed its own refusals above (an index out of range, a
        // missing remittance, an unknown protocol), which are answered first.
        require_unique_output_indexes(outputs_data.iter().map(|od| od.vout))?;

        // Step 5: If merging, load existing outputs. `credited_before`: an
        // output of the payment is offered or spent already.
        let mut credited_before = false;
        if is_merge {
            let existing_outputs = self.load_existing_outputs(user_id, &txid).await?;
            credited_before = existing_outputs
                .iter()
                .any(|eo| eo.spendable || eo.spent_by.is_some());
            for od in &mut outputs_data {
                if let Some(eo) = existing_outputs.iter().find(|o| o.vout == od.vout as i32) {
                    od.existing_output_id = Some(eo.output_id);
                    od.existing_basket_id = eo.basket_id;
                    od.existing_is_change = eo.change;
                }
            }
        }

        // A payment is credited only when the network is known to hold it.
        // With no proof of its own, on no row or on one that is not
        // `completed`, and with no proof or take on its request, a call asks
        // the network at step 10, on every presentation (`ask`, a merge's),
        // and writes what it writes held (`offer` 0): only that step's `Sent`
        // offers it.
        let awaits = !has_proof
            && !matches!(&existing_tx, Some(etx) if matches!(etx.status, TransactionStatus::Completed));
        let known_held = !awaits || (is_merge && self.standing_req_offers(&txid).await?);
        let offer = i64::from(known_held);
        let req_stands = is_merge
            && !known_held
            && Query::new(REQ_STANDS_SQL)
                .bind(txid.as_str())
                .fetch_optional::<serde_json::Value>(self.db)
                .await?
                .is_some();
        let own_nosend =
            matches!(&existing_tx, Some(etx) if matches!(etx.status, TransactionStatus::NoSend));
        let ask = is_merge && !known_held;
        let named = serde_json::json!(outputs_data.iter().map(|od| od.vout).collect::<Vec<_>>())
            .to_string();
        let named_count = outputs_data.len() as u64;
        // What a first presentation answers as its satoshis.
        let payment_satoshis: i64 = outputs_data
            .iter()
            .filter(|od| od.protocol == WALLET_PAYMENT_PROTOCOL)
            .map(|od| od.satoshis as i64)
            .sum();
        // How many of the named outputs this call's offer credited, when it
        // made one, and whether it wrote a row held.
        let mut offered: Option<u64> = None;
        let mut wrote_held = false;

        // Step 6: Calculate satoshi changes (from what step 5 read; step 9
        // corrects the sum for an output whose row another call wrote since)
        let mut net_satoshis: i64 = 0;

        for od in &outputs_data {
            match od.protocol.as_str() {
                WALLET_PAYMENT_PROTOCOL => {
                    if od.existing_output_id.is_some()
                        && od.existing_basket_id == Some(change_basket_id)
                        && od.existing_is_change
                    {
                        // Already a change output — no change
                    } else {
                        net_satoshis += od.satoshis as i64;
                    }
                }
                BASKET_INSERTION_PROTOCOL
                    if od.existing_basket_id == Some(change_basket_id) && od.existing_is_change =>
                {
                    net_satoshis -= od.satoshis as i64;
                }
                _ => {}
            }
        }

        // Step 7: WRITE PHASE — create/update transaction
        let status = if has_proof { "completed" } else { "unproven" };
        let now = Utc::now();

        let transaction_id = if is_merge {
            let tx_id = existing_tx.as_ref().unwrap().transaction_id;

            // Update description
            Query::new(
                "UPDATE transactions SET description = ?, updated_at = ? WHERE transaction_id = ?",
            )
            .bind(args.description.as_str())
            .bind(now)
            .bind(tx_id)
            .execute(self.db)
            .await?;

            // nosend lifecycle advance (ts-stack 2.4.0
            // internalizeAction.ts:526-553): someone internalizing a payment
            // from our own nosend tx proves it was broadcast EXTERNALLY —
            // leaving it 'nosend' kept it out of the balance and out of the
            // proof pipeline forever (funds invisible). BUMP present ⇒
            // 'completed'; else 'unproven' and the req flips to 'unmined' so
            // the monitor proves it. Chain-factual: the counterparty holds
            // the tx (and possibly its proof) in hand. A call that asks the
            // network over a standing request leaves both to its take.
            if own_nosend && !(ask && req_stands) {
                let promoted = if has_proof { "completed" } else { "unproven" };
                Query::new(
                    "UPDATE transactions SET status = ?, updated_at = ? WHERE transaction_id = ? AND status = 'nosend'",
                )
                .bind(promoted)
                .bind(now)
                .bind(tx_id)
                .execute(self.db)
                .await?;
                Query::new(
                    "UPDATE proven_tx_reqs SET status = 'unmined', updated_at = ? WHERE txid = ? AND status = 'nosend'",
                )
                .bind(now)
                .bind(txid.as_str())
                .execute(self.db)
                .await?;
                worker::console_log!(
                    "internalize: nosend tx {} externally broadcast — promoted to {}",
                    txid,
                    promoted
                );
            }

            tx_id
        } else {
            // Create new transaction. Two-phase: transaction_id is autoincrement
            // PK, so we INSERT with raw_tx + input_beef = NULL to reserve the PK,
            // then BlobStore.put() each, then UPDATE to fill in. This lets us
            // route large AtomicBEEFs (which are regularly >4 KB on refund /
            // cross-wallet internalize flows) to R2 instead of hitting the D1
            // 1 MB row limit.
            let reference = generate_reference();

            // The insert carries the step-3 read's predicate: it writes the
            // row only when that read would still find none.
            let meta = Query::new(INTERNALIZE_INSERT_TX_SQL)
                .bind(user_id)
                .bind(txid.as_str())
                .bind(status)
                .bind(reference.as_str())
                .bind(args.description.as_str())
                .bind(net_satoshis)
                .bind(tx_version as i64)
                .bind(tx_lock_time as i64)
                .bind(now)
                .bind(now)
                .bind(user_id)
                .bind(txid.as_str())
                .execute(self.db)
                .await?;
            if meta.changes == 0 {
                // A row for this user and txid stands, so this call is a
                // merge onto it. Nothing of the subject has been written by
                // this call yet: it starts again at the read, once, and
                // takes the merge path a call arriving later takes.
                if again {
                    return Err(Error::InternalError(format!(
                        "internalize: no transactions row could be read or inserted for {txid}"
                    )));
                }
                worker::console_log!(
                    "internalize: a transactions row for {} stands; this call merges onto it",
                    txid
                );
                let subject = Subject {
                    txid,
                    raw_tx,
                    version: tx_version,
                    lock_time: tx_lock_time,
                    outputs: extracted_outputs,
                    has_proof,
                };
                return Box::pin(self.internalize_subject(user_id, args, subject, beef, true))
                    .await;
            }
            let new_tx_id = meta.last_row_id;

            let store = crate::r2::BlobStore::new(self.blobs);
            let (raw_tx_d1, _) = store
                .put("transactions", new_tx_id, "raw_tx", raw_tx.as_slice())
                .await?;
            let ib_d1 = self
                .put_input_beef("transactions", new_tx_id, &beef)
                .await?;
            Query::new(
                "UPDATE transactions SET raw_tx = ?, input_beef = ?, updated_at = ? WHERE transaction_id = ?",
            )
            .bind(raw_tx_d1)
            .bind(ib_d1)
            .bind(now)
            .bind(new_tx_id)
            .execute(self.db)
            .await?;

            new_tx_id
        };

        // Step 7b (#22, btc-relay #16): mark the internalizing user's own
        // consumed INPUTS spent (another user's coin is marked where the
        // subject's checked proof is stored) — AFTER the subject
        // transactions row exists (spent_by
        // needs its transaction_id) and BEFORE the broadcast attempt in
        // step 10 (internalizeAction.ts:593-595). The merge path also lands
        // here and marks idempotently — a nosend can be merged from a sender
        // that doesn't share storage (internalizeAction.ts:496-504) — but
        // never restores (only step 10's outcomes other than a take do).
        // Without this, the consumed coins stay spendable=1 and the next
        // listOutputs re-serves an already-spent coin (the 2026-07-22
        // double-spend outage class).
        let input_transitions = self
            .mark_internalized_inputs_spent(user_id, &txid, &raw_tx, now)
            .await?;

        // Step 8: Add labels
        if let Some(ref labels) = args.labels {
            for label in labels {
                self.add_label(user_id, transaction_id, label).await?;
            }
        }

        // Step 9: Process each output
        let mut baskets_cache: HashMap<String, i64> = HashMap::new();
        // #56 fix 13: per-output merge outcomes — a guarded merge UPDATE
        // that changes 0 rows (relinquished/terminal row) must be visible
        // in the result, never a silent accepted:true.
        let mut merge_results: Vec<MergeResult> = Vec::new();

        // Each output is taken from a queue. An output whose insert writes
        // nothing (the schema holds one row to (transaction_id, vout,
        // user_id), and one stands) goes back to the front carrying that
        // row, and is merged onto it as an output step 5 had read.
        let mut queue: std::collections::VecDeque<OutputData> = outputs_data.into();
        while let Some(od) = queue.pop_front() {
            match od.protocol.as_str() {
                WALLET_PAYMENT_PROTOCOL => {
                    let payment = od.payment.as_ref().ok_or(Error::ValidationError(
                        "wallet payment missing paymentRemittance".into(),
                    ))?;

                    // Skip if already a change output
                    if od.existing_output_id.is_some()
                        && od.existing_basket_id == Some(change_basket_id)
                        && od.existing_is_change
                    {
                        continue;
                    }

                    if let Some(output_id) = od.existing_output_id {
                        // Update existing output
                        let meta = Query::new(
                            // spendable: only re-enable when the row is not
                            // already consumed by a live createAction
                            // (spent_by set) — the TS merge never rewrites
                            // spendable at all (internalizeAction.ts:494-509);
                            // unconditionally forcing 1 here could resurrect
                            // a locked/spent output (audit minor-6).
                            //
                            // WHERE (dkls23 #180 fix-c): a RELINQUISHED row
                            // (basket NULL) that no createAction ever consumed
                            // (spent_by NULL) MAY be re-credited by a wallet
                            // payment — the owned-coin reclaim path (a wallet's
                            // own standing-child output mis-relinquished by a
                            // client-side scan was unreachable without a manual
                            // D1 restore; the TS reference merge re-baskets
                            // unconditionally, internalizeAction.ts:690-705).
                            // A relinquished row WITH spent_by stays terminal.
                            // ⚠️ The basket-insertion merge below keeps the
                            // STRICT basket-guard: its consumers spend via
                            // client-built txs the server never sees (bj hands
                            // — spent_by stays NULL on genuinely spent stakes),
                            // so this relaxation there would re-open the
                            // 2026-07-08 resurrection incident.
                            //
                            // A relinquished row of a payment that is not
                            // credited is held again, as its insert wrote it
                            // (`updated_at` = `created_at`): the offer of the
                            // call the network's word reaches credits it.
                            r#"UPDATE outputs
                            SET basket_id = ?, type = 'P2PKH', change = 1,
                                spendable = CASE WHEN spent_by IS NULL AND ? = 1 THEN 1 ELSE spendable END,
                                derivation_prefix = ?, derivation_suffix = ?,
                                sender_identity_key = ?, custom_instructions = NULL,
                                updated_at = CASE WHEN basket_id IS NULL AND ? = 0 THEN created_at
                                    WHEN spendable = 0 AND spent_by IS NULL
                                    AND updated_at = created_at THEN updated_at ELSE ? END
                            WHERE output_id = ? AND (basket_id IS NOT NULL OR spent_by IS NULL)"#,
                        )
                        .bind(change_basket_id)
                        .bind(offer)
                        .bind(payment.derivation_prefix.as_str())
                        .bind(payment.derivation_suffix.as_str())
                        .bind(payment.sender_identity_key.as_str())
                        .bind(offer)
                        .bind(now)
                        .bind(output_id)
                        .execute(self.db)
                        .await?;
                        // #56 fix 13: changes == 0 ⇒ the terminal-row guard
                        // refused the merge — reflect it per-output instead
                        // of a silent accepted:true.
                        merge_results.push(MergeResult {
                            output_index: od.vout,
                            merged: meta.changes > 0,
                        });
                    } else {
                        // Two-phase INSERT for locking_script: output_id is PK
                        // autoincrement, so we reserve the row with NULL script
                        // first, then route the script through BlobStore.
                        let out_meta = Query::new(INTERNALIZE_INSERT_PAYMENT_OUTPUT_SQL)
                            .bind(user_id)
                            .bind(transaction_id)
                            .bind(change_basket_id)
                            .bind(txid.as_str())
                            .bind(od.vout as i64)
                            .bind(od.satoshis as i64)
                            .bind(od.locking_script.len() as i64)
                            .bind(offer)
                            .bind(payment.derivation_prefix.as_str())
                            .bind(payment.derivation_suffix.as_str())
                            .bind(payment.sender_identity_key.as_str())
                            .bind(now)
                            .bind(now)
                            .execute(self.db)
                            .await?;
                        if out_meta.changes == 0 {
                            worker::console_log!(
                                "internalize: an outputs row for {}:{} stands; the output merges onto it",
                                txid,
                                od.vout
                            );
                            let standing = self
                                .standing_output(user_id, &txid, transaction_id, od)
                                .await?;
                            if standing.is_change_in(change_basket_id) {
                                net_satoshis -= standing.satoshis as i64;
                            }
                            queue.push_front(standing);
                            continue;
                        }
                        wrote_held |= offer == 0;
                        let new_out_id = out_meta.last_row_id;
                        let store = crate::r2::BlobStore::new(self.blobs);
                        let (script_d1, _) = store
                            .put("outputs", new_out_id, "locking_script", &od.locking_script)
                            .await?;
                        Query::new("UPDATE outputs SET locking_script = ? WHERE output_id = ?")
                            .bind(script_d1)
                            .bind(new_out_id)
                            .execute(self.db)
                            .await?;
                    }
                }
                BASKET_INSERTION_PROTOCOL => {
                    let insertion = od.insertion.as_ref().ok_or(Error::ValidationError(
                        "basket insertion missing insertionRemittance".into(),
                    ))?;

                    // Get or create basket
                    let basket_id = if let Some(id) = baskets_cache.get(&insertion.basket) {
                        *id
                    } else {
                        let id = self
                            .get_or_create_basket(user_id, &insertion.basket)
                            .await?;
                        baskets_cache.insert(insertion.basket.clone(), id);
                        id
                    };

                    if let Some(output_id) = od.existing_output_id {
                        // Update existing output. GUARD (2026-07-08 incident,
                        // the resurrection bug's second head): `basket_id IS
                        // NOT NULL` — a RELINQUISHED row (basket NULL,
                        // spendable 0) is terminally untracked ("goes to
                        // GONE", relinquish_output.rs) and a late re-credit
                        // must NOT re-basket it. Measured live: a bj-house
                        // pool output was credited at SEEN, staked + spent by
                        // a hand, relinquished — then the crediting cron's
                        // MINED-gated internalize re-basketed it and the
                        // monitor's confirmation pass re-enabled spendable,
                        // resurrecting a spent stake that a later hand picked
                        // (double-spend orphan). Same guard the wallet-payment
                        // merge above already carries (audit minor-6).
                        // A held row the monitor frees is not re-classed
                        // out of what it frees (an insertion that carries
                        // no instructions): the merge writes nothing and
                        // says so (`merged: false`).
                        let meta = Query::new(
                            r#"UPDATE outputs
                            SET basket_id = ?, type = 'custom', change = 0,
                                custom_instructions = ?, derivation_prefix = NULL,
                                derivation_suffix = NULL, sender_identity_key = NULL,
                                updated_at = CASE WHEN spendable = 0 AND spent_by IS NULL
                                    AND updated_at = created_at THEN updated_at ELSE ? END
                            WHERE output_id = ? AND basket_id IS NOT NULL
                              AND NOT (? IS NULL AND spendable = 0 AND spent_by IS NULL
                                       AND (change = 1 OR custom_instructions IS NOT NULL))"#,
                        )
                        .bind(basket_id)
                        .bind(insertion.custom_instructions.as_deref())
                        .bind(now)
                        .bind(output_id)
                        .bind(insertion.custom_instructions.as_deref())
                        .execute(self.db)
                        .await?;
                        // #56 fix 13: the strict basket-guard refusing the
                        // merge (0 rows) must reach the caller.
                        merge_results.push(MergeResult {
                            output_index: od.vout,
                            merged: meta.changes > 0,
                        });

                        if let Some(ref tags) = insertion.tags {
                            for tag in tags {
                                self.add_tag_to_output(user_id, output_id, tag).await?;
                            }
                        }
                    } else {
                        // Two-phase: basket-insertion custom scripts can be
                        // arbitrarily large (non-P2PKH). Reserve PK, then R2.
                        let meta = Query::new(INTERNALIZE_INSERT_BASKET_OUTPUT_SQL)
                            .bind(user_id)
                            .bind(transaction_id)
                            .bind(basket_id)
                            .bind(txid.as_str())
                            .bind(od.vout as i64)
                            .bind(od.satoshis as i64)
                            .bind(od.locking_script.len() as i64)
                            .bind(offer)
                            .bind(insertion.custom_instructions.as_deref())
                            .bind(now)
                            .bind(now)
                            .execute(self.db)
                            .await?;
                        if meta.changes == 0 {
                            worker::console_log!(
                                "internalize: an outputs row for {}:{} stands; the output merges onto it",
                                txid,
                                od.vout
                            );
                            let standing = self
                                .standing_output(user_id, &txid, transaction_id, od)
                                .await?;
                            if standing.is_change_in(change_basket_id) {
                                net_satoshis -= standing.satoshis as i64;
                            }
                            queue.push_front(standing);
                            continue;
                        }

                        wrote_held |= offer == 0;
                        let output_id = meta.last_row_id;
                        let store = crate::r2::BlobStore::new(self.blobs);
                        let (script_d1, _) = store
                            .put("outputs", output_id, "locking_script", &od.locking_script)
                            .await?;
                        Query::new("UPDATE outputs SET locking_script = ? WHERE output_id = ?")
                            .bind(script_d1)
                            .bind(output_id)
                            .execute(self.db)
                            .await?;

                        if let Some(ref tags) = insertion.tags {
                            for tag in tags {
                                self.add_tag_to_output(user_id, output_id, tag).await?;
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // A merge of a payment the network is known to hold: the named
        // outputs an earlier presentation left held are credited.
        if is_merge && known_held {
            let meta = Query::new(OFFER_HELD_OUTPUTS_SQL)
                .bind(now)
                .bind(transaction_id)
                .bind(user_id)
                .bind(named.as_str())
                .execute(self.db)
                .await?;
            offered = Some(meta.changes as u64);
        }

        // Step 10: Link proof or ensure monitoring
        //
        // Three-layer proof linking (matches TypeScript wallet-toolbox pattern):
        //   Layer 1: Inline link — if proven_tx exists, link immediately
        //   Layer 2: Monitor — create proven_tx_req so monitor finds/confirms proof
        //   Layer 3: Safety net — review_status() catches any missed links
        if !is_merge || ask {
            let mut linked = false;

            if has_proof {
                // BEEF contains a merkle proof — try to link to existing proven_tx
                if let Some(pt_id) = self.find_proven_tx_id(&txid).await? {
                    Query::new("UPDATE transactions SET proven_tx_id = ? WHERE transaction_id = ?")
                        .bind(pt_id)
                        .bind(transaction_id)
                        .execute(self.db)
                        .await?;
                    linked = true;
                }
            }

            // If not linked yet, ensure a proven_tx_req exists so the monitor can
            // find/confirm the proof. For has_proof txs, the monitor will quickly
            // find the already-mined proof. For !has_proof, it will broadcast and
            // watch for confirmation.
            if !linked {
                let post = match self
                    .create_proven_tx_req(&txid, &raw_tx, &beef, has_proof, transaction_id)
                    .await
                {
                    Ok(post) => post,
                    Err(e) => {
                        // No take: the call answers the first error with its
                        // outputs held, as they were written, and the inputs
                        // given back; a restore that also fails is logged.
                        if let Err(restore_err) = self
                            .restore_internalized_inputs(&input_transitions, now)
                            .await
                        {
                            worker::console_error!(
                                "internalize: restore of inputs for txid={} failed: {}",
                                txid,
                                restore_err
                            );
                        }
                        return Err(e);
                    }
                };
                // Every outcome but a take gives back what step 7b
                // transitioned: the refusals, the policy hold, a payment at
                // rest queued for the monitor's send, and the transient fault.
                // The restore and the steps after it are independent: when the
                // restore errs, they run, and the call then answers the
                // restore's error.
                let restore = if post != PostOutcome::Sent {
                    self.restore_internalized_inputs(&input_transitions, now)
                        .await
                } else {
                    Ok(())
                };
                // The network holds it: every call offers the outputs it
                // names, and a merge then the outputs the monitor frees, as
                // the monitor's take offers them (best-effort, as every write
                // after a take is).
                if offer == 0 && post == PostOutcome::Sent {
                    let written = Query::new(OFFER_HELD_OUTPUTS_SQL)
                        .bind(now)
                        .bind(transaction_id)
                        .bind(user_id)
                        .bind(named.as_str())
                        .execute(self.db)
                        .await;
                    offered = written_after_take(&txid, "the named outputs' offer", written)
                        .map(|meta| meta.changes as u64);
                }
                if ask && post == PostOutcome::Sent {
                    let freed = Query::new(crate::monitor::REMARK_FREED_OUTPUTS_SQL)
                        .bind(now)
                        .bind(txid.as_str())
                        .execute(self.db)
                        .await;
                    written_after_take(&txid, "the outputs' offer", freed);
                }
                if let PostOutcome::Rejected(own) = &post {
                    // The call already wrote its transaction row and its
                    // outputs, and D1 has no rollback: the compensation fails
                    // them explicitly (the reference internalizes in one
                    // transaction, internalizeAction.ts:417-437). An action
                    // of the caller's own is the monitor's to end, with the
                    // inputs it holds.
                    if !existing_tx.as_ref().is_some_and(|etx| etx.is_outgoing) {
                        self.compensate_rejected_internalize(
                            &txid,
                            &raw_tx,
                            transaction_id,
                            user_id,
                            own.as_ref(),
                        )
                        .await;
                    }
                    restore?;
                    return Err(self.tx_refused(&txid).await);
                }
                // A policy refusal is re-announced by the monitor: the row
                // reads `sending` (`unsent` is the req's word, no transaction
                // status) until send_waiting's accepted arm moves it to
                // `unproven` and marks the caller's inputs again.
                if post == PostOutcome::PolicyHeld {
                    if let Err(e) = Query::new(
                        "UPDATE transactions SET status = 'sending', updated_at = ? WHERE transaction_id = ? AND status = 'unproven'",
                    )
                    .bind(now)
                    .bind(transaction_id)
                    .execute(self.db)
                    .await
                    {
                        restore?;
                        return Err(e);
                    }
                }
                restore?;
                match post {
                    PostOutcome::Sent | PostOutcome::Rejected(_) => {}
                    // The rows stay held without credit; the caller is
                    // answered the refusal.
                    PostOutcome::RefusalHeld(reason) => return Err(held_refused(&txid, &reason)),
                    PostOutcome::Transient | PostOutcome::PolicyHeld | PostOutcome::Queued => {
                        worker::console_log!(
                            "internalize: the network is not known to hold {}; held without credit",
                            txid
                        );
                        return Err(network_not_known_error(&txid));
                    }
                }
            }
        }

        // One call answers as the payment's first: the one whose offer
        // credited it, whichever presentation it is. The offer is one
        // statement, so of two calls at once the other is the merge.
        let mut answer_merge = is_merge;
        match first_credit(is_merge, credited_before, named_count, offered) {
            Some(true) if merge_results.iter().all(|m| m.merged) => {
                answer_merge = false;
                net_satoshis = payment_satoshis;
                merge_results.clear();
            }
            Some(false) => {
                answer_merge = true;
                if wrote_held {
                    net_satoshis = 0;
                }
            }
            _ => {}
        }
        let noop = merge_noop(&merge_results);
        Ok(StorageInternalizeActionResult {
            accepted: true,
            is_merge: answer_merge,
            txid,
            satoshis: net_satoshis,
            send_with_results: None,
            not_delayed_results: None,
            merge_results: if merge_results.is_empty() {
                None
            } else {
                Some(merge_results)
            },
            noop,
        })
    }

    // =========================================================================
    // Helper methods
    // =========================================================================

    /// Store a BEEF as the `input_beef` blob of a row: inline bytes through
    /// the blob store (D1 up to 4,096 bytes, R2 above), a BEEF at rest by a
    /// streamed copy into this Worker's bucket at the blob store's key. The
    /// D1 column's value is returned (`None` when the bytes are in R2).
    async fn put_input_beef(
        &self,
        table: &str,
        id: i64,
        beef: &BeefBlob<'_>,
    ) -> Result<Option<Vec<u8>>> {
        match beef {
            BeefBlob::Inline(bytes) => {
                let store = crate::r2::BlobStore::new(self.blobs);
                Ok(store.put(table, id, "input_beef", bytes).await?.0)
            }
            BeefBlob::AtRest {
                store,
                reference,
                caller,
            } => {
                let key = crate::r2::r2_key(table, id, "input_beef");
                crate::beef_at_rest::copy_to(store, reference, caller, self.blobs, &key).await?;
                Ok(None)
            }
        }
    }

    async fn find_existing_transaction(
        &self,
        user_id: i64,
        txid: &str,
    ) -> Result<Option<TableTransaction>> {
        let row: Option<TransactionRow> = Query::new(INTERNALIZE_FIND_TX_SQL)
            .bind(user_id)
            .bind(txid)
            .fetch_optional(self.db)
            .await?;

        Ok(row.map(|r| r.into_table()))
    }

    async fn load_existing_outputs(&self, user_id: i64, txid: &str) -> Result<Vec<TableOutput>> {
        let rows: Vec<OutputRow> = Query::new(INTERNALIZE_EXISTING_OUTPUTS_SQL)
            .bind(user_id)
            .bind(txid)
            .fetch_all(self.db)
            .await?;

        Ok(rows.into_iter().map(|r| r.into_table()).collect())
    }

    /// The output specification `od`, whose insert wrote nothing, carrying
    /// the row that stands for its index: read as step 5 reads it, so the
    /// output is merged exactly as one found there. A row the schema's key
    /// holds and that read does not return is answered as the fault the
    /// insert itself gave.
    async fn standing_output(
        &self,
        user_id: i64,
        txid: &str,
        transaction_id: i64,
        mut od: OutputData,
    ) -> Result<OutputData> {
        let existing = self.load_existing_outputs(user_id, txid).await?;
        let row = existing
            .iter()
            .find(|o| o.vout == od.vout as i32)
            .ok_or_else(|| {
                Error::DatabaseError(format!(
                    "internalize: outputs holds a row at ({transaction_id}, {}, {user_id}) that is not read under {txid}",
                    od.vout
                ))
            })?;
        od.existing_output_id = Some(row.output_id);
        od.existing_basket_id = row.basket_id;
        od.existing_is_change = row.change;
        Ok(od)
    }

    /// Mark the internalizing user's own rows at each of the subject tx's
    /// consumed-input outpoints as spent (internalizeAction.ts
    /// markUserInputsSpent, :73-93, for the caller's rows; another user's
    /// row waits for the subject's checked proof). Returns the exact
    /// per-row transitions so `restore_internalized_inputs` can roll them
    /// back on every outcome but a take. Idempotent: already-unspendable rows and
    /// rows spent by a different tx are skipped. D1 has no transactions —
    /// best-effort sequential writes, matching this file's existing idiom;
    /// each write is individually guarded so a partial pass never produces
    /// an inconsistent row.
    async fn mark_internalized_inputs_spent(
        &self,
        user_id: i64,
        txid: &str,
        raw_tx: &[u8],
        now: chrono::DateTime<Utc>,
    ) -> Result<Vec<SpentInputTransition>> {
        // Coinbase / unparseable inputs are skipped by the parser; nothing
        // consumed ⇒ nothing to do (internalizeAction.ts:73-76).
        let outpoints = crate::monitor::parse_input_outpoints(raw_tx);
        if outpoints.is_empty() {
            return Ok(Vec::new());
        }

        let mut transitions: Vec<SpentInputTransition> = Vec::new();
        for (prev_txid, prev_vout) in outpoints {
            let rows: Vec<InputOutpointRow> = Query::new(INTERNALIZE_INPUT_ROWS_SQL)
                .bind(txid)
                .bind(prev_txid.as_str())
                .bind(prev_vout as i64)
                .bind(user_id)
                .fetch_all(self.db)
                .await?;

            for row in rows {
                let output_id = match row.output_id.map(|v| v as i64) {
                    Some(id) => id,
                    None => continue,
                };
                let decision = input_mark_decision(
                    row.spendable.map(|v| v != 0.0).unwrap_or(false),
                    row.spent_by.map(|v| v as i64),
                    row.user_tx_id.map(|v| v as i64),
                );
                let set_spent_by = match decision {
                    InputMarkDecision::Skip => continue,
                    InputMarkDecision::Mark { set_spent_by } => set_spent_by,
                };
                let meta = Query::new(INTERNALIZE_MARK_INPUT_SQL)
                    .bind(txid)
                    .bind(now)
                    .bind(output_id)
                    .bind(user_id)
                    .bind(txid)
                    .execute(self.db)
                    .await?;
                // changes == 0 ⇒ the write-time guard saw a state change
                // since the read (raced) — the row was NOT flipped by this
                // call, so it must not be restorable by this call.
                if meta.changes > 0 {
                    transitions.push(SpentInputTransition {
                        output_id,
                        set_spent_by,
                    });
                }
            }
        }
        Ok(transitions)
    }

    /// Revert the spendable→0 transitions performed by
    /// `mark_internalized_inputs_spent` (internalizeAction.ts
    /// restoreInputsToSpendable, :120-128). Called on every outcome of the
    /// post but a take. Undoes exactly what was changed: spendable=1 always;
    /// spent_by cleared only when the original transition stamped it. The
    /// SQL guards make a double restore a no-op and refuse to clobber a
    /// competing spend or resurrect a since-relinquished row.
    async fn restore_internalized_inputs(
        &self,
        transitions: &[SpentInputTransition],
        now: chrono::DateTime<Utc>,
    ) -> Result<()> {
        for t in transitions {
            match t.set_spent_by {
                Some(stamped_tx_id) => {
                    Query::new(INTERNALIZE_RESTORE_SPENT_BY_SQL)
                        .bind(now)
                        .bind(t.output_id)
                        .bind(stamped_tx_id)
                        .execute(self.db)
                        .await?;
                }
                None => {
                    Query::new(INTERNALIZE_RESTORE_SPENDABLE_SQL)
                        .bind(now)
                        .bind(t.output_id)
                        .execute(self.db)
                        .await?;
                }
            }
        }
        Ok(())
    }

    /// Create a proven_tx_req for broadcast tracking.
    /// Look up an existing proven_tx by txid and return its ID.
    async fn find_proven_tx_id(&self, txid: &str) -> Result<Option<i64>> {
        #[derive(Deserialize)]
        struct PtRow {
            proven_tx_id: Option<f64>,
        }
        let row: Option<PtRow> = Query::new("SELECT proven_tx_id FROM proven_txs WHERE txid = ?")
            .bind(txid)
            .fetch_optional(self.db)
            .await?;
        Ok(row.and_then(|r| r.proven_tx_id.map(|id| id as i64)))
    }

    /// Whether the request standing for the txid records a proof or a
    /// broadcaster's take (`STANDING_REQ_SQL`'s `proven`, `taken`).
    async fn standing_req_offers(&self, txid: &str) -> Result<bool> {
        #[derive(Deserialize)]
        struct OffersRow {
            standing: String,
        }
        let row: Option<OffersRow> = Query::new(STANDING_REQ_SQL)
            .bind(txid)
            .fetch_optional(self.db)
            .await?;
        Ok(row.is_some_and(|r| r.standing == "proven" || r.standing == "taken"))
    }

    /// Returns what the broadcast left: only `Sent` credits the payment.
    async fn create_proven_tx_req(
        &self,
        txid: &str,
        raw_tx: &[u8],
        input_beef: &BeefBlob<'_>,
        has_verified_proof: bool,
        transaction_id: i64,
    ) -> Result<PostOutcome> {
        #[derive(Deserialize)]
        struct StandingRow {
            standing: String,
            status: String,
        }

        let standing: Option<StandingRow> = Query::new(STANDING_REQ_SQL)
            .bind(txid)
            .fetch_optional(self.db)
            .await?;

        // A request standing for the txid answers a payment with no proof
        // when it records a proof, a broadcaster's take, or the network's
        // refusal; otherwise this call sends the transaction itself, below.
        if let Some(standing) = &standing {
            if has_verified_proof {
                return Ok(PostOutcome::Sent);
            }
            match standing.standing.as_str() {
                "proven" => return Ok(PostOutcome::Sent),
                "refused" => {
                    // The second source is asked once: a transaction the
                    // network holds is answered as one a broadcaster took,
                    // and its request is set in flight with the take.
                    if self.network_knows_txid(txid).await == NetworkWord::Knows {
                        let now = Utc::now();
                        let taken = Query::new(super::tracker_rule::RECORD_TAKEN_SQL)
                            .bind(now.to_rfc3339())
                            .bind("internalizeAction")
                            .bind(txid)
                            .execute(self.db)
                            .await;
                        written_after_take(txid, "the take", taken);
                        let moved = Query::new(STANDING_KNOWN_REQ_SQL)
                            .bind(now)
                            .bind(txid)
                            .execute(self.db)
                            .await;
                        written_after_take(txid, "the request's status", moved);
                        return Ok(PostOutcome::Sent);
                    }
                    worker::console_log!(
                        "internalize: {} refused; its broadcast request reads {}",
                        txid,
                        standing.status
                    );
                    return Ok(PostOutcome::Rejected(None));
                }
                _ => {}
            }
            // A refusal held on the standing request, with nothing credited:
            // this call's rows are held as that call's were, and it is
            // answered the same.
            if let Some(answer) = self
                .refusal_held_answer(REFUSAL_HELD_ON_NEW_ROW_SQL, txid, transaction_id)
                .await?
            {
                return Ok(PostOutcome::RefusalHeld(answer));
            }
            if standing.standing == "taken" {
                return Ok(PostOutcome::Sent);
            }
        }

        // Broadcast the FULL BEEF (not just raw_tx) to ensure ARC receives
        // the complete ancestor chain with their proofs. Broadcasting only the
        // raw tx causes the orphan-mempool problem: if any parent hasn't yet
        // propagated to a given miner's mempool, the child gets dropped into
        // the orphan pool and may be evicted before the parent arrives.
        //
        // This matches `bsv-wallet-toolbox-rs`'s broadcast intent — the full
        // BEEF contains raw_tx + parent raw_txs + merkle bumps, so miners can
        // validate the entire chain without needing their mempool to contain
        // the parents. See UNPROVEN-BACKLOG-DESIGN.md for the incident that
        // made this critical (2026-04-15 bulk cleanup of 805 stuck txs).
        //
        // A Rejected error means double-spend → reject the payment.
        // Permanent errors (DoubleSpend/InvalidTx) reject the payment.
        // ServiceError means transient failure -- monitor will retry.
        //
        // PROVEN TXS ARE NOT RE-BROADCAST (adversarial review H2): a payment
        // whose BUMP root was strict-verified against a real header is a
        // chain fact. Re-posting an old mined tx to ARC can come back
        // "missing inputs" (spent by ITSELF, past the cache window), which
        // maps to DoubleSpend/InvalidTx and used to de-credit a genuinely
        // mined payment with no proven_tx_req row for the canary to rescue.
        let mut queued = false;
        let broadcast_result = if has_verified_proof {
            Ok(crate::services::BroadcastResult {
                txid: txid.to_string(),
                tx_status: "proof-verified, broadcast skipped".to_string(),
                seen_on_network: true,
            })
        } else {
            match input_beef {
                // ARC is handed the BEEF behind the AtomicBEEF's prefix, as
                // bytes (`arc_beef_request`, bsv-stack-lean #63); Arcade, EF.
                BeefBlob::Inline(bytes) => {
                    self.broadcast
                        .broadcast_beef(&hex::encode(bytes), txid)
                        .await
                }
                // A BEEF at rest is never made whole to be posted (NL-7). The
                // subject the network already holds needs no broadcast; one it
                // does not know, or gives no answer for, is queued for the
                // monitor's send, its outputs held.
                BeefBlob::AtRest { .. } => {
                    if self.network_knows_txid(txid).await == NetworkWord::Knows {
                        Ok(crate::services::BroadcastResult {
                            txid: txid.to_string(),
                            tx_status: "known to the network, broadcast skipped".to_string(),
                            seen_on_network: true,
                        })
                    } else {
                        worker::console_log!(
                            "internalize: {} rests in R2 and the network does not know it; the broadcast is the monitor's",
                            txid
                        );
                        queued = true;
                        Err(crate::services::BroadcastError::ServiceError(
                            "a BEEF at rest is not posted from the request".to_string(),
                        ))
                    }
                }
            }
        };
        // Where the broadcaster gave no word that the network holds the
        // transaction, the second source is asked: known or mined is a take.
        let judged = match &broadcast_result {
            Ok(result) => result.seen_on_network,
            // Each asks the second source in its own arm below.
            Err(
                crate::services::BroadcastError::DoubleSpend(_)
                | crate::services::BroadcastError::InvalidTx(_),
            ) => true,
            Err(_) => queued,
        };
        let broadcast_result = if judged {
            broadcast_result
        } else if self.network_knows_txid(txid).await == NetworkWord::Knows {
            Ok(crate::services::BroadcastResult {
                txid: txid.to_string(),
                tx_status: "known to the network".to_string(),
                seen_on_network: true,
            })
        } else {
            broadcast_result.and_then(|_| {
                Err(crate::services::BroadcastError::ServiceError(
                    "sent, and not known to the network yet".to_string(),
                ))
            })
        };
        let mut policy_hint = None;
        let post = match broadcast_result {
            Err(_) if queued => PostOutcome::Queued,
            Ok(_result) => {
                // The network holds it (new or already known) -- proceed
                PostOutcome::Sent
            }
            Err(crate::services::BroadcastError::DoubleSpend(msg)) => {
                let msg = super::tracker_rule::kept_words(&msg);
                // Double-spend verdict from ARC. CHAIN-TRUTH GATE first
                // (review H2): an old-but-mined tx re-validated fresh can
                // come back "inputs missing/spent" — spent by ITSELF. Only
                // compensate when the network genuinely doesn't know the
                // txid; a known/mined tx proceeds as an accepted payment.
                match self.network_knows_txid(txid).await {
                    NetworkWord::Knows => {
                        worker::console_log!(
                            "internalize: ARC said double-spend for {} but the network knows it — treating as accepted",
                            txid
                        );
                        PostOutcome::Sent
                    }
                    // The second source gave no answer: the rows are held, as
                    // a transient fault's are, and the caller is answered the
                    // refusal; the monitor re-asks.
                    NetworkWord::Unavailable => PostOutcome::RefusalHeld(format!(
                        "Transaction {} rejected by network (double-spend): {}",
                        txid, msg
                    )),
                    NetworkWord::DoesNotKnow => {
                        return Ok(PostOutcome::Rejected(Some(OwnRefusal {
                            outcome: "doubleSpend",
                            detail: msg,
                        })))
                    }
                }
            }
            Err(crate::services::BroadcastError::InvalidTx(msg)) => {
                let msg = super::tracker_rule::kept_words(&msg);
                // Same chain-truth gate + compensation as the double-spend
                // arm (audit C1 + review H2).
                match self.network_knows_txid(txid).await {
                    NetworkWord::Knows => {
                        worker::console_log!(
                            "internalize: ARC said invalid-tx for {} but the network knows it — treating as accepted",
                            txid
                        );
                        PostOutcome::Sent
                    }
                    NetworkWord::Unavailable => PostOutcome::RefusalHeld(format!(
                        "Transaction {} rejected by network (invalid tx): {}",
                        txid, msg
                    )),
                    NetworkWord::DoesNotKnow => {
                        return Ok(PostOutcome::Rejected(Some(OwnRefusal {
                            outcome: "invalidTx",
                            detail: msg,
                        })))
                    }
                }
            }
            Err(crate::services::BroadcastError::ServiceError(_)) => {
                // No word that the network holds it: the outputs stay held.
                PostOutcome::Transient
            }
            Err(crate::services::BroadcastError::PolicyRefusal(refusal)) => {
                // B5 (#50): the instance's policy answer or conflict hint is a hint,
                // never invalidity ("an Arcade REJECTED is not necessarily terminal",
                // ts-stack@edf6e03 e2e/storage/README.md:113). No compensation; the
                // req is queued `unsent` with the hint so send_waiting re-announces it.
                policy_hint = Some(serde_json::json!({
                    "when": Utc::now().to_rfc3339(), "what": "internalizeBroadcastHint",
                    "outcome": refusal.outcome(), "words": refusal.hint_words(), "nextReaskMinutes": 5,
                }));
                PostOutcome::PolicyHeld
            }
        };

        let now = Utc::now();

        // raw_tx is NOT NULL in the schema AND always available here (we just
        // parsed it from the AtomicBEEF). Single-phase INSERT binds it
        // directly, matching reference semantics. input_beef is potentially
        // huge (AtomicBEEF of refund flows can be 100+ KB) — use two-phase
        // so R2 overflow works.
        // After a take, or with a checked proof, every write below is
        // best-effort: an error is logged and the call answers the take; the
        // caller's inputs stay spent.
        let taken = post == PostOutcome::Sent;
        let req_meta = Query::new(INTERNALIZE_INSERT_REQ_SQL)
            .bind(txid)
            .bind(if policy_hint.is_some() || post == PostOutcome::Queued {
                "unsent"
            } else {
                "unmined"
            })
            .bind(raw_tx)
            .bind(now)
            .bind(now)
            .execute(self.db)
            .await;
        let req_meta = if taken {
            written_after_take(txid, "the request", req_meta)
        } else {
            Some(req_meta?)
        };
        // `changes == 0`: a request for this txid stands, made by another
        // writer since the read above. It serves this call as it is, and its
        // BEEF is its writer's to store; what this call's broadcast left is
        // still what the caller is told.
        if let Some(req_meta) = req_meta.filter(|m| m.changes > 0) {
            let req_id = req_meta.last_row_id;

            let stored = match self
                .put_input_beef("proven_tx_reqs", req_id, input_beef)
                .await
            {
                Ok(ib_d1) => Query::new(
                    "UPDATE proven_tx_reqs SET input_beef = ?, updated_at = ? WHERE proven_tx_req_id = ?",
                )
                .bind(ib_d1)
                .bind(now)
                .bind(req_id)
                .execute(self.db)
                .await
                .map(|_| ()),
                Err(e) => Err(e),
            };
            if taken {
                written_after_take(txid, "the request's BEEF", stored);
            } else {
                stored?;
            }
        }
        if let Some(note) = policy_hint {
            super::tracker_rule::append_note(self.db, txid, note).await?;
        }
        if taken && !has_verified_proof {
            // This call's own send was taken: recorded on the request, and a
            // request that stood waiting on a send, with the rows waiting on
            // it, is now in flight, as the monitor's take leaves them.
            let recorded = Query::new(super::tracker_rule::RECORD_TAKEN_SQL)
                .bind(now.to_rfc3339())
                .bind("internalizeAction")
                .bind(txid)
                .execute(self.db)
                .await;
            written_after_take(txid, "the take", recorded);
            if standing.is_some() {
                let moved = Query::new(STANDING_TAKEN_REQ_SQL)
                    .bind(now)
                    .bind(txid)
                    .execute(self.db)
                    .await;
                written_after_take(txid, "the request's status", moved);
                let moved = Query::new(STANDING_TAKEN_TX_SQL)
                    .bind(now)
                    .bind(txid)
                    .execute(self.db)
                    .await;
                written_after_take(txid, "the waiting rows' status", moved);
            }
        } else if standing.is_some()
            && matches!(
                post,
                PostOutcome::Transient | PostOutcome::PolicyHeld | PostOutcome::Queued
            )
        {
            // No take: a standing `nosend` request is queued for the
            // monitor's send, as a request this call would have written is.
            Query::new(STANDING_QUEUED_REQ_SQL)
                .bind(now)
                .bind(txid)
                .execute(self.db)
                .await?;
        }
        if let PostOutcome::RefusalHeld(answer) = &post {
            // Best-effort: the caller's rows are held below whatever this
            // write returns.
            if let Err(e) = Query::new(RECORD_REFUSAL_HELD_SQL)
                .bind(now.to_rfc3339())
                .bind(answer.as_str())
                .bind(txid)
                .execute(self.db)
                .await
            {
                worker::console_error!(
                    "internalize: the held refusal of {} was not recorded on its request: {}",
                    txid,
                    e
                );
            }
        }

        Ok(post)
    }

    /// The answer of a refusal held on the request for `txid`, for the
    /// caller's row `transaction_id` (`refusal_held_answer_sql!`).
    async fn refusal_held_answer(
        &self,
        sql: &str,
        txid: &str,
        transaction_id: i64,
    ) -> Result<Option<String>> {
        #[derive(Deserialize)]
        struct AnswerRow {
            answer: Option<String>,
        }
        let row: Option<AnswerRow> = Query::new(sql)
            .bind(txid)
            .bind(transaction_id)
            .bind(transaction_id)
            .fetch_optional(self.db)
            .await?;
        Ok(row.and_then(|r| r.answer))
    }

    /// The second source's word on a txid the broadcaster refused: known,
    /// not known, or no answer (an error), which is a hold.
    async fn network_knows_txid(&self, txid: &str) -> NetworkWord {
        network_word(
            self.broadcast
                .get_status_for_txids(&[txid.to_string()])
                .await,
        )
    }

    /// Compensation for an internalize whose broadcast came back with a
    /// positive ARC reject (DoubleSpend/InvalidTx), the second source
    /// answering that it does not know the txid, AFTER the transaction and
    /// output rows were written (audit C1). D1 exposes no real transactions
    /// to roll back, so undo this call's credit explicitly:
    ///   * this call's transactions row → 'failed', unless it is
    ///     `completed` or carries a proof;
    ///   * that row's outputs → spendable=0, only while it reads `failed`.
    ///
    /// No row of another user is touched. Best-effort (errors logged, not
    /// propagated — the caller is already returning the reject).
    /// The refusal of an internalizeAction whose transaction was refused
    /// (`tx_refused_error`), its member read from the request for `txid`
    /// (`refusal_member`).
    async fn tx_refused(&self, txid: &str) -> Error {
        #[derive(Deserialize)]
        struct Row {
            status: Option<String>,
            outcome: Option<String>,
        }
        let row: Option<Row> = match Query::new(REFUSAL_OF_REQ_SQL)
            .bind(txid)
            .fetch_optional(self.db)
            .await
        {
            Ok(row) => row,
            Err(e) => {
                worker::console_error!("internalize: the refusal of {} was not read: {}", txid, e);
                None
            }
        };
        let member = refusal_member(
            row.as_ref().and_then(|r| r.status.as_deref()),
            row.as_ref().and_then(|r| r.outcome.as_deref()),
        );
        tx_refused_error(txid, member)
    }

    /// Has the monitor's recovery ask for the proof of `txid`
    /// (`LOOK_AGAIN_SQL`). It credits, offers and completes nothing; an error
    /// is logged, never answered.
    async fn ask_the_monitor_to_look(&self, txid: &str, raw_tx: &[u8]) {
        let now = Utc::now();
        if let Err(e) = Query::new(LOOK_AGAIN_SQL)
            .bind(txid)
            .bind(raw_tx)
            .bind(now)
            .bind(now)
            .execute(self.db)
            .await
        {
            worker::console_error!("internalize: {} not put to the monitor: {}", txid, e);
        }
    }

    async fn compensate_rejected_internalize(
        &self,
        txid: &str,
        raw_tx: &[u8],
        transaction_id: i64,
        user_id: i64,
        own: Option<&OwnRefusal>,
    ) {
        let now = Utc::now();
        let r1 = Query::new(COMPENSATE_FAIL_TX_SQL)
            .bind(now)
            .bind(transaction_id)
            .bind(user_id)
            .execute(self.db)
            .await;
        let r2 = Query::new(COMPENSATE_ZERO_OUTPUTS_SQL)
            .bind(now)
            .bind(transaction_id)
            .bind(user_id)
            .execute(self.db)
            .await;
        // Canary coverage (review H2c): the auto-unfail sweep JOINs on
        // proven_tx_reqs — without a row here, a wrong verdict would be
        // permanently invisible to self-correction. INSERT OR IGNORE keyed
        // on the txid uniqueness in practice (existing row = already
        // covered).
        let written = Query::new(COMPENSATE_REQ_SQL)
            .bind(txid)
            .bind(raw_tx)
            .bind(now)
            .bind(now)
            .bind(txid)
            .execute(self.db)
            .await;
        // The request this compensation wrote `invalid` keeps why: the
        // broadcaster's refusal of this call's own send, and the second
        // source's word that the network does not know it.
        if let (Ok(meta), Some(own)) = (&written, own) {
            if meta.changes > 0 {
                super::tracker_rule::record_refusal(
                    self.db,
                    super::tracker_rule::refusal_record(
                        &now.to_rfc3339(),
                        "internalizeAction",
                        own.outcome,
                        Some(&own.detail),
                        Some("unknown"),
                        txid,
                        "invalid",
                    ),
                )
                .await;
            }
        }
        if r1.is_err() || r2.is_err() {
            worker::console_error!(
                "internalize compensation for rejected txid={} incomplete: tx={:?} outputs={:?}",
                txid,
                r1.err().map(|e| e.to_string()),
                r2.err().map(|e| e.to_string())
            );
        } else {
            worker::console_log!(
                "internalize compensation: txid={} de-credited after network reject",
                txid
            );
        }
    }
}

// =============================================================================
// Helpers
// =============================================================================

/// Pure eligibility/transition decision for one row at a consumed outpoint
/// (internalizeAction.ts:86-93):
///   * `spendable == false` → Skip (idempotence — a prior mark, a live
///     createAction lock, or a relinquish already accounts for it);
///   * `spent_by` set to a DIFFERENT tx than the subject tx's id in the
///     row-owner's scope → Skip (competing spend recorded; never overwrite);
///   * `spent_by` already the subject tx → Mark, spendable only (this call
///     did not stamp it, so restore must not clear it);
///   * `spent_by` NULL → Mark, stamping `user_tx_id` when the row's user has
///     their own transactions row for the subject txid (None for foreign
///     users without one — their spent_by stays NULL).
fn input_mark_decision(
    spendable: bool,
    spent_by: Option<i64>,
    user_tx_id: Option<i64>,
) -> InputMarkDecision {
    if !spendable {
        return InputMarkDecision::Skip;
    }
    match spent_by {
        Some(existing) if user_tx_id != Some(existing) => InputMarkDecision::Skip,
        Some(_) => InputMarkDecision::Mark { set_spent_by: None },
        None => InputMarkDecision::Mark {
            set_spent_by: user_tx_id,
        },
    }
}

/// The `data.code` of an internalizeAction refused because its transaction
/// was refused.
pub(crate) const TX_REFUSED_CODE: &str = "ERR_TX_REFUSED";

/// The status of the request for a txid and the outcome its refusal record
/// keeps. Binds: txid.
const REFUSAL_OF_REQ_SQL: &str = "SELECT status, \
    CASE WHEN json_valid(history) THEN json_extract(history, '$.refusal.outcome') END AS outcome \
    FROM proven_tx_reqs WHERE txid = ?";

/// `data.refusal` of a refused transaction, from its request: the outcome
/// its refusal record keeps (`invalidTx`, `doubleSpend`, `aborted`); with no
/// record, `doubleSpend` for a request marked `doubleSpend`, else
/// `unrecorded`.
fn refusal_member(status: Option<&str>, outcome: Option<&str>) -> &'static str {
    match outcome {
        Some("invalidTx") => "invalidTx",
        Some("doubleSpend") => "doubleSpend",
        Some("aborted") => "aborted",
        _ if status == Some("doubleSpend") => "doubleSpend",
        _ => "unrecorded",
    }
}

/// `data.refusal` of a refusal held on the request, read from the held
/// answer's own words.
fn held_refusal_member(answer: &str) -> &'static str {
    if answer.contains("rejected by network (double-spend)") {
        "doubleSpend"
    } else if answer.contains("rejected by network (invalid tx)") {
        "invalidTx"
    } else {
        "unrecorded"
    }
}

/// The answer of an internalizeAction whose transaction was refused, after
/// the payment is stored: the first sentence says what holds for its
/// `data.refusal` (`member`) and names no refuser, because the outcome is
/// written from a broadcaster's word and from this server's own findings
/// alike; the second is the same for each, since a caller does the same in
/// each case. The words a broadcaster gave stay on the request.
pub fn tx_refused_error(txid: &str, member: &str) -> Error {
    let what = match member {
        "invalidTx" | "doubleSpend" => {
            format!("Transaction {txid} was refused at this time.")
        }
        "aborted" => format!(
            "The sending of transaction {txid} was ended here before the network was known to \
             take it."
        ),
        _ => format!(
            "Transaction {txid} is not taken at this time, and this answer carries no reason."
        ),
    };
    Error::Refused {
        message: format!(
            "{what} The payment is on record and may still be credited: present the same \
             payment again, and do not pay a second time."
        ),
        data: serde_json::json!({ "code": TX_REFUSED_CODE, "txid": txid, "refusal": member }),
    }
}

/// The answer of an internalizeAction whose transaction the network is not
/// known to hold yet: not judged, in the shape every payment this server does
/// not judge is answered in ([`crate::beef_at_rest::NOT_JUDGED_CODE`], `cause`
/// `other`). The payment is on record, held without credit.
pub fn network_not_known_error(txid: &str) -> Error {
    Error::Refused {
        message: format!(
            "Transaction {txid} is not judged: the network is not known to hold it yet. The \
             payment is on record and is not credited: present the same payment again, and do \
             not pay a second time."
        ),
        data: serde_json::json!({
            "code": crate::beef_at_rest::NOT_JUDGED_CODE, "cause": crate::node_word::OTHER,
            "txid": txid, "input": null,
        }),
    }
}

/// A refusal held on the request (`words`), answered with its member.
fn held_refused(txid: &str, words: &str) -> Error {
    tx_refused_error(txid, held_refusal_member(words))
}

fn validate_merge_status(status: &TransactionStatus) -> Result<()> {
    match status {
        // 'sending' accepted per 2.4.0 (internalizeAction.ts:327) — our M2
        // delayed-commit design parks queued txs at 'sending', so rejecting
        // it here would bounce legitimate payment merges onto our own
        // in-flight transactions.
        TransactionStatus::Completed
        | TransactionStatus::Unproven
        | TransactionStatus::NoSend
        | TransactionStatus::Sending => Ok(()),
        _ => Err(Error::ValidationError(format!(
            "Target transaction of internalizeAction has invalid status: {:?}",
            status
        ))),
    }
}

/// Generate a simple UUID v4 without pulling in the uuid crate.
/// A new action's `reference`: twelve random bytes in base64, as the
/// reference's storage writes it (`randomBytesBase64(12)`,
/// `createAction.ts:802` at ts-stack 57c5f13) and as the reference's wallet
/// requires it back (`validateAbortActionArgs`, a base64 text). A reference
/// written before 0.8.0 is a UUID text and is still read as any text.
pub(crate) fn generate_reference() -> String {
    use base64::Engine;
    let mut bytes = [0u8; 12];
    getrandom::getrandom(&mut bytes)
        .expect("getrandom failed — cannot generate secure random bytes");
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(test)]
pub(crate) fn generate_uuid() -> String {
    use getrandom::getrandom;
    let mut bytes = [0u8; 16];
    getrandom(&mut bytes).expect("getrandom failed — cannot generate secure random bytes");
    // Set version (4) and variant (RFC 4122)
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // =========================================================================
    // The inline form's proof word for a subject of 64 bytes
    // =========================================================================

    /// A 64-byte subject carried by a BUMP of its own, its parent along (the
    /// parent proven by a one-leaf BUMP): the inline form's word is "no
    /// proof", whether or not a BUMP is found for the subject.
    /// An inline BEEF entry under a format byte other than 0, 1 or 2 is
    /// refused (docs/DIVERGENCES.md row 21); the same entry under 0 is read.
    #[test]
    fn an_inline_format_byte_other_than_0_1_2_is_refused() {
        let raw: Vec<u8> = [
            &1u32.to_le_bytes()[..],
            &[1],
            &[7u8; 32],
            &0u32.to_le_bytes(),
            &[0],
            &u32::MAX.to_le_bytes(),
            &[1],
            &1000u64.to_le_bytes(),
            &[1, 0x51],
            &0u32.to_le_bytes(),
        ]
        .concat();
        let id: Vec<u8> = bsv_sdk::sha256d(&raw).to_vec();
        let atomic = |format: u8| -> Vec<u8> {
            [
                &0x0101_0101u32.to_le_bytes()[..],
                &id,
                &0xefbe_0002u32.to_le_bytes(),
                &[0, 1, format],
                &raw,
            ]
            .concat()
        };
        assert!(parse_inline_beef(&atomic(0)).is_ok());
        for format in [3u8, 4, 0x7f, 0xff] {
            let e = parse_inline_beef(&atomic(format)).expect_err("refused");
            assert!(
                e.to_string().contains("Failed to parse AtomicBEEF"),
                "{format}: {e}"
            );
        }
    }

    #[test]
    fn a_reference_is_twelve_random_bytes_in_base64() {
        use base64::Engine;
        let a = generate_reference();
        let b = generate_reference();
        assert_ne!(a, b);
        assert_eq!(a.len(), 16);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&a)
            .expect("base64");
        assert_eq!(bytes.len(), 12);
    }

    #[test]
    fn a_64_byte_subject_found_in_a_bump_has_no_proof_inline() {
        use bsv_sdk::primitives::sha256d;
        let mut parent = vec![1, 0, 0, 0, 1];
        parent.extend_from_slice(&[0xaa; 32]);
        parent.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 2]);
        for _ in 0..2 {
            parent.extend_from_slice(&1000u64.to_le_bytes());
            parent.extend_from_slice(&[1, 0x51]);
        }
        parent.extend_from_slice(&[0, 0, 0, 0]);
        let parent_id = sha256d(&parent);
        let mut subject = vec![1, 0, 0, 0, 1];
        subject.extend_from_slice(&parent_id);
        subject.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
        subject.extend_from_slice(&1000u64.to_le_bytes());
        subject.extend_from_slice(&[4, 0x51, 0x61, 0x61, 0x61, 0, 0, 0, 0]);
        assert_eq!(subject.len(), 64);
        let subject_id = sha256d(&subject);
        // BUMPs: the parent's at 800000 (one leaf), the subject's at 800002
        // (the subject at offset 0, a sibling at offset 1).
        let mut beef = vec![1, 1, 1, 1];
        beef.extend_from_slice(&subject_id);
        beef.extend_from_slice(&0xefbe_0002u32.to_le_bytes());
        beef.push(2);
        beef.extend_from_slice(&[0xfe, 0x00, 0x35, 0x0c, 0x00, 1, 1, 0, 2]);
        beef.extend_from_slice(&parent_id);
        beef.extend_from_slice(&[0xfe, 0x02, 0x35, 0x0c, 0x00, 1, 2, 0, 2]);
        beef.extend_from_slice(&subject_id);
        beef.extend_from_slice(&[1, 0]);
        beef.extend_from_slice(&[0x5a; 32]);
        beef.extend_from_slice(&[2, 1, 0]);
        beef.extend_from_slice(&parent);
        beef.extend_from_slice(&[1, 1]);
        beef.extend_from_slice(&subject);

        let beef = parse_inline_beef(&beef).expect("parsed");
        let txid = beef.atomic_txid.expect("atomic");
        let raw_tx = beef
            .find_txid(txid)
            .and_then(|e| e.tx())
            .unwrap()
            .to_binary();
        assert_eq!(raw_tx, subject);
        // The library answers a 64-byte entry's proof words through the
        // rule itself (from bsv-rs 0.8.16): no BUMP is found for it.
        assert!(
            beef.find_bump(txid).is_none(),
            "a 64-byte entry is answered as an unproven one"
        );
        // And this door's word does not rest on that answer.
        for found in [false, true] {
            assert!(!crate::beef_at_rest::bump_proves_subject(&raw_tx, found));
        }
    }

    // =========================================================================
    // validate_merge_status
    // =========================================================================

    #[test]
    fn test_validate_merge_status_completed_ok() {
        assert!(validate_merge_status(&TransactionStatus::Completed).is_ok());
    }

    #[test]
    fn test_validate_merge_status_unproven_ok() {
        assert!(validate_merge_status(&TransactionStatus::Unproven).is_ok());
    }

    #[test]
    fn test_validate_merge_status_nosend_ok() {
        assert!(validate_merge_status(&TransactionStatus::NoSend).is_ok());
    }

    #[test]
    fn test_validate_merge_status_unsigned_rejected() {
        let result = validate_merge_status(&TransactionStatus::Unsigned);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_merge_status_unprocessed_rejected() {
        let result = validate_merge_status(&TransactionStatus::Unprocessed);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_merge_status_sending_accepted() {
        // 2.4.0 parity (internalizeAction.ts:327): 'sending' is a legal
        // merge target — our delayed txs park there (M2), so rejecting it
        // bounced payment merges onto our own in-flight transactions.
        let result = validate_merge_status(&TransactionStatus::Sending);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_merge_status_failed_rejected() {
        let result = validate_merge_status(&TransactionStatus::Failed);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_merge_status_nonfinal_rejected() {
        let result = validate_merge_status(&TransactionStatus::NonFinal);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_merge_status_unfail_rejected() {
        let result = validate_merge_status(&TransactionStatus::Unfail);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_merge_status_error_message_contains_status() {
        let result = validate_merge_status(&TransactionStatus::Failed);
        match result {
            Err(Error::ValidationError(msg)) => {
                assert!(
                    msg.contains("invalid status"),
                    "Error message should mention 'invalid status': {}",
                    msg
                );
                assert!(
                    msg.contains("Failed"),
                    "Error message should mention the status name: {}",
                    msg
                );
            }
            _ => panic!("Expected ValidationError"),
        }
    }

    // =========================================================================
    // generate_uuid — comprehensive tests
    // =========================================================================

    #[test]
    fn test_uuid_format_8_4_4_4_12() {
        let uuid = generate_uuid();
        let parts: Vec<&str> = uuid.split('-').collect();
        assert_eq!(
            parts.len(),
            5,
            "UUID should have 5 dash-separated parts: {}",
            uuid
        );
        assert_eq!(parts[0].len(), 8);
        assert_eq!(parts[1].len(), 4);
        assert_eq!(parts[2].len(), 4);
        assert_eq!(parts[3].len(), 4);
        assert_eq!(parts[4].len(), 12);
    }

    #[test]
    fn test_uuid_total_length_36() {
        let uuid = generate_uuid();
        assert_eq!(uuid.len(), 36);
    }

    #[test]
    fn test_uuid_only_hex_and_dashes() {
        let uuid = generate_uuid();
        for (i, c) in uuid.chars().enumerate() {
            match i {
                8 | 13 | 18 | 23 => assert_eq!(c, '-', "Expected dash at position {}", i),
                _ => assert!(
                    c.is_ascii_hexdigit(),
                    "Expected hex digit at position {}, got '{}'",
                    i,
                    c
                ),
            }
        }
    }

    #[test]
    fn test_uuid_lowercase_hex() {
        let uuid = generate_uuid();
        let hex_only: String = uuid.chars().filter(|c| *c != '-').collect();
        assert_eq!(
            hex_only,
            hex_only.to_lowercase(),
            "UUID should use lowercase hex"
        );
    }

    #[test]
    fn test_uuid_version_4() {
        let uuid = generate_uuid();
        // Character at position 14 (0-indexed) is the version nibble
        let version = uuid.chars().nth(14).unwrap();
        assert_eq!(version, '4', "Version nibble must be 4, got '{}'", version);
    }

    #[test]
    fn test_uuid_variant_rfc4122() {
        let uuid = generate_uuid();
        // Character at position 19 (0-indexed) is the variant nibble
        let variant = uuid.chars().nth(19).unwrap();
        assert!(
            "89ab".contains(variant),
            "Variant nibble must be 8/9/a/b (RFC 4122), got '{}'",
            variant
        );
    }

    #[test]
    fn test_uuid_not_all_zeros() {
        // CRITICAL TEST: getrandom(&mut bytes).unwrap_or_default() silently produces
        // all-zero bytes on failure. After version/variant masking this becomes:
        // "00000000-0000-4000-8000-000000000000"
        let zero_uuid = "00000000-0000-4000-8000-000000000000";
        let uuid = generate_uuid();
        assert_ne!(
            uuid, zero_uuid,
            "UUID is the all-zeros sentinel value — getrandom likely failed silently"
        );
    }

    #[test]
    fn test_uuid_multiple_calls_produce_different_values() {
        // Probabilistic but effective: 10 UUIDs should all be unique
        let uuids: Vec<String> = (0..10).map(|_| generate_uuid()).collect();
        let unique: std::collections::HashSet<&String> = uuids.iter().collect();
        assert_eq!(
            unique.len(),
            uuids.len(),
            "UUIDs should be unique: {:?}",
            uuids
        );
    }

    #[test]
    fn test_uuid_version_and_variant_stable_across_many() {
        // Version 4 and RFC 4122 variant must hold for every generated UUID
        for _ in 0..100 {
            let uuid = generate_uuid();
            let v = uuid.chars().nth(14).unwrap();
            let var = uuid.chars().nth(19).unwrap();
            assert_eq!(v, '4');
            assert!("89ab".contains(var));
        }
    }

    // =========================================================================
    // Constants
    // =========================================================================

    #[test]
    fn test_protocol_constants() {
        assert_eq!(WALLET_PAYMENT_PROTOCOL, "wallet payment");
        assert_eq!(BASKET_INSERTION_PROTOCOL, "basket insertion");
    }

    // =========================================================================
    // The merge-guard ASYMMETRY pin (dkls23 #180 fix-c vs the 2026-07-08
    // resurrection incident) — the two existing-output merge UPDATEs must
    // carry DIFFERENT guards, and a refactor must not symmetrize them:
    //   • wallet payment: relinquished-but-never-createAction-consumed rows
    //     (basket NULL, spent_by NULL) MAY be re-credited — the owned-coin
    //     reclaim path (TS reference merges unconditionally).
    //   • basket insertion: STRICT basket_id IS NOT NULL — its consumers (bj
    //     hands) spend via client-built txs the server never sees, so
    //     spent_by NULL does NOT mean unspent there; relaxing it re-opens
    //     the measured double-spend resurrection.
    // Pinned against the compiled source so the guard can't drift silently.
    // =========================================================================

    #[test]
    fn test_merge_guard_asymmetry_pin() {
        let src = include_str!("internalize_action.rs");
        // concat! keeps these literals from matching THEMSELVES in the included source (the
        // reviewer-caught vacuous-pin trap): each assertion can only match the real SQL.
        let relaxed = concat!(
            "WHERE output_id = ? AND (basket_id IS NOT ",
            "NULL OR spent_by IS NULL)"
        );
        // The strict guard, followed by the clause that keeps a held row in
        // what the monitor frees.
        let strict = concat!(
            "WHERE output_id = ? AND basket_id IS NOT ",
            "NULL\n                              AND NOT (? IS NULL AND spendable = 0"
        );
        assert_eq!(
            src.matches(relaxed).count(),
            1,
            "the wallet-payment merge lost its #180 fix-c reclaim clause \
             (relinquished-but-unspent rows must be re-creditable) — or the \
             clause spread beyond the ONE wallet-payment head"
        );
        assert_eq!(
            src.matches(strict).count(),
            1,
            "the basket-insertion merge lost its STRICT anti-resurrection \
             guard (the 2026-07-08 incident class — do NOT relax it), or a \
             second head went strict (a guard SWAP would be invisible here \
             without the exact-count pins)"
        );
        // Head-BINDING (a guard SWAP passes both counts): each clause must sit inside ITS
        // protocol's merge arm. The merge-loop arms are the LAST occurrences (the earlier ones
        // are the validation passes); rfind + the concat-split literals keep this test's own
        // text out of the search.
        let wp_arm = src
            .rfind(concat!("WALLET_PAYMENT_", "PROTOCOL => {"))
            .expect("wallet-payment merge arm");
        let bi_arm = src
            .rfind(concat!("BASKET_INSERTION_", "PROTOCOL => {"))
            .expect("basket-insertion merge arm");
        let relaxed_at = src.find(relaxed).expect("relaxed clause");
        let strict_at = src.find(strict).expect("strict clause");
        assert!(
            wp_arm < relaxed_at && relaxed_at < bi_arm && bi_arm < strict_at,
            "guard/head binding broken: the relaxed clause must live in the \
             wallet-payment merge arm and the strict clause in the \
             basket-insertion merge arm (positions wp_arm={wp_arm} \
             relaxed={relaxed_at} bi_arm={bi_arm} strict={strict_at})"
        );
    }

    // =========================================================================
    // #22 — spent-input marking: real-SQLite harness (monitor.rs g5 pattern).
    // The ACTUAL migrations + the ACTUAL SQL consts against an in-memory DB
    // (D1 is SQLite; semantics match), driven by the ACTUAL pure decision fn
    // — the same read → decide → guarded-write sequence as
    // mark_internalized_inputs_spent / restore_internalized_inputs.
    // =========================================================================

    /// The subject (internalized) tx in the fixtures.
    const I22_SUBJECT_TXID: &str = "cc01";
    /// Its consumed-input outpoints (what parse_input_outpoints would yield).
    /// dd01:0 has no storage rows anywhere — the foreign-outpoint no-op case.
    const I22_OUTPOINTS: &[(&str, i64)] = &[("aa01", 0), ("aa01", 1), ("aa02", 0), ("dd01", 0)];

    /// Fixture map (output_id → role):
    ///   1  user 1 (internalizer), aa01:0, spendable=1, free
    ///        → owned candidate: spent_by must become 10 (user 1's cc01 row)
    ///   2  user 2, aa01:0, spendable=1, free; user 2 has NO cc01 record
    ///        → cross-user flip: spendable=0 only, spent_by stays NULL
    ///   3  user 3, aa01:0, spendable=1, free; user 3 HAS a cc01 record (12)
    ///        → cross-user flip stamped with THEIR tx id 12, never 10 (H3)
    ///   4  user 1, aa01:1, spendable=0, spent_by=3 (live createAction lock)
    ///        → competing spend: untouched, never overwritten
    ///   5  user 1, aa02:0, spendable=0, free
    ///        → already unspendable: skipped (idempotence), never restored
    ///   6  user 1, aa02:5, spendable=1, free
    ///        → NOT a consumed outpoint: untouched by mark AND restore
    fn i22_db() -> rusqlite::Connection {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!("../../migrations/0001_initial.sql"))
            .unwrap();
        conn.execute_batch(include_str!("../../migrations/0002_add_indexes.sql"))
            .unwrap();
        conn.execute_batch(include_str!(
            "../../migrations/0003_add_output_reservations.sql"
        ))
        .unwrap();

        conn.execute_batch(
            r#"
            INSERT INTO users (user_id, identity_key) VALUES (1, '02aa'), (2, '02bb'), (3, '02cc');
            INSERT INTO output_baskets (basket_id, user_id, name)
            VALUES (10, 1, 'default'), (20, 2, 'default'), (30, 3, 'default');

            INSERT INTO transactions (transaction_id, user_id, status, reference, is_outgoing, description, txid)
            VALUES
              (1,  1, 'completed', 'r1',  0, 'fund aa01 (user 1)',   'aa01'),
              (2,  2, 'completed', 'r2',  0, 'fund aa01 (user 2)',   'aa01'),
              (3,  1, 'completed', 'r3',  1, 'competing spender',    'bb01'),
              (4,  1, 'completed', 'r4',  0, 'fund aa02 (user 1)',   'aa02'),
              (5,  3, 'completed', 'r5',  0, 'fund aa01 (user 3)',   'aa01'),
              (10, 1, 'unproven',  'r10', 0, 'subject (user 1)',     'cc01'),
              (12, 3, 'unproven',  'r12', 0, 'subject (user 3)',     'cc01');

            INSERT INTO outputs (output_id, user_id, transaction_id, basket_id, spendable, change, vout, satoshis,
                                 provided_by, purpose, type, txid, spent_by)
            VALUES
              (1, 1, 1, 10, 1, 1, 0, 1000, 'storage', 'change', 'P2PKH', 'aa01', NULL),
              (2, 2, 2, 20, 1, 1, 0, 2000, 'storage', 'change', 'P2PKH', 'aa01', NULL),
              (3, 3, 5, 30, 1, 1, 0, 3000, 'storage', 'change', 'P2PKH', 'aa01', NULL),
              (4, 1, 1, 10, 0, 1, 1, 4000, 'storage', 'change', 'P2PKH', 'aa01', 3),
              (5, 1, 4, 10, 0, 1, 0, 5000, 'storage', 'change', 'P2PKH', 'aa02', NULL),
              (6, 1, 4, 10, 1, 1, 5, 6000, 'storage', 'change', 'P2PKH', 'aa02', NULL);
            "#,
        )
        .unwrap();
        conn
    }

    /// The internalizing user of the #22 fixtures.
    const I22_USER: i64 = 1;

    /// Native mirror of mark_internalized_inputs_spent for the fixtures'
    /// internalizer (user 1).
    fn i22_mark(conn: &rusqlite::Connection) -> Vec<SpentInputTransition> {
        mark_inputs_for(conn, I22_USER, I22_SUBJECT_TXID, I22_OUTPOINTS)
    }

    /// Native mirror of mark_internalized_inputs_spent: the real SELECT →
    /// the real decision fn → the real guarded UPDATE, for the rows of
    /// `user` alone, recording transitions only when the write changed the
    /// row.
    fn mark_inputs_for(
        conn: &rusqlite::Connection,
        user: i64,
        subject: &str,
        outpoints: &[(&str, i64)],
    ) -> Vec<SpentInputTransition> {
        let mut transitions = Vec::new();
        for (prev_txid, prev_vout) in outpoints {
            let rows: Vec<(i64, bool, Option<i64>, Option<i64>)> = {
                let mut stmt = conn.prepare(INTERNALIZE_INPUT_ROWS_SQL).unwrap();
                let rows = stmt
                    .query_map(
                        rusqlite::params![subject, prev_txid, prev_vout, user],
                        |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, i64>(1)? != 0,
                                r.get(2)?,
                                r.get(3)?,
                            ))
                        },
                    )
                    .unwrap()
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .unwrap();
                rows
            };
            for (output_id, spendable, spent_by, user_tx_id) in rows {
                let set_spent_by = match input_mark_decision(spendable, spent_by, user_tx_id) {
                    InputMarkDecision::Skip => continue,
                    InputMarkDecision::Mark { set_spent_by } => set_spent_by,
                };
                let changes = conn
                    .execute(
                        INTERNALIZE_MARK_INPUT_SQL,
                        rusqlite::params![subject, "t-mark", output_id, user, subject],
                    )
                    .unwrap();
                if changes > 0 {
                    transitions.push(SpentInputTransition {
                        output_id,
                        set_spent_by,
                    });
                }
            }
        }
        transitions
    }

    /// Native mirror of restore_internalized_inputs.
    fn i22_restore(conn: &rusqlite::Connection, transitions: &[SpentInputTransition]) {
        for t in transitions {
            match t.set_spent_by {
                Some(stamped) => {
                    conn.execute(
                        INTERNALIZE_RESTORE_SPENT_BY_SQL,
                        rusqlite::params!["t-restore", t.output_id, stamped],
                    )
                    .unwrap();
                }
                None => {
                    conn.execute(
                        INTERNALIZE_RESTORE_SPENDABLE_SQL,
                        rusqlite::params!["t-restore", t.output_id],
                    )
                    .unwrap();
                }
            }
        }
    }

    fn i22_row(conn: &rusqlite::Connection, output_id: i64) -> (i64, Option<i64>) {
        conn.query_row(
            "SELECT spendable, spent_by FROM outputs WHERE output_id = ?",
            [output_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    }

    /// audit.rs Case A: spendable=1 AND spent_by set is a flagged
    /// contradiction — no path here may ever produce it.
    fn i22_assert_no_case_a(conn: &rusqlite::Connection) {
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM outputs WHERE spendable = 1 AND spent_by IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            n, 0,
            "audit Case A produced (spendable=1 with spent_by set)"
        );
    }

    #[test]
    fn test_i22_owned_input_marked_spent() {
        // (a) The internalizing user's own consumed coin: spendable=0 and
        // spent_by = the subject tx's transaction_id in THEIR scope (10).
        let conn = i22_db();
        let transitions = i22_mark(&conn);
        assert_eq!(i22_row(&conn, 1), (0, Some(10)));
        assert!(transitions.contains(&SpentInputTransition {
            output_id: 1,
            set_spent_by: Some(10)
        }));
        i22_assert_no_case_a(&conn);
    }

    #[test]
    fn test_i22_foreign_outpoint_and_unrelated_rows_noop() {
        // (b) dd01:0 has no rows → contributes nothing; rows at outpoints
        // the tx does not consume (output 6) are untouched, and so are the
        // rows of users 2 and 3 at aa01:0. Exactly the internalizer's one
        // eligible row transitions — nothing else.
        let conn = i22_db();
        let transitions = i22_mark(&conn);
        let mut flipped: Vec<i64> = transitions.iter().map(|t| t.output_id).collect();
        flipped.sort_unstable();
        assert_eq!(flipped, vec![1]);
        assert_eq!(i22_row(&conn, 2), (1, None));
        assert_eq!(i22_row(&conn, 3), (1, None));
        assert_eq!(i22_row(&conn, 6), (1, None));
    }

    #[test]
    fn test_i22_competing_spend_never_overwritten() {
        // (c) A row a live createAction locked (spendable=0, spent_by=3)
        // is skipped by the decision fn AND refused by the SQL guard even
        // when driven directly (defense in depth against races).
        let conn = i22_db();
        let transitions = i22_mark(&conn);
        assert_eq!(i22_row(&conn, 4), (0, Some(3)));
        assert!(!transitions.iter().any(|t| t.output_id == 4));

        // Direct guarded UPDATE against the locked row: no-op.
        let changes = conn
            .execute(
                INTERNALIZE_MARK_INPUT_SQL,
                rusqlite::params![
                    I22_SUBJECT_TXID,
                    "t-direct",
                    4i64,
                    I22_USER,
                    I22_SUBJECT_TXID
                ],
            )
            .unwrap();
        assert_eq!(changes, 0);

        // Anomalous Case-A pre-state (spendable=1 with a FOREIGN spent_by —
        // audit's job to flag, never ours to compound): both layers skip it.
        conn.execute_batch(
            "INSERT INTO outputs (output_id, user_id, transaction_id, basket_id, spendable, change,
                                  vout, satoshis, provided_by, purpose, type, txid, spent_by)
             VALUES (7, 2, 2, 20, 1, 1, 1, 7000, 'storage', 'change', 'P2PKH', 'aa01', 2)",
        )
        .unwrap();
        let transitions = i22_mark(&conn);
        assert!(transitions.is_empty()); // everything else already marked
        assert_eq!(i22_row(&conn, 7), (1, Some(2)));
        let changes = conn
            .execute(
                INTERNALIZE_MARK_INPUT_SQL,
                rusqlite::params![I22_SUBJECT_TXID, "t-direct", 7i64, 2i64, I22_SUBJECT_TXID],
            )
            .unwrap();
        assert_eq!(changes, 0);
        // Driven directly at another user's row under the internalizer's id:
        // the statement's own user guard refuses it.
        let changes = conn
            .execute(
                INTERNALIZE_MARK_INPUT_SQL,
                rusqlite::params![
                    I22_SUBJECT_TXID,
                    "t-direct",
                    2i64,
                    I22_USER,
                    I22_SUBJECT_TXID
                ],
            )
            .unwrap();
        assert_eq!(changes, 0);
        assert_eq!(i22_row(&conn, 2), (1, None));
    }

    #[test]
    fn test_i22_cross_user_semantics() {
        // (d) The call writes no row of another user. The spend reaches
        // every user's row at the store of the subject's checked proof
        // (monitor::PROOF_MARK_SPENT_INPUT_SQL): a user without their own
        // record of the subject tx gets spendable=0 only (spent_by must
        // reference THEIR transactions); a user WITH their own record gets
        // THEIR transaction_id — never the internalizer's (review H3).
        let conn = i22_db();
        let transitions = i22_mark(&conn);
        assert_eq!(i22_row(&conn, 2), (1, None));
        assert_eq!(i22_row(&conn, 3), (1, None));
        assert!(!transitions
            .iter()
            .any(|t| t.output_id == 2 || t.output_id == 3));
        for (prev_txid, prev_vout) in I22_OUTPOINTS {
            conn.execute(
                crate::monitor::PROOF_MARK_SPENT_INPUT_SQL,
                rusqlite::params![
                    I22_SUBJECT_TXID,
                    "t-proof",
                    prev_txid,
                    prev_vout,
                    I22_SUBJECT_TXID
                ],
            )
            .unwrap();
        }
        assert_eq!(i22_row(&conn, 1), (0, Some(10)));
        assert_eq!(i22_row(&conn, 2), (0, None));
        assert_eq!(i22_row(&conn, 3), (0, Some(12)));
        assert_eq!(i22_row(&conn, 4), (0, Some(3))); // a competing lock intact
        assert_eq!(i22_row(&conn, 6), (1, None)); // not an outpoint the bytes spend
        i22_assert_no_case_a(&conn);
    }

    #[test]
    fn test_i22_restore_reverses_exact_transitions() {
        // (e) Restore undoes exactly what mark did: same-user rows get
        // spendable=1 + spent_by cleared; cross-user spendable-only rows
        // get spendable=1 only; untouched rows stay untouched.
        let conn = i22_db();
        let transitions = i22_mark(&conn);
        i22_restore(&conn, &transitions);
        assert_eq!(i22_row(&conn, 1), (1, None));
        assert_eq!(i22_row(&conn, 2), (1, None));
        assert_eq!(i22_row(&conn, 3), (1, None));
        assert_eq!(i22_row(&conn, 4), (0, Some(3))); // competing lock intact
        assert_eq!(i22_row(&conn, 6), (1, None)); // unrelated row intact
        i22_assert_no_case_a(&conn);
    }

    #[test]
    fn test_i22_restore_never_resurrects_unflipped_or_moved_rows() {
        // (f) Restore touches ONLY rows this call flipped, and refuses rows
        // whose state moved underneath it.
        let conn = i22_db();
        let transitions = i22_mark(&conn);

        // Row 5 was already unspendable before the call — no transition, so
        // restore must not resurrect it.
        assert!(!transitions.iter().any(|t| t.output_id == 5));

        // Row 1: a competitor overwrote our spent_by stamp in the window —
        // the spent_by = <stamped> guard refuses to clobber it.
        conn.execute_batch("UPDATE outputs SET spent_by = 3 WHERE output_id = 1")
            .unwrap();

        i22_restore(&conn, &transitions);
        assert_eq!(i22_row(&conn, 1), (0, Some(3)));
        assert_eq!(i22_row(&conn, 5), (0, None)); // never resurrected
        i22_assert_no_case_a(&conn);

        // A spendable-only flip (the row already named the subject) that the
        // monitor re-stamped in the window: the spent_by IS NULL guard
        // refuses (re-enabling would mint Case A).
        let conn = i22_db();
        conn.execute_batch("UPDATE outputs SET spent_by = 10 WHERE output_id = 1")
            .unwrap();
        let transitions = i22_mark(&conn);
        assert_eq!(
            transitions,
            vec![SpentInputTransition {
                output_id: 1,
                set_spent_by: None
            }]
        );
        conn.execute_batch("UPDATE outputs SET spent_by = 3 WHERE output_id = 1")
            .unwrap();
        i22_restore(&conn, &transitions);
        assert_eq!(i22_row(&conn, 1), (0, Some(3)));

        // Relinquished in the window — the basket_id guard refuses (a GONE
        // row stays GONE, abort_action G5 idiom).
        let conn = i22_db();
        let transitions = i22_mark(&conn);
        conn.execute_batch("UPDATE outputs SET basket_id = NULL WHERE output_id = 1")
            .unwrap();
        i22_restore(&conn, &transitions);
        assert_eq!(i22_row(&conn, 1), (0, Some(10)));
        i22_assert_no_case_a(&conn);
    }

    #[test]
    fn test_i22_double_restore_harmless() {
        // Restore twice: the second pass is a pure no-op (spent_by already
        // NULL fails the Some-arm guard; the None-arm re-write is
        // idempotent), and a lock acquired between restores survives.
        let conn = i22_db();
        let transitions = i22_mark(&conn);
        i22_restore(&conn, &transitions);
        let after_first: Vec<(i64, Option<i64>)> = (1..=6).map(|id| i22_row(&conn, id)).collect();
        i22_restore(&conn, &transitions);
        let after_second: Vec<(i64, Option<i64>)> = (1..=6).map(|id| i22_row(&conn, id)).collect();
        assert_eq!(after_first, after_second);

        // A createAction re-locked row 1 after the first restore — a further
        // restore must not release it.
        conn.execute_batch("UPDATE outputs SET spendable = 0, spent_by = 3 WHERE output_id = 1")
            .unwrap();
        i22_restore(&conn, &transitions);
        assert_eq!(i22_row(&conn, 1), (0, Some(3)));
        i22_assert_no_case_a(&conn);
    }

    #[test]
    fn test_i22_merge_remark_idempotent() {
        // The merge path re-marks (internalizeAction.ts:496-504): a second
        // pass finds every row already unspendable, produces NO transitions
        // and changes nothing — so a merge can never restore what it didn't
        // flip.
        let conn = i22_db();
        let first = i22_mark(&conn);
        assert_eq!(first.len(), 1);
        let state: Vec<(i64, Option<i64>)> = (1..=6).map(|id| i22_row(&conn, id)).collect();
        let second = i22_mark(&conn);
        assert!(second.is_empty());
        let state_after: Vec<(i64, Option<i64>)> = (1..=6).map(|id| i22_row(&conn, id)).collect();
        assert_eq!(state, state_after);
        i22_assert_no_case_a(&conn);
    }

    #[test]
    fn test_i22_mark_decision_matrix() {
        // (g-adjacent) The pure eligibility fn, all branches
        // (internalizeAction.ts:86-93).
        use InputMarkDecision::{Mark, Skip};
        // Already unspendable — idempotence.
        assert_eq!(input_mark_decision(false, None, Some(10)), Skip);
        assert_eq!(input_mark_decision(false, Some(3), Some(10)), Skip);
        // Competing spend — never overwritten (even when the row's user has
        // no record of the subject tx).
        assert_eq!(input_mark_decision(true, Some(3), Some(10)), Skip);
        assert_eq!(input_mark_decision(true, Some(3), None), Skip);
        // Already stamped by the subject tx — flip spendable only; restore
        // must not clear a stamp this call didn't write.
        assert_eq!(
            input_mark_decision(true, Some(10), Some(10)),
            Mark { set_spent_by: None }
        );
        // Fresh flips.
        assert_eq!(
            input_mark_decision(true, None, Some(10)),
            Mark {
                set_spent_by: Some(10)
            }
        );
        assert_eq!(
            input_mark_decision(true, None, None),
            Mark { set_spent_by: None }
        );
    }

    // =========================================================================
    // One row per payment: real-SQLite harness (the #22 pattern above). The
    // ACTUAL migrations and the ACTUAL SQL consts; a call's deciding
    // statements run one at a time, as D1 runs them, so a test places the
    // statements of two calls in an order it names, or in every order.
    // =========================================================================

    /// The subject transaction of these fixtures and what each output pays.
    const ONE_TXID: &str = "ee01";
    const ONE_SATS: i64 = 1000;
    /// The internalizing user and their default basket.
    const ONE_USER: i64 = 1;
    const ONE_BASKET: i64 = 10;

    fn one_db() -> rusqlite::Connection {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        for migration in [
            include_str!("../../migrations/0001_initial.sql"),
            include_str!("../../migrations/0002_add_indexes.sql"),
            include_str!("../../migrations/0003_add_output_reservations.sql"),
            include_str!("../../migrations/0004_proven_txs_height_pair_index.sql"),
        ] {
            conn.execute_batch(migration).unwrap();
        }
        // D1 enforces foreign keys.
        conn.execute_batch(
            r#"
            PRAGMA foreign_keys = ON;
            INSERT INTO users (user_id, identity_key) VALUES (1, '02aa'), (2, '02bb');
            INSERT INTO output_baskets (basket_id, user_id, name)
            VALUES (10, 1, 'default'), (20, 2, 'default');
            "#,
        )
        .unwrap();
        conn
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum OneStep {
        /// Step 3: the read that decides "new" or "merge".
        ReadTx,
        /// Step 7: the transactions row.
        InsertTx,
        /// Step 5: a merge reads the outputs that stand.
        ReadOutputs,
        /// Step 9: the outputs row.
        InsertOutput,
        /// Step 9, after an insert that wrote nothing: the row that stands.
        ReadStanding,
        Done,
    }

    /// One "wallet payment" call for output `vout` of ONE_TXID by ONE_USER:
    /// the native mirror of internalize_subject's deciding statements, with
    /// the code's own decision on what each returns. `step` runs exactly one
    /// statement.
    #[derive(Clone, Debug)]
    struct OneCall {
        vout: i64,
        /// The output indexes the call's `outputs` name, in their order.
        named: Vec<u32>,
        /// The refusal of the specifications (step 4), as the wire gives it:
        /// the call's answer, and its end.
        refusal: Option<(i32, String)>,
        reference: &'static str,
        next: OneStep,
        again: bool,
        transaction_id: i64,
        /// The answer's `isMerge` and `satoshis`.
        is_merge: bool,
        satoshis: i64,
        /// An insert of this call wrote nothing because a row stood.
        tx_stood: bool,
        output_stood: bool,
    }

    impl OneCall {
        fn new(reference: &'static str, vout: i64) -> Self {
            Self::naming(reference, &[vout as u32])
        }

        /// A call whose `outputs` name `named`; the output it goes on to
        /// write is the first of them.
        fn naming(reference: &'static str, named: &[u32]) -> Self {
            OneCall {
                vout: named[0] as i64,
                named: named.to_vec(),
                refusal: None,
                reference,
                next: OneStep::ReadTx,
                again: false,
                transaction_id: 0,
                is_merge: false,
                satoshis: 0,
                tx_stood: false,
                output_stood: false,
            }
        }

        fn done(&self) -> bool {
            self.next == OneStep::Done
        }

        /// The row that stands for this call's output index, as step 5 reads
        /// it: (basket_id, change).
        fn standing(&self, conn: &rusqlite::Connection) -> Option<(Option<i64>, bool)> {
            let mut stmt = conn.prepare(INTERNALIZE_EXISTING_OUTPUTS_SQL).unwrap();
            let rows = stmt
                .query_map(rusqlite::params![ONE_USER, ONE_TXID], |r| {
                    Ok((
                        r.get::<_, i64>("vout")?,
                        r.get::<_, Option<i64>>("basket_id")?,
                        r.get::<_, i64>("change")? != 0,
                    ))
                })
                .unwrap()
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap();
            rows.into_iter()
                .find(|row| row.0 == self.vout)
                .map(|row| (row.1, row.2))
        }

        fn step(&mut self, conn: &rusqlite::Connection) {
            use rusqlite::OptionalExtension;
            match self.next {
                OneStep::ReadTx => {
                    let row: Option<(i64, String)> = conn
                        .query_row(
                            INTERNALIZE_FIND_TX_SQL,
                            rusqlite::params![ONE_USER, ONE_TXID],
                            |r| Ok((r.get("transaction_id")?, r.get("status")?)),
                        )
                        .optional()
                        .unwrap();
                    match row {
                        Some((transaction_id, status)) => {
                            validate_merge_status(&TransactionStatus::parse_status(&status))
                                .unwrap();
                            self.transaction_id = transaction_id;
                            self.is_merge = true;
                            self.next = OneStep::ReadOutputs;
                        }
                        None => self.next = OneStep::InsertTx,
                    }
                    // Step 4, between the read and the first write: the
                    // specifications, no statement.
                    if let Err(refusal) = require_unique_output_indexes(self.named.iter().copied())
                    {
                        self.refusal = Some(crate::door::errors::public_parts(&refusal));
                        self.next = OneStep::Done;
                    }
                }
                OneStep::InsertTx => {
                    let changes = conn
                        .execute(
                            INTERNALIZE_INSERT_TX_SQL,
                            rusqlite::params![
                                ONE_USER,
                                ONE_TXID,
                                "unproven",
                                self.reference,
                                "payment",
                                ONE_SATS,
                                1i64,
                                0i64,
                                "t-insert",
                                "t-insert",
                                ONE_USER,
                                ONE_TXID
                            ],
                        )
                        .unwrap();
                    if changes == 0 {
                        // A row stands: once more from the read, as the merge.
                        assert!(!self.again, "a second pass read no row and inserted none");
                        self.again = true;
                        self.tx_stood = true;
                        self.next = OneStep::ReadTx;
                    } else {
                        self.transaction_id = conn.last_insert_rowid();
                        self.satoshis = ONE_SATS;
                        self.next = OneStep::InsertOutput;
                    }
                }
                OneStep::ReadOutputs => match self.standing(conn) {
                    // Change in the default basket already: nothing to write
                    // and nothing to count.
                    Some((Some(ONE_BASKET), true)) => {
                        self.satoshis = 0;
                        self.next = OneStep::Done;
                    }
                    Some(other) => panic!("no such row in these fixtures: {other:?}"),
                    None => {
                        self.satoshis = ONE_SATS;
                        self.next = OneStep::InsertOutput;
                    }
                },
                OneStep::InsertOutput => {
                    let changes = conn
                        .execute(
                            INTERNALIZE_INSERT_PAYMENT_OUTPUT_SQL,
                            rusqlite::params![
                                ONE_USER,
                                self.transaction_id,
                                ONE_BASKET,
                                ONE_TXID,
                                self.vout,
                                ONE_SATS,
                                25i64,
                                1i64,
                                "prefix",
                                "suffix",
                                "02cc",
                                "t-insert",
                                "t-insert"
                            ],
                        )
                        .unwrap();
                    if changes == 0 {
                        self.output_stood = true;
                        self.next = OneStep::ReadStanding;
                    } else {
                        self.next = OneStep::Done;
                    }
                }
                OneStep::ReadStanding => match self.standing(conn) {
                    // Merged as a row step 5 had read: nothing to write, and
                    // what step 6 counted for it comes off.
                    Some((Some(ONE_BASKET), true)) => {
                        self.satoshis -= ONE_SATS;
                        self.next = OneStep::Done;
                    }
                    other => panic!("the insert wrote nothing and the read gave {other:?}"),
                },
                OneStep::Done => panic!("the call is over"),
            }
        }

        /// The whole call, alone: the statements it ran.
        fn run(&mut self, conn: &rusqlite::Connection) -> Vec<OneStep> {
            let mut ran = Vec::new();
            while !self.done() {
                ran.push(self.next);
                self.step(conn);
            }
            ran
        }
    }

    /// For ONE_USER and ONE_TXID: the transactions rows, and at `vout` the
    /// outputs rows and the spendable ones.
    fn one_rows(conn: &rusqlite::Connection, vout: i64) -> (i64, i64, i64) {
        let txs = conn
            .query_row(
                "SELECT COUNT(*) FROM transactions WHERE user_id = ? AND txid = ?",
                rusqlite::params![ONE_USER, ONE_TXID],
                |r| r.get(0),
            )
            .unwrap();
        let (outputs, spendable) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(spendable), 0) FROM outputs \
                 WHERE user_id = ? AND txid = ? AND vout = ?",
                rusqlite::params![ONE_USER, ONE_TXID, vout],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        (txs, outputs, spendable)
    }

    /// ONE_USER's balance as getBalance sums it (readers.rs): the spendable
    /// outputs of the transactions that count.
    fn one_balance(conn: &rusqlite::Connection) -> i64 {
        conn.query_row(
            "SELECT COALESCE(SUM(o.satoshis), 0) FROM outputs o \
             JOIN transactions t ON o.transaction_id = t.transaction_id \
             WHERE o.user_id = ? AND o.spendable = 1 \
               AND t.status IN ('completed', 'unproven', 'sending')",
            [ONE_USER],
            |r| r.get(0),
        )
        .unwrap()
    }

    /// Every order of the two calls' statements, each from the same start;
    /// `end` sees the database and the two calls when both are over. Returns
    /// the number of orders.
    fn one_every_order(
        conn: &rusqlite::Connection,
        a: &OneCall,
        b: &OneCall,
        end: &mut dyn FnMut(&rusqlite::Connection, &OneCall, &OneCall),
    ) -> usize {
        if a.done() && b.done() {
            end(conn, a, b);
            return 1;
        }
        let mut orders = 0;
        for a_moves in [true, false] {
            let (mut a, mut b) = (a.clone(), b.clone());
            let mover = if a_moves { &mut a } else { &mut b };
            if mover.done() {
                continue;
            }
            conn.execute_batch("SAVEPOINT one_order").unwrap();
            mover.step(conn);
            orders += one_every_order(conn, &a, &b, end);
            conn.execute_batch("ROLLBACK TO one_order; RELEASE one_order")
                .unwrap();
        }
        orders
    }

    #[test]
    fn test_one_row_reads_first_then_inserts() {
        // Two calls for one payment, their statements in an order named
        // here: both step-3 reads, then both inserts of the transactions
        // row; the second call then goes on to the insert of its output,
        // the first call runs to its end, and the second ends.
        let conn = one_db();
        let (mut a, mut b) = (OneCall::new("ref-a", 0), OneCall::new("ref-b", 0));
        a.step(&conn);
        b.step(&conn);
        assert_eq!((a.next, b.next), (OneStep::InsertTx, OneStep::InsertTx));
        a.step(&conn);
        b.step(&conn);
        while !matches!(b.next, OneStep::InsertOutput | OneStep::Done) {
            b.step(&conn);
        }
        a.run(&conn);
        b.run(&conn);

        // One transactions row, one spendable outputs row, the balance of
        // one payment; both calls are answered, one as new and one as the
        // merge, and their satoshis sum to the payment.
        assert_eq!(one_rows(&conn, 0), (1, 1, 1));
        assert_eq!(one_balance(&conn), ONE_SATS);
        assert!(a.done() && b.done());
        assert_eq!((a.is_merge, b.is_merge), (false, true));
        assert_eq!(a.satoshis + b.satoshis, ONE_SATS);
        // The way there: the second call's insert of the transactions row
        // wrote nothing and it read the first call's row; its insert of the
        // output wrote nothing too, and it counted nothing.
        assert!(b.tx_stood && !a.tx_stood);
        assert_eq!(b.transaction_id, a.transaction_id);
        assert!(b.output_stood && !a.output_stood);
        assert_eq!((a.satoshis, b.satoshis), (ONE_SATS, 0));
    }

    #[test]
    fn test_one_row_same_output_every_order() {
        // Two calls for one payment, in every order of their statements: one
        // transactions row, one spendable outputs row, the balance of one
        // payment; one call answers as new and one as a merge, and the
        // satoshis of the two answers sum to the payment.
        let conn = one_db();
        let (mut tx_stood, mut output_stood) = (0, 0);
        let orders = one_every_order(
            &conn,
            &OneCall::new("ref-a", 0),
            &OneCall::new("ref-b", 0),
            &mut |conn, a, b| {
                assert_eq!(one_rows(conn, 0), (1, 1, 1), "{a:?} {b:?}");
                assert_eq!(one_balance(conn), ONE_SATS, "{a:?} {b:?}");
                assert!(a.is_merge != b.is_merge, "{a:?} {b:?}");
                assert_eq!(a.satoshis + b.satoshis, ONE_SATS, "{a:?} {b:?}");
                tx_stood += usize::from(a.tx_stood || b.tx_stood);
                output_stood += usize::from(a.output_stood || b.output_stood);
            },
        );
        // The start is as it was, and the orders include those in which an
        // insert met a row that stood.
        assert_eq!(one_rows(&conn, 0), (0, 0, 0));
        println!("same output: {orders} orders, {tx_stood} with a transactions insert that wrote nothing, {output_stood} with an outputs insert that wrote nothing");
        assert!(orders > 20 && tx_stood > 0 && output_stood > 0);
    }

    #[test]
    fn test_one_row_other_output_index_every_order() {
        // The second call names another output of the same transaction: one
        // transactions row, each output once, the balance of the two.
        let conn = one_db();
        let mut tx_stood = 0;
        let orders = one_every_order(
            &conn,
            &OneCall::new("ref-a", 0),
            &OneCall::new("ref-b", 1),
            &mut |conn, a, b| {
                assert_eq!(one_rows(conn, 0), (1, 1, 1), "{a:?} {b:?}");
                assert_eq!(one_rows(conn, 1), (1, 1, 1), "{a:?} {b:?}");
                assert_eq!(one_balance(conn), 2 * ONE_SATS, "{a:?} {b:?}");
                assert!(a.is_merge != b.is_merge, "{a:?} {b:?}");
                assert_eq!((a.satoshis, b.satoshis), (ONE_SATS, ONE_SATS));
                assert!(!a.output_stood && !b.output_stood);
                tx_stood += usize::from(a.tx_stood || b.tx_stood);
            },
        );
        println!("other output index: {orders} orders, {tx_stood} with a transactions insert that wrote nothing");
        assert!(orders > 20 && tx_stood > 0);
    }

    #[test]
    fn test_one_row_one_call_after_another() {
        // A call alone runs the read, the insert and the output's insert,
        // and nothing more; the same call again is a merge that writes no
        // row; a later call for another output inserts that output alone.
        let conn = one_db();
        let mut first = OneCall::new("ref-a", 0);
        assert_eq!(
            first.run(&conn),
            [OneStep::ReadTx, OneStep::InsertTx, OneStep::InsertOutput]
        );
        assert_eq!((first.is_merge, first.satoshis), (false, ONE_SATS));

        let mut again = OneCall::new("ref-b", 0);
        assert_eq!(again.run(&conn), [OneStep::ReadTx, OneStep::ReadOutputs]);
        assert_eq!((again.is_merge, again.satoshis), (true, 0));
        assert_eq!(one_rows(&conn, 0), (1, 1, 1));
        assert_eq!(one_balance(&conn), ONE_SATS);

        let mut other = OneCall::new("ref-c", 1);
        assert_eq!(
            other.run(&conn),
            [OneStep::ReadTx, OneStep::ReadOutputs, OneStep::InsertOutput]
        );
        assert_eq!((other.is_merge, other.satoshis), (true, ONE_SATS));
        assert_eq!(one_rows(&conn, 1), (1, 1, 1));
        assert_eq!(one_balance(&conn), 2 * ONE_SATS);
        assert!(!first.tx_stood && !again.tx_stood && !other.tx_stood);
        assert!(!first.output_stood && !again.output_stood && !other.output_stood);
    }

    /// The wire answer of a call naming an output index more than once.
    fn one_index_refusal() -> Option<(i32, String)> {
        Some((
            crate::json_rpc::INVALID_PARAMS,
            "The outputs parameter must be unique outputIndex values".to_string(),
        ))
    }

    #[test]
    fn test_one_index_once_the_refusal_and_its_wire_answer() {
        // An index named more than once, wherever it stands among the
        // outputs, is the reference's refusal on the wire; indexes named
        // once pass.
        for named in [vec![0, 0], vec![1, 0, 1], vec![0, 1, 2, 2], vec![7, 7, 7]] {
            let refusal = require_unique_output_indexes(named.iter().copied()).unwrap_err();
            assert!(matches!(refusal, Error::ValidationError(_)), "{named:?}");
            assert_eq!(
                Some(crate::door::errors::public_parts(&refusal)),
                one_index_refusal(),
                "{named:?}"
            );
        }
        for named in [vec![], vec![0], vec![0, 1], vec![2, 0, 1]] {
            assert!(
                require_unique_output_indexes(named.iter().copied()).is_ok(),
                "{named:?}"
            );
        }
    }

    #[test]
    fn test_one_index_once_refused_before_the_first_write() {
        // A call naming output 0 twice, for a transaction the storage does
        // not hold: it runs the step-3 read and is refused; no statement
        // follows and no row is written.
        let conn = one_db();
        let written = conn.total_changes();
        let mut new = OneCall::naming("ref-a", &[0, 0]);
        assert_eq!(new.run(&conn), [OneStep::ReadTx]);
        assert_eq!(new.refusal, one_index_refusal());
        assert_eq!(conn.total_changes(), written);
        assert_eq!(one_rows(&conn, 0), (0, 0, 0));

        // The transaction held (its output 0, by a call alone): a call
        // naming output 1 twice, and one naming the held output 0 twice,
        // are refused the same, the rows as they were.
        let mut first = OneCall::new("ref-b", 0);
        first.run(&conn);
        assert_eq!((first.refusal.clone(), first.satoshis), (None, ONE_SATS));
        let written = conn.total_changes();
        for named in [[1, 1], [0, 0]] {
            let mut held = OneCall::naming("ref-c", &named);
            assert_eq!(held.run(&conn), [OneStep::ReadTx], "{named:?}");
            assert_eq!(held.refusal, one_index_refusal(), "{named:?}");
        }
        assert_eq!(conn.total_changes(), written);
        assert_eq!(one_rows(&conn, 0), (1, 1, 1));
        assert_eq!(one_rows(&conn, 1), (1, 0, 0));
        assert_eq!(one_balance(&conn), ONE_SATS);

        // Output 1 named once is then the merge that inserts it.
        let mut once = OneCall::new("ref-d", 1);
        assert_eq!(
            once.run(&conn),
            [OneStep::ReadTx, OneStep::ReadOutputs, OneStep::InsertOutput]
        );
        assert_eq!(
            (once.refusal.clone(), once.is_merge, once.satoshis),
            (None, true, ONE_SATS)
        );
        assert!(!once.output_stood);
    }

    #[test]
    fn test_one_index_once_a_refused_call_beside_another_every_order() {
        // A call naming output 0 twice beside a call naming it once, in
        // every order of their statements: the first is refused and writes
        // nothing, the second is answered as a call alone is.
        let conn = one_db();
        let orders = one_every_order(
            &conn,
            &OneCall::naming("ref-a", &[0, 0]),
            &OneCall::new("ref-b", 0),
            &mut |conn, a, b| {
                assert_eq!(a.refusal, one_index_refusal(), "{a:?} {b:?}");
                assert_eq!(b.refusal, None, "{a:?} {b:?}");
                assert_eq!((b.is_merge, b.satoshis), (false, ONE_SATS), "{b:?}");
                assert!(!b.tx_stood && !b.output_stood, "{b:?}");
                assert_eq!(one_rows(conn, 0), (1, 1, 1), "{a:?} {b:?}");
                assert_eq!(one_balance(conn), ONE_SATS, "{a:?} {b:?}");
            },
        );
        assert_eq!(orders, 4);
    }

    #[test]
    fn test_one_row_insert_carries_the_reads_predicate() {
        // The insert's condition is the read's predicate, word for word.
        let predicate = INTERNALIZE_FIND_TX_SQL.rsplit_once(" WHERE ").unwrap().1;
        assert_eq!(predicate, "user_id = ? AND txid = ?");
        assert!(INTERNALIZE_INSERT_TX_SQL.ends_with(&format!(
            "WHERE NOT EXISTS (SELECT 1 FROM transactions WHERE {predicate})"
        )));

        // It holds one row to a user and a txid: another user and another
        // txid are not held back.
        let conn = one_db();
        let insert = |user: i64, txid: &str, reference: &str| {
            conn.execute(
                INTERNALIZE_INSERT_TX_SQL,
                rusqlite::params![
                    user, txid, "unproven", reference, "payment", ONE_SATS, 1i64, 0i64, "t", "t",
                    user, txid
                ],
            )
            .unwrap()
        };
        assert_eq!(insert(1, ONE_TXID, "ref-1"), 1);
        assert_eq!(insert(1, ONE_TXID, "ref-2"), 0);
        assert_eq!(insert(2, ONE_TXID, "ref-3"), 1);
        assert_eq!(insert(1, "ee02", "ref-4"), 1);
        assert_eq!(one_rows(&conn, 0).0, 1);

        // The condition is this statement's alone: the schema is as it was,
        // and takes the rows other writers insert for a txid they repeat.
        for reference in ["sent-1", "sent-2"] {
            conn.execute(
                "INSERT INTO transactions (user_id, txid, status, reference, is_outgoing, description) \
                 VALUES (1, 'ee03', 'failed', ?, 1, 'outgoing')",
                [reference],
            )
            .unwrap();
        }
    }

    #[test]
    fn test_one_row_output_inserts_hold_the_schema_key() {
        // One outputs row to (transaction_id, vout, user_id), whichever
        // protocol's insert comes second; another index is free.
        let conn = one_db();
        let mut call = OneCall::new("ref-a", 0);
        call.run(&conn);
        let basket_insert = |vout: i64| {
            conn.execute(
                INTERNALIZE_INSERT_BASKET_OUTPUT_SQL,
                rusqlite::params![
                    ONE_USER,
                    call.transaction_id,
                    ONE_BASKET,
                    ONE_TXID,
                    vout,
                    ONE_SATS,
                    1i64,
                    1i64,
                    Option::<&str>::None,
                    "t",
                    "t"
                ],
            )
            .unwrap()
        };
        assert_eq!(basket_insert(0), 0);
        assert_eq!(basket_insert(1), 1);
        assert_eq!(basket_insert(1), 0);
        let mut payment = OneCall::new("ref-b", 1);
        payment.transaction_id = call.transaction_id;
        payment.next = OneStep::InsertOutput;
        payment.step(&conn);
        assert!(payment.output_stood);
        assert_eq!(one_rows(&conn, 0), (1, 1, 1));
        assert_eq!(one_rows(&conn, 1), (1, 1, 1));

        // A row the key does not cover is still refused: an insert naming a
        // transaction that does not exist is a fault, not a row that stands.
        let orphan = conn.execute(
            INTERNALIZE_INSERT_PAYMENT_OUTPUT_SQL,
            rusqlite::params![
                ONE_USER, 999i64, ONE_BASKET, ONE_TXID, 0i64, ONE_SATS, 25i64, 1i64, "p", "s",
                "02cc", "t", "t"
            ],
        );
        assert!(orphan.is_err());
    }

    #[test]
    fn test_one_row_proof_request_insert() {
        // One proof request to a txid: the second insert writes nothing and
        // raises nothing, and the request that stands is as it was.
        let conn = one_db();
        let insert = |status: &str| {
            conn.execute(
                INTERNALIZE_INSERT_REQ_SQL,
                rusqlite::params![ONE_TXID, status, vec![1u8], "t", "t"],
            )
            .unwrap()
        };
        assert_eq!(insert("unmined"), 1);
        assert_eq!(insert("unsent"), 0);
        let (rows, status): (i64, String) = conn
            .query_row(
                "SELECT COUNT(*), MAX(status) FROM proven_tx_reqs WHERE txid = ?",
                [ONE_TXID],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((rows, status.as_str()), (1, "unmined"));
    }

    // =========================================================================
    // A coin's row is marked from a checked proof of its spender; a call
    // takes back what it wrote unless its transaction is taken. The
    // statements one internalize call runs, over the real migrations, in the
    // order it runs them, for each outcome of its post.
    // =========================================================================

    /// The other user (B), who holds the coin, and the caller (A).
    const MK_OWNER: i64 = 1;
    const MK_CALLER: i64 = 2;
    const MK_OWNER_BASKET: i64 = 10;
    const MK_CALLER_BASKET: i64 = 20;

    /// One transaction's bytes: one input spending `prev` (display hex) at
    /// `vout` with an empty unlocking script, one output of 1,000 sats, and
    /// `marker` as its lock time. Returns (raw hex, txid display hex).
    fn mk_raw(prev: &str, vout: u32, marker: u32) -> (String, String) {
        let mut prev_le = hex::decode(prev).unwrap();
        prev_le.reverse();
        let mut b = Vec::new();
        b.extend_from_slice(&1u32.to_le_bytes());
        b.push(1);
        b.extend_from_slice(&prev_le);
        b.extend_from_slice(&vout.to_le_bytes());
        b.push(0);
        b.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        b.push(1);
        b.extend_from_slice(&1000u64.to_le_bytes());
        b.extend_from_slice(&[1, 0x51]);
        b.extend_from_slice(&marker.to_le_bytes());
        let mut id = bsv_sdk::sha256d(&b).to_vec();
        id.reverse();
        (hex::encode(&b), hex::encode(id))
    }

    fn mk_db() -> rusqlite::Connection {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        for sql in [
            include_str!("../../migrations/0001_initial.sql"),
            include_str!("../../migrations/0002_add_indexes.sql"),
            include_str!("../../migrations/0003_add_output_reservations.sql"),
            include_str!("../../migrations/0004_proven_txs_height_pair_index.sql"),
        ] {
            conn.execute_batch(sql).unwrap();
        }
        conn.execute_batch(&format!(
            "INSERT INTO users (user_id, identity_key) VALUES ({MK_OWNER}, '02b0'), ({MK_CALLER}, '02a0');
             INSERT INTO output_baskets (basket_id, user_id, name)
             VALUES ({MK_OWNER_BASKET}, {MK_OWNER}, 'default'), ({MK_CALLER_BASKET}, {MK_CALLER}, 'default');"
        ))
        .unwrap();
        conn
    }

    /// A user's balance as getBalance sums it (readers.rs,
    /// BALANCE_OUTPUT_STATUSES, every basket).
    fn mk_balance(conn: &rusqlite::Connection, user: i64) -> i64 {
        conn.query_row(
            "SELECT COALESCE(SUM(o.satoshis), 0) FROM outputs o JOIN transactions t ON t.transaction_id = o.transaction_id
             WHERE o.user_id = ? AND o.spendable = 1 AND t.status IN ('completed', 'unproven', 'sending')",
            [user],
            |r| r.get(0),
        )
        .unwrap()
    }

    /// Every row of `user`, as a stable text, to compare before and after.
    fn mk_rows(conn: &rusqlite::Connection, user: i64) -> Vec<String> {
        let mut out = Vec::new();
        let mut stmt = conn
            .prepare("SELECT transaction_id, status, proven_tx_id FROM transactions WHERE user_id = ? ORDER BY transaction_id")
            .unwrap();
        for r in stmt
            .query_map([user], |r| {
                Ok(format!(
                    "tx {} {} {:?}",
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<i64>>(2)?
                ))
            })
            .unwrap()
        {
            out.push(r.unwrap());
        }
        let mut stmt = conn
            .prepare("SELECT output_id, spendable, spent_by, satoshis FROM outputs WHERE user_id = ? ORDER BY output_id")
            .unwrap();
        for r in stmt
            .query_map([user], |r| {
                Ok(format!(
                    "out {} {} {:?} {}",
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, i64>(3)?
                ))
            })
            .unwrap()
        {
            out.push(r.unwrap());
        }
        out
    }

    /// The owner's coin: a confirmed parent (`completed`) of 50,000 sats at
    /// output 0, in the owner's default basket. Returns its output_id.
    fn mk_owner_coin(conn: &rusqlite::Connection, parent: &str) -> i64 {
        conn.execute(
            "INSERT INTO transactions (user_id, status, reference, is_outgoing, description, txid)
             VALUES (?, 'completed', 'ref-parent', 0, 'parent', ?)",
            rusqlite::params![MK_OWNER, parent],
        )
        .unwrap();
        let tx = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO outputs (user_id, transaction_id, basket_id, spendable, change, vout, satoshis,
                                  provided_by, purpose, type, txid)
             VALUES (?, ?, ?, 1, 1, 0, 50000, 'storage', 'change', 'P2PKH', ?)",
            rusqlite::params![MK_OWNER, tx, MK_OWNER_BASKET, parent],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    /// What the post left, as the call reads it.
    #[derive(Clone, Copy, Debug)]
    enum MkPost {
        /// Taken.
        Sent,
        /// Double-spend or invalid, the second source answering "not known".
        Rejected,
        /// A policy refusal (460 to 475 but 466).
        PolicyHeld,
        /// No word that the network holds it.
        Transient,
    }

    /// What `create_proven_tx_req` makes of a broadcaster's refusal
    /// (double-spend or invalid) given the second source's answer.
    fn mk_post_after_refusal(
        answer: std::result::Result<Vec<crate::services::TxStatusDetail>, String>,
    ) -> MkPost {
        match network_word(answer) {
            NetworkWord::Knows => MkPost::Sent,
            NetworkWord::DoesNotKnow => MkPost::Rejected,
            NetworkWord::Unavailable => MkPost::Transient,
        }
    }

    /// The caller's internalizeAction of `subject` (spending `outpoints`),
    /// as a wallet payment of its output 0, statement after statement as
    /// `internalize_subject` runs them (step 7, 7b, 9, 10), for the outcome
    /// `post`. Returns the caller's transactions row.
    fn mk_internalize(
        conn: &rusqlite::Connection,
        subject: &str,
        raw_hex: &str,
        outpoints: &[(&str, i64)],
        post: MkPost,
    ) -> i64 {
        // Step 7.
        let changes = conn
            .execute(
                INTERNALIZE_INSERT_TX_SQL,
                rusqlite::params![
                    MK_CALLER,
                    subject,
                    "unproven",
                    "ref-subject",
                    "pay",
                    1000,
                    1,
                    0,
                    "t7",
                    "t7",
                    MK_CALLER,
                    subject
                ],
            )
            .unwrap();
        assert_eq!(changes, 1);
        let tx = conn.last_insert_rowid();
        // Step 7b.
        let transitions = mark_inputs_for(conn, MK_CALLER, subject, outpoints);
        // Step 9.
        conn.execute(
            INTERNALIZE_INSERT_PAYMENT_OUTPUT_SQL,
            rusqlite::params![
                MK_CALLER,
                tx,
                MK_CALLER_BASKET,
                subject,
                0,
                1000,
                25,
                0,
                "p",
                "s",
                "02cc",
                "t9",
                "t9"
            ],
        )
        .unwrap();
        // Step 10.
        if !matches!(post, MkPost::Sent) {
            i22_restore(conn, &transitions);
        }
        match post {
            MkPost::Sent => {
                let offered = conn
                    .execute(
                        OFFER_HELD_OUTPUTS_SQL,
                        rusqlite::params!["t9", tx, MK_CALLER, "[0]"],
                    )
                    .unwrap();
                assert_eq!(offered, 1);
            }
            MkPost::Rejected => {
                conn.execute(
                    COMPENSATE_FAIL_TX_SQL,
                    rusqlite::params!["tc", tx, MK_CALLER],
                )
                .unwrap();
                conn.execute(
                    COMPENSATE_ZERO_OUTPUTS_SQL,
                    rusqlite::params!["tc", tx, MK_CALLER],
                )
                .unwrap();
                conn.execute(
                    COMPENSATE_REQ_SQL,
                    rusqlite::params![subject, hex::decode(raw_hex).unwrap(), "tc", "tc", subject],
                )
                .unwrap();
            }
            MkPost::PolicyHeld | MkPost::Transient => {
                if matches!(post, MkPost::PolicyHeld) {
                    conn.execute(
                        "UPDATE transactions SET status = 'sending', updated_at = ? WHERE transaction_id = ? AND status = 'unproven'",
                        rusqlite::params!["td", tx],
                    )
                    .unwrap();
                }
            }
        }
        tx
    }

    /// The store of the subject's checked proof (monitor::store_proof_result's
    /// batch): the subject's rows completed, and every user's coin at an
    /// outpoint the stored bytes spend marked.
    fn mk_store_proof(conn: &rusqlite::Connection, subject: &str, raw_hex: &str) {
        conn.execute(
            "INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx)
             VALUES (?, 900000, 0, 'bh', 'root', X'00', ?)",
            rusqlite::params![subject, hex::decode(raw_hex).unwrap()],
        )
        .unwrap();
        let proven = conn.last_insert_rowid();
        conn.execute(
            "UPDATE transactions SET status = 'completed', proven_tx_id = ?, updated_at = ? WHERE txid = ?",
            rusqlite::params![proven, "tp", subject],
        )
        .unwrap();
        for (prev_txid, prev_vout) in
            crate::monitor::outpoints_spent_by(&Some(raw_hex.to_string()), subject)
        {
            conn.execute(
                crate::monitor::PROOF_MARK_SPENT_INPUT_SQL,
                rusqlite::params![subject, "tp", prev_txid, prev_vout as i64, subject],
            )
            .unwrap();
        }
    }

    #[test]
    fn test_marks_another_users_coin_is_left_on_every_outcome() {
        // The caller names the owner's coin as an input
        // of its subject; the call writes nothing of the owner's on any
        // outcome of its post, and its own transitions are taken back on
        // every outcome but a take.
        for post in [
            MkPost::Rejected,
            MkPost::PolicyHeld,
            MkPost::Transient,
            MkPost::Sent,
        ] {
            let conn = mk_db();
            let parent = "aa".repeat(32);
            let coin = mk_owner_coin(&conn, &parent);
            let before = mk_rows(&conn, MK_OWNER);
            assert_eq!(mk_balance(&conn, MK_OWNER), 50000);
            let (raw, subject) = mk_raw(&parent, 0, 1);
            mk_internalize(&conn, &subject, &raw, &[(parent.as_str(), 0)], post);
            assert_eq!(
                mk_rows(&conn, MK_OWNER),
                before,
                "{post:?}: the owner's rows moved"
            );
            assert_eq!(
                mk_balance(&conn, MK_OWNER),
                50000,
                "{post:?}: the owner's balance"
            );
            assert_eq!(i22_row(&conn, coin), (1, None), "{post:?}");
        }
    }

    #[test]
    fn test_marks_the_callers_own_coin_is_restored_unless_taken() {
        // The caller's own coin at the subject's input: marked by the call,
        // given back on every outcome but a take.
        for (post, end) in [
            (MkPost::Rejected, (1, None)),
            (MkPost::PolicyHeld, (1, None)),
            (MkPost::Transient, (1, None)),
            (MkPost::Sent, (0, Some(2))),
        ] {
            let conn = mk_db();
            let parent = "ab".repeat(32);
            conn.execute(
                "INSERT INTO transactions (transaction_id, user_id, status, reference, is_outgoing, description, txid)
                 VALUES (1, ?, 'completed', 'ref-own', 0, 'own parent', ?)",
                rusqlite::params![MK_CALLER, parent],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO outputs (output_id, user_id, transaction_id, basket_id, spendable, change, vout, satoshis,
                                      provided_by, purpose, type, txid)
                 VALUES (500, ?, 1, ?, 1, 1, 0, 7000, 'storage', 'change', 'P2PKH', ?)",
                rusqlite::params![MK_CALLER, MK_CALLER_BASKET, parent],
            )
            .unwrap();
            let (raw, subject) = mk_raw(&parent, 0, 2);
            let tx = mk_internalize(&conn, &subject, &raw, &[(parent.as_str(), 0)], post);
            assert_eq!(tx, 2);
            assert_eq!(i22_row(&conn, 500), end, "{post:?}");
            i22_assert_no_case_a(&conn);
        }
    }

    #[test]
    fn test_marks_a_real_spend_is_marked_at_its_proof() {
        // The legitimate spend of the owner's coin: the call leaves the
        // owner's row; the store of the subject's checked proof marks it,
        // from the stored bytes that hash to the proven txid.
        let conn = mk_db();
        let parent = "ac".repeat(32);
        let coin = mk_owner_coin(&conn, &parent);
        let (raw, subject) = mk_raw(&parent, 0, 3);
        mk_internalize(&conn, &subject, &raw, &[(parent.as_str(), 0)], MkPost::Sent);
        assert_eq!(i22_row(&conn, coin), (1, None));
        mk_store_proof(&conn, &subject, &raw);
        assert_eq!(i22_row(&conn, coin), (0, None));
        assert_eq!(mk_balance(&conn, MK_OWNER), 0);
        i22_assert_no_case_a(&conn);
    }

    #[test]
    fn test_marks_the_proof_marks_only_from_bytes_that_hash_to_its_txid() {
        let parent = "ad".repeat(32);
        let (raw, subject) = mk_raw(&parent, 0, 4);
        assert_eq!(
            crate::monitor::outpoints_spent_by(&Some(raw.clone()), &subject),
            vec![(parent.clone(), 0)]
        );
        // Bytes of another transaction, or none: nothing to mark.
        let (other, _) = mk_raw(&parent, 0, 5);
        assert!(crate::monitor::outpoints_spent_by(&Some(other), &subject).is_empty());
        assert!(crate::monitor::outpoints_spent_by(&None, &subject).is_empty());
        // A proof store whose bytes are not the subject's marks no coin.
        let conn = mk_db();
        let coin = mk_owner_coin(&conn, &parent);
        let (wrong, _) = mk_raw(&parent, 0, 6);
        mk_store_proof(&conn, &subject, &wrong);
        assert_eq!(i22_row(&conn, coin), (1, None));
    }

    #[test]
    fn test_marks_the_proof_never_overwrites_a_competing_spend() {
        // The owner's coin locked by the owner's own payment (spent_by set):
        // a proof of another transaction spending the outpoint leaves it.
        let conn = mk_db();
        let parent = "ae".repeat(32);
        let coin = mk_owner_coin(&conn, &parent);
        conn.execute(
            "INSERT INTO transactions (transaction_id, user_id, status, reference, is_outgoing, description, txid)
             VALUES (77, ?, 'completed', 'ref-own-pay', 1, 'own payment', 'ff01')",
            [MK_OWNER],
        )
        .unwrap();
        conn.execute(
            "UPDATE outputs SET spendable = 0, spent_by = 77 WHERE output_id = ?",
            [coin],
        )
        .unwrap();
        let (raw, subject) = mk_raw(&parent, 0, 7);
        mk_store_proof(&conn, &subject, &raw);
        assert_eq!(i22_row(&conn, coin), (0, Some(77)));
    }

    #[test]
    fn test_marks_a_proven_row_of_another_user_is_left() {
        // The owner's own mined payment T, `completed` with a
        // checked proof and its request purged; the caller internalizes T's
        // bytes; the broadcaster refuses it.
        let setup = || {
            let conn = mk_db();
            let (raw, t) = mk_raw(&"af".repeat(32), 0, 8);
            conn.execute(
                "INSERT INTO proven_txs (proven_tx_id, txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx)
                 VALUES (7, ?, 900000, 1, 'bh', 'root', X'00', ?)",
                rusqlite::params![t, hex::decode(&raw).unwrap()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO transactions (transaction_id, user_id, proven_tx_id, status, reference, is_outgoing, description, txid)
                 VALUES (100, ?, 7, 'completed', 'ref-T', 1, 'pay', ?)",
                rusqlite::params![MK_OWNER, t],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO outputs (output_id, user_id, transaction_id, basket_id, spendable, change, vout, satoshis,
                                      provided_by, purpose, type, txid)
                 VALUES (1001, ?, 100, ?, 1, 1, 1, 40000, 'storage', 'change', 'P2PKH', ?)",
                rusqlite::params![MK_OWNER, MK_OWNER_BASKET, t],
            )
            .unwrap();
            (conn, raw, t)
        };
        // The second source errs (a hold, the transient road), or answers
        // "not known" (the caller's own row is failed).
        let error = || Err("WoC get_status_for_txids HTTP 429".to_string());
        let unknown = || {
            Ok(vec![crate::services::TxStatusDetail {
                txid: "t".into(),
                status: "unknown".into(),
                depth: None,
            }])
        };
        for post in [
            mk_post_after_refusal(error()),
            mk_post_after_refusal(unknown()),
        ] {
            let (conn, raw, t) = setup();
            let before = mk_rows(&conn, MK_OWNER);
            let tx = mk_internalize(&conn, &t, &raw, &[], post);
            assert_eq!(
                mk_rows(&conn, MK_OWNER),
                before,
                "{post:?}: the owner's rows moved"
            );
            assert_eq!(mk_balance(&conn, MK_OWNER), 40000, "{post:?}");
            if matches!(post, MkPost::Rejected) {
                // "Not known": the caller's own row alone is failed.
                let status: String = conn
                    .query_row(
                        "SELECT status FROM transactions WHERE transaction_id = ?",
                        [tx],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(status, "failed");
                assert_eq!(mk_balance(&conn, MK_CALLER), 0);
            }
        }
        // Never a row that is completed or carries a proof, even the caller's.
        let (conn, _, _) = setup();
        assert_eq!(
            conn.execute(
                COMPENSATE_FAIL_TX_SQL,
                rusqlite::params!["tc", 100, MK_OWNER]
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.execute(
                COMPENSATE_ZERO_OUTPUTS_SQL,
                rusqlite::params!["tc", 100, MK_OWNER]
            )
            .unwrap(),
            0
        );
        conn.execute(
            "UPDATE transactions SET status = 'unproven' WHERE transaction_id = 100",
            [],
        )
        .unwrap();
        assert_eq!(
            conn.execute(
                COMPENSATE_FAIL_TX_SQL,
                rusqlite::params!["tc", 100, MK_OWNER]
            )
            .unwrap(),
            0,
            "a row carrying a proof is never failed"
        );
    }

    #[test]
    fn test_a_held_refusal_is_answered_while_nothing_is_credited() {
        let conn = mk_db();
        let answer = "Transaction t rejected by network (invalid tx): refused";
        conn.execute_batch(&format!(
            "INSERT INTO transactions (transaction_id, user_id, reference, status, is_outgoing, description, txid)
             VALUES (100, {MK_CALLER}, 'held', 'unproven', 0, 'held', 't'),
                    (101, {MK_OWNER}, 'other', 'unproven', 0, 'other', 't');
             INSERT INTO outputs (output_id, user_id, transaction_id, basket_id, vout, satoshis, provided_by, purpose, type, txid, spendable, change)
             VALUES (1000, {MK_CALLER}, 100, {MK_CALLER_BASKET}, 0, 1000, 'storage', 'change', 'P2PKH', 't', 0, 1),
                    (1001, {MK_OWNER}, 101, {MK_OWNER_BASKET}, 0, 1000, 'storage', 'change', 'P2PKH', 't', 1, 1);
             INSERT INTO proven_tx_reqs (txid, status, raw_tx, history) VALUES ('t', 'unmined', x'00', 'attempted 3 times');"
        ))
        .unwrap();
        let read = |sql: &str, tx: i64| -> Option<String> {
            conn.query_row(sql, rusqlite::params!["t", tx, tx], |r| r.get(0))
                .ok()
        };
        // Nothing recorded: nothing answered.
        assert_eq!(read(REFUSAL_HELD_ON_MERGE_SQL, 100), None);
        conn.execute(
            RECORD_REFUSAL_HELD_SQL,
            rusqlite::params!["now", answer, "t"],
        )
        .unwrap();
        // A history that was not an object is kept under `previous`.
        let history: String = conn
            .query_row(
                "SELECT history FROM proven_tx_reqs WHERE txid = 't'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let history: serde_json::Value = serde_json::from_str(&history).unwrap();
        assert_eq!(history["previous"], "attempted 3 times");
        assert_eq!(history["refusalHeld"]["answer"], answer);
        // The caller's row, its outputs not credited: answered.
        assert_eq!(
            read(REFUSAL_HELD_ON_MERGE_SQL, 100).as_deref(),
            Some(answer)
        );
        // A new row while another row's output of the txid is credited: not.
        assert_eq!(read(REFUSAL_HELD_ON_NEW_ROW_SQL, 100), None);
        conn.execute(
            "UPDATE outputs SET spendable = 0 WHERE output_id = 1001",
            [],
        )
        .unwrap();
        assert_eq!(
            read(REFUSAL_HELD_ON_NEW_ROW_SQL, 100).as_deref(),
            Some(answer)
        );
        // The caller's own output credited: the merge is not answered so.
        conn.execute(
            "UPDATE outputs SET spendable = 1 WHERE output_id = 1000",
            [],
        )
        .unwrap();
        assert_eq!(read(REFUSAL_HELD_ON_MERGE_SQL, 100), None);
        assert_eq!(
            read(REFUSAL_HELD_ON_NEW_ROW_SQL, 100).as_deref(),
            Some(answer)
        );
        conn.execute(
            "UPDATE outputs SET spendable = 0 WHERE output_id = 1000",
            [],
        )
        .unwrap();
        // The caller's row proven: not answered.
        conn.execute(
            "UPDATE transactions SET status = 'completed' WHERE transaction_id = 100",
            [],
        )
        .unwrap();
        assert_eq!(read(REFUSAL_HELD_ON_MERGE_SQL, 100), None);
        conn.execute(
            "UPDATE transactions SET status = 'unproven' WHERE transaction_id = 100",
            [],
        )
        .unwrap();
        assert_eq!(
            read(REFUSAL_HELD_ON_MERGE_SQL, 100).as_deref(),
            Some(answer)
        );
        // The request completed: not answered, and never recorded again.
        conn.execute(
            "UPDATE proven_tx_reqs SET status = 'completed' WHERE txid = 't'",
            [],
        )
        .unwrap();
        assert_eq!(read(REFUSAL_HELD_ON_MERGE_SQL, 100), None);
        assert_eq!(read(REFUSAL_HELD_ON_NEW_ROW_SQL, 100), None);
        let changed = conn
            .execute(
                RECORD_REFUSAL_HELD_SQL,
                rusqlite::params!["later", answer, "t"],
            )
            .unwrap();
        assert_eq!(changed, 0);
    }

    #[test]
    fn test_marks_network_word() {
        use crate::services::TxStatusDetail;
        let one = |s: &str| {
            Ok(vec![TxStatusDetail {
                txid: "t".into(),
                status: s.into(),
                depth: None,
            }])
        };
        assert_eq!(network_word(one("mined")), NetworkWord::Knows);
        assert_eq!(network_word(one("known")), NetworkWord::Knows);
        assert_eq!(network_word(one("unknown")), NetworkWord::DoesNotKnow);
        assert_eq!(network_word(Ok(vec![])), NetworkWord::Unavailable);
        assert_eq!(network_word(Err("down".into())), NetworkWord::Unavailable);
    }

    #[test]
    fn test_marks_a_subject_without_proof_or_parents_is_refused() {
        // BEEF V2: no BUMP, the subject alone; then with its parent.
        let (parent_hex, parent) = mk_raw(&"b0".repeat(32), 0, 9);
        let (subject_hex, subject) = mk_raw(&parent, 0, 10);
        let beef = |txs: &[(u8, &str)]| {
            let mut b = vec![0x02, 0x00, 0xbe, 0xef, 0, txs.len() as u8];
            for (format, body) in txs {
                b.push(*format);
                b.extend(hex::decode(body).unwrap());
            }
            Beef::from_binary(&b).unwrap()
        };
        let subject = Txid::from_hex(&subject).unwrap();
        let parent = Txid::from_hex(&parent).unwrap();
        let lone = beef(&[(0, &subject_hex)]);
        assert!(unproven_subject_lacks_a_parent(&lone, subject, &[parent]));
        let whole = beef(&[(0, &parent_hex), (0, &subject_hex)]);
        assert!(!unproven_subject_lacks_a_parent(&whole, subject, &[parent]));
        // A coinbase input names no parent.
        assert!(!unproven_subject_lacks_a_parent(
            &lone,
            subject,
            &[Txid::from_hex(&"00".repeat(32)).unwrap()]
        ));
        assert_eq!(
            VALID_ATOMIC_BEEF_TEXT,
            "The tx parameter must be valid AtomicBEEF"
        );
    }

    #[test]
    fn test_the_standing_request_reads_proven_refused_taken_or_open() {
        // What a broadcast request standing for a txid lets an incoming
        // payment with no proof be answered from: proven (completed, or a
        // proof stored for the txid), refused (invalid, doubleSpend), taken
        // (a broadcaster's take recorded while it is in flight), else open,
        // and the call sends the transaction itself.
        let conn = mk_db();
        let read = |txid: &str| -> (String, String) {
            conn.query_row(STANDING_REQ_SQL, [txid], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
        };
        let stand = |txid: &str, status: &str, history: &str| {
            conn.execute(
                "INSERT INTO proven_tx_reqs (txid, status, raw_tx, history) VALUES (?, ?, x'00', ?)",
                rusqlite::params![txid, status, history],
            )
            .unwrap();
        };
        let take = |txid: &str| {
            conn.execute(
                super::super::tracker_rule::RECORD_TAKEN_SQL,
                rusqlite::params!["now", "internalizeAction", txid],
            )
            .unwrap()
        };
        for (status, standing) in [
            ("completed", "proven"),
            ("invalid", "refused"),
            ("doubleSpend", "refused"),
            ("nosend", "open"),
            ("unsent", "open"),
            ("sending", "open"),
            ("unprocessed", "open"),
            ("unmined", "open"),
            ("unknown", "open"),
            ("unconfirmed", "open"),
            ("callback", "open"),
            ("reorg", "open"),
            ("unfail", "open"),
        ] {
            let txid = format!("s-{status}");
            stand(&txid, status, "{}");
            assert_eq!(read(&txid), (standing.to_string(), status.to_string()));
        }
        // A take recorded counts while the request is in flight, and only then.
        for (status, standing) in [
            ("unmined", "taken"),
            ("unknown", "taken"),
            ("unconfirmed", "taken"),
            ("callback", "taken"),
            ("reorg", "taken"),
            ("unsent", "open"),
            ("nosend", "open"),
            ("unprocessed", "open"),
            ("invalid", "refused"),
            ("completed", "proven"),
        ] {
            let txid = format!("t-{status}");
            stand(&txid, status, "attempted 3 times");
            assert_eq!(take(&txid), 1);
            assert_eq!(read(&txid).0, standing, "{status}");
        }
        // The take is kept under its own key: a history that was not an
        // object is kept under `previous`, and the bounded notes are not
        // where it lives.
        let history: String = conn
            .query_row(
                "SELECT history FROM proven_tx_reqs WHERE txid = 't-unmined'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let history: serde_json::Value = serde_json::from_str(&history).unwrap();
        assert_eq!(history["previous"], "attempted 3 times");
        assert_eq!(history["broadcastTaken"]["by"], "internalizeAction");
        // A stored proof is read as proven whatever the request's status.
        stand("p", "unsent", "{}");
        conn.execute(
            "INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES ('p', 1, 0, 'b', 'r', x'00', x'00')",
            [],
        )
        .unwrap();
        assert_eq!(read("p").0, "proven");
    }

    #[test]
    fn a_refused_transaction_is_named_by_one_member() {
        assert_eq!(
            refusal_member(Some("invalid"), Some("invalidTx")),
            "invalidTx"
        );
        assert_eq!(
            refusal_member(Some("invalid"), Some("doubleSpend")),
            "doubleSpend"
        );
        assert_eq!(refusal_member(Some("invalid"), Some("aborted")), "aborted");
        assert_eq!(refusal_member(Some("doubleSpend"), None), "doubleSpend");
        assert_eq!(refusal_member(Some("invalid"), None), "unrecorded");
        assert_eq!(refusal_member(None, None), "unrecorded");
        assert_eq!(
            held_refusal_member("Transaction t rejected by network (double-spend): x"),
            "doubleSpend"
        );
        assert_eq!(
            held_refusal_member("Transaction t rejected by network (invalid tx): x"),
            "invalidTx"
        );
        let e = held_refused("t", "Transaction t rejected by network (invalid tx): x");
        let answer = crate::door::errors::rpc_error(serde_json::json!(1), &e);
        assert_eq!(answer["error"]["code"], -32602);
        assert_eq!(
            answer["error"]["data"],
            serde_json::json!({ "code": "ERR_TX_REFUSED", "txid": "t", "refusal": "invalidTx" })
        );
    }

    // =========================================================================
    // Why a request was refused is recorded on the request its mark moved
    // =========================================================================

    fn qval_params(binds: Vec<crate::d1::QVal>) -> Vec<rusqlite::types::Value> {
        use crate::d1::QVal;
        binds
            .into_iter()
            .map(|b| match b {
                QVal::Null => rusqlite::types::Value::Null,
                QVal::Int(i) => rusqlite::types::Value::Integer(i),
                QVal::Text(t) => rusqlite::types::Value::Text(t),
                QVal::Bool(b) => rusqlite::types::Value::Integer(b as i64),
                QVal::Blob(b) => rusqlite::types::Value::Blob(b),
                QVal::Float(f) => rusqlite::types::Value::Real(f),
            })
            .collect()
    }

    /// `RECORD_REFUSAL_SQL` after a mark: the record lands on the request the
    /// mark moved, bounded; a request marked at another time keeps the record
    /// it had. (The monitor's own marks and records run in the Worker suite
    /// `tests/worker_tracker_rule.mjs`, mk12 and st17.)
    #[test]
    fn a_refusal_is_recorded_on_the_request_its_mark_moved() {
        use super::super::tracker_rule::{refusal_record, RECORD_REFUSAL_SQL, REFUSAL_DETAIL_MAX};
        let conn = one_db();
        conn.execute_batch(
            "INSERT INTO proven_tx_reqs (proven_tx_req_id, txid, status, history, raw_tx) VALUES \
               (1, 'a', 'unmined', '{}', x'00'), \
               (2, 'b', 'doubleSpend', '{\"refusal\":{\"by\":\"earlier\"}}', x'00');",
        )
        .unwrap();
        let now = "2026-12-09T00:00:00+00:00";
        for (id, txid) in [(1, "a"), (2, "b")] {
            conn.execute(
                "UPDATE proven_tx_reqs SET status = 'doubleSpend', updated_at = ? WHERE proven_tx_req_id = ? \
                 AND status IN ('unmined', 'unknown', 'unconfirmed', 'callback', 'sending', 'reorg')",
                rusqlite::params![now, id],
            )
            .unwrap();
            let long = "x".repeat(2 * REFUSAL_DETAIL_MAX);
            conn.execute(
                RECORD_REFUSAL_SQL,
                rusqlite::params_from_iter(qval_params(refusal_record(
                    now,
                    "monitor",
                    "doubleSpend",
                    Some(&long),
                    Some("spenderKnown"),
                    txid,
                    "doubleSpend",
                ))),
            )
            .unwrap();
        }
        let history = |txid: &str| -> serde_json::Value {
            let h: String = conn
                .query_row(
                    "SELECT history FROM proven_tx_reqs WHERE txid = ?",
                    [txid],
                    |r| r.get(0),
                )
                .unwrap();
            serde_json::from_str(&h).unwrap()
        };
        let a = history("a");
        assert_eq!(a["refusal"]["by"], "monitor");
        assert_eq!(a["refusal"]["outcome"], "doubleSpend");
        assert_eq!(a["refusal"]["secondSource"], "spenderKnown");
        assert_eq!(a["refusal"]["when"], now);
        assert_eq!(
            a["refusal"]["detail"].as_str().unwrap().len(),
            REFUSAL_DETAIL_MAX
        );
        assert_eq!(history("b")["refusal"]["by"], "earlier");

        // A mark of a request held unfail that the network does not know.
        conn.execute_batch(
            "INSERT INTO proven_tx_reqs (proven_tx_req_id, txid, status, history, raw_tx) VALUES (3, 'c', 'unfail', 'attempted', x'00');",
        )
        .unwrap();
        conn.execute(
            "UPDATE proven_tx_reqs SET status = 'invalid', updated_at = ? WHERE proven_tx_req_id = ?",
            rusqlite::params![now, 3],
        )
        .unwrap();
        conn.execute(
            RECORD_REFUSAL_SQL,
            rusqlite::params_from_iter(qval_params(refusal_record(
                now,
                "monitor",
                "invalidTx",
                Some("unfail: the network does not know it"),
                Some("unknown"),
                "c",
                "invalid",
            ))),
        )
        .unwrap();
        let c = history("c");
        assert_eq!(c["previous"], "attempted");
        assert_eq!(c["refusal"]["secondSource"], "unknown");
        assert_eq!(c["refusal"]["outcome"], "invalidTx");
    }

    /// A failed row presented again with a proof: its request is put to the
    /// monitor's recovery, written where none stands; one in any other state
    /// is left as it is, and nothing else is written.
    #[test]
    fn a_proof_presented_again_puts_the_request_to_the_monitor_and_nothing_else() {
        let look = |conn: &rusqlite::Connection| {
            conn.execute(LOOK_AGAIN_SQL, rusqlite::params!["t", X_RAW, "tn", "tn"])
                .unwrap()
        };
        const X_RAW: [u8; 1] = [7];
        let conn = one_db();
        assert_eq!(look(&conn), 1);
        let read = |conn: &rusqlite::Connection| -> (String, Vec<u8>, String) {
            conn.query_row(
                "SELECT status, raw_tx, history FROM proven_tx_reqs WHERE txid = 't'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
        };
        assert_eq!(read(&conn), ("unfail".into(), vec![7], "{}".into()));
        for (status, after) in [
            ("invalid", "unfail"),
            ("doubleSpend", "unfail"),
            ("unfail", "unfail"),
            ("unmined", "unmined"),
            ("unsent", "unsent"),
            ("completed", "completed"),
        ] {
            conn.execute(
                "UPDATE proven_tx_reqs SET status = ?, raw_tx = X'09', history = 'kept'",
                [status],
            )
            .unwrap();
            assert_eq!(look(&conn), usize::from(status != after), "{status}");
            assert_eq!(read(&conn), (after.into(), vec![9], "kept".into()));
        }
    }

    /// A request marked `doubleSpend` with no outcome recorded keeps the word
    /// its refusal is told by; a recorded one stands.
    #[test]
    fn a_double_spend_presented_again_keeps_its_refusal_s_word() {
        for (history, member) in [
            ("{}", "doubleSpend"),
            (r#"{"notes":[1]}"#, "doubleSpend"),
            (r#"{"refusal":{"outcome":"aborted"}}"#, "aborted"),
        ] {
            let conn = one_db();
            conn.execute(
                "INSERT INTO proven_tx_reqs (txid, status, raw_tx, history) VALUES ('t', 'doubleSpend', X'00', ?)",
                [history],
            )
            .unwrap();
            for _ in 0..2 {
                conn.execute(LOOK_AGAIN_SQL, rusqlite::params!["t", [0u8], "tn", "tn"])
                    .unwrap();
                let (status, outcome): (String, Option<String>) = conn
                    .query_row(REFUSAL_OF_REQ_SQL, ["t"], |r| Ok((r.get(0)?, r.get(1)?)))
                    .unwrap();
                assert_eq!(status, "unfail");
                assert_eq!(refusal_member(Some(&status), outcome.as_deref()), member);
            }
        }
    }

    /// The compensation stamps the row and what it takes back alike, and
    /// leaves the stamp of an output another write holds.
    #[test]
    fn a_refused_payment_s_outputs_carry_its_row_s_stamp() {
        let conn = held_classes_db(1);
        conn.execute("DELETE FROM outputs", []).unwrap();
        for vout in 0..2 {
            conn.execute(
                INTERNALIZE_INSERT_PAYMENT_OUTPUT_SQL,
                rusqlite::params![1, 1, 10, "aa", vout, 1, 1, 0, "p", "s", "02cc", "t1", "t1"],
            )
            .unwrap();
        }
        conn.execute("UPDATE outputs SET updated_at = 't2' WHERE vout = 1", [])
            .unwrap();
        conn.execute("UPDATE transactions SET status = 'failed'", [])
            .unwrap();
        assert_eq!(
            conn.execute(COMPENSATE_ZERO_OUTPUTS_SQL, rusqlite::params!["t3", 1, 1])
                .unwrap(),
            1
        );
        let stamps: String = conn
            .query_row(
                "SELECT group_concat(updated_at) FROM (SELECT updated_at FROM outputs ORDER BY vout)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stamps, "t3,t2");
    }

    // =========================================================================
    // An output is held until the network holds its payment
    // =========================================================================

    /// The re-mark's text, pinned: the one statement run at
    /// the send's take, the stored proof, the canary's SEEN and the unfail
    /// proof.
    const REMARK_TEXT_PINNED: &str = "UPDATE outputs SET spendable = 1, updated_at = ? WHERE txid = ? AND spendable = 0 AND spent_by IS NULL AND (change = 1 OR custom_instructions IS NOT NULL)";

    /// The monitor's statement that offers a transaction's outputs again (at
    /// the send's take, at the stored proof, ...), read from its one place,
    /// and no re-mark of a txid's outputs written out beside it.
    fn monitor_remarks() -> Vec<String> {
        let shared = crate::monitor::REMARK_FREED_OUTPUTS_SQL;
        assert_eq!(shared, REMARK_TEXT_PINNED, "the re-mark's text changed");
        let monitor = include_str!("../monitor.rs");
        let written_out: Vec<&str> = monitor
            .lines()
            .map(str::trim)
            .filter(|l| l.contains("UPDATE outputs SET spendable = 1, updated_at = ? WHERE txid"))
            .collect();
        assert_eq!(
            written_out.len(),
            1,
            "a re-mark written out beside the shared statement: {written_out:?}"
        );
        assert!(
            monitor.matches("REMARK_FREED_OUTPUTS_SQL").count() >= 5,
            "the take, the proof, the canary's SEEN and the unfail proof name the shared statement"
        );
        vec![shared.to_string()]
    }

    /// One row of each class (change, custom instructions) of one
    /// transaction, at `spendable`: the vouts 0 to 3.
    fn held_classes_db(spendable: i64) -> rusqlite::Connection {
        let conn = one_db();
        conn.execute(
            "INSERT INTO transactions (transaction_id, user_id, status, reference, is_outgoing, description, txid) \
             VALUES (1, 1, 'unproven', 'held', 0, 'held', 'aa')",
            [],
        )
        .unwrap();
        for (vout, change, instructions) in [
            (0, 1, None),
            (1, 1, Some("i")),
            (2, 0, Some("i")),
            (3, 0, None),
        ] {
            conn.execute(
                "INSERT INTO outputs (user_id, transaction_id, basket_id, txid, vout, satoshis, spendable, change, \
                 custom_instructions, provided_by, purpose, type) \
                 VALUES (1, 1, 10, 'aa', ?, 1, ?, ?, ?, 'storage', 'receive', 'custom')",
                rusqlite::params![vout, spendable, change, instructions],
            )
            .unwrap();
        }
        conn
    }

    fn vouts_at(conn: &rusqlite::Connection, spendable: i64) -> Vec<i64> {
        let mut stmt = conn
            .prepare("SELECT vout FROM outputs WHERE spendable = ? ORDER BY vout")
            .unwrap();
        stmt.query_map([spendable], |r| r.get(0))
            .unwrap()
            .map(|v| v.unwrap())
            .collect()
    }

    /// Every output a call writes for a payment the network is not known to
    /// hold is held, whichever its class, and the offer credits the named
    /// ones once: a row written since (spent, relinquished) and a row an
    /// internalize did not write are left.
    #[test]
    fn an_output_is_held_until_the_network_holds_its_payment_and_is_then_offered_once() {
        let conn = held_classes_db(1);
        conn.execute("DELETE FROM outputs", []).unwrap();
        conn.execute(
            INTERNALIZE_INSERT_PAYMENT_OUTPUT_SQL,
            rusqlite::params![1, 1, 10, "aa", 0, 1, 1, 0, "p", "s", "02cc", "t1", "t1"],
        )
        .unwrap();
        for (vout, instructions) in [(1, Some("i")), (2, None), (3, None), (4, None), (5, None)] {
            conn.execute(
                INTERNALIZE_INSERT_BASKET_OUTPUT_SQL,
                rusqlite::params![1, 1, 10, "aa", vout, 1, 1, 0, instructions, "t1", "t1"],
            )
            .unwrap();
        }
        assert_eq!(vouts_at(&conn, 1), Vec::<i64>::new());
        // Vout 3: spent outside this server and marked so; vout 4:
        // relinquished; vout 5: another writer's.
        conn.execute_batch(
            "UPDATE outputs SET updated_at = 't2' WHERE vout = 3;
             UPDATE outputs SET basket_id = NULL WHERE vout = 4;
             UPDATE outputs SET purpose = 'change' WHERE vout = 5;",
        )
        .unwrap();
        let offer = |user: i64, named: &str| {
            conn.execute(
                OFFER_HELD_OUTPUTS_SQL,
                rusqlite::params!["t3", 1, user, named],
            )
            .unwrap()
        };
        assert_eq!(offer(2, "[0,1,2,3,4,5]"), 0, "another user's call");
        assert_eq!(offer(1, "[0]"), 1, "the named output alone");
        assert_eq!(vouts_at(&conn, 1), vec![0]);
        assert_eq!(offer(1, "[0,1,2,3,4,5]"), 2);
        assert_eq!(vouts_at(&conn, 1), vec![0, 1, 2]);
        // Spent since: never offered again.
        conn.execute(
            "UPDATE outputs SET spendable = 0, updated_at = 't4' WHERE vout = 0",
            [],
        )
        .unwrap();
        assert_eq!(offer(1, "[0,1,2,3,4,5]"), 0);
    }

    /// One call after another: the one whose offer credited every output it
    /// names, with nothing credited before, answers as the payment's first
    /// credit. Calls at the same moment are not stated here.
    #[test]
    fn the_call_whose_offer_credits_the_payment_answers_as_its_first() {
        // Presented again, and credited by this call.
        assert_eq!(first_credit(true, false, 2, Some(2)), Some(true));
        // Presented once more, after the credit.
        assert_eq!(first_credit(true, true, 1, Some(0)), Some(false));
        // Another output of a payment credited before, a part, no output
        // named, no offer made (a payment with its proof): its own kind.
        assert_eq!(first_credit(true, true, 1, Some(1)), None);
        assert_eq!(first_credit(true, false, 2, Some(1)), None);
        assert_eq!(first_credit(false, false, 0, Some(0)), None);
        assert_eq!(first_credit(false, false, 1, None), None);
    }

    /// The monitor's re-mark offers a held wallet payment and a held basket
    /// insertion that carries its instructions; one without is offered by
    /// the next presentation.
    #[test]
    fn the_monitors_re_mark_offers_the_payment_and_the_insertion_with_instructions() {
        for remark in monitor_remarks() {
            let conn = held_classes_db(0);
            conn.execute(&remark, rusqlite::params!["2026-12-08T00:00:00Z", "aa"])
                .unwrap();
            assert_eq!(vouts_at(&conn, 1), vec![0, 1, 2]);
        }
    }

    /// A payment the network is not known to hold is answered not judged, in
    /// the shape of every such answer.
    #[test]
    fn a_payment_the_network_is_not_known_to_hold_is_answered_not_judged() {
        let answer = crate::door::errors::rpc_error(
            serde_json::json!(1),
            &network_not_known_error(&"77".repeat(32)),
        );
        assert_eq!(answer["error"]["code"], -32602);
        assert_eq!(answer["error"]["parameter"], "tx");
        assert_eq!(
            answer["error"]["data"],
            serde_json::json!({
                "code": "ERR_NOT_JUDGED", "cause": "other", "txid": "77".repeat(32), "input": null
            })
        );
    }
}
