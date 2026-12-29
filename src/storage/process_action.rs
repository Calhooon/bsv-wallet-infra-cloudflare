//! Process Action — after the client signs, updates DB with txid, script offsets,
//! and creates proven_tx_req for broadcast tracking.
//!
//! Ported from rust-wallet-toolbox/src/storage/sqlx/process_action.rs (1,884 lines).
//! Adapted for D1.
//!
//! Flow:
//! 1. Find transaction by reference, validate status (must be unsigned/unprocessed)
//! 2. Verify txid matches raw_tx hash
//! 3. Parse raw_tx to extract script offsets for all outputs
//! 4. Update transaction: set txid, clear raw_tx/input_beef, update status
//! 5. Update each output: set txid, script_offset, script_length, locking_script (for change)
//! 6. Create proven_tx_req for broadcast queue
//! 7. Determine broadcast status based on noSend/delayed flags

use crate::d1::batch::BatchCollector;
use crate::d1::{QVal, Query};
use crate::door::amounts;
use crate::door::rate::{CallCount, MEDIUM_MAX_BYTES};
use crate::error::{Error, Result};
use crate::types::{
    ReviewActionResult, ReviewActionResultStatus, SendWithResult, StorageProcessActionArgs,
    StorageProcessActionResults,
};
use bsv_sdk::primitives::from_var_int;
use chrono::Utc;
use serde::Deserialize;

use super::tracker_rule::{
    bundle_to_send, held_bytes, parents_to_ask, LocalCoins, ReadParents, ScriptRefusal, SendBundle,
    SendJudgment, Tested,
};
use super::StorageD1;

// =============================================================================
// D1 Row Types
// =============================================================================

#[derive(Debug, Deserialize)]
struct TransactionForProcessRow {
    transaction_id: Option<f64>,
    status: Option<String>,
    is_outgoing: Option<f64>,
    input_beef: Option<String>, // hex from hex(input_beef)
}

/// A held transaction a `sendWith` sends, and the bundle judged for it.
struct Companion {
    raw_tx: Vec<u8>,
    input_beef: Option<Vec<u8>>,
    bundle: Option<SendBundle>,
}

#[derive(Debug, Deserialize)]
struct OutputForProcessRow {
    output_id: Option<f64>,
    vout: Option<f64>,
    change: Option<f64>,
    custom_instructions: Option<String>,
    /// The script stored when the action was created, hex; empty when none
    /// is stored in the row (`script_absent`), as for change.
    locking_script: Option<String>,
    script_absent: Option<f64>,
    script_length: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct ProvenTxReqIdRow {
    proven_tx_req_id: Option<f64>,
    status: Option<String>,
}

// =============================================================================
// Script offset extraction from raw transaction
// =============================================================================

/// Parsed script location within a raw transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptInfo {
    /// Where the script starts in the transaction's bytes.
    pub offset: usize,
    /// The script's length in bytes.
    pub length: usize,
}

/// Parse a raw BSV transaction and extract output script offsets.
///
/// BSV transaction format:
/// - 4 bytes: version
/// - varint: input count
/// - inputs (each: 32 txid + 4 vout + varint script_len + script + 4 sequence)
/// - varint: output count
/// - outputs (each: 8 satoshis + varint script_len + script)
/// - 4 bytes: locktime
///
/// Each varint is bsv-rs's `from_var_int`, the node's `ReadCompactSize`
/// without the `MAX_SIZE` bound (the sibling's `readVarInt`): a value written
/// wider than it needs is refused, as the node refuses it, and so is a varint
/// past the end of the bytes.
///
/// Every count and length is carried at 64 bits and narrowed to the target's
/// width only where it moves the position, by a checked conversion; one that
/// cannot be narrowed, or that runs past the end of the bytes, is refused as a
/// transaction that cannot be read to its end. Outputs are reserved no more
/// than the remaining bytes could hold, nor in more bytes than remain.
///
/// Each output's amount, and their total, is at most the coin's supply, or the
/// transaction is refused (`crate::door::amounts`).
pub fn parse_output_scripts(raw_tx: &[u8]) -> Result<Vec<ScriptInfo>> {
    parse_output_scripts_at(raw_tx, usize::BITS)
}

/// The fewest bytes an output takes: 8 of satoshis and a one-byte script length.
const MIN_OUTPUT_BYTES: usize = 9;

/// `parse_output_scripts` on a target whose positions are `width` bits wide.
fn parse_output_scripts_at(raw_tx: &[u8], width: u32) -> Result<Vec<ScriptInfo>> {
    let mut pos = 4; // Skip version

    // Skip inputs
    let input_count = read_varint(raw_tx, &mut pos)?;
    for _ in 0..input_count {
        skip(raw_tx, &mut pos, 32 + 4, width)?; // txid + vout
        let script_len = read_varint(raw_tx, &mut pos)?;
        skip(raw_tx, &mut pos, script_len, width)?;
        skip(raw_tx, &mut pos, 4, width)?; // sequence
    }

    // Parse outputs
    let output_count = read_varint(raw_tx, &mut pos)?;
    // At most as many as the remaining bytes could hold, and no more bytes
    // reserved than remain.
    let per_output = MIN_OUTPUT_BYTES.max(std::mem::size_of::<ScriptInfo>());
    let most = raw_tx.len().saturating_sub(pos) / per_output;
    let mut scripts =
        Vec::with_capacity(usize::try_from(output_count).map_or(most, |n| n.min(most)));

    let mut total = 0;
    for _ in 0..output_count {
        let amount = read_amount(raw_tx, &mut pos, width)?;
        total = amounts::add(amounts::SIGNED, total, amount).map_err(Error::ValidationError)?;
        let script_len = read_varint(raw_tx, &mut pos)?;
        let offset = pos;
        skip(raw_tx, &mut pos, script_len, width)?;
        scripts.push(ScriptInfo {
            offset,
            length: pos - offset,
        });
    }

    Ok(scripts)
}

/// Read the varint at `pos` and move past it.
fn read_varint(raw_tx: &[u8], pos: &mut usize) -> Result<u64> {
    let (n, bytes_read) =
        from_var_int(raw_tx.get(*pos..).unwrap_or_default()).map_err(varint_error(*pos))?;
    *pos += bytes_read;
    Ok(n)
}

/// Read the output's satoshis at `pos` and move past them.
fn read_amount(raw_tx: &[u8], pos: &mut usize, width: u32) -> Result<u64> {
    let mut amount = [0; 8];
    let at = *pos;
    skip(raw_tx, pos, 8, width)?;
    amount.copy_from_slice(&raw_tx[at..*pos]);
    Ok(u64::from_le_bytes(amount))
}

/// Move `pos` past `len` bytes: refused when the end is not below `2^width`
/// or past the end of the bytes.
fn skip(raw_tx: &[u8], pos: &mut usize, len: u64, width: u32) -> Result<()> {
    *pos = u64::try_from(*pos)
        .ok()
        .and_then(|p| p.checked_add(len))
        .filter(|&end| width >= u64::BITS || end >> width == 0)
        .and_then(|end| usize::try_from(end).ok())
        .filter(|&end| end <= raw_tx.len())
        .ok_or_else(|| {
            Error::ValidationError(crate::door::beef_measure::TX_UNREADABLE.to_string())
        })?;
    Ok(())
}

/// The error for a varint at `pos` that bsv-rs's `from_var_int` refused.
fn varint_error(pos: usize) -> impl Fn(bsv_sdk::Error) -> Error {
    move |e| Error::ValidationError(format!("varint at {pos}: {e}"))
}

/// Measure a signed transaction with the stored BEEF it is merged into (when
/// one is stored): refused as too large when the pair's parse would pass the
/// budget, or when the measure cannot read the stored BEEF to its end (the
/// pair is then not measured whole), and refused as unparsable when it
/// cannot read the transaction to its end (`crate::door::beef_measure`).
pub fn admit_signed_tx(raw_tx: &[u8], input_beef: Option<&[u8]>) -> Result<()> {
    use crate::door::beef_measure::{admit_tx, measure, TX_TOO_LARGE};
    let stored = match input_beef.map(measure) {
        Some(m) if !m.readable => return Err(Error::ValidationError(TX_TOO_LARGE.to_string())),
        m => m.map(|m| m.counts),
    };
    admit_tx(raw_tx, stored.as_ref())
}

/// The reference's check of each stored output against the signed
/// transaction (`processAction.ts:446-455` at `ts-stack@57c5f13`): where the
/// action stored the output's script when it was created, the signed
/// transaction's output at that `vout` carries the same script. A script the
/// storage could not know (change, which the caller derives) is not stored,
/// so not compared. An output the signed transaction does not have is refused
/// too: no script there can be the one stored.
pub fn check_signed_output(
    raw_tx: &[u8],
    scripts: &[ScriptInfo],
    vout: usize,
    stored: Option<&[u8]>,
) -> Result<()> {
    let signed = scripts
        .get(vout)
        .and_then(|i| raw_tx.get(i.offset..i.offset.checked_add(i.length)?));
    match (signed, stored) {
        (Some(_), None) => Ok(()),
        (Some(signed), Some(stored)) if signed == stored => Ok(()),
        _ => Err(Error::ValidationError(format!(
            "rawTx output locking script for vout {vout} not equal to expected output script."
        ))),
    }
}

/// Where `createAction` kept an output's script, read from its row: in the
/// row; in the bucket (the row's column NULL and the length it records over
/// the bucket's threshold, `crate::r2::BlobStore::put`); or nowhere (change,
/// whose row records length 0, or a row recording no length).
#[derive(Debug, PartialEq, Eq)]
pub enum StoredScriptAt {
    Row,
    Bucket,
    Nowhere,
}

pub fn stored_script_at(script_absent: Option<f64>, script_length: Option<f64>) -> StoredScriptAt {
    if script_absent.unwrap_or(1.0) == 0.0 {
        StoredScriptAt::Row
    } else if script_length.unwrap_or(0.0) as usize > crate::r2::THRESHOLD {
        StoredScriptAt::Bucket
    } else {
        StoredScriptAt::Nowhere
    }
}

/// A script the row says the bucket holds is compared only once read: no
/// object there is the server's internal error, as a failed read is, before
/// anything is written, never an output with nothing to compare.
pub fn script_from_bucket(output_id: i64, read: Option<Vec<u8>>) -> Result<Vec<u8>> {
    read.ok_or_else(|| {
        Error::InternalError(format!(
            "R2 object outputs/{output_id}/locking_script not found"
        ))
    })
}

/// Compute txid from raw transaction bytes: SHA256d, reversed.
fn compute_txid(raw_tx: &[u8]) -> String {
    use bsv_sdk::sha256d;
    let hash = sha256d(raw_tx);
    // Reverse for display (Bitcoin's display convention)
    let reversed: Vec<u8> = hash.iter().rev().cloned().collect();
    hex::encode(reversed)
}

// =============================================================================
// Implementation
// =============================================================================

impl<'a, B: crate::services::BroadcastService + crate::services::ProofService> StorageD1<'a, B> {
    /// Process a signed transaction: update DB with txid, script offsets,
    /// create broadcast queue entry.
    pub async fn process_action(
        &self,
        user_id: i64,
        args: StorageProcessActionArgs,
    ) -> Result<StorageProcessActionResults> {
        let mut bench = crate::bench::BenchTimer::new("process_action");
        let now = Utc::now();
        let now_str = now.to_rfc3339();

        // =====================================================================
        // Step 1: Validate args
        // =====================================================================
        let reference = args.reference.as_deref().ok_or_else(|| {
            Error::ValidationError("processAction requires a reference".to_string())
        })?;

        let provided_txid = args
            .txid
            .as_deref()
            .ok_or_else(|| Error::ValidationError("processAction requires a txid".to_string()))?;

        let raw_tx = args
            .raw_tx
            .as_deref()
            .ok_or_else(|| Error::ValidationError("processAction requires raw_tx".to_string()))?;

        if raw_tx.is_empty() {
            return Err(Error::ValidationError(
                "processAction raw_tx must not be empty".to_string(),
            ));
        }
        // At most the payment figure of the signed transaction is read
        // (`crate::door::payment`), before it is hashed, parsed or written.
        crate::door::payment::admit(raw_tx.len() as u64, self.payment_budget())?;

        // =====================================================================
        // Step 2: Verify txid matches raw_tx
        // =====================================================================
        let computed_txid = compute_txid(raw_tx);
        if computed_txid != provided_txid {
            return Err(Error::ValidationError(format!(
                "txid mismatch: provided {} but raw_tx hashes to {}",
                provided_txid, computed_txid
            )));
        }

        // =====================================================================
        // Step 3: Find transaction by reference
        // =====================================================================
        let tx_row: TransactionForProcessRow = Query::new(
            r#"SELECT transaction_id, status, is_outgoing, hex(input_beef) as input_beef
               FROM transactions WHERE user_id = ? AND reference = ?"#,
        )
        .bind(user_id)
        .bind(reference)
        .fetch_one(self.db)
        .await
        .map_err(|_| {
            Error::NotFound(format!(
                "Transaction with reference '{}' not found",
                reference
            ))
        })?;

        let tx_id = tx_row
            .transaction_id
            .map(|v| v as i64)
            .ok_or_else(|| Error::NotFound("Transaction ID missing".to_string()))?;

        let status = tx_row.status.as_deref().unwrap_or("unknown");
        let is_outgoing = tx_row.is_outgoing.map(|v| v != 0.0).unwrap_or(false);

        // =====================================================================
        // Step 4: Validate transaction state
        // =====================================================================
        if !is_outgoing {
            return Err(Error::ValidationError(
                "Cannot process an incoming transaction".to_string(),
            ));
        }

        match status {
            "unsigned" | "unprocessed" => {} // OK
            _ => {
                return Err(Error::ValidationError(format!(
                    "Cannot process transaction with status '{}'. Must be 'unsigned' or 'unprocessed'",
                    status
                )));
            }
        }

        // =====================================================================
        // Step 5: Parse raw_tx to get output script offsets; its amounts are
        // held to the supply here, whether it is sent now, later or not at all
        // =====================================================================
        let output_scripts = parse_output_scripts(raw_tx)?;

        // =====================================================================
        // Step 6: Get the stored input_beef for proven_tx_req
        // =====================================================================
        // input_beef may live in R2 (D1 column NULL for >4KB blobs — the COMMON case
        // for deep ancestry). Without this fallback the largest txs silently downgrade
        // to raw-tx-only inline broadcast — the exact orphan-mempool failure of the
        // 2026-04-15 incident (the monitor's send_waiting had this fix; the inline
        // path did not until the 2026-07-13 Arcade migration surfaced it, since Arcade
        // rejects bare raw txs outright instead of quietly accepting them).
        let input_beef_bytes = match tx_row.input_beef.as_deref().filter(|h| !h.is_empty()) {
            Some(h) => Some(hex::decode(h).map_err(|e| Error::InternalError(e.to_string()))?),
            // A read that fails ends the call: what the BEEF carries is not known.
            None => {
                let store = crate::r2::BlobStore::new(self.blobs);
                store.get("transactions", tx_id, "input_beef", None).await?
            }
        };

        // The signed transaction is merged into the stored BEEF and parsed with
        // it, here and by the monitor: both are measured before anything is
        // written, and a pair over the budget is refused as too large.
        admit_signed_tx(raw_tx, input_beef_bytes.as_deref())?;

        // =====================================================================
        // Step 7: Determine target status
        // =====================================================================
        let (tx_status, req_status) = if args.is_no_send && !args.is_send_with {
            ("nosend", "nosend")
        } else if args.is_delayed {
            // 'sending', NOT 'unprocessed' (audit M2): the TS reference
            // promotes a queued delayed send to 'sending' immediately
            // (processAction.ts:177-186), which keeps it structurally out of
            // TaskFailAbandoned's unsigned/unprocessed sweep. Leaving it
            // 'unprocessed' let fail_abandoned kill a fully signed,
            // queued-for-broadcast tx on a pure timeout whenever ARC flapped
            // past the window — releasing inputs that the pending req could
            // still broadcast later.
            ("sending", "unsent")
        } else {
            ("sending", "unprocessed")
        };

        // =====================================================================
        // Step 7b: The judgment of what this call sends, before any write
        // =====================================================================
        // This call sends the transaction itself unless it is held (no-send)
        // or delayed (the monitor sends it later), and each held companion it
        // names in `sendWith` (the monitor posts it next). Each of those is
        // judged here, once, with its input BEEF: a refusal refuses the call
        // and nothing is written or sent; not judged is no verdict. A held or
        // delayed transaction is judged for finality and maturity when it is
        // sent, never before.
        let sends_now = tx_status == "sending" && !args.is_delayed;
        let bundle = match input_beef_bytes.as_deref() {
            Some(input_beef) if sends_now => bundle_to_send(input_beef, raw_tx),
            _ => None,
        };
        // The count (`StorageD1::admit_heavy`), once for the whole call: the
        // transaction with its input BEEF where that is judged, else with the
        // stored parents the one-input check below reads; and each companion
        // with its own input BEEF, each time it is named.
        let own_parents = match &bundle {
            Some(_) => None,
            None => Some(self.local_parents(user_id, raw_tx).await?),
        };
        let own_weight = match &own_parents {
            Some(parents) => parents.weight,
            None => (raw_tx.len() + input_beef_bytes.as_deref().map_or(0, <[u8]>::len)) as u64,
        };
        let companions: &[String] = if !args.is_no_send || args.is_send_with {
            &args.send_with
        } else {
            &[]
        };
        let held_weights = self.held_weights(user_id, companions).await?;
        let weight_of = |txid: &String| held_weights.get(txid).copied().unwrap_or(0);
        let weight = companions
            .iter()
            .map(weight_of)
            .fold(own_weight, u64::saturating_add);
        // A call refused by its output check is not counted: one the count
        // asks for by its bytes, or by the scripts it runs against its stored
        // parents, has its outputs checked here first, as step 8 does.
        let mut count = CallCount::of(weight);
        let by_bytes = count.due();
        if by_bytes.is_some() {
            self.signed_output_rows(tx_id, raw_tx, &output_scripts)
                .await?;
            self.admit_heavy(by_bytes).await?;
        }
        // What the transaction is judged by is read once. Its scripts are read
        // from it, and the count asked where they are not ordinary; then the
        // test of the confiscation form, over the same bytes; then the
        // judgment: of the bundle here, or, with none, the one-input check
        // after the writes. Each companion in its turn after it.
        let own = match (&bundle, &own_parents) {
            (None, Some(parents)) => Some(self.read_parents(raw_tx, parents).await?),
            _ => None,
        };
        match (&bundle, &own) {
            (Some(bundle), _) => count.read(|scripts| bundle.read_into(scripts)),
            (None, Some(ReadParents { coins, .. })) => {
                // A read that failed runs nothing, and ends the call there.
                if let Ok(Some(coins)) = coins {
                    count.read(|scripts| coins.read_into(raw_tx, scripts));
                }
            }
            (None, None) => {}
        }
        let by_scripts = count.due();
        if by_scripts.is_some() && bundle.is_none() {
            self.signed_output_rows(tx_id, raw_tx, &output_scripts)
                .await?;
        }
        self.admit_heavy(by_scripts).await?;
        // In every mode, before anything is judged, written or sent.
        let parents = parents_to_ask("processAction", raw_tx, input_beef_bytes.as_deref())?;
        let (own_coins, tested) = match own {
            Some(ReadParents { coins, tested }) => (Some(coins), tested),
            None => (None, Tested::new()),
        };
        self.refuse_stored_confiscation(user_id, "processAction", &parents, tested)
            .await?;
        let judged = match &bundle {
            Some(bundle) => Some(self.judge_bundle(bundle).await),
            None => None,
        };
        drop(bundle);
        let mut not_judged = Vec::new();
        match judged {
            Some(SendJudgment::Refused(e)) => return Err(e),
            Some(SendJudgment::NotJudged(words)) => not_judged.push(words),
            Some(SendJudgment::Taken) | None => {}
        }
        // The companions' stored parents are asked for once, together.
        let mut parents = std::collections::BTreeSet::new();
        for sw_txid in companions {
            let held = self.held_companion(user_id, sw_txid, weight_of(sw_txid));
            let Some(held) = held.await? else { continue };
            if let Some(bundle) = &held.bundle {
                count.read(|scripts| bundle.read_into(scripts));
                self.admit_heavy(count.due()).await?;
            }
            let input_beef = held.input_beef.as_deref();
            parents.extend(parents_to_ask("processAction", &held.raw_tx, input_beef)?);
            let Some(bundle) = &held.bundle else { continue };
            match self.judge_bundle(bundle).await {
                SendJudgment::Refused(e) => return Err(e),
                SendJudgment::NotJudged(words) => not_judged.push(words),
                SendJudgment::Taken => {}
            }
        }
        self.refuse_stored_confiscation(user_id, "processAction", &parents, Tested::new())
            .await?;
        for words in &not_judged {
            worker::console_log!("processAction: not judged, sent: {}", words);
        }

        // =====================================================================
        // Step 8: Load output records for this transaction
        // =====================================================================
        // Every stored output against the signed transaction, before anything
        // is written: a script stored at creation must be the one signed.
        let output_rows = self
            .signed_output_rows(tx_id, raw_tx, &output_scripts)
            .await?;

        bench.lap("setup");

        // =====================================================================
        // Step 9: Atomic write batch — update transaction + outputs
        // =====================================================================
        let mut batch = BatchCollector::new(self.db);

        // Update transaction: set txid, status, store raw_tx, clear input_beef.
        //
        // 2026-04-15 FIX (data loss bug): previously this cleared raw_tx = NULL,
        // diverging from bsv-wallet-toolbox-rs/src/storage/sqlx/process_action.rs:516
        // which keeps raw_tx. The reference comment explains why:
        //   "Store raw_tx on the transaction record so child transactions can find
        //    it during BEEF construction. ... input_beef is cleared because the
        //    proven_tx_req record now holds the authoritative copy."
        //
        // Our bug caused every x402 payment's raw_tx to be destroyed at broadcast
        // time. When later txs spent from those parents, BEEF reconstruction was
        // impossible, broadcasts sent only raw_tx (no parent context), miners put
        // the children into orphan mempool, and they never mined. This created
        // the ~800 stuck backlog diagnosed on 2026-04-15. See UNPROVEN-BACKLOG-DESIGN.md.
        // Route raw_tx through BlobStore so >4KB blobs land in R2 instead
        // of blowing up the D1 1MB row limit on multi-input drain/consolidate
        // txs. tx_id is known here so single-phase works.
        let store = crate::r2::BlobStore::new(self.blobs);
        let (raw_tx_d1, _) = store.put("transactions", tx_id, "raw_tx", raw_tx).await?;
        batch.add(
            "UPDATE transactions SET txid = ?, status = ?, raw_tx = ?, input_beef = NULL, updated_at = ? WHERE transaction_id = ?",
            vec![
                QVal::Text(provided_txid.to_string()),
                QVal::Text(tx_status.to_string()),
                raw_tx_d1.map(QVal::Blob).unwrap_or(QVal::Null),
                QVal::Text(now_str.clone()),
                QVal::Int(tx_id),
            ],
        )?;

        // Update each output with txid and script offset/length.
        //
        // Ownership predicate (matches the post-proof monitor filter):
        //   is_ours = change = 1 OR custom_instructions IS NOT NULL
        //
        // - change = 1               → storage-generated change; we sign via derivation_*
        // - custom_instructions != ? → user-provided self-send (BRC-29 derivation in JSON)
        // - external recipient       → change = 0 AND custom_instructions = NULL
        //
        // Previously we keyed the spendable flip on `is_change` alone, which
        // meant self-send outputs (change = 0, custom_instructions populated)
        // stayed non-spendable after a successful broadcast and the funds
        // appeared "lost" from the wallet's perspective.
        for row in &output_rows {
            let output_id = row.output_id.map(|v| v as i64).unwrap_or(0);
            let vout = row.vout.map(|v| v as usize).unwrap_or(0);
            let is_change = row.change.map(|v| v != 0.0).unwrap_or(false);
            let has_custom_instructions = row.custom_instructions.is_some();
            let is_ours = is_change || has_custom_instructions;

            if vout >= output_scripts.len() {
                continue; // Skip if vout is out of range (shouldn't happen)
            }

            let script_info = &output_scripts[vout];

            if is_change {
                // Change output: extract locking script from raw_tx and store it.
                // Route through BlobStore — P2PKH scripts are 25 B so stay inline,
                // but non-P2PKH change (if ever used) would overflow D1 without this.
                let script_bytes =
                    &raw_tx[script_info.offset..script_info.offset + script_info.length];
                let (script_d1, _) = store
                    .put("outputs", output_id, "locking_script", script_bytes)
                    .await?;

                batch.add(
                    "UPDATE outputs SET txid = ?, script_offset = ?, script_length = ?, locking_script = ?, spendable = 1, updated_at = ? WHERE output_id = ?",
                    vec![
                        QVal::Text(provided_txid.to_string()),
                        QVal::Int(script_info.offset as i64),
                        QVal::Int(script_info.length as i64),
                        script_d1.map(QVal::Blob).unwrap_or(QVal::Null),
                        QVal::Text(now_str.clone()),
                        QVal::Int(output_id),
                    ],
                )?;
            } else if is_ours {
                // Self-send: locking_script was already stored at create_action
                // time (user supplied the P2PKH to their own derived address).
                // Record the on-chain offset/length and flip spendable = 1 so
                // future create_action calls can select this UTXO.
                batch.add(
                    "UPDATE outputs SET txid = ?, script_offset = ?, script_length = ?, spendable = 1, updated_at = ? WHERE output_id = ?",
                    vec![
                        QVal::Text(provided_txid.to_string()),
                        QVal::Int(script_info.offset as i64),
                        QVal::Int(script_info.length as i64),
                        QVal::Text(now_str.clone()),
                        QVal::Int(output_id),
                    ],
                )?;
            } else {
                // External recipient: set txid and script offset only.
                // Keep spendable = 0 — these outputs belong to the recipient.
                batch.add(
                    "UPDATE outputs SET txid = ?, script_offset = ?, script_length = ?, updated_at = ? WHERE output_id = ?",
                    vec![
                        QVal::Text(provided_txid.to_string()),
                        QVal::Int(script_info.offset as i64),
                        QVal::Int(script_info.length as i64),
                        QVal::Text(now_str.clone()),
                        QVal::Int(output_id),
                    ],
                )?;
            }
        }

        batch.execute().await?;

        // =====================================================================
        // Step 10: Create or update proven_tx_req for broadcast tracking
        // =====================================================================
        let existing_req: Option<ProvenTxReqIdRow> =
            Query::new("SELECT proven_tx_req_id, status FROM proven_tx_reqs WHERE txid = ?")
                .bind(provided_txid)
                .fetch_optional(self.db)
                .await?;

        if let Some(req) = existing_req {
            let req_id = req.proven_tx_req_id.map(|v| v as i64).unwrap_or(0);
            let existing_status = req.status.as_deref().unwrap_or("unknown");

            // raw_tx is NOT NULL in schema AND always present — bind directly
            // (matches reference, keeps constraint honest). Only input_beef
            // (nullable, potentially huge) goes through BlobStore.
            let req_ib_d1 = match input_beef_bytes.as_deref() {
                Some(bytes) => {
                    store
                        .put("proven_tx_reqs", req_id, "input_beef", bytes)
                        .await?
                        .0
                }
                None => None,
            };

            // Update with raw_tx + input_beef even if status is terminal.
            // A prior network-fallback INSERT may have created this entry
            // WITHOUT input_beef. We must fill it in now so future
            // build_input_beef calls can reconstruct the BEEF chain.
            // (Matches Go toolbox's upsertKnownTx which always overwrites.)
            if matches!(existing_status, "completed" | "unmined" | "unproven") {
                // Terminal state — preserve status but fill in missing data
                Query::new(
                    "UPDATE proven_tx_reqs SET raw_tx = ?, input_beef = ?, updated_at = ? WHERE proven_tx_req_id = ?",
                )
                .bind(raw_tx)
                .bind(req_ib_d1)
                .bind(now)
                .bind(req_id)
                .execute(self.db)
                .await?;
            } else {
                Query::new(
                    "UPDATE proven_tx_reqs SET status = ?, raw_tx = ?, input_beef = ?, attempts = attempts + 1, updated_at = ? WHERE proven_tx_req_id = ?",
                )
                .bind(req_status)
                .bind(raw_tx)
                .bind(req_ib_d1)
                .bind(now)
                .bind(req_id)
                .execute(self.db)
                .await?;
            }
        } else {
            // Two-phase: INSERT with blob columns = NULL to reserve the PK,
            // then BlobStore.put() with the assigned req_id, then UPDATE to
            // fill in either the inline blobs or the R2-routed NULLs.
            let notify_json = format!("{{\"transactionIds\":[{}]}}", tx_id);

            // Single-phase INSERT for raw_tx (NOT NULL, always available here —
            // the client's signed tx). Reference binds raw_tx directly; we do
            // the same. For input_beef (nullable + potentially large), use
            // two-phase so R2 overflow works.
            let req_meta = Query::new(
                r#"INSERT INTO proven_tx_reqs
                    (txid, status, attempts, history, notify, notified, raw_tx, input_beef, created_at, updated_at)
                   VALUES (?, ?, 1, '{}', ?, 0, ?, NULL, ?, ?)"#,
            )
            .bind(provided_txid)
            .bind(req_status)
            .bind(notify_json.as_str())
            .bind(raw_tx)
            .bind(now)
            .bind(now)
            .execute(self.db)
            .await?;
            let req_id = req_meta.last_row_id;
            if let Some(ib_bytes) = input_beef_bytes.as_deref() {
                let (ib_d1, _) = store
                    .put("proven_tx_reqs", req_id, "input_beef", ib_bytes)
                    .await?;
                Query::new(
                    "UPDATE proven_tx_reqs SET input_beef = ?, updated_at = ? WHERE proven_tx_req_id = ?",
                )
                .bind(ib_d1)
                .bind(now)
                .bind(req_id)
                .execute(self.db)
                .await?;
            }
        }
        bench.lap("write_batch_and_req");

        // With no judgment above (a held or delayed transaction, or no input
        // BEEF), the one-input check against the caller's stored parents and
        // their stored proofs: a script that fails under the node's word, for
        // a coin proven at or after Genesis, ends the action here. Missing
        // local parent bytes, a coin with no stored proof, and any other
        // spend not judged, are no verdict.
        let fails = match own_coins {
            None => None,
            Some(coins) => match self.local_script_refusal(raw_tx, coins?).await {
                Some(ScriptRefusal::Fails(reason)) => Some(reason),
                Some(ScriptRefusal::NotJudged { .. }) | None => None,
            },
        };
        if let Some(reason) = fails {
            self.fail_local_script(user_id, provided_txid, &reason, "processAction")
                .await?;
            return Ok(StorageProcessActionResults {
                send_with_results: Some(vec![SendWithResult {
                    txid: provided_txid.to_string(),
                    status: "failed".into(),
                }]),
                not_delayed_results: None,
                log: Some(reason),
            });
        }

        // =====================================================================
        // Step 11: Broadcast transaction to BSV network
        //
        // Preference order (matches bsv-wallet-toolbox-rs `post_beef` pattern):
        //  1. Build a BEEF from stored input_beef (ancestors) + new raw_tx and
        //     call broadcast_beef so miners receive full ancestry — prevents
        //     orphan mempool issues when our parents haven't propagated yet.
        //  2. Fall back to broadcast_raw_tx only if input_beef is unavailable
        //     or the BEEF merge fails.
        //
        // This is the fix for the 2026-04-15 incident (805 stuck txs). See
        // UNPROVEN-BACKLOG-DESIGN.md for full context.
        // =====================================================================
        // Delayed actions NEVER broadcast inline (review M-A: the M2 status
        // change made tx_status 'sending' for delayed too, which
        // accidentally routed them through this inline block — blocking the
        // RPC on ARC and defeating the whole point of is_delayed; the
        // monitor's send_waiting owns delayed broadcast via the 'unsent'
        // req).
        // What the broadcaster answered in this call, for the answer below:
        // `None` when the call sent nothing.
        let mut sent_word: Option<ReviewActionResultStatus> = None;
        if tx_status == "sending" && !args.is_delayed {
            let beef_hex_opt: Option<String> = input_beef_bytes.as_ref().and_then(|ib| {
                use bsv_sdk::transaction::Beef;
                match Beef::from_binary(ib).and_then(|mut beef| {
                    beef.merge_raw_tx(raw_tx.to_vec(), None)?;
                    beef.to_binary()
                }) {
                    Ok(bytes) => Some(hex::encode(bytes)),
                    Err(e) => {
                        worker::console_error!(
                            "processAction: could not rebuild BEEF for {} (falling back to raw_tx): {}",
                            provided_txid,
                            e
                        );
                        None
                    }
                }
            });

            let broadcast_result = match &beef_hex_opt {
                Some(beef_hex) => self.broadcast.broadcast_beef(beef_hex, provided_txid).await,
                None => {
                    let raw_tx_hex = hex::encode(raw_tx);
                    self.broadcast
                        .broadcast_raw_tx(&raw_tx_hex, provided_txid)
                        .await
                }
            };

            // A take only when a node is known to hold it, by the send's own
            // answer or the second source's, asked at most once; any other
            // answer leaves the row `sending` for the monitor's send.
            match crate::services::held_by_a_node(broadcast_result, self.broadcast, provided_txid)
                .await
            {
                Ok(result) => {
                    worker::console_log!("processAction: a node holds txid={}", provided_txid);
                    self.record_hint(
                        provided_txid,
                        "immediateBroadcastHint",
                        "success",
                        serde_json::json!([result.tx_status]),
                        false,
                    )
                    .await?;
                    // Update to unproven/unmined (a node holds it)
                    let mut bcast_batch = BatchCollector::new(self.db);
                    let _ = bcast_batch.add(
                        "UPDATE transactions SET status = 'unproven', updated_at = ? WHERE transaction_id = ?",
                        vec![QVal::Text(now_str.clone()), QVal::Int(tx_id)],
                    );
                    let _ = bcast_batch.add(
                        "UPDATE proven_tx_reqs SET status = 'unmined', updated_at = ? WHERE txid = ?",
                        vec![QVal::Text(now_str.clone()), QVal::Text(provided_txid.to_string())],
                    );
                    let _ = bcast_batch.add(
                        super::tracker_rule::RECORD_TAKEN_SQL,
                        vec![
                            QVal::Text(now_str.clone()),
                            QVal::Text("processAction".to_string()),
                            QVal::Text(provided_txid.to_string()),
                        ],
                    );
                    let _ = bcast_batch.execute().await;
                    sent_word = Some(ReviewActionResultStatus::Success);
                }
                Err(error) => {
                    // A refusal or no verdict: the row stays `sending` and the
                    // monitor sends it again; the answer says the word.
                    sent_word = Some(match &error {
                        crate::services::BroadcastError::InvalidTx(_) => {
                            ReviewActionResultStatus::InvalidTx
                        }
                        crate::services::BroadcastError::DoubleSpend(_) => {
                            ReviewActionResultStatus::DoubleSpend
                        }
                        crate::services::BroadcastError::ServiceError(_)
                        | crate::services::BroadcastError::PolicyRefusal(_) => {
                            ReviewActionResultStatus::ServiceError
                        }
                    });
                    let outcome = match &error {
                        crate::services::BroadcastError::InvalidTx(_) => "invalidTx",
                        crate::services::BroadcastError::DoubleSpend(_) => "doubleSpend",
                        crate::services::BroadcastError::ServiceError(_) => "serviceError",
                        crate::services::BroadcastError::PolicyRefusal(r) => r.outcome(),
                    };
                    self.record_hint(
                        provided_txid,
                        "immediateBroadcastHint",
                        outcome,
                        error.hint_words(),
                        true,
                    )
                    .await?;
                }
            }
        }
        bench.lap("broadcast");

        // =====================================================================
        // Step 12: Build send_with_results
        // =====================================================================
        let mut send_results = Vec::new();

        if !args.is_no_send || args.is_send_with {
            // The main transaction: `unproven` when the broadcaster took it
            // in this call, else `sending`.
            send_results.push(SendWithResult {
                txid: provided_txid.to_string(),
                status: if sent_word == Some(ReviewActionResultStatus::Success) {
                    "unproven"
                } else {
                    "sending"
                }
                .to_string(),
            });

            // Process send_with txids (batch broadcast)
            for sw_txid in &args.send_with {
                send_results.push(SendWithResult {
                    txid: sw_txid.clone(),
                    status: "sending".to_string(),
                });

                // Update the send_with transaction's status
                Query::new(
                    "UPDATE transactions SET status = 'sending', updated_at = ? WHERE txid = ? AND user_id = ?",
                )
                .bind(now)
                .bind(sw_txid.as_str())
                .bind(user_id)
                .execute(self.db)
                .await?;

                // Queue the companion's proven_tx_req for ACTUAL broadcast
                // (audit M6): the reference posts the whole sendWith batch
                // (processAction.ts shareReqsWithWorld). The old code set the
                // tx 'sending' but left the req at 'nosend' — a status
                // claiming broadcast activity that never happens (send_waiting
                // only selects 'unsent'/'sending' reqs). 'nosend' → 'unsent'
                // hands it to the next monitor cycle; ARC's verdict then
                // drives the real status.
                Query::new(
                    "UPDATE proven_tx_reqs SET status = 'unsent', updated_at = ? \
                     WHERE txid = ? AND status = 'nosend' \
                       AND EXISTS (SELECT 1 FROM transactions tx \
                                   WHERE tx.txid = proven_tx_reqs.txid AND tx.user_id = ?)",
                )
                .bind(now)
                .bind(sw_txid.as_str())
                .bind(user_id)
                .execute(self.db)
                .await?;
            }
        }
        bench.done();

        // With `sendWith` companions (each queued for the monitor's send), a
        // taken send answers no `notDelayedResults`: the reference's own
        // storage sends the companions with it and answers each `unproven`
        // and `success`, which its wallet reads as no review.
        let taken_with_companions =
            sent_word == Some(ReviewActionResultStatus::Success) && !args.send_with.is_empty();
        Ok(StorageProcessActionResults {
            send_with_results: Some(send_results),
            not_delayed_results: sent_word.filter(|_| !taken_with_companions).map(|status| {
                vec![ReviewActionResult {
                    txid: provided_txid.to_string(),
                    status,
                    competing_txs: None,
                    competing_beef: None,
                }]
            }),
            log: None,
        })
    }

    /// The output rows of the action `tx_id`, each held to the signed
    /// transaction ([`check_signed_output`]). Reads only.
    async fn signed_output_rows(
        &self,
        tx_id: i64,
        raw_tx: &[u8],
        output_scripts: &[ScriptInfo],
    ) -> Result<Vec<OutputForProcessRow>> {
        let output_rows: Vec<OutputForProcessRow> = Query::new(
            "SELECT output_id, vout, change, custom_instructions, \
             hex(locking_script) AS locking_script, locking_script IS NULL AS script_absent, \
             script_length FROM outputs WHERE transaction_id = ? ORDER BY vout",
        )
        .bind(tx_id)
        .fetch_all(self.db)
        .await?;
        let blobs = crate::r2::BlobStore::new(self.blobs);
        for row in &output_rows {
            let output_id = row.output_id.map(|v| v as i64).unwrap_or(0);
            let vout = row.vout.map(|v| v as usize).unwrap_or(0);
            let stored = match stored_script_at(row.script_absent, row.script_length) {
                StoredScriptAt::Row => Some(
                    hex::decode(row.locking_script.as_deref().unwrap_or_default())
                        .map_err(|e| Error::DatabaseError(e.to_string()))?,
                ),
                StoredScriptAt::Bucket => Some(script_from_bucket(
                    output_id,
                    blobs
                        .get("outputs", output_id, "locking_script", None)
                        .await?,
                )?),
                StoredScriptAt::Nowhere => None,
            };
            check_signed_output(raw_tx, output_scripts, vout, stored.as_deref())?;
        }
        Ok(output_rows)
    }

    /// The caller's held transaction `txid` as a `sendWith` sends it: its
    /// stored request's bytes and input BEEF, and the two made one, to be
    /// judged ([`SendJudgment`]). `None` when nothing of the caller's is held
    /// under `txid`. No bundle when the request keeps no input BEEF, or the
    /// two are more bytes than `weighed`, what
    /// [`held_weights`](Self::held_weights) answered in this call (0: nothing
    /// was held then).
    async fn held_companion(
        &self,
        user_id: i64,
        txid: &str,
        weighed: u64,
    ) -> Result<Option<Companion>> {
        #[derive(Deserialize)]
        struct Held {
            proven_tx_req_id: f64,
            raw_tx: String,
            input_beef: Option<String>,
        }
        let held: Option<Held> = Query::new(
            "SELECT r.proven_tx_req_id, hex(r.raw_tx) AS raw_tx, hex(r.input_beef) AS input_beef \
             FROM proven_tx_reqs r WHERE r.txid = ? AND r.status = 'nosend' \
               AND EXISTS (SELECT 1 FROM transactions tx WHERE tx.txid = r.txid AND tx.user_id = ?)",
        )
        .bind(txid)
        .bind(user_id)
        .fetch_optional(self.db)
        .await?;
        let Some(held) = held else { return Ok(None) };
        let raw_tx = hex::decode(&held.raw_tx).map_err(|e| Error::InternalError(e.to_string()))?;
        let input_beef = match held.input_beef.filter(|h| !h.is_empty()) {
            Some(h) => Some(hex::decode(h).map_err(|e| Error::InternalError(e.to_string()))?),
            None => {
                crate::r2::BlobStore::new(self.blobs)
                    .get(
                        "proven_tx_reqs",
                        held.proven_tx_req_id as i64,
                        "input_beef",
                        None,
                    )
                    .await?
            }
        };
        let bundle = input_beef
            .as_ref()
            .filter(|input_beef| (raw_tx.len() + input_beef.len()) as u64 <= weighed)
            .and_then(|input_beef| bundle_to_send(input_beef, &raw_tx));
        Ok(Some(Companion {
            raw_tx,
            input_beef,
            bundle,
        }))
    }

    /// The bytes [`held_companion`](Self::held_companion) reads of each of
    /// `txids` the caller holds, its stored transaction's and its input BEEF's: the
    /// scripts it can run are among them. Lengths alone are read. A txid with
    /// nothing to judge is not in the answer.
    async fn held_weights(
        &self,
        user_id: i64,
        txids: &[String],
    ) -> Result<std::collections::HashMap<String, u64>> {
        #[derive(Deserialize)]
        struct Held {
            txid: String,
            proven_tx_req_id: f64,
            raw_bytes: f64,
            beef_bytes: Option<f64>,
        }
        let names: Vec<String> = txids
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut weights = std::collections::HashMap::new();
        for some in crate::d1::chunks::bind_chunks(&names, 1) {
            let mut query = Query::new(format!(
                "SELECT r.txid, r.proven_tx_req_id, length(CAST(r.raw_tx AS BLOB)) AS raw_bytes, \
                 length(CAST(r.input_beef AS BLOB)) AS beef_bytes \
                 FROM proven_tx_reqs r WHERE r.status = 'nosend' \
                   AND EXISTS (SELECT 1 FROM transactions tx WHERE tx.txid = r.txid AND tx.user_id = ?) \
                   AND r.txid IN ({})",
                crate::d1::chunks::placeholders(some.len())
            ))
            .bind(user_id);
            for txid in some {
                query = query.bind(txid.as_str());
            }
            for held in query.fetch_all::<Held>(self.db).await? {
                let beef = self
                    .stored_len(
                        held.beef_bytes,
                        "proven_tx_reqs",
                        held.proven_tx_req_id as i64,
                        "input_beef",
                    )
                    .await?;
                if let Some(beef) = beef {
                    weights.insert(held.txid, beef.saturating_add(held.raw_bytes as u64));
                }
            }
        }
        Ok(weights)
    }

    /// The stored transaction `txid`, with no stored proof, for the result
    /// `posted`: tested for the confiscation form, and, judged, the bytes and
    /// the coins its scripts are run by, the count asked for them. `None`: no
    /// script is run.
    ///
    /// Its bytes are its row's (`in_row`, as hex); else the bucket's, or its
    /// request's (`in_request`) for a success, which runs none; else its
    /// request's, which are then tested alone. Held nowhere, the call ends as
    /// a read that fails does, and is not counted. Bytes the bucket alone
    /// holds are weighed by their length where that makes the large class, and
    /// are read before the count where it does not.
    async fn stored_result(
        &self,
        user_id: i64,
        txid: &str,
        id: i64,
        in_row: &str,
        in_request: &str,
        posted: Posted,
    ) -> Result<Option<(Vec<u8>, Result<Option<LocalCoins>>)>> {
        let method = "updateTransactionStatusAfterBroadcast";
        let decoded = |h: &str| hex::decode(h).map_err(|e| Error::InternalError(e.to_string()));
        let is_it = |bytes: &[u8]| compute_txid(bytes) == txid;
        let (in_row, in_request) = (decoded(in_row)?, decoded(in_request)?);
        let requested = is_it(&in_request);
        let judged = posted == Posted::Judged;
        let (mut parents, mut count) = (None, CallCount::of(0));
        let held = if !in_row.is_empty() {
            Some(in_row)
        } else if !judged {
            match requested {
                true => None,
                false => self.stored_raw_tx(id, "").await?,
            }
        } else {
            match self.stored_len(None, "transactions", id, "raw_tx").await? {
                None => None,
                Some(bytes) => {
                    if requested {
                        let known = self.local_parents(user_id, &in_request).await?;
                        count.weigh(known.weight);
                        parents = Some(known);
                    } else if bytes > MEDIUM_MAX_BYTES {
                        count.weigh(bytes);
                    }
                    self.admit_heavy(count.due()).await?;
                    self.stored_raw_tx(id, "").await?
                }
            }
        };
        let (mut coins, mut tested) = (None, Tested::new());
        if let Some(bytes) = held.as_deref().filter(|bytes| judged && is_it(bytes)) {
            let parents = match parents {
                Some(known) => known,
                None => {
                    let known = self.local_parents(user_id, bytes).await?;
                    count.weigh(known.weight);
                    self.admit_heavy(count.due()).await?;
                    known
                }
            };
            // Their one read, before the ask by the scripts read from it. A
            // read that failed runs nothing and is not counted.
            let read = self.read_parents(bytes, &parents).await?;
            if let Ok(Some(coins)) = &read.coins {
                count.read(|scripts| coins.read_into(bytes, scripts));
            }
            self.admit_heavy(count.due()).await?;
            (coins, tested) = (Some(read.coins), read.tested);
        }
        let bytes = match held {
            Some(bytes) if in_request.is_empty() || is_it(&bytes) => bytes,
            _ if !in_request.is_empty() => in_request,
            held => held_bytes(id, held)?,
        };
        let spent = parents_to_ask(method, &bytes, None)?;
        self.refuse_stored_confiscation(user_id, method, &spent, tested)
            .await?;
        Ok(coins.map(|coins| (bytes, coins)))
    }

    /// A client's post result is a history hint, never a failure verdict.
    /// Legacy clients carry only a bool; optional notes preserve richer words.
    pub async fn update_transaction_status_after_broadcast(
        &self,
        user_id: i64,
        txid: &str,
        success: bool,
        notes: &[serde_json::Value],
    ) -> Result<()> {
        #[derive(Deserialize)]
        struct Row {
            transaction_id: f64,
            raw_tx: String,
            proven: f64,
            in_request: Option<String>,
        }
        let row: Option<Row> = Query::new("SELECT transaction_id, hex(raw_tx) AS raw_tx, EXISTS (SELECT 1 FROM proven_txs p WHERE p.txid = transactions.txid) AS proven, CASE WHEN length(raw_tx) > 0 THEN NULL ELSE (SELECT hex(r.raw_tx) FROM proven_tx_reqs r WHERE r.txid = transactions.txid) END AS in_request FROM transactions WHERE txid = ? AND user_id = ?")
            .bind(txid).bind(user_id).fetch_optional(self.db).await?;
        let Some(row) = row else {
            return Err(Error::NotFound("transaction not found for caller".into()));
        };
        for note in notes {
            if !note.is_object() {
                return Err(Error::ValidationError(
                    "history notes must be objects".into(),
                ));
            }
        }
        // The count (`StorageD1::admit_heavy`) and the test of the confiscation
        // form, before the first note, over the bytes the scripts below are
        // run by ([`Posted`]).
        let judged = match Posted::of(success, row.proven != 0.0) {
            Posted::Noted => None,
            posted => {
                let id = row.transaction_id as i64;
                let in_request = row.in_request.as_deref().unwrap_or_default();
                self.stored_result(user_id, txid, id, &row.raw_tx, in_request, posted)
                    .await?
            }
        };
        for note in notes {
            let mut note = note.clone();
            note.as_object_mut()
                .expect("notes validated above")
                .insert("source".into(), serde_json::json!("client"));
            super::tracker_rule::append_note(self.db, txid, note).await?;
        }
        self.record_hint(
            txid,
            "clientBroadcastHint",
            if success { "success" } else { "unknown" },
            serde_json::json!({"success": success}),
            !success,
        )
        .await?;
        if !success {
            if let Some((bytes, coins)) = judged {
                if let Some(ScriptRefusal::Fails(reason)) =
                    self.local_script_refusal(&bytes, coins?).await
                {
                    let method = "updateTransactionStatusAfterBroadcast";
                    self.fail_local_script(user_id, txid, &reason, method)
                        .await?;
                }
            }
            return Ok(());
        }
        let net_status = self
            .broadcast
            .get_status_for_txids(&[txid.to_string()])
            .await
            .ok()
            .and_then(|v| v.into_iter().next())
            .map(|s| s.status);
        if !matches!(net_status.as_deref(), Some("known" | "mined")) {
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();
        let mut batch = BatchCollector::new(self.db);
        batch.add("UPDATE transactions SET status = 'unproven', updated_at = ? WHERE txid = ? AND user_id = ? AND status NOT IN ('completed', 'failed')", vec![QVal::Text(now.clone()), QVal::Text(txid.into()), QVal::Int(user_id)])?;
        batch.add("UPDATE proven_tx_reqs SET status = 'unmined', updated_at = ? WHERE txid = ? AND status NOT IN ('completed', 'invalid', 'doubleSpend')", vec![QVal::Text(now.clone()), QVal::Text(txid.into())])?;
        // The network holds it: a take, recorded.
        batch.add(
            super::tracker_rule::RECORD_TAKEN_SQL,
            vec![
                QVal::Text(now),
                QVal::Text("updateTransactionStatusAfterBroadcast".into()),
                QVal::Text(txid.into()),
            ],
        )?;
        batch.execute().await?;
        Ok(())
    }
}

/// What a result posted by `updateTransactionStatusAfterBroadcast` has this
/// server do with the stored transaction, before it is noted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Posted {
    /// Nothing: its proof is stored. No script is run and nothing is counted.
    Noted,
    /// A success: the test of the confiscation form. No script is run and
    /// nothing is counted.
    Tested,
    /// No success: that test, and its scripts against its stored parents,
    /// counted.
    Judged,
}

impl Posted {
    fn of(success: bool, proven: bool) -> Self {
        match (proven, success) {
            (true, _) => Posted::Noted,
            (false, true) => Posted::Tested,
            (false, false) => Posted::Judged,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A result `true`, and any result for a transaction whose proof is
    /// stored, runs no script; a result `false` for any other does.
    #[test]
    fn a_posted_result_is_judged_only_where_it_is_no_success_and_no_proof_is_stored() {
        assert_eq!(Posted::of(true, false), Posted::Tested);
        assert_eq!(Posted::of(true, true), Posted::Noted);
        assert_eq!(Posted::of(false, true), Posted::Noted);
        assert_eq!(Posted::of(false, false), Posted::Judged);
    }

    // =========================================================================
    // from_var_int, as parse_output_scripts calls it
    // =========================================================================

    /// The call of `parse_output_scripts`: the bytes from `pos` on.
    fn varint_at(data: &[u8], pos: usize) -> Result<(u64, usize)> {
        from_var_int(data.get(pos..).unwrap_or_default()).map_err(varint_error(pos))
    }

    #[test]
    fn from_var_int_single_byte_zero() {
        let data = [0x00];
        let (val, size) = varint_at(&data, 0).unwrap();
        assert_eq!(val, 0);
        assert_eq!(size, 1);
    }

    #[test]
    fn from_var_int_single_byte_max() {
        let data = [0xFC];
        let (val, size) = varint_at(&data, 0).unwrap();
        assert_eq!(val, 0xFC);
        assert_eq!(size, 1);
    }

    #[test]
    fn from_var_int_single_byte_midrange() {
        let data = [42];
        let (val, size) = varint_at(&data, 0).unwrap();
        assert_eq!(val, 42);
        assert_eq!(size, 1);
    }

    #[test]
    fn from_var_int_two_byte() {
        // 0xFD prefix + 2 bytes LE
        let data = [0xFD, 0x00, 0x01]; // 256
        let (val, size) = varint_at(&data, 0).unwrap();
        assert_eq!(val, 256);
        assert_eq!(size, 3);
    }

    #[test]
    fn from_var_int_two_byte_max() {
        let data = [0xFD, 0xFF, 0xFF]; // 65535
        let (val, size) = varint_at(&data, 0).unwrap();
        assert_eq!(val, 65535);
        assert_eq!(size, 3);
    }

    #[test]
    fn from_var_int_four_byte() {
        let data = [0xFE, 0x00, 0x00, 0x01, 0x00]; // 65536
        let (val, size) = varint_at(&data, 0).unwrap();
        assert_eq!(val, 65536);
        assert_eq!(size, 5);
    }

    #[test]
    fn from_var_int_eight_byte() {
        let data = [0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]; // 2^32
        let (val, size) = varint_at(&data, 0).unwrap();
        assert_eq!(val, 0x100000000);
        assert_eq!(size, 9);
    }

    #[test]
    fn from_var_int_at_offset() {
        let data = [0x00, 0x00, 42]; // varint at position 2
        let (val, size) = varint_at(&data, 2).unwrap();
        assert_eq!(val, 42);
        assert_eq!(size, 1);
    }

    #[test]
    fn from_var_int_empty_data() {
        let data: [u8; 0] = [];
        let result = varint_at(&data, 0);
        assert!(result.is_err());
    }

    #[test]
    fn from_var_int_out_of_bounds() {
        let data = [0x42];
        let result = varint_at(&data, 5);
        assert!(result.is_err());
    }

    #[test]
    fn from_var_int_truncated_two_byte() {
        let data = [0xFD, 0x00];
        let result = varint_at(&data, 0);
        assert!(result.is_err());
    }

    #[test]
    fn from_var_int_truncated_four_byte() {
        let data = [0xFE, 0x00, 0x00, 0x01];
        let result = varint_at(&data, 0);
        assert!(result.is_err());
    }

    #[test]
    fn from_var_int_truncated_eight_byte() {
        let data = [0xFF, 0x00, 0x00, 0x00, 0x00];
        let result = varint_at(&data, 0);
        assert!(result.is_err());
    }

    /// Added with the move onto bsv-rs 0.6.0's canonical varint: the removed
    /// copy read `fd fc 00` as 252; the node's `ReadCompactSize` refuses a value
    /// written wider than it needs (bitcoin-sv 6504a3af `src/serialize.h:315-340`),
    /// and so does this reader now.
    #[test]
    fn from_var_int_non_canonical_refused() {
        for data in [
            &[0xFD, 0xFC, 0x00][..],
            &[0xFE, 0xFF, 0xFF, 0x00, 0x00][..],
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00][..],
        ] {
            assert!(varint_at(data, 0).is_err(), "{data:02x?}");
        }
    }

    // =========================================================================
    // parse_output_scripts
    // =========================================================================

    /// Build a minimal valid BSV transaction with given outputs (no inputs).
    fn build_raw_tx(outputs: &[(u64, &[u8])]) -> Vec<u8> {
        let mut tx = Vec::new();
        tx.extend_from_slice(&1u32.to_le_bytes()); // version
        tx.push(0x00); // 0 inputs
        tx.push(outputs.len() as u8); // output count
        for (sats, script) in outputs {
            tx.extend_from_slice(&sats.to_le_bytes());
            tx.push(script.len() as u8);
            tx.extend_from_slice(script);
        }
        tx.extend_from_slice(&0u32.to_le_bytes()); // locktime
        tx
    }

    /// Build a raw tx with 1 input and N outputs.
    fn build_raw_tx_with_input(outputs: &[(u64, &[u8])]) -> Vec<u8> {
        let mut tx = Vec::new();
        tx.extend_from_slice(&1u32.to_le_bytes()); // version
        tx.push(0x01); // 1 input
        tx.extend_from_slice(&[0u8; 32]); // prev txid
        tx.extend_from_slice(&0u32.to_le_bytes()); // prev vout
        tx.push(0x00); // empty unlock script
        tx.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes()); // sequence
        tx.push(outputs.len() as u8);
        for (sats, script) in outputs {
            tx.extend_from_slice(&sats.to_le_bytes());
            tx.push(script.len() as u8);
            tx.extend_from_slice(script);
        }
        tx.extend_from_slice(&0u32.to_le_bytes()); // locktime
        tx
    }

    // =========================================================================
    // check_signed_output: the stored outputs against the signed transaction
    // =========================================================================

    const NOT_EQUAL: &str =
        "rawTx output locking script for vout 1 not equal to expected output script.";

    #[test]
    fn a_stored_script_signed_as_stored_is_accepted() {
        let paid = [0x76u8, 0xa9, 0x14];
        let change = [0x51u8];
        let raw_tx = build_raw_tx(&[(1000, &change), (5000, &paid)]);
        let scripts = parse_output_scripts(&raw_tx).unwrap();
        // The recipient's output, stored at creation, and the change, not.
        check_signed_output(&raw_tx, &scripts, 1, Some(&paid[..])).unwrap();
        check_signed_output(&raw_tx, &scripts, 0, None).unwrap();
        // A stored empty script is a script, compared like any other.
        let raw_empty = build_raw_tx(&[(1000, &change), (0, &[])]);
        let empty = parse_output_scripts(&raw_empty).unwrap();
        check_signed_output(&raw_empty, &empty, 1, Some(&[][..])).unwrap();
    }

    #[test]
    fn a_stored_script_signed_otherwise_is_refused_with_the_references_text() {
        let paid = [0x76u8, 0xa9, 0x14];
        let other = [0x76u8, 0xa9, 0x15];
        let raw_tx = build_raw_tx(&[(1000, &[0x51]), (5000, &other)]);
        let scripts = parse_output_scripts(&raw_tx).unwrap();
        match check_signed_output(&raw_tx, &scripts, 1, Some(&paid[..])) {
            Err(Error::ValidationError(m)) => assert_eq!(m, NOT_EQUAL),
            other => panic!("expected the reference's refusal, got {other:?}"),
        }
        // A stored empty script signed as a non-empty one.
        assert!(check_signed_output(&raw_tx, &scripts, 1, Some(&[][..])).is_err());
    }

    #[test]
    fn a_stored_output_the_signed_transaction_lacks_is_refused() {
        let raw_tx = build_raw_tx(&[(1000, &[0x51])]);
        let scripts = parse_output_scripts(&raw_tx).unwrap();
        for stored in [Some(&[0x51u8][..]), None] {
            match check_signed_output(&raw_tx, &scripts, 1, stored) {
                Err(Error::ValidationError(m)) => assert_eq!(m, NOT_EQUAL),
                other => panic!("expected a refusal, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_script_the_row_says_the_bucket_holds_is_never_passed_unread() {
        // A 5,000-byte script: its row's column NULL, its length recorded.
        assert_eq!(
            stored_script_at(Some(1.0), Some(5000.0)),
            StoredScriptAt::Bucket
        );
        match script_from_bucket(7, None) {
            Err(Error::InternalError(_)) => {}
            other => panic!("expected the internal error, got {other:?}"),
        }
        assert_eq!(script_from_bucket(7, Some(vec![0x6a])).unwrap(), vec![0x6a]);
        // At the threshold the script is kept in the row, never the bucket.
        assert_eq!(
            stored_script_at(Some(1.0), Some(crate::r2::THRESHOLD as f64)),
            StoredScriptAt::Nowhere
        );
    }

    #[test]
    fn a_row_with_no_script_and_no_recorded_length_is_not_compared() {
        // Change (length 0) and a row recording no length: nothing to read.
        assert_eq!(
            stored_script_at(Some(1.0), Some(0.0)),
            StoredScriptAt::Nowhere
        );
        assert_eq!(stored_script_at(Some(1.0), None), StoredScriptAt::Nowhere);
        assert_eq!(stored_script_at(None, None), StoredScriptAt::Nowhere);
        // A script in the row is read from the row, whatever its length.
        assert_eq!(stored_script_at(Some(0.0), Some(0.0)), StoredScriptAt::Row);
        assert_eq!(stored_script_at(Some(0.0), Some(25.0)), StoredScriptAt::Row);
        let raw_tx = build_raw_tx(&[(1000, &[0x51])]);
        let scripts = parse_output_scripts(&raw_tx).unwrap();
        check_signed_output(&raw_tx, &scripts, 0, None).unwrap();
    }

    #[test]
    fn parse_output_scripts_single_output() {
        let script = vec![0x76u8, 0xa9, 0x14]; // 3-byte script
        let raw_tx = build_raw_tx(&[(50000, &script)]);
        let scripts = parse_output_scripts(&raw_tx).unwrap();
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].length, 3);
        assert_eq!(
            &raw_tx[scripts[0].offset..scripts[0].offset + scripts[0].length],
            script.as_slice()
        );
    }

    #[test]
    fn parse_output_scripts_two_outputs() {
        let script1 = [0x76, 0xa9, 0x14];
        let script2 = [0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef];
        let raw_tx = build_raw_tx(&[(1000, &script1), (0, &script2)]);
        let scripts = parse_output_scripts(&raw_tx).unwrap();
        assert_eq!(scripts.len(), 2);
        assert_eq!(scripts[0].length, 3);
        assert_eq!(scripts[1].length, 6);
    }

    #[test]
    fn parse_output_scripts_with_input() {
        let script = vec![0xab; 25];
        let raw_tx = build_raw_tx_with_input(&[(10000, &script)]);
        let scripts = parse_output_scripts(&raw_tx).unwrap();
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].length, 25);
        assert_eq!(
            &raw_tx[scripts[0].offset..scripts[0].offset + 25],
            script.as_slice()
        );
    }

    #[test]
    fn a_signed_transactions_amounts_are_held_to_the_supply() {
        const SUPPLY: u64 = 2_100_000_000_000_000;
        let read = |amounts: &[u64]| {
            let outputs: Vec<(u64, &[u8])> = amounts.iter().map(|n| (*n, &[0x51][..])).collect();
            parse_output_scripts(&build_raw_tx_with_input(&outputs))
                .map(|scripts| scripts.len())
                .map_err(|e| e.to_string())
        };
        assert_eq!(read(&[0, 1_000]), Ok(2));
        assert_eq!(read(&[SUPPLY]), Ok(1));
        assert_eq!(read(&[SUPPLY - 1, 1]), Ok(2));
        for over in [&[SUPPLY + 1][..], &[u64::MAX], &[1, u64::MAX]] {
            let said = read(over).unwrap_err();
            assert!(
                said.contains("rawTx output satoshis must be at most 2100000000000000"),
                "{said}"
            );
        }
        for over in [&[SUPPLY, 1][..], &[SUPPLY; 200]] {
            let said = read(over).unwrap_err();
            assert!(
                said.contains(
                    "the total of rawTx output satoshis must be at most 2100000000000000"
                ),
                "{said}"
            );
        }
    }

    #[test]
    fn parse_output_scripts_zero_outputs() {
        let mut tx = Vec::new();
        tx.extend_from_slice(&1u32.to_le_bytes());
        tx.push(0x00); // 0 inputs
        tx.push(0x00); // 0 outputs
        tx.extend_from_slice(&0u32.to_le_bytes());
        let scripts = parse_output_scripts(&tx).unwrap();
        assert!(scripts.is_empty());
    }

    #[test]
    fn parse_output_scripts_empty_script() {
        let raw_tx = build_raw_tx(&[(0, &[])]);
        let scripts = parse_output_scripts(&raw_tx).unwrap();
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0].length, 0);
    }

    /// Added with the wrapper's removal: the parser refuses through bsv-rs's
    /// reader, naming the position, for a count written wider than it needs
    /// and for a count past the end of the bytes.
    #[test]
    fn parse_output_scripts_refuses_bad_counts() {
        let mut wide = 1u32.to_le_bytes().to_vec();
        wide.extend([0xFD, 0x00, 0x00]); // 0 inputs, written in three bytes
        let err = parse_output_scripts(&wide).unwrap_err().to_string();
        assert!(err.contains("varint at 4"), "{err}");

        let short = 1u32.to_le_bytes().to_vec(); // the version and nothing else
        let err = parse_output_scripts(&short).unwrap_err().to_string();
        assert!(err.contains("varint at 4"), "{err}");
    }

    /// A varint of `n` in its shortest form.
    fn varint(n: u64, o: &mut Vec<u8>) {
        match n {
            0..=0xFC => o.push(n as u8),
            0xFD..=0xFFFF => {
                o.push(0xFD);
                o.extend_from_slice(&(n as u16).to_le_bytes());
            }
            0x1_0000..=0xFFFF_FFFF => {
                o.push(0xFE);
                o.extend_from_slice(&(n as u32).to_le_bytes());
            }
            _ => {
                o.push(0xFF);
                o.extend_from_slice(&n.to_le_bytes());
            }
        }
    }

    /// A transaction of inputs with unlocking scripts of `unlocks` lengths and
    /// outputs with locking scripts of `locks` lengths, each script's bytes
    /// distinct.
    fn tx_of(unlocks: &[usize], locks: &[usize]) -> Vec<u8> {
        let mut o = 2u32.to_le_bytes().to_vec();
        varint(unlocks.len() as u64, &mut o);
        for (k, &n) in unlocks.iter().enumerate() {
            o.extend_from_slice(&[k as u8; 32]);
            o.extend_from_slice(&(k as u32).to_le_bytes());
            varint(n as u64, &mut o);
            o.extend((0..n).map(|b| (b * 7 + k) as u8));
            o.extend_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        }
        varint(locks.len() as u64, &mut o);
        for (k, &n) in locks.iter().enumerate() {
            o.extend_from_slice(&(k as u64 * 1000).to_le_bytes());
            varint(n as u64, &mut o);
            o.extend((0..n).map(|b| (b * 13 + k) as u8));
        }
        o.extend_from_slice(&0u32.to_le_bytes());
        o
    }

    /// Ordinary transactions: the spans name each output's script as bsv-rs
    /// reads it, byte for byte, with script lengths across every varint width.
    #[test]
    fn output_scripts_match_the_library_on_ordinary_transactions() {
        let shapes: &[(&[usize], &[usize])] = &[
            (&[], &[]),
            (&[], &[25]),
            (&[107], &[25, 0, 34]),
            (&[107, 0, 253], &[252, 253, 300]),
            (&[70_000], &[65_535, 65_536, 1]),
            (&[1; 300], &[25; 260]),
        ];
        for (unlocks, locks) in shapes {
            let raw = tx_of(unlocks, locks);
            let spans = parse_output_scripts(&raw).unwrap();
            let tx = bsv_sdk::Transaction::from_binary(&raw).unwrap();
            assert_eq!(spans.len(), tx.outputs().len());
            for (span, out) in spans.iter().zip(tx.outputs()) {
                assert_eq!(
                    &raw[span.offset..span.offset + span.length],
                    out.locking_script.to_binary().as_slice()
                );
            }
            for width in [32, 64] {
                assert_eq!(parse_output_scripts_at(&raw, width).unwrap(), spans);
            }
        }
    }

    /// A script length is read at 64 bits and refused when it cannot be
    /// narrowed to the target's width or runs past the bytes: at 32 bits and
    /// at 64, for an output's script and for an input's.
    #[test]
    fn script_lengths_past_32_bits_are_refused_at_every_width() {
        let wide = (1u64 << 32) + 3;
        let mut out = 1u32.to_le_bytes().to_vec();
        out.push(0x00); // no inputs
        out.push(0x01); // one output
        out.extend_from_slice(&0u64.to_le_bytes());
        varint(wide, &mut out);
        out.extend_from_slice(&[0x51, 0x51, 0x51]);
        out.extend_from_slice(&0u32.to_le_bytes());

        let mut inp = 1u32.to_le_bytes().to_vec();
        inp.push(0x01); // one input
        inp.extend_from_slice(&[0u8; 36]);
        varint(wide, &mut inp);
        inp.extend_from_slice(&[0x51, 0x51, 0x51]);
        inp.extend_from_slice(&0u32.to_le_bytes());
        inp.push(0x00); // no outputs
        inp.extend_from_slice(&0u32.to_le_bytes());

        for raw in [&out, &inp] {
            for width in [32, 64] {
                let err = parse_output_scripts_at(raw, width).unwrap_err().to_string();
                assert!(
                    err.contains(crate::door::beef_measure::TX_UNREADABLE),
                    "{width}: {err}"
                );
            }
        }
    }

    /// A script that runs past the end of the bytes is refused.
    #[test]
    fn a_script_past_the_end_is_refused() {
        let mut raw = tx_of(&[], &[25]);
        raw.truncate(raw.len() - 4 - 1); // the locktime and the script's last byte
        let err = parse_output_scripts(&raw).unwrap_err().to_string();
        assert!(
            err.contains(crate::door::beef_measure::TX_UNREADABLE),
            "{err}"
        );
    }

    #[test]
    fn parse_output_scripts_offsets_correct() {
        let script1 = [0x01, 0x02, 0x03];
        let script2 = [0x04, 0x05];
        let raw_tx = build_raw_tx(&[(100, &script1), (200, &script2)]);
        let scripts = parse_output_scripts(&raw_tx).unwrap();
        assert_eq!(
            &raw_tx[scripts[0].offset..scripts[0].offset + scripts[0].length],
            &script1
        );
        assert_eq!(
            &raw_tx[scripts[1].offset..scripts[1].offset + scripts[1].length],
            &script2
        );
    }

    // =========================================================================
    // compute_txid
    // =========================================================================

    #[test]
    fn compute_txid_is_deterministic() {
        let raw_tx = build_raw_tx(&[(50000, &[0x76, 0xa9])]);
        assert_eq!(compute_txid(&raw_tx), compute_txid(&raw_tx));
    }

    #[test]
    fn compute_txid_is_64_hex_chars() {
        let raw_tx = build_raw_tx(&[(50000, &[0x76, 0xa9])]);
        let txid = compute_txid(&raw_tx);
        assert_eq!(txid.len(), 64);
        assert!(txid.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn compute_txid_different_for_different_tx() {
        let tx1 = build_raw_tx(&[(50000, &[0x76, 0xa9])]);
        let tx2 = build_raw_tx(&[(60000, &[0x76, 0xa9])]);
        assert_ne!(compute_txid(&tx1), compute_txid(&tx2));
    }

    #[test]
    fn compute_txid_mismatch_detected() {
        let raw_tx = build_raw_tx(&[(50000, &[0x76, 0xa9])]);
        let computed = compute_txid(&raw_tx);
        let wrong = "0".repeat(64);
        assert_ne!(computed, wrong);
    }

    // =========================================================================
    // ScriptInfo
    // =========================================================================

    #[test]
    fn script_info_clone() {
        let info = ScriptInfo {
            offset: 100,
            length: 25,
        };
        let cloned = info.clone();
        assert_eq!(cloned.offset, 100);
        assert_eq!(cloned.length, 25);
    }

    // =========================================================================
    // Status validation (mirrors process_action Step 4)
    // =========================================================================

    fn validate_process_status(status: &str, is_outgoing: bool) -> std::result::Result<(), String> {
        if !is_outgoing {
            return Err("Cannot process an incoming transaction".to_string());
        }
        match status {
            "unsigned" | "unprocessed" => Ok(()),
            _ => Err(format!(
                "Cannot process transaction with status '{}'",
                status
            )),
        }
    }

    #[test]
    fn status_unsigned_outgoing_ok() {
        assert!(validate_process_status("unsigned", true).is_ok());
    }

    #[test]
    fn status_unprocessed_outgoing_ok() {
        assert!(validate_process_status("unprocessed", true).is_ok());
    }

    #[test]
    fn status_completed_rejected() {
        assert!(validate_process_status("completed", true).is_err());
    }

    #[test]
    fn status_sending_rejected() {
        assert!(validate_process_status("sending", true).is_err());
    }

    #[test]
    fn status_unproven_rejected() {
        assert!(validate_process_status("unproven", true).is_err());
    }

    #[test]
    fn status_failed_rejected() {
        assert!(validate_process_status("failed", true).is_err());
    }

    #[test]
    fn status_nosend_rejected() {
        assert!(validate_process_status("nosend", true).is_err());
    }

    #[test]
    fn status_incoming_rejected() {
        assert!(validate_process_status("unsigned", false).is_err());
    }

    // =========================================================================
    // Target status determination (mirrors Step 7)
    // =========================================================================

    fn determine_target_status(
        is_no_send: bool,
        is_send_with: bool,
        is_delayed: bool,
    ) -> (&'static str, &'static str) {
        if is_no_send && !is_send_with {
            ("nosend", "nosend")
        } else if is_delayed {
            // M2: delayed commits as tx 'sending' (TS processAction.ts:177-186
            // parity) — structurally outside fail_abandoned's draft sweep.
            // Inline broadcast is separately gated on !is_delayed (M-A).
            ("sending", "unsent")
        } else {
            ("sending", "unprocessed")
        }
    }

    #[test]
    fn target_status_normal() {
        let (tx, req) = determine_target_status(false, false, false);
        assert_eq!(tx, "sending");
        assert_eq!(req, "unprocessed");
    }

    #[test]
    fn target_status_no_send() {
        let (tx, req) = determine_target_status(true, false, false);
        assert_eq!(tx, "nosend");
        assert_eq!(req, "nosend");
    }

    #[test]
    fn target_status_delayed() {
        let (tx, req) = determine_target_status(false, false, true);
        assert_eq!(tx, "sending"); // M2: TS parity — see determine_target_status
        assert_eq!(req, "unsent");
    }

    #[test]
    fn target_status_no_send_with_send_with() {
        // is_no_send=true + is_send_with=true => NOT nosend
        let (tx, req) = determine_target_status(true, true, false);
        assert_eq!(tx, "sending");
        assert_eq!(req, "unprocessed");
    }

    // =========================================================================
    // D1 row type deserialization
    // =========================================================================

    #[test]
    fn transaction_for_process_row_full() {
        let val = serde_json::json!({
            "transaction_id": 100.0,
            "status": "unsigned",
            "is_outgoing": 1.0,
            "input_beef": "deadbeef"
        });
        let row: TransactionForProcessRow = serde_json::from_value(val).unwrap();
        assert_eq!(row.transaction_id, Some(100.0));
        assert_eq!(row.status, Some("unsigned".to_string()));
        assert_eq!(row.is_outgoing, Some(1.0));
        assert_eq!(row.input_beef, Some("deadbeef".to_string()));
    }

    #[test]
    fn transaction_for_process_row_nulls() {
        let val = serde_json::json!({
            "transaction_id": null,
            "status": null,
            "is_outgoing": null,
            "input_beef": null
        });
        let row: TransactionForProcessRow = serde_json::from_value(val).unwrap();
        assert!(row.transaction_id.is_none());
        assert!(row.status.is_none());
        assert!(row.is_outgoing.is_none());
        assert!(row.input_beef.is_none());
    }

    #[test]
    fn output_for_process_row_change() {
        let val = serde_json::json!({
            "output_id": 50.0,
            "vout": 0.0,
            "change": 1.0
        });
        let row: OutputForProcessRow = serde_json::from_value(val).unwrap();
        assert_eq!(row.change.map(|v| v != 0.0), Some(true));
    }

    #[test]
    fn output_for_process_row_not_change() {
        let val = serde_json::json!({
            "output_id": 51.0,
            "vout": 1.0,
            "change": 0.0
        });
        let row: OutputForProcessRow = serde_json::from_value(val).unwrap();
        assert_eq!(row.change.map(|v| v != 0.0), Some(false));
    }

    // =========================================================================
    // Terminal status check for proven_tx_req
    // =========================================================================

    fn is_terminal_proven_tx_req_status(status: &str) -> bool {
        matches!(status, "completed" | "unmined" | "unproven")
    }

    #[test]
    fn terminal_completed() {
        assert!(is_terminal_proven_tx_req_status("completed"));
    }

    #[test]
    fn terminal_unmined() {
        assert!(is_terminal_proven_tx_req_status("unmined"));
    }

    #[test]
    fn terminal_unproven() {
        assert!(is_terminal_proven_tx_req_status("unproven"));
    }

    #[test]
    fn non_terminal_unprocessed() {
        assert!(!is_terminal_proven_tx_req_status("unprocessed"));
    }

    #[test]
    fn non_terminal_sending() {
        assert!(!is_terminal_proven_tx_req_status("sending"));
    }

    #[test]
    fn non_terminal_nosend() {
        assert!(!is_terminal_proven_tx_req_status("nosend"));
    }
}
