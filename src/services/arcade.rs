//! Arcade V2 broadcast provider (the ARC successor, Teranode-native).
//!
//! The pure core (BEEF→EF batch conversion + the SSE verdict discipline) is ported from
//! the mainnet-proven `dkls-agent` implementation (repo `Calgooon/bsv-mpt`,
//! `crates/dkls-agent/src/arcade.rs`, proven TXID 8847f74c…) — adapted here to this
//! crate's `BroadcastService` error taxonomy and to the `worker` Fetch transport
//! (streaming body read for SSE) instead of reqwest/tokio.
//!
//! The verified Arcade V2 facts this module encodes (ARCADE-V2-INTEGRATION.md, 2026-07-10):
//!   • **EF only** — Arcade rejects EVERY BEEF form (V1/V2/Atomic → 400). Submit Extended
//!     Format (BRC-30); every UNMINED ancestor in the BEEF must be individually converted
//!     (dependency order) and submitted — interior chain TXs no longer "ride along" inside
//!     a BEEF envelope. Arcade dedupes known ancestors.
//!   • **Async-only verdicts** — a valid-script TX gets `202 RECEIVED` at submit; the real
//!     verdict arrives later over SSE. Structural rejects (parse/EF/script/fee) ARE sync 400s.
//!   • **SSE push-wait** — gate on **SEEN_ON_NETWORK** (~3s measured); `SEEN_MULTIPLE_NODES`
//!     is erratic (>20s) — NEVER gate on it. 20s without the gate status = failure.
//!   • **Async `REJECTED` / `DOUBLE_SPEND_ATTEMPTED` FAIL HARD** — a caller that ignored
//!     them would "succeed" a dead TX (the money-rails verdict law).
//!   • Free `merklePath` arrives on the MINED SSE payload — OUT OF SCOPE this migration
//!     (the monitor's existing proof providers keep that job).

use std::collections::{HashMap, HashSet};

use bsv_sdk::primitives::Writer;
use bsv_sdk::script::UnlockingScript;
use bsv_sdk::transaction::{Beef, Transaction, TransactionOutput};

use super::{BroadcastError, BroadcastResult};

/// Default live mainnet endpoint. Override with the `ARCADE_URL` env var.
pub const ARCADE_URL_DEFAULT: &str = "https://arcade-v2-us-1.bsvblockchain.tech";

/// The propagation status the money rail gates on (~3s measured on mainnet).
/// NEVER gate on `SEEN_MULTIPLE_NODES` — it is erratic (sometimes >20s).
pub const ARCADE_GATE_STATUS: &str = "SEEN_ON_NETWORK";

/// Give up waiting for the verdict after this long — the TX was submitted but never became
/// demonstrably visible, so the caller must NOT treat it as sent (= keep inputs locked and
/// let the monitor retry, never a success).
const ARCADE_VERDICT_TIMEOUT_MS: u64 = 20_000;

/// Statuses that are hard rejects — never wait these out, never swallow them.
const ARCADE_FATAL_STATUSES: &[&str] = &["REJECTED", "DOUBLE_SPEND_ATTEMPTED"];

/// Sync submit HTTP codes worth one retry (transient). NOTE 5xx is handled by range, not
/// this list — Cloudflare fronts fetches with its own 52x/53x codes (e.g. 530 origin DNS
/// error for an unreachable host; caught by the 2026-07-13 staging dead-endpoint drill,
/// where a 530 mis-classified as structural marked a LIVE tx invalid and released its
/// inputs — the phantom-UTXO hazard).
const RETRYABLE_STATUS_CODES: &[u16] = &[408, 429];

/// True structural rejects are 4xx (minus the retryable ones). Anything ≥500 — including
/// Cloudflare's own 52x/53x fetch-failure codes — is an OUTAGE class, never a tx verdict.
fn is_structural_reject(status: u16) -> bool {
    (400..500).contains(&status) && !RETRYABLE_STATUS_CODES.contains(&status)
}

/// Rank Arcade lifecycle statuses so "target or better" comparisons work.
/// Unknown statuses rank 0 (lowest). Lifecycle (maintainer-confirmed):
/// `RECEIVED → SENT_TO_NETWORK → ACCEPTED_BY_NETWORK → SEEN_ON_NETWORK →
///  SEEN_MULTIPLE_NODES → MINED (→ IMMUTABLE)`, or `RECEIVED → REJECTED`.
pub fn arcade_status_rank(status: &str) -> u8 {
    match status {
        "RECEIVED" => 1,
        "STORED" => 2,
        "ANNOUNCED_TO_NETWORK" => 3,
        "REQUESTED_BY_NETWORK" => 4,
        "SENT_TO_NETWORK" => 5,
        "ACCEPTED_BY_NETWORK" => 6,
        "SEEN_ON_NETWORK" => 7,
        "SEEN_MULTIPLE_NODES" => 8,
        "MINED" => 9,
        "IMMUTABLE" => 10,
        _ => 0,
    }
}

// =============================================================================
// Failure taxonomy — how Arcade failures map onto the fallback decision
// =============================================================================

/// Why an Arcade broadcast did not return a clean verdict. The selector
/// (`services::selected`) folds this into the ARC/WoC fallback decision:
///
/// - `Outage` — Arcade never accepted the submission (unreachable, 5xx-exhausted,
///   or nothing submittable). The tx is NOT at Arcade: falling back to the ARC/WoC
///   path is safe and preserves today's behavior. THE ONLY fallback-eligible class.
/// - `Permanent` — a definitive reject (async REJECTED / DOUBLE_SPEND_ATTEMPTED, or a
///   sync structural 4xx on the BEEF path). A reject is a verdict, not an outage —
///   NEVER retried on another provider (re-broadcasting a rejected tx elsewhere
///   would fake a success for a dead tx).
/// - `Unverified` — submitted (202) but no gate-status verdict inside the timeout and
///   the status poll was inconclusive. The tx IS at Arcade; the caller must keep
///   inputs locked and let the monitor re-broadcast (Arcade dedupes + replays status).
///   No fallback: a second submission path would race the verdict.
///
/// - `Policy`: a sync `400` carrying `status` 460 to 475: the instance's own policy
///   answer (B5, #50). A hint, never invalidity and never a fallback: the selector hands
///   it on as `BroadcastError::PolicyRefusal`, inputs held, the monitor re-announces.
pub enum ArcadeFailure {
    Outage(String),
    Permanent(BroadcastError),
    Unverified(String),
    Policy(super::policy_refusal::PolicyRefusal),
}

// =============================================================================
// 1. BEEF → EF batch (BRC-30) — the format Arcade actually accepts
// =============================================================================

/// One EF-encoded submission unit: `(txid, EF bytes)` — the txid rides along so the SSE
/// waiter can fatal-watch every submitted tx, not just the subject.
pub type EfTx = (String, Vec<u8>);

/// Convert a BEEF (hex) into Extended Format (BRC-30) binaries for Arcade V2 broadcast.
///
/// Every UNPROVEN (unmined) transaction in the BEEF must be submitted itself, since interior
/// chain TXs otherwise never reach the network. Source satoshis/scripts come from the BEEF's
/// own ancestry, so a valid BEEF always carries enough data for EF encoding.
///
/// Each input's EF entry is written from the input's own fields and the satoshis and locking
/// script of the ONE output it spends, read in place from the source transaction the BEEF
/// holds: no source is cloned and none is linked (the BEEF parser links none, and bsv-rs
/// `Transaction::to_ef()` needs them linked). The bytes are the bytes `to_ef()` writes over
/// the linked transaction (pinned in the tests against that path).
///
/// A transaction and an outpoint are each written once in a batch: a repeated entry of a
/// transaction already converted adds nothing, and a transaction spending an output another
/// transaction of the batch already spends (a double spend inside one BEEF, which no network
/// admits) is refused. That refusal is reported only when no other conversion error is, so
/// every other error keeps the transaction and the words it had.
///
/// Returns `(efs, subject_txid)` — `(txid, EF binary)` pairs for all unproven TXs in
/// dependency order (`Beef::sort_txs`), and the txid of the BEEF's subject transaction.
/// The subject = the last-in-dependency-order tx; if the BEEF is ATOMIC-framed, its declared
/// `atomic_txid` must AGREE with that derivation (a disagreement = an inconsistent BEEF →
/// hard Err, fail closed). `efs` is empty when every transaction is already proven.
pub fn beef_to_ef_batch(beef_hex: &str) -> std::result::Result<(Vec<EfTx>, String), String> {
    let mut beef = Beef::from_hex(beef_hex).map_err(|e| format!("Arcade EF: BEEF parse: {e:?}"))?;
    beef.sort_txs();

    // txid → the BEEF's own parsed transaction, borrowed: an input's spent output is read
    // in place.
    let txids: Vec<String> = beef
        .txs()
        .iter()
        .map(|btx| btx.txid().to_string())
        .collect();
    let mut sources: HashMap<&str, &Transaction> = HashMap::with_capacity(beef.txs().len());
    for (btx, txid) in beef.txs().iter().zip(&txids) {
        if let Some(tx) = btx.tx() {
            sources.insert(txid.as_str(), tx);
        }
    }
    // Every unproven transaction the batch converts, and every outpoint they spend.
    let mut converted: HashSet<&str> = HashSet::new();
    let mut spent: HashSet<(&str, u32)> = HashSet::new();
    // The first spend of an outpoint the batch already spends; nothing is written after it.
    let mut respent: Option<String> = None;

    let mut efs = Vec::new();
    let mut subject_txid = String::new();

    for (btx, txid) in beef.txs().iter().zip(&txids) {
        subject_txid = txid.clone();

        if btx.has_proof() {
            // Already mined — provides source data for children, nothing to broadcast.
            continue;
        }

        let tx = btx
            .tx()
            .ok_or_else(|| format!("Arcade EF: txid-only entry {txid} has no transaction data"))?;

        if !converted.insert(txid.as_str()) {
            // A repeated entry of a transaction the batch holds already: written once.
            continue;
        }
        let spends = spent_outputs(tx, txid, &sources)?;
        if respent.is_some() {
            continue;
        }
        if let Some((src_txid, vout)) = spends
            .iter()
            .map(|spend| (spend.src_txid, spend.vout))
            .find(|outpoint| !spent.insert(*outpoint))
        {
            respent = Some(format!(
                "Arcade EF: {txid}: spends {src_txid}:{vout}, which the batch already spends; \
                 inconsistent BEEF; STOP"
            ));
            continue;
        }
        efs.push((txid.clone(), write_ef(tx, &spends)));
    }

    // An ATOMIC-framed BEEF declares its subject — prefer it, but only if it AGREES with the
    // dependency-order derivation; a disagreement is an inconsistent BEEF (fail closed).
    if let Some(atomic) = beef.atomic_txid.map(|t| t.to_string()) {
        if atomic != subject_txid {
            return Err(format!(
                "Arcade EF: AtomicBEEF declares subject {atomic} but the last tx in \
                 dependency order is {subject_txid} — inconsistent BEEF; STOP"
            ));
        }
        subject_txid = atomic;
    }
    if let Some(e) = respent {
        return Err(e);
    }

    Ok((efs, subject_txid))
}

/// What a send for `txid` submits and watches: the BEEF's EF batch ([`beef_to_ef_batch`]) and
/// the other transactions of it. The answer waited on is `txid`'s, wherever it stands in the
/// batch: a word on another entry is none for it.
fn batch_for(beef_hex: &str, txid: &str) -> std::result::Result<(Vec<EfTx>, Vec<String>), String> {
    let (efs, _) = beef_to_ef_batch(beef_hex)?;
    let others = efs
        .iter()
        .map(|(entry, _)| entry.clone())
        .filter(|entry| entry != txid)
        .collect();
    Ok((efs, others))
}

/// One input's checked parts: the outpoint it spends, its own unlocking script, and the
/// output it spends, read in place from the source the BEEF holds.
struct Spend<'a> {
    src_txid: &'a str,
    src_txid_bytes: [u8; 32],
    vout: u32,
    unlocking: &'a UnlockingScript,
    output: &'a TransactionOutput,
}

/// Each input's [`Spend`], after every check the conversion makes before writing: first that
/// every input names a source the BEEF holds, then `Transaction::to_ef`'s own checks per
/// input in its order, each refusal in the words it has always had.
fn spent_outputs<'a>(
    tx: &'a Transaction,
    txid: &str,
    sources: &HashMap<&'a str, &'a Transaction>,
) -> std::result::Result<Vec<Spend<'a>>, String> {
    let mut held: Vec<(&'a str, &'a Transaction)> = Vec::with_capacity(tx.inputs().len());
    for input in tx.inputs() {
        let src_txid = input
            .source_txid
            .map(|t| t.to_string())
            .ok_or_else(|| format!("Arcade EF: input in {txid} has no source txid"))?;
        let (&src_txid, &src) = sources.get_key_value(src_txid.as_str()).ok_or_else(|| {
            format!("Arcade EF: source tx {src_txid} for {txid} not present in BEEF")
        })?;
        held.push((src_txid, src));
    }
    let sdk = |e: bsv_sdk::Error| format!("Arcade EF: {txid}: {e:?}");
    let refusal = |words: &str| sdk(bsv_sdk::Error::TransactionError(words.to_string()));
    let mut spends = Vec::with_capacity(held.len());
    for (input, (src_txid, src)) in tx.inputs().iter().zip(held) {
        let src_txid_bytes = input.get_source_txid_bytes().map_err(sdk)?;
        let unlocking = input
            .unlocking_script
            .as_ref()
            .ok_or_else(|| refusal("unlockingScript is undefined"))?;
        let output = src
            .outputs()
            .get(input.source_output_index as usize)
            .ok_or_else(|| refusal("Source output index out of bounds"))?;
        spends.push(Spend {
            src_txid,
            src_txid_bytes,
            vout: input.source_output_index,
            unlocking,
            output,
        });
    }
    Ok(spends)
}

/// One transaction in Extended Format (BRC-30): its own fields and, per input, the satoshis
/// and locking script of the output it spends, in the field order and encoding of
/// `Transaction::to_ef`.
fn write_ef(tx: &Transaction, spends: &[Spend<'_>]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write_u32_le(tx.version());
    writer.write_bytes(&[0x00, 0x00, 0x00, 0x00, 0x00, 0xEF]);
    writer.write_var_int(tx.inputs().len() as u64);
    for (input, spend) in tx.inputs().iter().zip(spends) {
        writer.write_bytes(&spend.src_txid_bytes);
        writer.write_u32_le(spend.vout);
        let unlocking = spend.unlocking.to_binary();
        writer.write_var_int(unlocking.len() as u64);
        writer.write_bytes(&unlocking);
        writer.write_u32_le(input.sequence);
        writer.write_u64_le(spend.output.satoshis.unwrap_or(0));
        let lock = spend.output.locking_script.to_binary();
        writer.write_var_int(lock.len() as u64);
        writer.write_bytes(&lock);
    }
    writer.write_var_int(tx.outputs().len() as u64);
    for output in tx.outputs() {
        writer.write_u64_le(output.satoshis.unwrap_or(0));
        let script = output.locking_script.to_binary();
        writer.write_var_int(script.len() as u64);
        writer.write_bytes(&script);
    }
    writer.write_u32_le(tx.lock_time());
    writer.into_bytes()
}

// =============================================================================
// 2. The SSE verdict scanner (pure — unit-tested against synthetic frames)
// =============================================================================

/// A definitive verdict pulled off the SSE stream.
#[derive(Debug, Clone, PartialEq)]
pub enum SseVerdict {
    /// The SUBJECT reached the target status or better — the value is the ACTUAL status
    /// pushed (e.g. `SEEN_ON_NETWORK`, or a later `MINED` if the replay skipped ahead).
    Reached(String),
    /// A tx of the submitted batch (the subject OR any ancestor riding it) hit a fatal
    /// status (`REJECTED` / `DOUBLE_SPEND_ATTEMPTED`) — the caller MUST fail hard: a dead
    /// ancestor kills the subject too, and ignoring either would "succeed" a dead TX (the
    /// money-rails law). Carries WHICH txid died, named in the error.
    Fatal { txid: String, status: String },
}

/// Incremental scanner over Arcade's `/events` SSE byte stream: feed it chunks as they
/// arrive; it buffers partial lines, parses `data: {"txid","txStatus",...}` frames, and
/// yields the first definitive [`SseVerdict`]: `Reached` gates on the SUBJECT txid only;
/// `Fatal` triggers on the subject OR any other txid of the submitted batch (a rejected
/// ancestor must surface as a named fast-fail, not a 20s timeout). Pure (no I/O) so the
/// verdict logic is unit-testable against recorded/synthetic frames.
pub struct SseVerdictScanner {
    buf: String,
    subject: String,
    /// Every OTHER txid submitted in the same batch (unmined ancestors) — fatal-watched.
    batch: Vec<String>,
    target_rank: u8,
    last_status: String,
}

impl SseVerdictScanner {
    /// `target` must be a known Arcade status (rank > 0) — waiting on an unrankable status
    /// could never resolve, which is an operator error, not a broadcast verdict.
    /// `batch_txids` = every txid submitted alongside the subject (the subject itself may
    /// be included or not — it is always watched).
    pub fn new(
        subject: &str,
        batch_txids: &[String],
        target: &str,
    ) -> std::result::Result<Self, String> {
        let target_rank = arcade_status_rank(target);
        if target_rank == 0 {
            return Err(format!("Arcade SSE: unknown target status {target:?}"));
        }
        Ok(Self {
            buf: String::new(),
            subject: subject.to_string(),
            batch: batch_txids.to_vec(),
            target_rank,
            last_status: String::new(),
        })
    }

    /// The last status observed for the subject txid (diagnostics for timeout/close errors).
    pub fn last_status(&self) -> &str {
        if self.last_status.is_empty() {
            "none"
        } else {
            &self.last_status
        }
    }

    /// Feed the next raw chunk; returns the first definitive verdict, if this chunk
    /// completed one. Non-`data:` lines (`id:`, `event:`, comments, blanks), frames for
    /// txids outside the batch, unparseable payloads, and below-target statuses are all
    /// skipped. A FATAL status for ANY batch txid is definitive.
    pub fn feed(&mut self, chunk: &[u8]) -> Option<SseVerdict> {
        self.buf.push_str(&String::from_utf8_lossy(chunk));
        while let Some(pos) = self.buf.find('\n') {
            let line: String = self.buf.drain(..=pos).collect();
            let line = line.trim();
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let Ok(json) = serde_json::from_str::<serde_json::Value>(data.trim()) else {
                continue;
            };
            let Some(frame_txid) = json.get("txid").and_then(|t| t.as_str()) else {
                continue;
            };
            let is_subject = frame_txid == self.subject;
            let in_batch = is_subject || self.batch.iter().any(|t| t == frame_txid);
            if !in_batch {
                continue;
            }
            let status = json.get("txStatus").and_then(|s| s.as_str()).unwrap_or("");

            // A dead BATCH member (ancestor or subject) kills the whole broadcast — surface
            // it named and fast, not as a 20s subject-timeout.
            if ARCADE_FATAL_STATUSES.contains(&status) {
                return Some(SseVerdict::Fatal {
                    txid: frame_txid.to_string(),
                    status: status.to_string(),
                });
            }
            if !is_subject {
                continue; // ancestors only fatal-watch; the GATE is the subject's alone
            }
            self.last_status = status.to_string();
            if arcade_status_rank(status) >= self.target_rank {
                return Some(SseVerdict::Reached(status.to_string()));
            }
        }
        None
    }
}

/// Map a fatal SSE status onto the crate's permanent broadcast errors.
fn fatal_to_broadcast_error(dead_txid: &str, status: &str, subject: &str) -> BroadcastError {
    let who = if dead_txid == subject {
        format!("the subject {dead_txid}")
    } else {
        format!("batch ancestor {dead_txid} (of subject {subject})")
    };
    let msg = format!(
        "Arcade FATAL verdict: {who} is {status} — the tx is DEAD on the network \
         (a swallowed async reject would fake a success)"
    );
    if status == "DOUBLE_SPEND_ATTEMPTED" {
        BroadcastError::DoubleSpend(msg)
    } else {
        BroadcastError::InvalidTx(msg)
    }
}

// =============================================================================
// 3. ArcadeProvider — the worker-Fetch transport (submit EF + SSE-wait the verdict)
// =============================================================================

pub struct ArcadeProvider {
    base_url: String,
    /// Webhook registration `(callback_url, secret_token)`. When set, every submit
    /// registers `X-CallbackUrl` so Arcade POSTs status updates (incl. the free MINED
    /// `merklePath`) back to us — the push-native proof path (`/arcade/callback`).
    /// The secret token doubles as the SSE scope token (the scanner filters by txid,
    /// so a shared token only means more frames on the stream, never a wrong verdict).
    callback: Option<(String, String)>,
    /// The `/policy` answer, read once for this provider's life: one request,
    /// or one monitor run, however many refused rows it re-announces (#50).
    policy: std::cell::OnceCell<Option<super::policy_refusal::MiningFee>>,
    /// The payment figure (`crate::door::payment`, MAX_PAYMENT_BYTES): a stored
    /// record is read no further than its answer bound.
    payment_budget: u64,
}

impl ArcadeProvider {
    /// `base_url` from the `ARCADE_URL` env var; `None`/empty = the live mainnet default.
    pub fn new(base_url: Option<String>) -> Self {
        Self {
            base_url: base_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| ARCADE_URL_DEFAULT.to_string())
                .trim_end_matches('/')
                .to_string(),
            callback: None,
            policy: std::cell::OnceCell::new(),
            payment_budget: crate::door::payment::DEFAULT_MAX_PAYMENT_BYTES,
        }
    }

    /// The payment figure a stored record is read under.
    pub fn with_payment_budget(mut self, budget: u64) -> Self {
        self.payment_budget = budget;
        self
    }

    /// Register the webhook callback `(url, secret_token)` on every submit.
    pub fn with_callback(mut self, callback: Option<(String, String)>) -> Self {
        self.callback = callback
            .filter(|(u, t)| !u.trim().is_empty() && !t.trim().is_empty())
            .map(|(u, t)| (u.trim().to_string(), t.trim().to_string()));
        self
    }

    /// The token that scopes this submit's SSE stream: the shared webhook secret when
    /// callbacks are registered (one subscription serves both), else the subject txid.
    fn sse_token<'a>(&'a self, subject_txid: &'a str) -> &'a str {
        match &self.callback {
            Some((_, token)) => token,
            None => subject_txid,
        }
    }

    /// The instance a hint names: the host of `base_url`.
    fn instance(&self) -> String {
        let rest = self
            .base_url
            .split_once("://")
            .map_or(self.base_url.as_str(), |(_, r)| r);
        rest.split('/').next().unwrap_or(rest).to_string()
    }

    /// One `GET /policy` read after a refusal (B2), kept for the provider's
    /// life; `None` when it does not answer.
    async fn policy_fee(&self) -> Option<super::policy_refusal::MiningFee> {
        if let Some(fee) = self.policy.get() {
            return *fee;
        }
        let fee = self.read_policy_fee().await;
        *self.policy.get_or_init(|| fee)
    }

    /// The `GET /policy` read itself.
    async fn read_policy_fee(&self) -> Option<super::policy_refusal::MiningFee> {
        let url = format!("{}/policy", self.base_url);
        let mut response = worker::Fetch::Url(url.parse().ok()?).send().await.ok()?;
        if response.status_code() != 200 {
            return None;
        }
        super::policy_refusal::parse_policy_fee(&response.text().await.ok()?)
    }

    /// Broadcast a BEEF via Arcade: convert every unproven tx to EF, batch-submit, gate on
    /// the SSE SEEN_ON_NETWORK verdict of `txid`, the transaction the send is for.
    pub async fn broadcast_beef_arcade(
        &self,
        beef_hex: &str,
        txid: &str,
    ) -> std::result::Result<BroadcastResult, ArcadeFailure> {
        // Structural failure of the conversion itself (unparseable BEEF, inconsistent
        // atomic subject, missing source data) — the tx never left this process, and no
        // other provider gets a better BEEF: permanent, inputs released. Money-safe: a
        // never-submitted tx cannot spend anything.
        // The batch's other transactions (ancestors riding it) are fatal-watched on SSE.
        let (efs, batch_txids) = batch_for(beef_hex, txid)
            .map_err(|e| ArcadeFailure::Permanent(BroadcastError::InvalidTx(e)))?;

        if efs.is_empty() {
            // Every tx in the BEEF is already proven/mined — nothing to submit, so there is
            // no fresh Arcade verdict to report. The ARC/WoC path handles a re-broadcast of
            // an already-mined tx gracefully ("already known" = success), so route there.
            return Err(ArcadeFailure::Outage(format!(
                "Arcade: BEEF for {txid} contains no unproven tx — nothing to \
                 submit; deferring to the fallback provider"
            )));
        }

        let tx_count = efs.len();
        let (endpoint, body): (String, Vec<u8>) = if tx_count == 1 {
            (
                format!("{}/tx", self.base_url),
                efs.into_iter().next().expect("len 1").1,
            )
        } else {
            (
                format!("{}/txs", self.base_url),
                efs.iter().flat_map(|(_, ef)| ef.iter().copied()).collect(),
            )
        };

        let t0 = js_sys::Date::now();
        self.submit(&endpoint, body, txid, /*beef_path=*/ true)
            .await?;
        worker::console_log!(
            "BENCH broadcast.arcade[submit,txs={}]: {:.0} ms",
            tx_count,
            js_sys::Date::now() - t0
        );

        let t1 = js_sys::Date::now();
        let r = self.sse_wait(txid, &batch_txids).await;
        worker::console_log!(
            "BENCH broadcast.arcade[verdict,outcome={}]: {:.0} ms",
            match &r {
                Ok(_) => "ok",
                Err(ArcadeFailure::Permanent(_)) => "fatal",
                Err(ArcadeFailure::Unverified(_)) => "unverified",
                Err(ArcadeFailure::Outage(_)) => "outage",
                Err(ArcadeFailure::Policy(_)) => "policy",
            },
            js_sys::Date::now() - t1
        );
        r
    }

    /// Broadcast a bare raw tx via Arcade (`POST /tx`, hex text/plain). Arcade accepts a
    /// non-EF raw tx only when it already knows the input sources — on a sync 4xx we
    /// classify as `Outage` so the selector's ARC/WoC fallback (which handles bare raw
    /// txs natively) preserves today's behavior instead of failing the action on an
    /// Arcade capability limit. The verdict waited on is `txid`'s, the transaction the
    /// send is for.
    pub async fn broadcast_raw_tx_arcade(
        &self,
        raw_hex: &str,
        txid: &str,
    ) -> std::result::Result<BroadcastResult, ArcadeFailure> {
        Transaction::from_hex(raw_hex).map_err(|e| {
            ArcadeFailure::Permanent(BroadcastError::InvalidTx(format!(
                "Arcade: raw tx unparseable: {e:?}"
            )))
        })?;

        let endpoint = format!("{}/tx", self.base_url);
        self.submit_raw_hex(&endpoint, raw_hex, txid).await?;
        self.sse_wait(txid, &[]).await
    }

    /// POST an EF body (octet-stream) with the callback registration headers.
    /// `beef_path` decides the sync-4xx classification: on the BEEF path a structural 4xx
    /// is a definitive reject (Permanent); see `broadcast_raw_tx_arcade` for the raw path.
    async fn submit(
        &self,
        endpoint: &str,
        body: Vec<u8>,
        subject_txid: &str,
        beef_path: bool,
    ) -> std::result::Result<(), ArcadeFailure> {
        let mut last_error = String::new();
        for attempt in 0..2u8 {
            if attempt > 0 {
                worker::Delay::from(std::time::Duration::from_millis(500)).await;
            }
            let headers = worker::Headers::new();
            let _ = headers.set("Content-Type", "application/octet-stream");
            let _ = headers.set("X-CallbackToken", self.sse_token(subject_txid));
            if let Some((url, _)) = &self.callback {
                let _ = headers.set("X-CallbackUrl", url);
            }
            let _ = headers.set("X-FullStatusUpdates", "true");
            let mut init = worker::RequestInit::new();
            init.with_method(worker::Method::Post);
            init.with_headers(headers);
            init.with_body(Some(js_sys::Uint8Array::from(&body[..]).into()));

            let request = worker::Request::new_with_init(endpoint, &init)
                .map_err(|e| ArcadeFailure::Outage(format!("Arcade submit request: {e}")))?;
            let mut response = match worker::Fetch::Request(request).send().await {
                Ok(r) => r,
                Err(e) => {
                    last_error = format!("Arcade submit fetch failed: {e}");
                    continue;
                }
            };
            let status = response.status_code();
            // Read no further than the payment figure's answer bound
            // (`door::payment::read_answer`): past it, no answer, as when the
            // fetch fails: asked again, then the outage's fallback.
            let text = match crate::door::payment::read_answer(
                &mut response,
                "arcade",
                "broadcast",
                self.payment_budget,
            )
            .await
            {
                Ok(text) => text,
                Err(crate::door::payment::AnswerError::Over(line)) => {
                    last_error = line;
                    continue;
                }
                Err(crate::door::payment::AnswerError::Read(_)) => String::new(),
            };
            if status < 400 {
                // 202 Accepted — the verdict is ASYNC; do NOT read a success out of this.
                worker::console_log!(
                    "Arcade: submitted {} → HTTP {} {}",
                    subject_txid,
                    status,
                    text
                );
                return Ok(());
            }
            last_error = format!("Arcade submit HTTP {status}: {text}");
            if beef_path {
                if let Some((code, name)) = super::policy_refusal::arcade_policy_code(status, &text)
                {
                    // B5: the instance's policy answer is a hint, never InvalidTx (#50).
                    return Err(ArcadeFailure::Policy(
                        super::policy_refusal::PolicyRefusal {
                            kind: super::policy_refusal::HintKind::Policy,
                            code,
                            name,
                            instance: self.instance(),
                            fee_asked: self.policy_fee().await,
                            text,
                        },
                    ));
                }
                if super::policy_refusal::arcade_conflict_code(status, &text) {
                    // B5: 466 is a conflict hint, never a doubleSpend word and never
                    // InvalidTx; the word comes only from a competitor's checked proof.
                    let (code, name) = super::policy_refusal::ARCADE_CONFLICT_CODE;
                    return Err(ArcadeFailure::Policy(
                        super::policy_refusal::PolicyRefusal {
                            kind: super::policy_refusal::HintKind::Conflict,
                            code,
                            name,
                            instance: self.instance(),
                            fee_asked: None,
                            text,
                        },
                    ));
                }
            }
            if is_structural_reject(status) {
                // Sync 4xx without a policy code (decode, EF, empty body): definitive on the
                // BEEF path (never retried elsewhere); a policy code is a hint, above.
                if beef_path {
                    return Err(ArcadeFailure::Permanent(BroadcastError::InvalidTx(
                        last_error,
                    )));
                }
                return Err(ArcadeFailure::Outage(last_error));
            }
        }
        Err(ArcadeFailure::Outage(last_error))
    }

    /// POST a raw tx hex (text/plain) with the callback registration headers.
    async fn submit_raw_hex(
        &self,
        endpoint: &str,
        raw_hex: &str,
        subject_txid: &str,
    ) -> std::result::Result<(), ArcadeFailure> {
        let mut last_error = String::new();
        for attempt in 0..2u8 {
            if attempt > 0 {
                worker::Delay::from(std::time::Duration::from_millis(500)).await;
            }
            let headers = worker::Headers::new();
            let _ = headers.set("Content-Type", "text/plain");
            let _ = headers.set("X-CallbackToken", self.sse_token(subject_txid));
            if let Some((url, _)) = &self.callback {
                let _ = headers.set("X-CallbackUrl", url);
            }
            let _ = headers.set("X-FullStatusUpdates", "true");
            let mut init = worker::RequestInit::new();
            init.with_method(worker::Method::Post);
            init.with_headers(headers);
            init.with_body(Some(wasm_bindgen::JsValue::from_str(raw_hex)));

            let request = worker::Request::new_with_init(endpoint, &init)
                .map_err(|e| ArcadeFailure::Outage(format!("Arcade submit request: {e}")))?;
            let mut response = match worker::Fetch::Request(request).send().await {
                Ok(r) => r,
                Err(e) => {
                    last_error = format!("Arcade submit fetch failed: {e}");
                    continue;
                }
            };
            let status = response.status_code();
            // Read no further than the payment figure's answer bound
            // (`door::payment::read_answer`): past it, no answer, as when the
            // fetch fails: asked again, then the outage's fallback.
            let text = match crate::door::payment::read_answer(
                &mut response,
                "arcade",
                "broadcast",
                self.payment_budget,
            )
            .await
            {
                Ok(text) => text,
                Err(crate::door::payment::AnswerError::Over(line)) => {
                    last_error = line;
                    continue;
                }
                Err(crate::door::payment::AnswerError::Read(_)) => String::new(),
            };
            if status < 400 {
                worker::console_log!(
                    "Arcade: submitted raw {} → HTTP {} {}",
                    subject_txid,
                    status,
                    text
                );
                return Ok(());
            }
            last_error = format!("Arcade raw submit HTTP {status}: {text}");
            if is_structural_reject(status) {
                // The raw (non-EF) path is an Arcade capability limit, not a tx verdict —
                // fall back so ARC/WoC classify it exactly as they do today.
                return Err(ArcadeFailure::Outage(last_error));
            }
        }
        Err(ArcadeFailure::Outage(last_error))
    }

    /// Wait for the subject to reach the gate status (or better) over the `/events` SSE
    /// stream registered at submit via `X-CallbackToken`. Connect-after-submit is race-free
    /// (a fresh connect replays pending statuses). On timeout or stream trouble, one
    /// `GET /tx/{txid}` status poll closes the already-terminal replay hole (a tx that went
    /// MINED before we connected never replays a non-terminal status).
    async fn sse_wait(
        &self,
        subject_txid: &str,
        batch_txids: &[String],
    ) -> std::result::Result<BroadcastResult, ArcadeFailure> {
        use futures_util::StreamExt;

        let mut scanner = SseVerdictScanner::new(subject_txid, batch_txids, ARCADE_GATE_STATUS)
            .map_err(ArcadeFailure::Unverified)?;
        let events_url = format!(
            "{}/events?callbackToken={}",
            self.base_url,
            self.sse_token(subject_txid)
        );

        let sse = async {
            let mut init = worker::RequestInit::new();
            init.with_method(worker::Method::Get);
            let request = worker::Request::new_with_init(&events_url, &init)
                .map_err(|e| format!("Arcade SSE request: {e}"))?;
            let mut response = worker::Fetch::Request(request)
                .send()
                .await
                .map_err(|e| format!("Arcade SSE connect failed: {e}"))?;
            if response.status_code() >= 400 {
                return Err(format!(
                    "Arcade SSE connect HTTP {}",
                    response.status_code()
                ));
            }
            let mut stream = response
                .stream()
                .map_err(|e| format!("Arcade SSE stream: {e}"))?;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| {
                    format!(
                        "Arcade SSE read failed: {e} (last status: {})",
                        scanner.last_status()
                    )
                })?;
                if let Some(verdict) = scanner.feed(&chunk) {
                    return Ok(verdict);
                }
            }
            Err(format!(
                "Arcade SSE stream closed before {subject_txid} reached {ARCADE_GATE_STATUS} \
                 (last status: {})",
                scanner.last_status()
            ))
        };

        let timeout = async {
            worker::Delay::from(std::time::Duration::from_millis(ARCADE_VERDICT_TIMEOUT_MS)).await;
            Err(format!(
                "{subject_txid} submitted but no {ARCADE_GATE_STATUS} verdict within {}s",
                ARCADE_VERDICT_TIMEOUT_MS / 1000
            ))
        };

        futures_util::pin_mut!(sse, timeout);
        let outcome = match futures_util::future::select(sse, timeout).await {
            futures_util::future::Either::Left((r, _)) => r,
            futures_util::future::Either::Right((r, _)) => r,
        };

        match outcome {
            Ok(SseVerdict::Reached(status)) => Ok(BroadcastResult {
                txid: subject_txid.to_string(),
                tx_status: status.clone(),
                seen_on_network: super::node_holds(&status),
            }),
            Ok(SseVerdict::Fatal { txid, status }) => Err(ArcadeFailure::Permanent(
                fatal_to_broadcast_error(&txid, &status, subject_txid),
            )),
            Err(sse_diag) => {
                // The SSE path was inconclusive — one status poll settles the
                // already-terminal case (dedup resubmits and MINED-before-connect).
                match self.poll_status(subject_txid).await {
                    Some(status) if ARCADE_FATAL_STATUSES.contains(&status.as_str()) => {
                        Err(ArcadeFailure::Permanent(fatal_to_broadcast_error(
                            subject_txid,
                            &status,
                            subject_txid,
                        )))
                    }
                    Some(status) if super::node_holds(&status) => {
                        worker::console_log!(
                            "Arcade: {} verdict via status poll: {} (SSE: {})",
                            subject_txid,
                            status,
                            sse_diag
                        );
                        Ok(BroadcastResult {
                            txid: subject_txid.to_string(),
                            tx_status: status,
                            seen_on_network: true,
                        })
                    }
                    other => Err(ArcadeFailure::Unverified(format!(
                        "{sse_diag}; status poll: {} — do not treat as sent",
                        other.unwrap_or_else(|| "unknown".to_string())
                    ))),
                }
            }
        }
    }

    /// `GET /tx/{txid}` → the current `txStatus`, if Arcade knows the tx.
    async fn poll_status(&self, txid: &str) -> Option<String> {
        fetch_tx_record(&self.base_url, txid, self.payment_budget)
            .await?
            .get("txStatus")
            .and_then(|s| s.as_str())
            .map(|s| s.to_string())
    }
}

/// `GET {base}/tx/{txid}` → the full stored record (`txStatus`, `rawTx`, and — once
/// MINED — `blockHash`/`blockHeight`/`merklePath`). The webhook proof path uses this as
/// its belt: a bulk MINED fan-out webhook shares block fields across the block's txids
/// but cannot carry a per-tx merklePath inline, so the handler re-reads the record.
///
/// The record is read no further than the payment figure `budget`'s answer bound
/// (`door::payment::read_answer`): past it, `None`, as when Arcade does not answer.
pub async fn fetch_tx_record(base_url: &str, txid: &str, budget: u64) -> Option<serde_json::Value> {
    let url = format!("{}/tx/{}", base_url.trim_end_matches('/'), txid);
    let mut init = worker::RequestInit::new();
    init.with_method(worker::Method::Get);
    let request = worker::Request::new_with_init(&url, &init).ok()?;
    let mut response = worker::Fetch::Request(request).send().await.ok()?;
    if response.status_code() >= 400 {
        return None;
    }
    let text = crate::door::payment::read_answer(&mut response, "arcade", "record", budget)
        .await
        .ok()?;
    serde_json::from_str(&text).ok()
}

// =============================================================================
// Tests — the pure core (ported with the code from dkls-agent; no network, no money)
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_sdk::primitives::{sha256d, to_hex};

    fn tid(text: &str) -> bsv_sdk::Txid {
        bsv_sdk::Txid::from_hex(text).unwrap()
    }

    use bsv_sdk::script::LockingScript;
    use bsv_sdk::transaction::{MerklePath, MerklePathLeaf, TransactionInput};

    // ── deterministic script-shaped vectors ──

    /// A canonical 25-byte P2PKH lock over a 20×`b` hash160.
    fn lock(b: u8) -> Vec<u8> {
        let mut s = vec![0x76, 0xa9, 0x14];
        s.extend(std::iter::repeat_n(b, 20));
        s.extend([0x88, 0xac]);
        s
    }

    /// Serialize a minimal 1-input v1 raw tx (counts < 0xfd). `prev` txid in DISPLAY hex.
    /// `unlock` = the input's unlocking script bytes (EF serialization requires one).
    fn raw_tx(prev_display: &str, vout: u32, unlock: &[u8], outputs: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(1u32.to_le_bytes());
        b.push(1u8);
        let mut id = hex::decode(prev_display).expect("prev txid hex");
        assert_eq!(id.len(), 32);
        id.reverse(); // wire = internal byte order
        b.extend(id);
        b.extend(vout.to_le_bytes());
        b.push(unlock.len() as u8);
        b.extend(unlock);
        b.extend(0xffff_ffffu32.to_le_bytes());
        b.push(outputs.len() as u8);
        for (sats, lck) in outputs {
            b.extend(sats.to_le_bytes());
            b.push(lck.len() as u8);
            b.extend(lck.clone());
        }
        b.extend(0u32.to_le_bytes());
        b
    }

    fn display_txid(raw: &[u8]) -> String {
        let h = sha256d(raw);
        let rev: Vec<u8> = h.iter().rev().copied().collect();
        to_hex(&rev)
    }

    /// Manually-encoded expected EF (BRC-30) for a 1-input tx: version ‖ 0000000000EF ‖
    /// inputs (each + source sats + source lock) ‖ outputs ‖ locktime.
    fn expected_ef(
        raw_version: u32,
        prev_display: &str,
        vout: u32,
        unlock: &[u8],
        source_sats: u64,
        source_lock: &[u8],
        outputs: &[(u64, Vec<u8>)],
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(raw_version.to_le_bytes());
        b.extend([0x00, 0x00, 0x00, 0x00, 0x00, 0xEF]);
        b.push(1u8); // input count
        let mut id = hex::decode(prev_display).unwrap();
        id.reverse();
        b.extend(id);
        b.extend(vout.to_le_bytes());
        b.push(unlock.len() as u8);
        b.extend(unlock);
        b.extend(0xffff_ffffu32.to_le_bytes());
        b.extend(source_sats.to_le_bytes());
        b.push(source_lock.len() as u8);
        b.extend(source_lock);
        b.push(outputs.len() as u8); // output count
        for (sats, lck) in outputs {
            b.extend(sats.to_le_bytes());
            b.push(lck.len() as u8);
            b.extend(lck.clone());
        }
        b.extend(0u32.to_le_bytes());
        b
    }

    // ── beef_to_ef_batch ──

    #[test]
    fn ef_batch_round_trips_and_orders_with_mined_root() {
        // ROOT (mined, carries a bump) → PARENT (unmined) → CHILD (unmined, the subject).
        // Only PARENT + CHILD get EFs, in that order; ROOT only supplies source data.
        let root = raw_tx(&"11".repeat(32), 0, &[0x51], &[(5000, lock(0x22))]);
        let root_txid = display_txid(&root);
        let parent = raw_tx(&root_txid, 0, &[0x52], &[(4000, lock(0x33))]);
        let parent_txid = display_txid(&parent);
        let child = raw_tx(
            &parent_txid,
            0,
            &[0x53],
            &[(999, lock(0x44)), (2900, lock(0x55))],
        );
        let child_txid = display_txid(&child);

        let mut beef = Beef::new();
        // Single-leaf block: the root IS the merkle root of its (synthetic) block.
        let bump = MerklePath::new_unchecked(
            842_000,
            vec![vec![MerklePathLeaf::new_txid(0, tid(&root_txid))]],
        )
        .expect("single-leaf bump");
        let bump_index = beef.merge_bump(bump);
        // Merge OUT of dependency order — sort_txs must restore it.
        beef.merge_raw_tx(child, None).unwrap();
        beef.merge_raw_tx(parent, None).unwrap();
        beef.merge_raw_tx(root, Some(bump_index)).unwrap();
        let beef_hex = to_hex(&beef.to_binary().unwrap());

        let (efs, subject) = beef_to_ef_batch(&beef_hex).expect("converts");
        assert_eq!(subject, child_txid);
        assert_eq!(
            efs.len(),
            2,
            "the MINED root is skipped (dedupe/source-only)"
        );

        // Byte-exact EF round-trip pins (source sats + lock pulled from the BEEF ancestry),
        // each pair carrying its txid (the batch-wide fatal-watch needs them).
        assert_eq!(efs[0].0, parent_txid, "dependency order: parent first");
        assert_eq!(
            efs[0].1,
            expected_ef(
                1,
                &root_txid,
                0,
                &[0x52],
                5000,
                &lock(0x22),
                &[(4000, lock(0x33))]
            ),
            "parent EF: BRC-30 bytes"
        );
        assert_eq!(efs[1].0, child_txid, "child (the subject) second");
        assert_eq!(
            efs[1].1,
            expected_ef(
                1,
                &parent_txid,
                0,
                &[0x53],
                4000,
                &lock(0x33),
                &[(999, lock(0x44)), (2900, lock(0x55))]
            ),
            "child EF second"
        );

        // And the library's own EF parser accepts both (full round-trip).
        for (txid, ef) in &efs {
            let parsed = Transaction::from_ef(ef).expect("EF reparses");
            assert_eq!(&parsed.id(), txid, "EF round-trip preserves the txid");
        }
    }

    #[test]
    fn ef_batch_pins_the_source_linking_trap() {
        // A BEEF-parsed tx has NO source_transaction linked — to_ef() on it fails.
        // beef_to_ef_batch reads each spent output from the BEEF's own transactions.
        let (beef_hex, child_txid) = {
            let root = raw_tx(&"11".repeat(32), 0, &[0x51], &[(5000, lock(0x22))]);
            let root_txid = display_txid(&root);
            let child = raw_tx(&root_txid, 0, &[0x52], &[(4900, lock(0x33))]);
            let child_txid = display_txid(&child);
            let mut beef = Beef::new();
            let bump = MerklePath::new_unchecked(
                842_000,
                vec![vec![MerklePathLeaf::new_txid(0, tid(&root_txid))]],
            )
            .unwrap();
            let idx = beef.merge_bump(bump);
            beef.merge_raw_tx(root, Some(idx)).unwrap();
            beef.merge_raw_tx(child, None).unwrap();
            (to_hex(&beef.to_binary().unwrap()), child_txid)
        };

        // Unlinked, the parser's tx cannot EF-serialize…
        let beef = Beef::from_hex(&beef_hex).unwrap();
        let unlinked = beef
            .txs()
            .iter()
            .find(|t| t.txid() == tid(&child_txid))
            .and_then(|t| t.tx())
            .expect("child parsed");
        assert!(
            unlinked.to_ef().is_err(),
            "BEEF parser must NOT have linked source_transaction (else the trap moved)"
        );

        // …but the batch fn reads the spent outputs from the BEEF and succeeds.
        let (efs, subject) = beef_to_ef_batch(&beef_hex).expect("converts unlinked");
        assert_eq!(subject, child_txid);
        assert_eq!(efs.len(), 1);
        assert_eq!(efs[0].0, child_txid);
        assert_eq!(Transaction::from_ef(&efs[0].1).unwrap().id(), child_txid);
    }

    /// (beef, parent_txid, child_txid) — two UNMINED txs, parent→child, for the atomic
    /// consistency tests. The parent's own source rides as a MINED root.
    fn beef_with_unmined_parent_child() -> (Beef, String, String) {
        let root = raw_tx(&"11".repeat(32), 0, &[0x51], &[(5000, lock(0x22))]);
        let root_txid = display_txid(&root);
        let parent = raw_tx(&root_txid, 0, &[0x52], &[(4000, lock(0x33))]);
        let parent_txid = display_txid(&parent);
        let child = raw_tx(&parent_txid, 0, &[0x53], &[(3900, lock(0x44))]);
        let child_txid = display_txid(&child);
        let mut beef = Beef::new();
        let bump = MerklePath::new_unchecked(
            842_000,
            vec![vec![MerklePathLeaf::new_txid(0, tid(&root_txid))]],
        )
        .unwrap();
        let idx = beef.merge_bump(bump);
        beef.merge_raw_tx(root, Some(idx)).unwrap();
        beef.merge_raw_tx(parent, None).unwrap();
        beef.merge_raw_tx(child, None).unwrap();
        (beef, parent_txid, child_txid)
    }

    #[test]
    fn ef_batch_prefers_consistent_atomic_and_rejects_inconsistent() {
        // ATOMIC framed for the true subject (the child): agrees with the dependency-order
        // derivation → accepted, subject = the atomic txid.
        let (mut beef, parent_txid, child_txid) = beef_with_unmined_parent_child();
        let atomic_ok = to_hex(&beef.to_binary_atomic(tid(&child_txid)).unwrap());
        let (efs, subject) = beef_to_ef_batch(&atomic_ok).expect("consistent atomic converts");
        assert_eq!(subject, child_txid);
        assert_eq!(efs.len(), 2);

        // ATOMIC framed for the PARENT while a descendant rides the BEEF: the declared
        // subject disagrees with the dependency-order derivation → inconsistent, STOP.
        // Framed by hand: from bsv-rs 0.8.1 `to_binary_atomic` writes only the subject's
        // BRC-95 closure, so it drops the descendant and can no longer make these bytes.
        let (mut beef2, parent2, _child2) = beef_with_unmined_parent_child();
        let mut framed = 0x0101_0101u32.to_le_bytes().to_vec();
        let mut subject = bsv_sdk::primitives::from_hex(&parent2).unwrap();
        subject.reverse();
        framed.extend_from_slice(&subject);
        framed.extend_from_slice(&beef2.to_binary().unwrap());
        let atomic_bad = to_hex(&framed);
        let err = beef_to_ef_batch(&atomic_bad).expect_err("inconsistent atomic must STOP");
        assert!(err.contains("inconsistent BEEF"), "{err}");
        assert!(err.contains(&parent_txid), "{err}");
    }

    /// A second source that knows nothing and counts the times it is asked.
    struct Asked(std::cell::Cell<u32>);

    impl crate::services::ProofService for Asked {
        async fn get_proof(
            &self,
            _: &str,
        ) -> std::result::Result<Option<crate::services::ProofResult>, String> {
            Ok(None)
        }
        async fn get_raw_tx(&self, _: &str) -> std::result::Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
        async fn get_chain_height(&self) -> std::result::Result<u32, String> {
            Err("not asked here".to_string())
        }
        async fn get_status_for_txids(
            &self,
            _: &[String],
        ) -> std::result::Result<Vec<crate::services::TxStatusDetail>, String> {
            self.0.set(self.0.get() + 1);
            Ok(Vec::new())
        }
    }

    /// The first broadcaster's word is taken for the transaction the send is for: in a bundle
    /// whose last entry is another transaction, that one's word is none for it.
    #[tokio::test]
    async fn the_first_broadcasters_word_is_taken_for_the_transaction_the_send_is_for() {
        let mut beef = Beef::new();
        let mut entries = Vec::new();
        for (height, seed) in [(842_000, "11"), (842_001, "22")] {
            let root = raw_tx(&seed.repeat(32), 0, &[0x51], &[(5000, lock(0x22))]);
            let root_txid = display_txid(&root);
            let bump = MerklePath::new_unchecked(
                height,
                vec![vec![MerklePathLeaf::new_txid(0, tid(&root_txid))]],
            )
            .unwrap();
            let index = beef.merge_bump(bump);
            beef.merge_raw_tx(root, Some(index)).unwrap();
            entries.push(raw_tx(&root_txid, 0, &[0x52], &[(4000, lock(0x33))]));
        }
        for entry in &entries {
            beef.merge_raw_tx(entry.clone(), None).unwrap();
        }
        let (own, other) = (display_txid(&entries[0]), display_txid(&entries[1]));
        let beef_hex = to_hex(&beef.to_binary().unwrap());
        assert_eq!(beef_to_ef_batch(&beef_hex).unwrap().1, other, "last");

        let (efs, others) = batch_for(&beef_hex, &own).unwrap();
        assert_eq!(efs.len(), 2, "both are submitted");
        assert_eq!(others, [other.as_str()]);
        let seen = |txid: &str| {
            format!("data: {{\"txid\":\"{txid}\",\"txStatus\":\"SEEN_ON_NETWORK\"}}\n")
        };
        let mut scanner = SseVerdictScanner::new(&own, &others, ARCADE_GATE_STATUS).unwrap();

        // The other's word: no verdict, so no take, and the second source is asked once.
        assert_eq!(scanner.feed(seen(&other).as_bytes()), None);
        let failure = ArcadeFailure::Unverified("no verdict".to_string());
        let Err(no_word) = crate::services::selected::fallback_or_error(failure) else {
            panic!("a submitted transaction has no fallback");
        };
        let source = Asked(std::cell::Cell::new(0));
        let held = crate::services::held_by_a_node(Err(no_word), &source, &own).await;
        assert!(matches!(held, Err(BroadcastError::ServiceError(_))));
        assert_eq!(source.0.get(), 1);

        // Its own word: the take.
        assert_eq!(
            scanner.feed(seen(&own).as_bytes()),
            Some(SseVerdict::Reached("SEEN_ON_NETWORK".to_string()))
        );
    }

    #[test]
    fn ef_batch_rejects_garbage_and_missing_sources() {
        // Garbage / truncated BEEF → Err (STOP), never a silent empty batch.
        for garbage in ["", "zz", "deadbeef", &"00".repeat(64)] {
            assert!(
                beef_to_ef_batch(garbage).is_err(),
                "garbage BEEF {garbage:?} must be an Err"
            );
        }
        // An unmined tx whose source is NOT in the BEEF → Err naming the missing source
        // (EF needs its sats + lock; Arcade would reject the raw form anyway).
        let orphan = raw_tx(&"aa".repeat(32), 0, &[0x51], &[(1000, lock(0x22))]);
        let mut beef = Beef::new();
        beef.merge_raw_tx(orphan, None).unwrap();
        let err = beef_to_ef_batch(&to_hex(&beef.to_binary().unwrap()))
            .expect_err("missing source must STOP");
        assert!(
            err.contains("not present in BEEF"),
            "the error names the gap: {err}"
        );
    }

    // ── the Extended Format bytes, against the linking path ──

    /// The conversion as 0.7.0 wrote it: every input linked to a copy of its source
    /// transaction, then bsv-rs `Transaction::to_ef()`. Test-only: the oracle of the pins below.
    fn linked_ef_batch(beef_hex: &str) -> std::result::Result<(Vec<EfTx>, String), String> {
        let mut beef =
            Beef::from_hex(beef_hex).map_err(|e| format!("Arcade EF: BEEF parse: {e:?}"))?;
        beef.sort_txs();
        let mut tx_map: HashMap<String, Transaction> = HashMap::with_capacity(beef.txs().len());
        for btx in beef.txs() {
            if let Some(tx) = btx.tx() {
                tx_map.insert(btx.txid().to_string(), tx.clone());
            }
        }
        let mut efs = Vec::new();
        let mut subject_txid = String::new();
        for btx in beef.txs() {
            let txid = btx.txid().to_string();
            subject_txid = txid.clone();
            if btx.has_proof() {
                continue;
            }
            let tx = btx.tx().ok_or_else(|| {
                format!("Arcade EF: txid-only entry {txid} has no transaction data")
            })?;
            let mut tx = tx.clone();
            for input in tx.inputs_mut() {
                if input.source_transaction.is_some() {
                    continue;
                }
                let src_txid = input
                    .source_txid
                    .map(|t| t.to_string())
                    .ok_or_else(|| format!("Arcade EF: input in {txid} has no source txid"))?;
                let src = tx_map.get(&src_txid).ok_or_else(|| {
                    format!("Arcade EF: source tx {src_txid} for {txid} not present in BEEF")
                })?;
                input.source_transaction = Some(Box::new(src.clone()));
            }
            let ef = tx
                .to_ef()
                .map_err(|e| format!("Arcade EF: {txid}: {e:?}"))?;
            efs.push((txid, ef));
        }
        if let Some(atomic) = beef.atomic_txid.map(|t| t.to_string()) {
            if atomic != subject_txid {
                return Err(format!(
                    "Arcade EF: AtomicBEEF declares subject {atomic} but the last tx in \
                     dependency order is {subject_txid} — inconsistent BEEF; STOP"
                ));
            }
            subject_txid = atomic;
        }
        Ok((efs, subject_txid))
    }

    /// `beef`'s bytes with its entry for `txid` carried a second time, at the end
    /// (written by hand: no door of a `Beef` holds one transaction twice).
    fn carried_twice(beef: &mut Beef, txid: bsv_sdk::Txid) -> Vec<u8> {
        let mut bytes = beef.to_binary().unwrap();
        let Some(entry) = beef.txs().iter().find(|t| t.txid() == txid) else {
            return bytes;
        };
        // The entry count: after the version, the BUMP count and the BUMPs.
        let bumps: usize = beef
            .bumps()
            .iter()
            .map(|b| b.to_binary().unwrap().len())
            .sum();
        let at = 4 + 1 + bumps;
        assert!(
            beef.bumps().len() < 253 && bytes[at] < 252,
            "one-byte counts"
        );
        bytes[at] += 1;
        let mut writer = Writer::new();
        entry.to_writer(&mut writer, beef.version).unwrap();
        bytes.extend(writer.into_bytes());
        bytes
    }

    /// The linking path's batch with a repeated entry of one transaction kept once.
    fn once_each(efs: Vec<EfTx>) -> Vec<EfTx> {
        let mut seen = std::collections::HashSet::new();
        efs.into_iter()
            .filter(|(txid, _)| seen.insert(txid.clone()))
            .collect()
    }

    /// How one BEEF compared: the same batch, the same error, or (only where the BEEF spends
    /// one outpoint twice) refused where the linking path wrote a batch.
    #[derive(Debug, PartialEq)]
    enum Compared {
        /// The same batch; `true` where a repeated entry was written once.
        SameBatch(bool),
        /// The same error, by its kind.
        SameError(&'static str),
        Respent,
    }

    fn error_kind(e: &str) -> &'static str {
        [
            "BEEF parse",
            "txid-only entry",
            "has no source txid",
            "not present in BEEF",
            "Source output index out of bounds",
            "inconsistent BEEF",
        ]
        .into_iter()
        .find(|k| e.contains(k))
        .unwrap_or("other")
    }

    fn compare(beef_hex: &str, double_spends: bool) -> Compared {
        let oracle = linked_ef_batch(beef_hex);
        let ours = beef_to_ef_batch(beef_hex);
        match (oracle, ours) {
            (Ok((linked, linked_subject)), Ok((efs, subject))) => {
                assert_eq!(subject, linked_subject, "the subject moved");
                let repeated = linked.len();
                assert_eq!(efs, once_each(linked), "the bytes moved");
                for (txid, ef) in &efs {
                    assert_eq!(&Transaction::from_ef(ef).expect("EF reparses").id(), txid);
                }
                Compared::SameBatch(repeated != efs.len())
            }
            (Err(linked), Err(e)) => {
                assert_eq!(e, linked, "the error moved");
                Compared::SameError(error_kind(&e))
            }
            (Ok(_), Err(e)) => {
                assert!(
                    double_spends && e.contains("which the batch already spends"),
                    "refused a BEEF the linking path converts: {e}"
                );
                Compared::Respent
            }
            (Err(linked), Ok(_)) => panic!("converted a BEEF the linking path refuses: {linked}"),
        }
    }

    /// Every BEEF fixture in the tree that reaches the conversion: the broadcast-body bodies
    /// (bare and AtomicBEEF), the internalizeAction route fixtures, the production AtomicBEEF
    /// of the verification tests, the stored-row stubs, and the deep chain's bodies.
    fn tree_fixtures() -> Vec<(String, String)> {
        use super::beef_chain;
        let mut out = Vec::new();
        for (name, bytes) in [
            (
                "example_atomic_payment",
                &include_bytes!("../../tests/fixtures/broadcast-body/example_atomic_payment.bin")[..],
            ),
            (
                "example",
                &include_bytes!("../../tests/fixtures/broadcast-body/example.bin")[..],
            ),
            (
                "lone_atomic",
                &include_bytes!("../../tests/fixtures/broadcast-body/lone_atomic.bin")[..],
            ),
            (
                "lone",
                &include_bytes!("../../tests/fixtures/broadcast-body/lone.bin")[..],
            ),
            (
                "small_chain_atomic_true",
                &include_bytes!("../../tests/fixtures/broadcast-body/small_chain_atomic_true.bin")
                    [..],
            ),
            (
                "small_chain_true",
                &include_bytes!("../../tests/fixtures/broadcast-body/small_chain_true.bin")[..],
            ),
        ] {
            out.push((format!("broadcast-body/{name}"), to_hex(bytes)));
        }
        for (name, json) in [
            (
                "35-internalizeAction",
                include_str!("../../tests/fixtures/routes/35-internalizeAction.json"),
            ),
            (
                "36-internalizeAction-bad-beef",
                include_str!("../../tests/fixtures/routes/36-internalizeAction-bad-beef.json"),
            ),
        ] {
            let case: serde_json::Value = serde_json::from_str(json).unwrap();
            let tx = case["request"]["body"]["params"][1]["tx"].as_str().unwrap();
            out.push((format!("routes/{name}"), tx.to_string()));
        }
        let src = include_str!("../storage/beef_verification.rs");
        let from = src.find("REAL_BEEF_HEX: &str = \"").unwrap() + "REAL_BEEF_HEX: &str = \"".len();
        let to = from + src[from..].find('"').unwrap();
        out.push((
            "beef_verification/REAL_BEEF_HEX".into(),
            src[from..to].into(),
        ));
        out.push(("stored-row stub".into(), "0100beef".into()));
        for n in [1usize, 2, 3, 10, 100] {
            for atomic in [false, true] {
                let mut bytes = Vec::new();
                let mut source = if atomic {
                    beef_chain::ChainSource::atomic(n)
                } else {
                    beef_chain::ChainSource::new(n)
                };
                std::io::Read::read_to_end(&mut source, &mut bytes).unwrap();
                out.push((format!("beef_chain n={n} atomic={atomic}"), to_hex(&bytes)));
            }
        }
        out
    }

    #[test]
    fn ef_batch_writes_the_linking_paths_bytes_for_every_fixture() {
        let fixtures = tree_fixtures();
        let mut batches = 0;
        for (name, beef_hex) in &fixtures {
            match compare(beef_hex, false) {
                Compared::SameBatch(repeated) => {
                    assert!(!repeated, "{name}");
                    batches += 1;
                }
                Compared::SameError(kind) => println!("fixture {name}: the same error ({kind})"),
                Compared::Respent => unreachable!("{name}"),
            }
        }
        println!("fixtures: {} ({batches} converted)", fixtures.len());
        assert_eq!(fixtures.len(), 20);
        assert_eq!(batches, 18, "the fixtures that convert");
    }

    /// A deterministic generator (splitmix64), so every graph is reproducible from its seed.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
        fn chance(&mut self, percent: u64) -> bool {
            self.below(100) < percent
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.next() as u8).collect()
        }
    }

    /// A script of pushes and plain opcodes (so it round-trips byte for byte), up to about
    /// `max` bytes; `max` 0 is the empty script.
    fn script_bytes(rng: &mut Rng, max: usize) -> Vec<u8> {
        let target = rng.below(max as u64 + 1) as usize;
        let mut s = Vec::new();
        while s.len() < target {
            if rng.chance(30) {
                const OPS: [u8; 8] = [0x51, 0x52, 0x60, 0x61, 0x76, 0x87, 0xa9, 0xac];
                s.push(OPS[rng.below(OPS.len() as u64) as usize]);
            } else {
                let n = 1 + rng.below(75) as usize;
                s.push(n as u8);
                s.extend(rng.bytes(n));
            }
        }
        s
    }

    /// A graph under construction: its transactions in creation order, which are proven, and
    /// the outpoints not yet spent.
    struct Graph {
        txs: Vec<Transaction>,
        proven: Vec<bool>,
        unspent: Vec<(usize, u32)>,
        double_spends: bool,
    }

    impl Graph {
        fn new() -> Self {
            Graph {
                txs: Vec::new(),
                proven: Vec::new(),
                unspent: Vec::new(),
                double_spends: false,
            }
        }

        /// A transaction spending `spends` (index into `txs`, vout) and paying `outputs`
        /// outputs with locks up to `lock_max` bytes. An index past `txs` names a txid the
        /// BEEF does not carry.
        fn add(
            &mut self,
            rng: &mut Rng,
            spends: &[(usize, u32)],
            outputs: u32,
            lock_max: usize,
            proven: bool,
        ) -> usize {
            let mut tx = Transaction::new();
            tx.set_version(if rng.chance(80) { 1 } else { 2 });
            tx.set_lock_time(if rng.chance(70) { 0 } else { rng.next() as u32 });
            for &(i, vout) in spends {
                let source_txid = match self.txs.get(i) {
                    Some(src) => src.id(),
                    None => to_hex(&rng.bytes(32)),
                };
                tx.inputs_mut().push(TransactionInput {
                    source_txid: Some(tid(&source_txid)),
                    source_output_index: vout,
                    unlocking_script: Some(
                        UnlockingScript::from_binary(&script_bytes(rng, 120)).unwrap(),
                    ),
                    sequence: if rng.chance(80) {
                        u32::MAX
                    } else {
                        rng.next() as u32
                    },
                    ..Default::default()
                });
            }
            for _ in 0..outputs {
                tx.outputs_mut().push(TransactionOutput::new(
                    rng.below(5_000_000_000),
                    LockingScript::from_binary(&script_bytes(rng, lock_max)).unwrap(),
                ));
            }
            let at = self.txs.len();
            self.unspent.extend((0..outputs).map(|v| (at, v)));
            self.txs.push(tx);
            self.proven.push(proven);
            at
        }

        /// A proven root of `outputs` outputs, its own source outside the BEEF.
        fn root(&mut self, rng: &mut Rng, outputs: u32, lock_max: usize) -> usize {
            self.add(rng, &[(usize::MAX, 0)], outputs, lock_max, true)
        }

        /// Take `n` unspent outpoints at random.
        fn take(&mut self, rng: &mut Rng, n: usize) -> Vec<(usize, u32)> {
            (0..n.min(self.unspent.len()))
                .map(|_| {
                    let k = rng.below(self.unspent.len() as u64) as usize;
                    self.unspent.swap_remove(k)
                })
                .collect()
        }

        /// The BEEF: every transaction merged in a shuffled order, a proven one with its own
        /// one-leaf BUMP at its own height; `txid_only` entries carry no transaction.
        fn beef(&self, rng: &mut Rng, txid_only: &[usize]) -> Beef {
            let mut order: Vec<usize> = (0..self.txs.len()).collect();
            for i in (1..order.len()).rev() {
                order.swap(i, rng.below(i as u64 + 1) as usize);
            }
            let mut beef = Beef::new();
            for i in order {
                let txid = self.txs[i].txid();
                if txid_only.contains(&i) {
                    beef.merge_txid_only(txid);
                } else if self.proven[i] {
                    let bump = MerklePath::new_unchecked(
                        800_000 + i as u32,
                        vec![vec![MerklePathLeaf::new_txid(0, txid)]],
                    )
                    .unwrap();
                    let idx = beef.merge_bump(bump);
                    beef.merge_raw_tx(self.txs[i].to_binary(), Some(idx))
                        .unwrap();
                } else {
                    beef.merge_raw_tx(self.txs[i].to_binary(), None).unwrap();
                }
            }
            beef
        }
    }

    /// One generated graph from `seed`: a chain, a fan, a sweep of one parent, or a mixed
    /// graph of proven and unproven transactions; a quarter carry one fault (a missing
    /// source, an output index out of bounds, a txid-only parent, an AtomicBEEF frame, a
    /// double spend, a repeated entry). Returns the BEEF's hex and whether it spends an
    /// outpoint twice.
    fn generated(seed: u64) -> (String, bool) {
        let mut rng = Rng(seed);
        let mut g = Graph::new();
        let lock_max = [0usize, 1, 25, 200, 1_500][rng.below(5) as usize];
        match seed % 4 {
            0 => {
                // a chain, some links proven
                let outs = 1 + rng.below(3) as u32;
                let mut prev = g.root(&mut rng, outs, lock_max);
                for _ in 0..1 + rng.below(10) {
                    let vout = rng.below(g.txs[prev].outputs().len() as u64) as u32;
                    let proven = rng.chance(15);
                    let outs = 1 + rng.below(3) as u32;
                    prev = g.add(&mut rng, &[(prev, vout)], outs, lock_max, proven);
                }
            }
            1 => {
                // a fan: one parent's outputs each spent by a child, the children swept
                let n = 1 + rng.below(30) as u32;
                let parent = if rng.chance(50) {
                    g.root(&mut rng, n, lock_max)
                } else {
                    let root = g.root(&mut rng, 1, lock_max);
                    g.add(&mut rng, &[(root, 0)], n, lock_max, false)
                };
                let children: Vec<usize> = (0..n)
                    .map(|v| g.add(&mut rng, &[(parent, v)], 1, lock_max, false))
                    .collect();
                let swept: Vec<(usize, u32)> = children.iter().map(|&c| (c, 0)).collect();
                g.add(&mut rng, &swept, 1, lock_max, false);
            }
            2 => {
                // a sweep: many inputs spending one wide parent, proven or not
                let n = 1 + rng.below(300) as u32;
                let proven = rng.chance(50);
                let parent = if proven {
                    g.root(&mut rng, n, lock_max)
                } else {
                    let root = g.root(&mut rng, 1, lock_max);
                    g.add(&mut rng, &[(root, 0)], n, lock_max, false)
                };
                g.unspent.retain(|&(t, _)| t == parent);
                let k = 1 + rng.below(n as u64) as usize;
                let spends = g.take(&mut rng, k);
                let outs = 1 + rng.below(2) as u32;
                g.add(&mut rng, &spends, outs, lock_max, false);
            }
            _ => {
                // mixed: proven roots, then transactions spending what is unspent
                for _ in 0..1 + rng.below(3) {
                    let outs = 1 + rng.below(6) as u32;
                    g.root(&mut rng, outs, lock_max);
                }
                for _ in 0..2 + rng.below(12) {
                    let k = 1 + rng.below(4) as usize;
                    let spends = g.take(&mut rng, k);
                    if spends.is_empty() {
                        break;
                    }
                    let outs = 1 + rng.below(5) as u32;
                    let proven = rng.chance(20);
                    g.add(&mut rng, &spends, outs, lock_max, proven);
                }
            }
        }

        let mut txid_only = Vec::new();
        let mut atomic: Option<String> = None;
        let mut repeat: Option<usize> = None;
        if rng.chance(25) {
            let last = g.txs.len() - 1;
            match rng.below(7) {
                0 => {
                    // an input whose source the BEEF does not carry
                    g.add(&mut rng, &[(last, 0), (usize::MAX, 0)], 1, lock_max, false);
                }
                1 => {
                    // an output index past the source's outputs
                    let vout = g.txs[last].outputs().len() as u32 + rng.below(3) as u32;
                    g.add(&mut rng, &[(last, vout)], 1, lock_max, false);
                }
                2 => {
                    // a parent the BEEF carries as a txid only
                    let child = g.add(&mut rng, &[(last, 0)], 1, lock_max, false);
                    let _ = child;
                    txid_only.push(last);
                }
                3 | 4 => {
                    // an AtomicBEEF frame, naming a random transaction of the graph
                    let i = rng.below(g.txs.len() as u64) as usize;
                    atomic = Some(g.txs[i].id());
                }
                5 => {
                    // a second transaction spending an outpoint already spent
                    let spender = g.txs.iter().rposition(|t| !t.inputs().is_empty());
                    if let Some(s) = spender.filter(|&s| s > 0 && !g.proven[s]) {
                        let input = &g.txs[s].inputs()[0];
                        let src = input.source_txid.unwrap();
                        if let Some(i) = g.txs.iter().position(|t| t.txid() == src) {
                            let vout = input.source_output_index;
                            g.add(&mut rng, &[(i, vout)], 1, lock_max, false);
                            g.double_spends = true;
                        }
                    }
                }
                _ => {
                    // a transaction carried twice
                    repeat = Some(rng.below(g.txs.len() as u64) as usize);
                }
            }
        }

        let mut beef = g.beef(&mut rng, &txid_only);
        let mut bytes = match repeat {
            Some(i) => carried_twice(&mut beef, g.txs[i].txid()),
            None => beef.to_binary().unwrap(),
        };
        if let Some(subject) = atomic {
            let mut framed = 0x0101_0101u32.to_le_bytes().to_vec();
            let mut id = bsv_sdk::primitives::from_hex(&subject).unwrap();
            id.reverse();
            framed.extend_from_slice(&id);
            framed.append(&mut bytes);
            bytes = framed;
        }
        (to_hex(&bytes), g.double_spends)
    }

    #[test]
    fn ef_batch_writes_the_linking_paths_bytes_for_generated_graphs() {
        const GRAPHS: u64 = 600;
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for seed in 0..GRAPHS {
            let (beef_hex, double_spends) = generated(seed);
            let compared = compare(&beef_hex, double_spends);
            *counts
                .entry(match compared {
                    Compared::SameBatch(false) => "same batch",
                    Compared::SameBatch(true) => "same batch, a repeated entry once",
                    Compared::SameError(kind) => kind,
                    Compared::Respent => "refused: an outpoint spent twice",
                })
                .or_default() += 1;
        }
        let mut counts: Vec<_> = counts.into_iter().collect();
        counts.sort();
        println!("generated graphs: {GRAPHS} {counts:?}");
        let count = |k: &str| counts.iter().find(|(c, _)| *c == k).map_or(0, |(_, n)| *n);
        assert!(count("same batch") >= 450, "{counts:?}");
        for kind in [
            "same batch, a repeated entry once",
            "txid-only entry",
            "not present in BEEF",
            "Source output index out of bounds",
            "inconsistent BEEF",
            "refused: an outpoint spent twice",
        ] {
            assert!(count(kind) >= 5, "{kind}: {counts:?}");
        }
        assert_eq!(count("other"), 0, "{counts:?}");
    }

    #[test]
    fn ef_batch_writes_a_repeated_entry_and_an_outpoint_once() {
        let mut rng = Rng(7);
        let mut g = Graph::new();
        let root = g.root(&mut rng, 3, 25);
        let parent = g.add(&mut rng, &[(root, 0)], 2, 25, false);
        let child = g.add(&mut rng, &[(parent, 0), (root, 1)], 1, 25, false);
        let child_txid = g.txs[child].id();

        // a repeated entry: the linking path wrote it twice, the batch writes it once
        let beef_hex = to_hex(&carried_twice(&mut g.beef(&mut rng, &[]), tid(&child_txid)));
        let (linked, _) = linked_ef_batch(&beef_hex).unwrap();
        let (efs, subject) = beef_to_ef_batch(&beef_hex).unwrap();
        assert_eq!(linked.len(), 3);
        assert_eq!(efs.len(), 2);
        assert_eq!(subject, child_txid);
        assert_eq!(efs, once_each(linked));

        // a second transaction spending root:1: refused, naming it and the outpoint
        let again = g.add(&mut rng, &[(root, 1)], 1, 25, false);
        let again_txid = g.txs[again].id();
        let beef_hex = to_hex(&g.beef(&mut rng, &[]).to_binary().unwrap());
        assert!(linked_ef_batch(&beef_hex).is_ok());
        let err = beef_to_ef_batch(&beef_hex).expect_err("a double spend in the batch");
        assert!(err.contains("which the batch already spends"), "{err}");
        assert!(err.contains(&format!("{}:1", g.txs[root].id())), "{err}");
        assert!(
            err.contains(&again_txid) || err.contains(&child_txid),
            "names the spender: {err}"
        );

        // and any other error the BEEF carries is the one reported, in its own words
        let missing = g.add(&mut rng, &[(again, 0), (usize::MAX, 0)], 1, 25, false);
        let _ = missing;
        let beef_hex = to_hex(&g.beef(&mut rng, &[]).to_binary().unwrap());
        let linked = linked_ef_batch(&beef_hex).expect_err("a missing source");
        assert_eq!(beef_to_ef_batch(&beef_hex).expect_err("the same"), linked);
        assert!(linked.contains("not present in BEEF"), "{linked}");
    }

    #[test]
    fn ef_batch_links_and_clones_no_source() {
        let src = include_str!("arcade.rs");
        let production = &src[..src.find("#[cfg(test)]").unwrap()];
        assert!(!production.contains(concat!("source_transaction", " = Some(")));
        assert!(!production.contains(concat!(".to_", "ef()")));
        assert!(!production.contains(concat!("tx.", "clone()")));
    }

    // ── the SSE verdict scanner (synthetic frames — the recorded Arcade wire shape) ──

    /// One SSE status frame exactly as Arcade emits it (id + event + data lines).
    fn frame(txid: &str, status: &str) -> String {
        format!(
            "id: 1752300000000000000\nevent: status\ndata: {{\"txid\":\"{txid}\",\"txStatus\":\"{status}\",\"timestamp\":\"2026-07-13T00:00:00Z\"}}\n\n"
        )
    }

    const SUBJECT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn scanner() -> SseVerdictScanner {
        SseVerdictScanner::new(SUBJECT, &[], ARCADE_GATE_STATUS).unwrap()
    }

    fn fatal(txid: &str, status: &str) -> SseVerdict {
        SseVerdict::Fatal {
            txid: txid.into(),
            status: status.into(),
        }
    }

    #[test]
    fn sse_resolves_on_seen_on_network() {
        let mut s = scanner();
        assert_eq!(s.feed(frame(SUBJECT, "RECEIVED").as_bytes()), None);
        assert_eq!(s.feed(frame(SUBJECT, "SENT_TO_NETWORK").as_bytes()), None);
        assert_eq!(
            s.feed(frame(SUBJECT, "SEEN_ON_NETWORK").as_bytes()),
            Some(SseVerdict::Reached("SEEN_ON_NETWORK".into()))
        );
    }

    #[test]
    fn sse_async_rejected_fails_hard() {
        // THE money-rails law test: an async REJECTED must surface as a HARD failure — a
        // caller that ignored it would "succeed" a dead TX.
        let mut s = scanner();
        assert_eq!(s.feed(frame(SUBJECT, "RECEIVED").as_bytes()), None);
        let verdict = s
            .feed(frame(SUBJECT, "REJECTED").as_bytes())
            .expect("REJECTED is definitive");
        assert_eq!(verdict, fatal(SUBJECT, "REJECTED"));
        // …and it maps to a PERMANENT broadcast error (inputs released, never a success).
        let err = fatal_to_broadcast_error(SUBJECT, "REJECTED", SUBJECT);
        assert!(err.is_permanent());
        assert!(matches!(err, BroadcastError::InvalidTx(_)));
    }

    #[test]
    fn sse_double_spend_attempted_fails_hard_as_double_spend() {
        let mut s = scanner();
        let verdict = s
            .feed(frame(SUBJECT, "DOUBLE_SPEND_ATTEMPTED").as_bytes())
            .expect("definitive");
        assert_eq!(verdict, fatal(SUBJECT, "DOUBLE_SPEND_ATTEMPTED"));
        let err = fatal_to_broadcast_error(SUBJECT, "DOUBLE_SPEND_ATTEMPTED", SUBJECT);
        assert!(err.is_permanent());
        assert!(matches!(err, BroadcastError::DoubleSpend(_)));
    }

    #[test]
    fn sse_later_statuses_also_resolve() {
        // The replay may skip straight past the gate (e.g. reconnect after MINED) — any
        // status RANKED at-or-above the target resolves, reported honestly as itself.
        for status in ["SEEN_MULTIPLE_NODES", "MINED", "IMMUTABLE"] {
            let mut s = scanner();
            assert_eq!(
                s.feed(frame(SUBJECT, status).as_bytes()),
                Some(SseVerdict::Reached(status.into())),
                "{status} outranks the gate"
            );
        }
    }

    #[test]
    fn sse_ignores_other_txids_including_their_verdicts() {
        let mut s = scanner();
        assert_eq!(s.feed(frame(OTHER, "SEEN_ON_NETWORK").as_bytes()), None);
        assert_eq!(s.feed(frame(OTHER, "REJECTED").as_bytes()), None);
        // …and the subject's own fatal still lands after the noise.
        assert_eq!(
            s.feed(frame(SUBJECT, "REJECTED").as_bytes()),
            Some(fatal(SUBJECT, "REJECTED"))
        );
    }

    #[test]
    fn sse_fatal_ancestor_in_batch_fails_fast_naming_it() {
        // A dead ANCESTOR kills the broadcast NOW, named — not a 20s subject-timeout.
        let mut s =
            SseVerdictScanner::new(SUBJECT, &[OTHER.to_string()], ARCADE_GATE_STATUS).unwrap();
        // ancestor lifecycle noise never gates…
        assert_eq!(s.feed(frame(OTHER, "SEEN_ON_NETWORK").as_bytes()), None);
        // …but its REJECTED is definitive and carries WHICH txid died.
        let verdict = s
            .feed(frame(OTHER, "REJECTED").as_bytes())
            .expect("ancestor REJECTED is definitive");
        assert_eq!(verdict, fatal(OTHER, "REJECTED"));
        let err = fatal_to_broadcast_error(OTHER, "REJECTED", SUBJECT);
        let msg = format!("{err}");
        assert!(msg.contains(OTHER), "names the dead ancestor: {msg}");
        assert!(msg.contains("ancestor"), "says it was an ancestor: {msg}");
        assert!(msg.contains(SUBJECT), "names the subject it kills: {msg}");
    }

    #[test]
    fn sse_reassembles_frames_split_across_chunks() {
        // The wire chunks arbitrarily — split one frame mid-JSON across three reads.
        let f = frame(SUBJECT, "SEEN_ON_NETWORK");
        let bytes = f.as_bytes();
        let mut s = scanner();
        assert_eq!(s.feed(&bytes[..10]), None);
        assert_eq!(s.feed(&bytes[10..40]), None);
        assert_eq!(
            s.feed(&bytes[40..]),
            Some(SseVerdict::Reached("SEEN_ON_NETWORK".into()))
        );
    }

    #[test]
    fn sse_catchup_replay_in_one_chunk_resolves() {
        // A fresh connect replays all pending statuses in one burst (the race-free property
        // connect-after-submit relies on) — the scanner resolves inside the burst.
        let burst = format!(
            "{}{}{}",
            frame(SUBJECT, "RECEIVED"),
            frame(SUBJECT, "ACCEPTED_BY_NETWORK"),
            frame(SUBJECT, "SEEN_ON_NETWORK")
        );
        let mut s = scanner();
        assert_eq!(
            s.feed(burst.as_bytes()),
            Some(SseVerdict::Reached("SEEN_ON_NETWORK".into()))
        );
    }

    #[test]
    fn sse_fatal_wins_even_when_burst_continues() {
        // If a replay burst carries REJECTED before anything else definitive, the FATAL is
        // the verdict — nothing later in the same chunk may override it.
        let burst = format!(
            "{}{}",
            frame(SUBJECT, "REJECTED"),
            frame(SUBJECT, "SEEN_ON_NETWORK") // pathological, but the scanner must not reach it
        );
        let mut s = scanner();
        assert_eq!(s.feed(burst.as_bytes()), Some(fatal(SUBJECT, "REJECTED")));
    }

    #[test]
    fn sse_skips_noise_lines_and_garbled_payloads() {
        let mut s = scanner();
        let noise =
            ": keepalive comment\nid: 42\nevent: status\ndata: not-json\n\ndata: {\"txid\":42}\n\n";
        assert_eq!(s.feed(noise.as_bytes()), None);
        assert_eq!(s.last_status(), "none", "noise never counts as a status");
        // a frame with a missing txStatus records as "" and does not resolve
        let no_status = format!("data: {{\"txid\":\"{SUBJECT}\"}}\n\n");
        assert_eq!(s.feed(no_status.as_bytes()), None);
        // …and the stream still works after all of it.
        assert_eq!(
            s.feed(frame(SUBJECT, "SEEN_ON_NETWORK").as_bytes()),
            Some(SseVerdict::Reached("SEEN_ON_NETWORK".into()))
        );
    }

    #[test]
    fn sse_below_target_statuses_never_resolve_and_track_last_status() {
        let mut s = scanner();
        for st in [
            "RECEIVED",
            "STORED",
            "ANNOUNCED_TO_NETWORK",
            "REQUESTED_BY_NETWORK",
            "SENT_TO_NETWORK",
            "ACCEPTED_BY_NETWORK",
        ] {
            assert_eq!(
                s.feed(frame(SUBJECT, st).as_bytes()),
                None,
                "{st} is pre-gate"
            );
            assert_eq!(
                s.last_status(),
                st,
                "diagnostics track the last real status"
            );
        }
    }

    #[test]
    fn sse_unknown_target_is_an_operator_error() {
        // NEVER gate on an unrankable status — the wait could not resolve.
        assert!(SseVerdictScanner::new(SUBJECT, &[], "SEEN_ON_NETWORK_LATER").is_err());
        assert!(SseVerdictScanner::new(SUBJECT, &[], "").is_err());
        assert_eq!(
            ARCADE_GATE_STATUS, "SEEN_ON_NETWORK",
            "the pinned default gate"
        );
    }

    #[test]
    fn arcade_status_ranks_are_strictly_ordered() {
        let lifecycle = [
            "RECEIVED",
            "STORED",
            "ANNOUNCED_TO_NETWORK",
            "REQUESTED_BY_NETWORK",
            "SENT_TO_NETWORK",
            "ACCEPTED_BY_NETWORK",
            "SEEN_ON_NETWORK",
            "SEEN_MULTIPLE_NODES",
            "MINED",
            "IMMUTABLE",
        ];
        for w in lifecycle.windows(2) {
            assert!(
                arcade_status_rank(w[0]) < arcade_status_rank(w[1]),
                "{} < {}",
                w[0],
                w[1]
            );
        }
        assert_eq!(arcade_status_rank("REJECTED"), 0, "fatals never rank");
        assert_eq!(arcade_status_rank("DOUBLE_SPEND_ATTEMPTED"), 0);
        assert_eq!(arcade_status_rank("nonsense"), 0);
    }

    #[test]
    fn submit_status_classification_pins_the_530_drill() {
        // CF fetches to a dead host surface as CF's own 52x/53x HTTP statuses (530 =
        // origin DNS error), NOT fetch errors — they are OUTAGES, never tx verdicts.
        // The 2026-07-13 staging dead-endpoint drill caught a 530 mis-classified as
        // structural: a LIVE tx got marked invalid and its inputs released.
        for outage in [500u16, 502, 503, 504, 520, 522, 525, 530] {
            assert!(
                !is_structural_reject(outage),
                "{outage} must be outage-class, not a verdict"
            );
        }
        for retryable in [408u16, 429] {
            assert!(!is_structural_reject(retryable), "{retryable} retries");
        }
        for structural in [400u16, 401, 404, 409, 413, 422] {
            assert!(
                is_structural_reject(structural),
                "{structural} is structural"
            );
        }
    }

    #[test]
    fn provider_url_normalization() {
        assert_eq!(
            ArcadeProvider::new(None).base_url,
            ARCADE_URL_DEFAULT.trim_end_matches('/')
        );
        assert_eq!(
            ArcadeProvider::new(Some("  ".into())).base_url,
            ARCADE_URL_DEFAULT
        );
        assert_eq!(
            ArcadeProvider::new(Some("https://example.com/".into())).base_url,
            "https://example.com"
        );
    }
}

/// The deep chain's byte source (the tests' own), for the EF fixture pin.
#[cfg(test)]
#[path = "../../tests/support/beef_chain.rs"]
mod beef_chain;
