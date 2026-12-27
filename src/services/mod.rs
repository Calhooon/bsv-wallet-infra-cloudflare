//! Service abstractions for broadcast and proof providers.
//!
//! Replaces hardcoded WhatsOnChain calls with trait-based dispatch.
//! Providers: WoC (legacy), ARC (primary, added in Phase 2b).

pub mod arc;
pub mod arcade;
pub mod bitails;
pub mod chaintracker;
pub mod multi;
pub mod policy_refusal;
pub mod selected;
pub mod woc;

// =============================================================================
// Broadcast types
// =============================================================================

/// Result of a transaction broadcast attempt.
pub struct BroadcastResult {
    /// The transaction ID.
    pub txid: String,
    /// Status string for the transaction (e.g. "sent", "seen_on_network").
    pub tx_status: String,
    /// Whether a node is known to hold the transaction: the provider's status
    /// is one of [`NODE_HELD_STATUSES`], or a network source knows it.
    pub seen_on_network: bool,
}

/// The broadcasters' statuses that say a node holds the transaction, the same
/// for every broadcaster: each can only follow a node's own validation. Any
/// other status (a submission received, stored, announced or sent on) is no
/// such word.
pub const NODE_HELD_STATUSES: &[&str] = &[
    "SEEN_ON_NETWORK",
    "SEEN_MULTIPLE_NODES",
    "MINED",
    "IMMUTABLE",
];

/// Whether a broadcaster's status says a node holds the transaction.
pub fn node_holds(status: &str) -> bool {
    NODE_HELD_STATUSES.contains(&status)
}

/// A send's result as a take: `Ok` only when a node is known to hold the
/// transaction, by the broadcaster's status or, where its answer is neither
/// that nor a verdict ([`is_a_verdict`]), by the second source, asked once
/// (known or mined). The source's error, its refusal and "unknown" are never
/// read as known: the send's own error is then returned as it is, and an `Ok`
/// short of a node's word is a `ServiceError`: sent, and waiting.
pub(crate) async fn held_by_a_node<P: ProofService>(
    sent: std::result::Result<BroadcastResult, BroadcastError>,
    source: &P,
    txid: &str,
) -> std::result::Result<BroadcastResult, BroadcastError> {
    let short = match sent {
        Ok(result) if result.seen_on_network => return Ok(result),
        Ok(_) => BroadcastError::ServiceError("sent, and not known to the network yet".to_string()),
        Err(error) if is_a_verdict(&error) => return Err(error),
        Err(error) => error,
    };
    let answer = source.get_status_for_txids(&[txid.to_string()]).await;
    let known = answer
        .ok()
        .and_then(|v| v.into_iter().next())
        .is_some_and(|s| s.status == "known" || s.status == "mined");
    if known {
        Ok(BroadcastResult {
            txid: txid.to_string(),
            tx_status: "known to the network".to_string(),
            seen_on_network: true,
        })
    } else {
        Err(short)
    }
}

/// Whether a send's error is a verdict against the transaction: a double
/// spend or an invalid transaction. One that says only that the inputs are
/// missing or spent, and names no conflict, is none: a mined transaction has
/// spent its own.
pub(crate) fn is_a_verdict(error: &BroadcastError) -> bool {
    let (BroadcastError::DoubleSpend(said) | BroadcastError::InvalidTx(said)) = error else {
        return false;
    };
    let said = said.to_lowercase();
    let says = |words: &[&str]| words.iter().any(|w| said.contains(w));
    says(&["double spend", "double-spend", "double_spend", "conflict"])
        || !says(&["missing inputs", "missingorspent", "already spent"])
}

/// Error from a broadcast or proof service.
///
/// 4-way classification matching the reference wallet-toolbox pattern:
/// - **DoubleSpend**: Input already spent by a competing tx -- permanent failure.
/// - **InvalidTx**: Malformed/invalid transaction -- permanent failure.
/// - **ServiceError**: ARC/network temporarily unavailable -- keep inputs locked for retry.
///
/// Both `DoubleSpend` and `InvalidTx` are permanent failures that release inputs.
/// `ServiceError` is transient -- inputs stay locked so the monitor can retry every 5 min.
/// `PolicyRefusal` is an instance's policy answer (B5): a hint, inputs held, re-announced.
pub enum BroadcastError {
    /// Input already spent -- permanent failure, release inputs.
    DoubleSpend(String),
    /// Malformed/invalid transaction -- permanent failure, release inputs.
    InvalidTx(String),
    /// ARC/network temporarily unavailable -- keep inputs LOCKED for retry.
    ServiceError(String),
    /// An instance refused the transaction under its own policy, or answered
    /// 466, a conflict hint (#50, B5): a hint, never invalidity and never a
    /// word; inputs held, the monitor re-announces.
    PolicyRefusal(policy_refusal::PolicyRefusal),
}

impl BroadcastError {
    /// Returns true if this is a permanent failure (inputs should be released).
    pub fn is_permanent(&self) -> bool {
        matches!(
            self,
            BroadcastError::DoubleSpend(_) | BroadcastError::InvalidTx(_)
        )
    }

    /// The words a history note records for this error: a policy refusal's
    /// code, instance and fee asked, else the error's text.
    pub fn hint_words(&self) -> serde_json::Value {
        match self {
            BroadcastError::PolicyRefusal(refusal) => refusal.hint_words(),
            other => serde_json::json!([other.to_string()]),
        }
    }
}

impl std::fmt::Display for BroadcastError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BroadcastError::DoubleSpend(msg) => write!(f, "Double-spend: {}", msg),
            BroadcastError::InvalidTx(msg) => write!(f, "Invalid tx: {}", msg),
            BroadcastError::ServiceError(msg) => write!(f, "Service error: {}", msg),
            BroadcastError::PolicyRefusal(refusal) => write!(f, "Policy refusal: {}", refusal),
        }
    }
}

impl std::fmt::Debug for BroadcastError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BroadcastError::DoubleSpend(msg) => {
                write!(f, "BroadcastError::DoubleSpend({})", msg)
            }
            BroadcastError::InvalidTx(msg) => {
                write!(f, "BroadcastError::InvalidTx({})", msg)
            }
            BroadcastError::ServiceError(msg) => {
                write!(f, "BroadcastError::ServiceError({})", msg)
            }
            BroadcastError::PolicyRefusal(refusal) => {
                write!(f, "BroadcastError::PolicyRefusal({})", refusal)
            }
        }
    }
}

// =============================================================================
// Broadcast trait
// =============================================================================

/// Transaction broadcast service. `txid` is the transaction the send is for: a
/// provider's answer is a word on it only where the answer is about it.
pub trait BroadcastService {
    /// Broadcast a raw transaction hex. Returns txid and propagation status.
    fn broadcast_raw_tx(
        &self,
        raw_hex: &str,
        txid: &str,
    ) -> impl std::future::Future<Output = std::result::Result<BroadcastResult, BroadcastError>>;

    /// Broadcast a BEEF hex (for providers that support it, falls back to raw tx extraction).
    fn broadcast_beef(
        &self,
        beef_hex: &str,
        txid: &str,
    ) -> impl std::future::Future<Output = std::result::Result<BroadcastResult, BroadcastError>>;
}

// =============================================================================
// Proof types
// =============================================================================

/// Merkle proof from a provider.
pub struct ProofResult {
    /// The transaction ID this proof is for.
    pub txid: String,
    /// BRC-74 binary merkle path.
    pub merkle_path_binary: Vec<u8>,
    /// Block height where the transaction was mined.
    pub block_height: u32,
    /// Block hash where the transaction was mined.
    pub block_hash: String,
    /// Merkle root of the block (empty if not available from provider).
    pub merkle_root: String,
    /// The provider that answered (`arc`, `woc`, `bitails`, `arcade`), named
    /// in the monitor's log lines.
    pub provider: &'static str,
}

/// Status of a single transaction from batch status check.
pub struct TxStatusDetail {
    pub txid: String,
    /// "mined", "known" (mempool), "unknown" (not found), or "error" (the
    /// provider answered the txid with an error: no answer, never "known")
    pub status: String,
    /// Confirmation depth (Some for mined/known, None for unknown)
    pub depth: Option<u32>,
}

/// Spent-status of a single outpoint from a chain-index provider.
///
/// Owner rule (non-negotiable): on BSV a tx SEEN_ON_NETWORK is FINAL
/// (first-seen, no RBF). A mempool-only spend therefore counts as `Spent` —
/// callers must NOT wait for the spending tx to be mined before acting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpentStatus {
    /// A spending transaction exists (mined OR merely seen — both final).
    Spent {
        /// txid of the spending transaction, as reported by the provider.
        spending_txid: String,
    },
    /// The provider reports the outpoint unspent — or does not know the
    /// outpoint at all (indistinguishable on WoC's endpoint; both mean
    /// "take no action").
    Unspent,
    /// The provider cannot answer outpoint-spent queries (default impl).
    /// Callers must treat this as "no information", never as unspent.
    Unsupported,
}

/// Transaction proof service.
pub trait ProofService {
    /// Fetch merkle proof for a transaction. Returns None if not yet proven.
    fn get_proof(
        &self,
        txid: &str,
    ) -> impl std::future::Future<Output = std::result::Result<Option<ProofResult>, String>>;

    /// Fetch raw transaction bytes by txid. Returns None if not found.
    fn get_raw_tx(
        &self,
        txid: &str,
    ) -> impl std::future::Future<Output = std::result::Result<Option<Vec<u8>>, String>>;

    /// Fetch current chain tip height. Used for reorg detection.
    fn get_chain_height(
        &self,
    ) -> impl std::future::Future<Output = std::result::Result<u32, String>>;

    /// Batch status check for multiple txids (Go pattern: filterTxsByConfirmationDepth).
    /// Returns status for each txid: "mined" (confirmed), "known" (mempool), "unknown" (not found).
    /// Default implementation returns all unknown (providers that don't support batch can override).
    fn get_status_for_txids(
        &self,
        txids: &[String],
    ) -> impl std::future::Future<Output = std::result::Result<Vec<TxStatusDetail>, String>> {
        std::future::ready(Ok(txids
            .iter()
            .map(|t| TxStatusDetail {
                txid: t.clone(),
                status: "unknown".to_string(),
                depth: None,
            })
            .collect()))
    }

    /// Spent-status lookup for a single outpoint, asked for a transaction the
    /// network does not know (its inputs) and for one recovered from a failed
    /// mark (its outputs), never on a schedule over the wallet's coins.
    ///
    /// Default implementation returns `Unsupported` so existing providers stay
    /// source-compatible (additive change). Providers with an outpoint-spent
    /// index (WoC `GET /tx/{txid}/{vout}/spent`) override this.
    fn get_spent_status(
        &self,
        _txid: &str,
        _vout: u32,
    ) -> impl std::future::Future<Output = std::result::Result<SpentStatus, String>> {
        std::future::ready(Ok(SpentStatus::Unsupported))
    }

    /// Reset any per-monitor-run internal cache state before a new check_for_proofs run.
    ///
    /// Providers that maintain in-run caches (e.g. WocProvider's block hash→height cache)
    /// override this to clear. Default is a no-op for providers with no cache state.
    fn reset_run_cache(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// A second source that gives one answer (`None`: it fails) and counts
    /// the times it is asked.
    struct Source {
        says: Option<&'static str>,
        asked: Cell<u32>,
    }

    impl ProofService for Source {
        async fn get_proof(&self, _: &str) -> std::result::Result<Option<ProofResult>, String> {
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
            txids: &[String],
        ) -> std::result::Result<Vec<TxStatusDetail>, String> {
            self.asked.set(self.asked.get() + 1);
            let status = self.says.ok_or("no answer")?;
            Ok(vec![TxStatusDetail {
                txid: txids[0].clone(),
                status: status.to_string(),
                depth: None,
            }])
        }
    }

    /// Whether the send is a take, the error's words where it is none, and
    /// the times the source was asked.
    async fn read(
        sent: std::result::Result<BroadcastResult, BroadcastError>,
        says: Option<&'static str>,
    ) -> (std::result::Result<bool, String>, u32) {
        let source = Source {
            says,
            asked: Cell::new(0),
        };
        let held = held_by_a_node(sent, &source, "aa").await;
        (
            held.map(|r| r.seen_on_network).map_err(|e| e.to_string()),
            source.asked.get(),
        )
    }

    fn not_verdicts() -> Vec<BroadcastError> {
        vec![
            BroadcastError::ServiceError("no word inside the wait".to_string()),
            BroadcastError::PolicyRefusal(policy_refusal::PolicyRefusal {
                kind: policy_refusal::HintKind::Conflict,
                code: 466,
                name: "fixture",
                instance: "fixture".to_string(),
                fee_asked: None,
                text: "fixture".to_string(),
            }),
            BroadcastError::DoubleSpend("WoC 400 : Missing inputs".to_string()),
            BroadcastError::DoubleSpend("inputs already spent".to_string()),
            BroadcastError::InvalidTx("bad-txns-inputs-missingorspent".to_string()),
        ]
    }

    #[tokio::test]
    async fn an_error_that_is_no_verdict_asks_the_second_source_once() {
        for says in ["known", "mined"] {
            for error in not_verdicts() {
                assert_eq!(read(Err(error), Some(says)).await, (Ok(true), 1));
            }
        }
        for says in [Some("unknown"), Some("error"), None] {
            for error in not_verdicts() {
                let words = error.to_string();
                assert_eq!(read(Err(error), says).await, (Err(words), 1), "{says:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_verdict_stays_what_it_is_and_nothing_is_asked() {
        for error in [
            BroadcastError::DoubleSpend("258: txn-mempool-conflict".to_string()),
            BroadcastError::DoubleSpend("ARC tx double-spend: DOUBLE_SPEND_ATTEMPTED".to_string()),
            BroadcastError::DoubleSpend("DOUBLE_SPEND_ATTEMPTED".to_string()),
            BroadcastError::DoubleSpend("double spend: inputs already spent".to_string()),
            BroadcastError::InvalidTx("mandatory-script-verify-flag-failed".to_string()),
        ] {
            let words = error.to_string();
            assert_eq!(read(Err(error), Some("mined")).await, (Err(words), 0));
        }
    }
}
