//! ARC broadcast and proof provider (Phase 2b).
//!
//! Implements `BroadcastService` and `ProofService` using the ARC REST API
//! with round-robin failover across multiple endpoints.

use super::{BroadcastError, BroadcastResult, BroadcastService, ProofResult, ProofService};
use serde::Deserialize;

// =============================================================================
// Constants
// =============================================================================

/// The ARC hosts asked: arc.gorillapool.io alone.
const ARC_ENDPOINTS: &[&str] = &["https://arc.gorillapool.io"];

// =============================================================================
// ARC API response types
// =============================================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct ArcBroadcastResponse {
    txid: Option<String>,
    tx_status: Option<String>,
    extra_info: Option<String>,
    block_hash: Option<String>,
    block_height: Option<u64>,
    merkle_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct ArcTxStatusResponse {
    txid: Option<String>,
    tx_status: Option<String>,
    merkle_path: Option<String>,
    block_height: Option<u64>,
    block_hash: Option<String>,
}

// =============================================================================
// TX Status Classification
// =============================================================================

/// Statuses that indicate the tx was accepted but not yet confirmed on the network.
const ACCEPTED_STATUSES: &[&str] = &[
    "SENT_TO_NETWORK",
    "ACCEPTED_BY_NETWORK",
    "REQUESTED_BY_NETWORK",
    "ANNOUNCED_TO_NETWORK",
    "RECEIVED",
    "STORED",
    "QUEUED",
];

/// Statuses that indicate a double-spend (permanent).
const DOUBLE_SPEND_STATUSES: &[&str] = &["DOUBLE_SPEND_ATTEMPTED"];

/// Statuses that indicate a definitive rejection (permanent, not double-spend).
const REJECTED_STATUSES: &[&str] = &["REJECTED"];

/// Classify an ARC tx_status string into a broadcast outcome.
fn classify_tx_status(status: &str) -> TxStatusClass {
    let upper = status.to_uppercase();
    if super::node_holds(&upper) {
        TxStatusClass::SeenOnNetwork
    } else if ACCEPTED_STATUSES.iter().any(|s| *s == upper) {
        TxStatusClass::Accepted
    } else if DOUBLE_SPEND_STATUSES.iter().any(|s| *s == upper) {
        TxStatusClass::DoubleSpend
    } else if REJECTED_STATUSES.iter().any(|s| *s == upper) {
        TxStatusClass::Rejected
    } else {
        TxStatusClass::Accepted
    }
}

#[derive(Debug, PartialEq)]
enum TxStatusClass {
    SeenOnNetwork,
    Accepted,
    DoubleSpend,
    Rejected,
}

/// Check if a response body contains "already known" patterns.
fn is_already_known(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("txn-already-known") || lower.contains("already in mempool")
}

/// Check if the response body contains double-spend indicators.
fn is_double_spend_body(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("double spend")
        || lower.contains("double-spend")
        || lower.contains("txn-mempool-conflict")
        || lower.contains("missing inputs")
        || lower.contains("already spent")
}

/// Check if the response body contains invalid-tx indicators.
fn is_invalid_tx_body(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("mandatory-script-verify-flag-failed")
        || lower.contains("bad-txns-inputs-missingorspent")
        || lower.contains("non-mandatory-script-verify-flag")
        || lower.contains("scriptnumber overflow")
        || lower.contains("tx-size-small")
        || lower.contains("bad-txns-oversize")
        || lower.contains("bad-txns-vout-negative")
        || lower.contains("bad-txns-txouttotal-toolarge")
        || lower.contains("bad-txns-inputs-duplicate")
        || lower.contains("bad-txns-prevout-null")
}

// =============================================================================
// ArcProvider
// =============================================================================

pub struct ArcProvider {
    pub(crate) api_key: Option<String>,
    /// The most bytes of a merkle proof read from an answer
    /// (`crate::door::payment`, the setting `MAX_PAYMENT_BYTES`).
    payment_budget: u64,
}

impl ArcProvider {
    pub fn new(api_key: Option<String>) -> Self {
        Self {
            api_key,
            payment_budget: crate::door::payment::DEFAULT_MAX_PAYMENT_BYTES,
        }
    }

    /// The most bytes of a merkle proof read from an answer.
    pub fn with_payment_budget(mut self, budget: u64) -> Self {
        self.payment_budget = budget;
        self
    }

    fn build_headers(&self, content_type: &str) -> worker::Headers {
        let headers = worker::Headers::new();
        let _ = headers.set("Content-Type", content_type);
        let _ = headers.set("X-WaitFor", "SEEN_ON_NETWORK");
        let _ = headers.set("X-MaxTimeout", "15");
        if let Some(ref key) = self.api_key {
            let _ = headers.set("Authorization", &format!("Bearer {}", key));
        }
        headers
    }

    /// POST `/v1/tx` with `body` (a JSON string, or a BEEF's body stream as
    /// `application/octet-stream`, NL-7c).
    async fn post_tx(
        &self,
        base_url: &str,
        body: wasm_bindgen::JsValue,
        content_type: &str,
    ) -> std::result::Result<(u16, String), String> {
        let url = format!("{}/v1/tx", base_url);
        let mut init = worker::RequestInit::new();
        init.with_method(worker::Method::Post);
        init.with_headers(self.build_headers(content_type));
        init.with_body(Some(body));

        let request = worker::Request::new_with_init(&url, &init).map_err(|e| e.to_string())?;
        let mut response = worker::Fetch::Request(request)
            .send()
            .await
            .map_err(|e| format!("ARC fetch {}: {}", base_url, e))?;

        let status = response.status_code();
        // Read no further than the payment figure's answer bound
        // (`door::payment::read_answer`): past it, this endpoint's error, and
        // the race asks the next.
        let text = match crate::door::payment::read_answer(
            &mut response,
            "arc",
            "broadcast",
            self.payment_budget,
        )
        .await
        {
            Ok(text) => text,
            Err(crate::door::payment::AnswerError::Over(line)) => return Err(line),
            Err(crate::door::payment::AnswerError::Read(_)) => String::new(),
        };
        Ok((status, text))
    }

    async fn get_tx_status(
        &self,
        base_url: &str,
        txid: &str,
    ) -> std::result::Result<(u16, String), String> {
        let url = format!("{}/v1/tx/{}", base_url, txid);
        let mut init = worker::RequestInit::new();
        init.with_method(worker::Method::Get);
        let headers = worker::Headers::new();
        if let Some(ref key) = self.api_key {
            let _ = headers.set("Authorization", &format!("Bearer {}", key));
        }
        init.with_headers(headers);

        let request = worker::Request::new_with_init(&url, &init).map_err(|e| e.to_string())?;
        let mut response = worker::Fetch::Request(request)
            .send()
            .await
            .map_err(|e| format!("ARC fetch {}: {}", base_url, e))?;

        let status = response.status_code();
        // Read no further than the payment figure's answer bound
        // (`door::payment::read_answer`): past it, this endpoint's error.
        let text = match crate::door::payment::read_answer(
            &mut response,
            "arc",
            "proof",
            self.payment_budget,
        )
        .await
        {
            Ok(text) => text,
            Err(crate::door::payment::AnswerError::Over(line)) => return Err(line),
            Err(crate::door::payment::AnswerError::Read(_)) => String::new(),
        };
        Ok((status, text))
    }
}

// =============================================================================
// Broadcast response processing (pure logic, testable without HTTP)
// =============================================================================

#[derive(Debug)]
enum BroadcastResponseError {
    DoubleSpend(String),
    InvalidTx(String),
    TryNext(String),
}

/// ARC's answer read as a word on the transaction `subject`, the one the
/// caller's decision is about. ARC submits each transaction of a BEEF that has
/// no proof and answers once, so an answer is a word on the transaction it
/// names and on no other: one that names another is no answer for `subject`,
/// neither a take nor a refusal, and the next source is asked. A take that
/// names none is no answer either; a refusal that names none refuses the post,
/// and `subject` with it. "Already known" words are a take only where the
/// status beside them does not say otherwise: it is absent, or says itself that
/// a node holds the transaction. Beside any other they are no word.
fn process_broadcast_response(
    subject: &str,
    status: u16,
    text: &str,
) -> std::result::Result<BroadcastResult, BroadcastResponseError> {
    // A refusal or a take is read from an ARC answer's own fields alone: its
    // JSON object, and on a 4xx or 5xx ARC's own status (460 to 475) in it.
    // Any other page is no answer from this host, whatever its words.
    let answer = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(text).ok();
    let own_words = answer
        .as_ref()
        .map(|a| {
            ["txStatus", "title", "detail", "extraInfo"]
                .iter()
                .filter_map(|k| a.get(*k).and_then(serde_json::Value::as_str))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let no_answer = || {
        BroadcastResponseError::TryNext(format!(
            "ARC {} : no ARC answer: {}",
            status,
            text.chars().take(200).collect::<String>()
        ))
    };
    let named = answer
        .as_ref()
        .and_then(|a| a.get("txid"))
        .and_then(serde_json::Value::as_str)
        .filter(|named| !named.is_empty());
    if named.is_some_and(|named| !named.eq_ignore_ascii_case(subject)) {
        return Err(BroadcastResponseError::TryNext(format!(
            "ARC {status} : the answer names another transaction"
        )));
    }
    let taken = |tx_status: String| match named {
        Some(_) => Ok(BroadcastResult {
            txid: subject.to_string(),
            tx_status,
            seen_on_network: true,
        }),
        None => Err(BroadcastResponseError::TryNext(format!(
            "ARC {status} : the answer names no transaction"
        ))),
    };

    let already_known = || {
        let says_otherwise = match answer.as_ref().and_then(|a| a.get("txStatus")) {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::String(s)) => {
                !s.is_empty() && !super::node_holds(&s.to_uppercase())
            }
            Some(_) => true,
        };
        if says_otherwise {
            return Err(BroadcastResponseError::TryNext(format!(
                "ARC {status} : already known, beside a status that says otherwise"
            )));
        }
        taken("SEEN_ON_NETWORK".to_string())
    };

    if !(200..300).contains(&status) {
        let Some(code) = answer
            .as_ref()
            .and_then(|a| a.get("status"))
            .and_then(serde_json::Value::as_u64)
            .filter(|c| (460..=475).contains(c))
        else {
            return Err(no_answer());
        };
        let said = format!(
            "ARC {} : {}",
            code,
            own_words.chars().take(200).collect::<String>()
        );
        if code == 466 || is_double_spend_body(&own_words) {
            return Err(BroadcastResponseError::DoubleSpend(said));
        }
        if is_already_known(&own_words) {
            return already_known();
        }
        if matches!(code, 461..=463) || is_invalid_tx_body(&own_words) {
            return Err(BroadcastResponseError::InvalidTx(said));
        }
        return Err(BroadcastResponseError::TryNext(said));
    }
    if answer.is_none() {
        return Err(no_answer());
    }

    let resp: ArcBroadcastResponse = serde_json::from_str(text)
        .map_err(|e| BroadcastResponseError::TryNext(format!("ARC response parse error: {}", e)))?;

    let tx_status_str = resp.tx_status.unwrap_or_default();
    let classification = classify_tx_status(&tx_status_str);
    // A conflict is a conflict, whatever its words beside it.
    if classification != TxStatusClass::DoubleSpend
        && !is_double_spend_body(&own_words)
        && is_already_known(&own_words)
    {
        return already_known();
    }

    match classification {
        TxStatusClass::DoubleSpend => Err(BroadcastResponseError::DoubleSpend(format!(
            "ARC tx double-spend: {}",
            tx_status_str
        ))),
        TxStatusClass::Rejected => Err(BroadcastResponseError::InvalidTx(format!(
            "ARC tx rejected: {}",
            tx_status_str
        ))),
        TxStatusClass::SeenOnNetwork => taken(tx_status_str),
        // ARC only reaches here after X-WaitFor: SEEN_ON_NETWORK + X-MaxTimeout: 15.
        // If the tx is still merely Accepted (QUEUED / ANNOUNCED / RECEIVED / etc.)
        // after that window, it hasn't actually propagated — telling the caller
        // "success" turns into a zombie tx that never mines. Treat as retry-worthy;
        // if all endpoints return Accepted, process_action's ServiceError path
        // will cleanly mark the tx failed and revert the locked inputs.
        TxStatusClass::Accepted => Err(BroadcastResponseError::TryNext(format!(
            "ARC tx accepted but not SEEN_ON_NETWORK within waitFor window: {}",
            tx_status_str
        ))),
    }
}

/// An answer whose merkle path is more than `budget` bytes is not decoded:
/// the endpoint is taken as unavailable (`crate::door::payment::admit_answer`).
fn process_proof_response(
    txid: &str,
    http_status: u16,
    text: &str,
    budget: u64,
) -> std::result::Result<Option<ProofResult>, String> {
    if http_status == 404 {
        return Ok(None);
    }
    if http_status >= 400 {
        return Err(format!(
            "ARC proof API error {}: {}",
            http_status,
            &text[..std::cmp::min(200, text.len())]
        ));
    }

    let resp: ArcTxStatusResponse =
        serde_json::from_str(text).map_err(|e| format!("ARC proof parse error: {}", e))?;

    let tx_status = resp.tx_status.unwrap_or_default();
    if tx_status.to_uppercase() != "MINED" {
        return Ok(None);
    }

    let merkle_path_hex = match resp.merkle_path {
        Some(ref mp) if !mp.is_empty() => mp,
        _ => return Ok(None),
    };
    crate::door::payment::admit_answer("arc", "proof", (merkle_path_hex.len() / 2) as u64, budget)?;

    let merkle_path_binary = hex::decode(merkle_path_hex)
        .map_err(|e| format!("ARC merklePath hex decode error: {}", e))?;

    let block_height = resp.block_height.unwrap_or(0) as u32;

    Ok(Some(ProofResult {
        txid: txid.to_string(),
        merkle_path_binary,
        block_height,
        block_hash: resp.block_hash.unwrap_or_default(),
        merkle_root: String::new(),
        provider: "arc",
    }))
}

// =============================================================================
// BroadcastService
// =============================================================================

/// Broadcast to all ARC endpoints in parallel. First definitive result wins:
///   - First success → return Ok immediately (other future is dropped).
///   - First DoubleSpend / InvalidTx → return immediately (deterministic
///     property of the tx, applies regardless of endpoint).
///   - TryNext / transport error → wait for the other endpoint.
///   - All failed → ServiceError with all collected reasons.
///
/// Every endpoint asked is asked to wait for SEEN_ON_NETWORK; with more
/// than one, the first to answer decides.
async fn arc_broadcast_with_failover(
    provider: &ArcProvider,
    json_body: &str,
    txid: &str,
) -> std::result::Result<BroadcastResult, BroadcastError> {
    arc_race(txid, |base_url| {
        provider.post_tx(
            base_url,
            wasm_bindgen::JsValue::from_str(json_body),
            "application/json",
        )
    })
    .await
}

/// The race over [`ARC_ENDPOINTS`], each asked by `post`; each answer is read
/// as a word on the transaction `txid`.
async fn arc_race<F, Fut>(
    txid: &str,
    post: F,
) -> std::result::Result<BroadcastResult, BroadcastError>
where
    F: Fn(&'static str) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<(u16, String), String>>,
{
    use futures_util::stream::{FuturesUnordered, StreamExt};

    let race_t0 = js_sys::Date::now();
    let post = &post;
    let mut in_flight: FuturesUnordered<_> = ARC_ENDPOINTS
        .iter()
        .map(|&base_url| async move {
            let host = base_url.strip_prefix("https://").unwrap_or(base_url);
            let t0 = js_sys::Date::now();
            let post_result = post(base_url).await;
            let post_ms = js_sys::Date::now() - t0;
            (host, post_ms, post_result)
        })
        .collect();

    let mut errors: Vec<String> = Vec::new();
    while let Some((host, post_ms, post_result)) = in_flight.next().await {
        match post_result {
            Ok((status, text)) => {
                worker::console_log!(
                    "BENCH arc.post_tx[{},http={}]: {:.0} ms",
                    host,
                    status,
                    post_ms
                );
                match process_broadcast_response(txid, status, &text) {
                    Ok(result) => {
                        worker::console_log!(
                            "BENCH arc.race_winner[{}]: {:.0} ms (race total)",
                            host,
                            js_sys::Date::now() - race_t0
                        );
                        return Ok(result);
                    }
                    Err(BroadcastResponseError::DoubleSpend(msg)) => {
                        return Err(BroadcastError::DoubleSpend(msg));
                    }
                    Err(BroadcastResponseError::InvalidTx(msg)) => {
                        return Err(BroadcastError::InvalidTx(msg));
                    }
                    Err(BroadcastResponseError::TryNext(msg)) => {
                        worker::console_log!(
                            "BENCH arc.post_tx[{}]: try_next ({})",
                            host,
                            &msg[..msg.len().min(80)]
                        );
                        errors.push(format!("{}: {}", host, msg));
                    }
                }
            }
            Err(e) => {
                worker::console_log!("BENCH arc.post_tx[{},err]: {:.0} ms ({})", host, post_ms, e);
                errors.push(format!("{}: {}", host, e));
            }
        }
    }

    Err(BroadcastError::ServiceError(format!(
        "All ARC endpoints failed: {}",
        errors.join("; ")
    )))
}

impl BroadcastService for ArcProvider {
    async fn broadcast_raw_tx(
        &self,
        raw_hex: &str,
        txid: &str,
    ) -> std::result::Result<BroadcastResult, BroadcastError> {
        let body = serde_json::json!({ "rawTx": raw_hex }).to_string();
        arc_broadcast_with_failover(self, &body, txid).await
    }

    async fn broadcast_beef(
        &self,
        beef_hex: &str,
        txid: &str,
    ) -> std::result::Result<BroadcastResult, BroadcastError> {
        let (body, content_type) = arc_beef_request(beef_hex)?;
        worker::console_log!("BENCH broadcast.arc[beef-bytes,bytes={}]", body.len());
        let body = &body;
        arc_race(txid, |base_url| async move {
            let bytes = js_sys::Uint8Array::from(body.as_slice());
            self.post_tx(base_url, bytes.into(), content_type).await
        })
        .await
    }
}

/// The body ARC is handed for a BEEF, and its content type (bsv-stack-lean
/// #63, F1): the BEEF's bytes, `application/octet-stream`, with an AtomicBEEF's
/// 36-byte BRC-95 prefix sliced off, the same bytes the at-rest stream posts
/// (`broadcast_at_rest`). ARC tells a BEEF by bytes 2 and 3, `BE EF`
/// (`[SRC] bitcoin-sv/arc@e7efc5b internal/beef/beef.go:24-34`,
/// `internal/validator/helpers.go:36-46`); the prefix's are `01 01`, so with
/// the prefix kept ARC reads the body as raw transactions and answers 400
/// before any validation (`internal/api/handler/default.go:405-414, 601-640`).
/// Every caller of `broadcast_beef` reaches ARC here: the inline door of
/// `internalizeAction` (an AtomicBEEF), the monitor's and `processAction`'s
/// BEEFs (no prefix, unchanged), and the Arcade outage fallback.
pub fn arc_beef_request(
    beef_hex: &str,
) -> std::result::Result<(Vec<u8>, &'static str), BroadcastError> {
    use crate::broadcast_at_rest::{atomic_subject, ATOMIC_PREFIX_LEN};
    let mut bytes = hex::decode(beef_hex)
        .map_err(|e| BroadcastError::ServiceError(format!("the BEEF is not hex: {e}")))?;
    let prefix = ATOMIC_PREFIX_LEN as usize;
    if bytes.len() > prefix && atomic_subject(&bytes[..prefix]).is_some() {
        bytes.drain(..prefix);
    }
    Ok((bytes, "application/octet-stream"))
}

/// A BEEF at rest posted as its body stream (NL-7c): `application/octet-stream`,
/// one fresh body per endpoint of the race; ARC knows a BEEF by its marker.
impl crate::broadcast_at_rest::StreamBroadcast<wasm_bindgen::JsValue> for ArcProvider {
    async fn broadcast_beef_body<
        S: crate::broadcast_at_rest::StoredBeef<Body = wasm_bindgen::JsValue>,
    >(
        &self,
        stored: &S,
        offset: u64,
        length: u64,
        txid: &str,
    ) -> std::result::Result<BroadcastResult, BroadcastError> {
        worker::console_log!("BENCH broadcast.arc[beef-stream,bytes={}]", length);
        arc_race(txid, |base_url| async move {
            let body = stored.body_from(offset).await?;
            self.post_tx(base_url, body, "application/octet-stream")
                .await
        })
        .await
    }
}

impl ProofService for ArcProvider {
    async fn get_chain_height(&self) -> std::result::Result<u32, String> {
        Err("ARC does not provide chain height".to_string())
    }

    async fn get_proof(&self, txid: &str) -> std::result::Result<Option<ProofResult>, String> {
        let mut last_error = String::new();

        for base_url in ARC_ENDPOINTS {
            let (status, text) = match self.get_tx_status(base_url, txid).await {
                Ok(r) => r,
                Err(e) => {
                    last_error = e;
                    continue;
                }
            };

            match process_proof_response(txid, status, &text, self.payment_budget) {
                Ok(result) => return Ok(result),
                Err(e) => {
                    last_error = e;
                    continue;
                }
            }
        }

        Err(format!(
            "All ARC endpoints failed for proof: {}",
            last_error
        ))
    }

    async fn get_raw_tx(&self, _txid: &str) -> std::result::Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_seen_on_network() {
        assert_eq!(
            classify_tx_status("SEEN_ON_NETWORK"),
            TxStatusClass::SeenOnNetwork
        );
        assert_eq!(classify_tx_status("MINED"), TxStatusClass::SeenOnNetwork);
    }

    /// One list says which statuses are a node's word, for every broadcaster:
    /// a status of receipt is not one of them.
    #[test]
    fn a_status_of_receipt_is_not_a_nodes_word() {
        for status in crate::services::NODE_HELD_STATUSES {
            assert_eq!(classify_tx_status(status), TxStatusClass::SeenOnNetwork);
            assert!(
                crate::services::arcade::arcade_status_rank(status)
                    >= crate::services::arcade::arcade_status_rank(
                        crate::services::arcade::ARCADE_GATE_STATUS
                    ),
                "{status}"
            );
        }
        for status in ACCEPTED_STATUSES {
            assert!(!crate::services::node_holds(status), "{status}");
            let body = format!(r#"{{"txid":"abc123","txStatus":"{status}"}}"#);
            assert!(
                matches!(
                    process_broadcast_response("abc123", 200, &body),
                    Err(BroadcastResponseError::TryNext(_))
                ),
                "{status}"
            );
        }
    }

    /// An answer that names a conflict is a conflict, whatever its words
    /// beside it.
    #[test]
    fn an_answer_that_names_a_conflict_is_never_a_take() {
        for (http, body) in [
            (
                466,
                r#"{"status":466,"title":"Conflicting tx found","extraInfo":"already in mempool"}"#,
            ),
            (
                200,
                r#"{"txStatus":"DOUBLE_SPEND_ATTEMPTED","extraInfo":"already in mempool"}"#,
            ),
        ] {
            assert!(
                matches!(
                    process_broadcast_response("abc123", http, body),
                    Err(BroadcastResponseError::DoubleSpend(_))
                ),
                "{body}"
            );
        }
    }

    #[test]
    fn test_classify_accepted() {
        assert_eq!(
            classify_tx_status("SENT_TO_NETWORK"),
            TxStatusClass::Accepted
        );
        assert_eq!(classify_tx_status("QUEUED"), TxStatusClass::Accepted);
        assert_eq!(
            classify_tx_status("ANNOUNCED_TO_NETWORK"),
            TxStatusClass::Accepted
        );
    }

    #[test]
    fn test_classify_double_spend() {
        assert_eq!(
            classify_tx_status("DOUBLE_SPEND_ATTEMPTED"),
            TxStatusClass::DoubleSpend
        );
    }

    #[test]
    fn test_classify_rejected() {
        assert_eq!(classify_tx_status("REJECTED"), TxStatusClass::Rejected);
    }

    #[test]
    fn test_classify_unknown_is_accepted() {
        assert_eq!(classify_tx_status(""), TxStatusClass::Accepted);
    }

    #[test]
    fn test_already_known_patterns() {
        assert!(is_already_known("txn-already-known"));
        assert!(is_already_known("already in mempool"));
    }

    #[test]
    fn test_not_already_known() {
        assert!(!is_already_known("double spend"));
        assert!(!is_already_known(""));
    }

    #[test]
    fn test_double_spend_body_patterns() {
        assert!(is_double_spend_body("double spend detected"));
        assert!(is_double_spend_body("txn-mempool-conflict"));
        assert!(is_double_spend_body("missing inputs for tx"));
    }

    #[test]
    fn test_invalid_tx_body_patterns() {
        assert!(is_invalid_tx_body("mandatory-script-verify-flag-failed"));
        assert!(is_invalid_tx_body("bad-txns-inputs-missingorspent"));
    }

    #[test]
    fn test_broadcast_success_seen_on_network() {
        let body = r#"{"txid":"abc123","txStatus":"SEEN_ON_NETWORK"}"#;
        let result = process_broadcast_response("abc123", 200, body).unwrap();
        assert!(result.seen_on_network);
    }

    #[test]
    fn test_broadcast_double_spend_status() {
        let body = r#"{"txid":"abc123","txStatus":"DOUBLE_SPEND_ATTEMPTED"}"#;
        assert!(matches!(
            process_broadcast_response("abc123", 200, body),
            Err(BroadcastResponseError::DoubleSpend(_))
        ));
    }

    #[test]
    fn test_broadcast_http_466_double_spend() {
        let body = r#"{"status":466,"title":"Conflicting tx found","txid":"abc123"}"#;
        assert!(matches!(
            process_broadcast_response("abc123", 466, body),
            Err(BroadcastResponseError::DoubleSpend(_))
        ));
    }

    #[test]
    fn test_broadcast_rejected_status() {
        let body = r#"{"txid":"abc123","txStatus":"REJECTED"}"#;
        assert!(matches!(
            process_broadcast_response("abc123", 200, body),
            Err(BroadcastResponseError::InvalidTx(_))
        ));
    }

    #[test]
    fn test_broadcast_http_462_invalid_tx() {
        let body = r#"{"status":462,"title":"Invalid inputs","extraInfo":"script error"}"#;
        assert!(matches!(
            process_broadcast_response("abc123", 462, body),
            Err(BroadcastResponseError::InvalidTx(_))
        ));
    }

    #[test]
    fn test_broadcast_http_500_try_next() {
        assert!(matches!(
            process_broadcast_response("abc123", 500, "server error"),
            Err(BroadcastResponseError::TryNext(_))
        ));
    }

    #[test]
    fn test_broadcast_http_400_generic_try_next() {
        assert!(matches!(
            process_broadcast_response("abc123", 400, "bad request"),
            Err(BroadcastResponseError::TryNext(_))
        ));
    }

    #[test]
    fn test_broadcast_already_known_in_an_arc_answer() {
        let body = r#"{"status":461,"title":"Malformed transaction","txid":"abc123","extraInfo":"txn-already-known"}"#;
        let result = process_broadcast_response("abc123", 461, body).unwrap();
        assert!(result.seen_on_network);
    }

    /// The hosts asked: arc.gorillapool.io alone.
    #[test]
    fn the_hosts_asked_are_gorillapool_alone() {
        assert_eq!(ARC_ENDPOINTS, &["https://arc.gorillapool.io"]);
    }

    /// A 4xx or 5xx that is not an ARC answer (its JSON with ARC's own status)
    /// is no answer from that host, whatever its words.
    #[test]
    fn a_page_that_is_not_an_arc_answer_is_no_answer_whatever_its_words() {
        let words = "A page of words: double spend txn-mempool-conflict \
                     txn-already-known mandatory-script-verify-flag-failed";
        let json_page = r#"{"status":410,"detail":"double spend txn-already-known mandatory-script-verify-flag-failed"}"#;
        for status in [400, 404, 410, 461, 462, 466, 500, 503] {
            for body in [words, json_page, "", "<html>double spend</html>"] {
                assert!(
                    matches!(
                        process_broadcast_response("abc123", status, body),
                        Err(BroadcastResponseError::TryNext(_))
                    ),
                    "{status} {body}"
                );
            }
        }
        // A 2xx whose words alone say "already known" is not a take.
        assert!(matches!(
            process_broadcast_response("abc123", 200, "txn-already-known"),
            Err(BroadcastResponseError::TryNext(_))
        ));
    }

    /// A refusal is read from an ARC answer's own fields.
    #[test]
    fn an_arc_refusal_in_its_own_fields_is_a_refusal() {
        let double =
            r#"{"status":461,"title":"Malformed transaction","extraInfo":"txn-mempool-conflict"}"#;
        assert!(matches!(
            process_broadcast_response("abc123", 461, double),
            Err(BroadcastResponseError::DoubleSpend(_))
        ));
        let invalid = r#"{"status":463,"title":"Malformed transaction","detail":"mandatory-script-verify-flag-failed"}"#;
        assert!(matches!(
            process_broadcast_response("abc123", 463, invalid),
            Err(BroadcastResponseError::InvalidTx(_))
        ));
        let fee = r#"{"status":465,"title":"Fee too low","detail":"fee too low"}"#;
        assert!(matches!(
            process_broadcast_response("abc123", 465, fee),
            Err(BroadcastResponseError::TryNext(_))
        ));
    }

    #[test]
    fn test_broadcast_missing_fields_is_try_next() {
        // Empty response body → default (empty) tx_status → Accepted class → TryNext.
        // Previously treated as Ok(seen_on_network=false), which caused zombie txs
        // when ARC returned a QUEUED-like status without tx_status set. Now we
        // require an explicit SEEN_ON_NETWORK / MINED to call it a success.
        assert!(matches!(
            process_broadcast_response("abc123", 200, r#"{}"#),
            Err(BroadcastResponseError::TryNext(_))
        ));
    }

    /// A node's word is taken for the payment's own transaction: the answer
    /// names it.
    #[test]
    fn a_nodes_word_is_taken_for_the_transaction_the_answer_names() {
        for status in crate::services::NODE_HELD_STATUSES {
            let read = |names: &str| {
                let body = format!(r#"{{{names}"txStatus":"{status}"}}"#);
                process_broadcast_response("abc123", 200, &body)
            };
            for own in [r#""txid":"abc123","#, r#""txid":"ABC123","#] {
                let word = read(own).unwrap();
                assert!(word.seen_on_network, "{status}");
                assert_eq!(word.txid, "abc123");
                assert_eq!(&word.tx_status, status);
            }
            for other in [
                r#""txid":"def456","#,
                r#""txid":"","#,
                r#""txid":null,"#,
                "",
            ] {
                assert!(
                    matches!(read(other), Err(BroadcastResponseError::TryNext(_))),
                    "{status} {other}"
                );
            }
        }
    }

    /// "Already known" is a word for the transaction the answer names, and no
    /// word where it names none.
    #[test]
    fn an_already_known_answer_is_a_word_for_the_transaction_it_names() {
        for (http, code) in [(200, ""), (461, r#""status":461,"#)] {
            let read = |names: &str| {
                let body = format!(r#"{{{code}{names}"extraInfo":"txn-already-known"}}"#);
                process_broadcast_response("abc123", http, &body)
            };
            assert!(read(r#""txid":"abc123","#).unwrap().seen_on_network);
            for other in [r#""txid":"def456","#, r#""txid":"","#, ""] {
                assert!(
                    matches!(read(other), Err(BroadcastResponseError::TryNext(_))),
                    "{http} {other}"
                );
            }
        }
    }

    /// ARC's orphan word is no node's word: neither a take nor a refusal.
    #[test]
    fn the_orphan_word_alone_is_no_word() {
        let body = r#"{"txid":"abc123","txStatus":"SEEN_IN_ORPHAN_MEMPOOL"}"#;
        assert!(matches!(
            process_broadcast_response("abc123", 200, body),
            Err(BroadcastResponseError::TryNext(_))
        ));
    }

    /// "Already known" words are a take only where the status does not say
    /// otherwise: absent, or a node's word itself. Beside any other they are
    /// neither a take nor a refusal, and the second source is asked.
    #[test]
    fn already_known_words_are_a_take_only_where_the_status_does_not_say_otherwise() {
        for (http, code) in [(200, ""), (461, r#""status":461,"#)] {
            for words in ["txn-already-known", "already in mempool"] {
                for field in ["title", "detail", "extraInfo"] {
                    let read = |status: &str| {
                        let body =
                            format!(r#"{{{code}{status}"txid":"abc123","{field}":"{words}"}}"#);
                        process_broadcast_response("abc123", http, &body)
                    };
                    let beside = |status: &str| read(&format!(r#""txStatus":"{status}","#));
                    for word in [read(""), read(r#""txStatus":null,"#), beside("")]
                        .into_iter()
                        .chain(
                            crate::services::NODE_HELD_STATUSES
                                .iter()
                                .map(|s| beside(s)),
                        )
                    {
                        assert!(word.unwrap().seen_on_network, "{http} {field} {words}");
                    }
                    for status in ACCEPTED_STATUSES.iter().chain(&[
                        "SEEN_IN_ORPHAN_MEMPOOL",
                        "REJECTED",
                        "A_WORD_NOT_LISTED",
                    ]) {
                        assert!(
                            matches!(beside(status), Err(BroadcastResponseError::TryNext(_))),
                            "{http} {field} {words} {status}"
                        );
                    }
                    // A status that is no word at all says no node holds it.
                    assert!(
                        matches!(
                            read(r#""txStatus":7,"#),
                            Err(BroadcastResponseError::TryNext(_))
                        ),
                        "{http} {field} {words}"
                    );
                }
            }
        }
        assert!(matches!(
            process_broadcast_response(
                "abc123",
                200,
                r#"{"txid":"abc123","txStatus":"DOUBLE_SPEND_ATTEMPTED","extraInfo":"txn-already-known"}"#
            ),
            Err(BroadcastResponseError::DoubleSpend(_))
        ));
    }

    /// A refusal that names another transaction is no refusal of the payment;
    /// one that names the payment, or none (the whole post), is.
    #[test]
    fn a_refusal_that_names_another_transaction_is_no_word_for_the_payment() {
        for (http, words, double) in [
            (200, r#""txStatus":"DOUBLE_SPEND_ATTEMPTED""#, true),
            (200, r#""txStatus":"REJECTED""#, false),
            (466, r#""status":466,"title":"Conflicting tx found""#, true),
            (
                461,
                r#""status":461,"title":"Malformed transaction""#,
                false,
            ),
        ] {
            let read = |names: &str| {
                process_broadcast_response("abc123", http, &format!("{{{names}{words}}}"))
            };
            assert!(
                matches!(
                    read(r#""txid":"def456","#),
                    Err(BroadcastResponseError::TryNext(_))
                ),
                "{words}"
            );
            for own in [r#""txid":"abc123","#, ""] {
                match read(own) {
                    Err(BroadcastResponseError::DoubleSpend(_)) => assert!(double, "{words}"),
                    Err(BroadcastResponseError::InvalidTx(_)) => assert!(!double, "{words}"),
                    _ => panic!("not a refusal: {own}{words}"),
                }
            }
        }
    }

    #[test]
    fn test_proof_mined_with_merkle_path() {
        let mp_hex = hex::encode(vec![1u8, 2, 3, 4, 5]);
        let body = format!(
            r#"{{"txid":"abc","txStatus":"MINED","merklePath":"{}","blockHeight":800123}}"#,
            mp_hex
        );
        let result = process_proof_response("abc", 200, &body, 614_400).unwrap();
        assert!(result.is_some());
    }

    #[test]
    fn test_proof_over_the_payment_figure_is_an_endpoint_unavailable() {
        // A merkle path of exactly the figure is decoded; one byte over is not
        // decoded and is the endpoint's error (the next endpoint, then WoC).
        let body = |n: usize| {
            format!(
                r#"{{"txid":"abc","txStatus":"MINED","merklePath":"{}","blockHeight":800123}}"#,
                hex::encode(vec![7u8; n])
            )
        };
        let at = process_proof_response("abc", 200, &body(64), 64).unwrap();
        assert_eq!(at.unwrap().merkle_path_binary.len(), 64);
        assert_eq!(
            process_proof_response("abc", 200, &body(65), 64).err(),
            Some(crate::door::payment::answer_log_line(
                "arc", "proof", 65, 64
            ))
        );
    }

    #[test]
    fn test_proof_404_returns_none() {
        assert!(process_proof_response("abc", 404, "", 614_400)
            .unwrap()
            .is_none());
    }

    #[test]
    fn test_proof_500_returns_error() {
        assert!(process_proof_response("abc", 500, "err", 614_400).is_err());
    }

    #[test]
    fn test_arc_provider_with_api_key() {
        let p = ArcProvider::new(Some("key".to_string()));
        assert_eq!(p.api_key, Some("key".to_string()));
    }

    #[test]
    fn test_broadcast_error_permanent() {
        assert!(BroadcastError::DoubleSpend("ds".into()).is_permanent());
        assert!(BroadcastError::InvalidTx("iv".into()).is_permanent());
        assert!(!BroadcastError::ServiceError("se".into()).is_permanent());
    }

    #[test]
    fn test_broadcast_error_display() {
        assert_eq!(
            format!("{}", BroadcastError::DoubleSpend("ds".into())),
            "Double-spend: ds"
        );
        assert_eq!(
            format!("{}", BroadcastError::InvalidTx("iv".into())),
            "Invalid tx: iv"
        );
        assert_eq!(
            format!("{}", BroadcastError::ServiceError("se".into())),
            "Service error: se"
        );
    }
}
