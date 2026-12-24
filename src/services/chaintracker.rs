//! Chain tracker implementations for BEEF verification.
//!
//! Provides the `HeaderService` trait for verifying merkle roots against
//! the blockchain. Two sources of roots ([`RootSource`]):
//!
//! - `WocChainTracker` — WhatsOnChain block header API (always available)
//! - `ChainTracksProvider` — ChainTracks header service (requires running instance)
//!
//! Both are read through one ledger a request ([`RootLedger`]): a caller names
//! every height it will check first ([`HeaderService::gather`]), the header
//! service is asked for them in one question, and no height is asked twice.
//!
//! The bsv-sdk `ChainTracker` trait requires `Send + Sync`, which is incompatible
//! with Cloudflare Workers (worker::Fetch returns non-Send futures). So we define
//! our own `HeaderService` trait without Send bounds and verify roots manually
//! in `beef_verification.rs`.
//!
//! The active provider is selected at startup based on the `CHAINTRACKS_URL`
//! env var. If set, ChainTracks is primary with WoC fallback. If unset, WoC only.

use serde::Deserialize;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::future::Future;

// =============================================================================
// HeaderService trait
// =============================================================================

/// Service for verifying block headers against the blockchain.
///
/// This is our own trait (not bsv-sdk's `ChainTracker`) because Cloudflare
/// Workers' `worker::Fetch` returns non-Send futures, making it incompatible
/// with the `Send + Sync` bound on `ChainTracker`.
pub trait HeaderService {
    /// Check if a merkle root is valid for a given block height.
    ///
    /// Returns `Ok(true)` if the root matches, `Ok(false)` if it doesn't,
    /// or `Err` on network/parse failures.
    fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> impl std::future::Future<Output = std::result::Result<bool, String>>;

    /// Learn what is held at `heights` ahead of the checks of their roots, in
    /// as few questions as the service takes. It answers nothing: a height it
    /// could not learn is answered by its check. A client with nothing to
    /// gather does nothing.
    fn gather(&self, _heights: &[u32]) -> impl std::future::Future<Output = ()> {
        async {}
    }

    /// The mining tip as the header service serves it: its height, its hash
    /// and the eleven headers that end at it, lowest first. Only the header
    /// service answers it, never an explorer: a client that is not the
    /// header service's answers that it has none.
    fn tip_headers(
        &self,
    ) -> impl std::future::Future<Output = std::result::Result<TipHeaders, String>> {
        async { Err("this header client serves no mining tip".to_string()) }
    }
}

/// The mining tip and the headers that end at it, as the header service
/// served them (`HeaderService::tip_headers`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TipHeaders {
    /// The tip's height.
    pub height: u32,
    /// The tip's hash, display order.
    pub hash: String,
    /// The headers at `height - 10` through `height`, lowest first.
    pub headers: Vec<bsv_sdk::block::BlockHeader>,
}

/// How many headers end at the tip for its median time past: the tip's and
/// the ten before it (the node's `GetMedianTimePast`).
pub const MEDIAN_SPAN: u32 = 11;

// =============================================================================
// Constants
// =============================================================================

const WOC_BASE: &str = "https://api.whatsonchain.com/v1/bsv/main";

/// The most heights one question names (`/findHeaderHexForHeights`).
pub const HEIGHTS_A_QUESTION: usize = 1_000;

// =============================================================================
// One request's reads of roots
// =============================================================================

/// What a source answers to many heights asked at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManyRoots {
    /// The root at each height it holds; a height not here is not held.
    Held(HashMap<u32, String>),
    /// It has no route that takes many.
    NoRoute,
}

/// Where roots are read. An `Err` is a refusal or a failed read: nothing more
/// is asked of a source that gave one ([`RootLedger`]).
pub trait RootSource {
    /// The roots at `heights`, 1 to [`HEIGHTS_A_QUESTION`] of them, in one
    /// question.
    fn many(
        &self,
        _heights: &[u32],
    ) -> impl Future<Output = std::result::Result<ManyRoots, String>> {
        async { Ok(ManyRoots::NoRoute) }
    }

    /// The root at `height`, `None` where the source holds no header there.
    fn one(&self, height: u32)
        -> impl Future<Output = std::result::Result<Option<String>, String>>;

    /// [`HeaderService::tip_headers`].
    fn tip(&self) -> impl Future<Output = std::result::Result<TipHeaders, String>> {
        async { Err("this header client serves no mining tip".to_string()) }
    }
}

/// Every read of a root in one request, or in one pass of the monitor.
///
/// - Every answer is kept, and no height is asked twice: held or not held.
/// - Heights named ahead ([`HeaderService::gather`]) are asked in one question
///   for each [`HEIGHTS_A_QUESTION`] of them. A source with no such route is
///   read one height at a time, as each root is checked.
/// - At its first refusal or failed read the source is asked nothing more: the
///   heights not answered yet are unanswered.
/// - The explorer is asked for one height a request at most: the first one the
///   source leaves unanswered.
///
/// An unanswered height is no verdict on a root: the check is an `Err`.
/// CF Workers are single-threaded, so `RefCell` is safe; none is borrowed
/// across an await.
pub struct RootLedger<P, E = WocChainTracker> {
    source: P,
    explorer: Option<E>,
    /// What was answered: a root in lower case, or why there is none.
    known: RefCell<HashMap<u32, std::result::Result<String, String>>>,
    no_route: Cell<bool>,
    refused: RefCell<Option<String>>,
    explorer_asked: Cell<bool>,
}

impl<P: RootSource, E: RootSource> RootLedger<P, E> {
    pub fn new(source: P, explorer: Option<E>) -> Self {
        Self {
            source,
            explorer,
            known: RefCell::new(HashMap::new()),
            no_route: Cell::new(false),
            refused: RefCell::new(None),
            explorer_asked: Cell::new(false),
        }
    }

    fn keep(&self, height: u32, root: Option<String>) {
        let answer = match root {
            Some(root) => Ok(root.to_ascii_lowercase()),
            None => Err(format!("no header is held at height {height}")),
        };
        self.known.borrow_mut().insert(height, answer);
    }

    async fn learn(&self, heights: &[u32]) {
        let unknown: Vec<u32> = {
            let known = self.known.borrow();
            let once: BTreeSet<u32> = heights.iter().copied().collect();
            once.into_iter()
                .filter(|h| !known.contains_key(h))
                .collect()
        };
        // One height is one read either way: its check makes it.
        if unknown.len() < 2 {
            return;
        }
        for asked in unknown.chunks(HEIGHTS_A_QUESTION) {
            if self.no_route.get() || self.refused.borrow().is_some() {
                return;
            }
            match self.source.many(asked).await {
                Ok(ManyRoots::Held(mut held)) => {
                    for height in asked {
                        self.keep(*height, held.remove(height));
                    }
                }
                Ok(ManyRoots::NoRoute) => self.no_route.set(true),
                Err(e) => *self.refused.borrow_mut() = Some(e),
            }
        }
    }

    /// The source's own answer at `height`, asked unless it refused before.
    async fn read(&self, height: u32) -> std::result::Result<String, String> {
        let refused = self.refused.borrow().clone();
        let read = match refused {
            Some(e) => Err(e),
            None => self.source.one(height).await,
        };
        match read {
            Ok(root) => self.keep(height, root),
            Err(e) => {
                self.known.borrow_mut().insert(height, Err(e.clone()));
                *self.refused.borrow_mut() = Some(e);
            }
        }
        self.known.borrow()[&height].clone()
    }

    /// The root at `height`; `Err` where nothing answers it.
    async fn root_at(&self, height: u32) -> std::result::Result<String, String> {
        let known = self.known.borrow().get(&height).cloned();
        let answer = match known {
            Some(answer) => answer,
            None => self.read(height).await,
        };
        // Not held is unanswered, and may be the explorer's to answer.
        let Err(unanswered) = &answer else {
            return answer;
        };
        let Some(explorer) = self
            .explorer
            .as_ref()
            .filter(|_| !self.explorer_asked.replace(true))
        else {
            return answer;
        };
        let answer = match explorer.one(height).await {
            Ok(Some(root)) => Ok(root.to_ascii_lowercase()),
            Ok(None) => Err(format!("{unanswered}; the explorer holds none")),
            Err(e) => Err(format!("{unanswered}; the explorer: {e}")),
        };
        self.known.borrow_mut().insert(height, answer.clone());
        answer
    }
}

impl<P: RootSource, E: RootSource> HeaderService for RootLedger<P, E> {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> std::result::Result<bool, String> {
        let held = self.root_at(height).await?;
        Ok(held.eq_ignore_ascii_case(root))
    }

    async fn gather(&self, heights: &[u32]) {
        self.learn(heights).await;
    }

    /// The source's tip alone: the explorer behind it is never asked for one.
    async fn tip_headers(&self) -> std::result::Result<TipHeaders, String> {
        self.source.tip().await
    }
}

// =============================================================================
// Retry configuration
// =============================================================================

/// Configuration for retry behavior on transient failures (5xx, a fetch cut).
/// Matches Go toolbox's `rootForHeightRetries` pattern.
pub struct RetryConfig {
    /// Maximum number of retry attempts (0 = no retries).
    pub max_retries: u32,
}

impl Default for RetryConfig {
    fn default() -> Self {
        // 2026-04-15: reduced from 5 → 1 after WoC blanket-429'd us.
        // With 5 retries × LIMIT 1000 × */2 cron we were making 30K+
        // WoC calls/hour when rate-limited, triggering a blacklist.
        // 1 retry still catches transient blips without amplifying
        // sustained rate-limits into call storms.
        Self { max_retries: 1 }
    }
}

impl RetryConfig {
    pub fn new(max_retries: u32) -> Self {
        Self { max_retries }
    }

    /// Returns true if the given HTTP status code is retryable.
    ///
    /// BUG-005 FIX: `500 Internal Server Error` is now retryable. WhatsOnChain
    /// occasionally returns 500 on otherwise-valid block header lookups
    /// (observed 2026-04-12 during E2E handshake at height 944381). The error
    /// is transient — a few seconds later the same request succeeds. Leaving
    /// 500 out of this set caused the error to propagate up, failing the
    /// entire x402 payment verification and killing an in-flight LLM call.
    ///
    /// We retry on these 5xx. 4xx errors are NOT retried: a rate limit (429) is
    /// a refusal, and the others indicate client-side issues (bad request, not
    /// found, unauthorized) that retrying won't fix.
    pub fn is_retryable_status(status: u16) -> bool {
        matches!(status, 500 | 502 | 503 | 504)
    }
}

// =============================================================================
// WoC block header response
// =============================================================================

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct WocBlockHeaderByHeight {
    hash: Option<String>,
    height: Option<u32>,
    merkleroot: Option<String>,
}

// =============================================================================
// WocChainTracker
// =============================================================================

/// Roots read from the WhatsOnChain block header API.
///
/// Fetches the block header at the given height. Uses Worker Fetch API (no
/// TCP sockets).
///
/// Includes retry logic for transient failures (500/502/503/504).
/// CF Workers are single-threaded so retries are immediate (no delay) -- the
/// value is in hitting a different WoC backend on the next attempt.
pub struct WocChainTracker {
    retry: RetryConfig,
    /// Optional WoC API key sent as `Authorization` header to bypass anonymous
    /// rate limiting. Loaded from the `WOC_API_KEY` CF Worker secret.
    api_key: Option<String>,
}

impl Default for WocChainTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl WocChainTracker {
    pub fn new() -> Self {
        Self {
            retry: RetryConfig::default(),
            api_key: None,
        }
    }

    pub fn with_retries(max_retries: u32) -> Self {
        Self {
            retry: RetryConfig::new(max_retries),
            api_key: None,
        }
    }

    pub fn with_api_key(mut self, api_key: Option<String>) -> Self {
        self.api_key = api_key;
        self
    }
}

impl RootSource for WocChainTracker {
    async fn one(&self, height: u32) -> std::result::Result<Option<String>, String> {
        let url = format!("{}/block/height/{}", WOC_BASE, height);
        let mut last_err = String::new();

        for attempt in 0..=self.retry.max_retries {
            let mut init = worker::RequestInit::new();
            init.with_method(worker::Method::Get);
            if let Some(ref key) = self.api_key {
                let headers = worker::Headers::new();
                let _ = headers.set("woc-api-key", key);
                init.with_headers(headers);
            }

            let request = match worker::Request::new_with_init(&url, &init) {
                Ok(r) => r,
                Err(e) => return Err(format!("WoC request error: {}", e)),
            };

            let response = match worker::Fetch::Request(request).send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("WoC chain tracker fetch: {}", e);
                    if attempt < self.retry.max_retries {
                        continue;
                    }
                    return Err(last_err);
                }
            };

            let status = response.status_code();
            if RetryConfig::is_retryable_status(status) && attempt < self.retry.max_retries {
                last_err = format!(
                    "WoC block header API error {} for height {} (attempt {}/{})",
                    status,
                    height,
                    attempt + 1,
                    self.retry.max_retries + 1
                );
                continue;
            }

            if status == 404 {
                return Ok(None);
            }
            if status >= 400 {
                return Err(format!(
                    "WoC block header API error {} for height {}",
                    status, height
                ));
            }

            let mut response = response;
            let header: WocBlockHeaderByHeight = response
                .json()
                .await
                .map_err(|e| format!("Failed to parse WoC block header: {}", e))?;

            return match header.merkleroot {
                Some(mr) => Ok(Some(mr)),
                None => Err(format!(
                    "WoC block header at height {} missing merkleroot",
                    height
                )),
            };
        }

        Err(last_err)
    }
}

// =============================================================================
// ChainTracks response types
// =============================================================================

/// Wrapper for ChainTracks API responses: `{"status":"success","value":{...}}`
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ChainTracksApiResponse<T> {
    status: String,
    value: Option<T>,
    code: Option<String>,
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct ChainTracksHeaderResponse {
    merkle_root: Option<String>,
    merkleroot: Option<String>,
    height: Option<u32>,
}

impl ChainTracksHeaderResponse {
    /// Extract the merkle root from the response, handling both camelCase and
    /// lowercase field names that different ChainTracks versions may use.
    fn get_merkle_root(&self) -> Option<&str> {
        self.merkle_root.as_deref().or(self.merkleroot.as_deref())
    }
}

// =============================================================================
// ChainTracksProvider
// =============================================================================

/// Roots and the tip read from a ChainTracks instance.
///
/// ChainTracks is a self-hosted header verification service that maintains
/// a complete chain of block headers. It is the preferred verification
/// method but requires a running instance (Issue #6).
///
/// One height: `GET {base_url}/findHeaderHexForHeight?height={height}`
/// Response: `{"status":"success","value":{"merkleRoot":"...","height":...,...}}`
///
/// Many: `POST {base_url}/findHeaderHexForHeights`, body
/// `{"heights":[<integer>, ...]}`, 1 to [`HEIGHTS_A_QUESTION`] of them.
/// Response: `{"status":"success","value":[{"height":<integer>,"hex":"<the
/// 80-byte header as 160 hex characters>"}, ...]}`, one element for each height
/// it holds and none for a height it does not hold; `404` or `405` from a
/// header service with no such route.
pub struct ChainTracksProvider {
    base_url: String,
}

impl ChainTracksProvider {
    pub fn new(base_url: String) -> Self {
        // Strip trailing slash for consistent URL construction
        let base_url = base_url.trim_end_matches('/').to_string();
        Self { base_url }
    }
}

impl RootSource for ChainTracksProvider {
    async fn many(&self, heights: &[u32]) -> std::result::Result<ManyRoots, String> {
        let url = format!("{}/findHeaderHexForHeights", self.base_url);
        let headers = worker::Headers::new();
        headers
            .set("content-type", "application/json")
            .map_err(|e| format!("ChainTracks request error: {e}"))?;
        let mut init = worker::RequestInit::new();
        init.with_method(worker::Method::Post)
            .with_headers(headers)
            .with_body(Some(
                serde_json::json!({ "heights": heights }).to_string().into(),
            ));
        let request = worker::Request::new_with_init(&url, &init)
            .map_err(|e| format!("ChainTracks request error: {e}"))?;
        let mut response = worker::Fetch::Request(request)
            .send()
            .await
            .map_err(|e| format!("ChainTracks fetch error for {} heights: {e}", heights.len()))?;
        match response.status_code() {
            404 | 405 => return Ok(ManyRoots::NoRoute),
            status if status >= 400 => {
                return Err(format!(
                    "ChainTracks API error {status} for {} heights",
                    heights.len()
                ))
            }
            _ => {}
        }
        let answer: ChainTracksApiResponse<Vec<HeaderAt>> = response
            .json()
            .await
            .map_err(|e| format!("Failed to parse ChainTracks response: {e}"))?;
        roots_of(answer).map(ManyRoots::Held)
    }

    async fn one(&self, height: u32) -> std::result::Result<Option<String>, String> {
        let url = format!("{}/findHeaderHexForHeight?height={}", self.base_url, height);
        let mut init = worker::RequestInit::new();
        init.with_method(worker::Method::Get);

        let request = worker::Request::new_with_init(&url, &init)
            .map_err(|e| format!("ChainTracks request error: {}", e))?;
        let mut response = worker::Fetch::Request(request)
            .send()
            .await
            .map_err(|e| format!("ChainTracks fetch error for height {}: {}", height, e))?;

        let status = response.status_code();
        if status == 404 {
            return Ok(None);
        }
        if status >= 400 {
            return Err(format!(
                "ChainTracks API error {} for height {}",
                status, height
            ));
        }

        let api_resp: ChainTracksApiResponse<ChainTracksHeaderResponse> = response
            .json()
            .await
            .map_err(|e| format!("Failed to parse ChainTracks response: {}", e))?;

        if api_resp.status != "success" {
            return Err(format!(
                "ChainTracks API returned status '{}' for height {}",
                api_resp.status, height
            ));
        }

        let Some(header) = api_resp.value else {
            return Ok(None);
        };
        match header.get_merkle_root() {
            Some(mr) => Ok(Some(mr.to_string())),
            None => Err("ChainTracks response missing merkleRoot field".to_string()),
        }
    }

    async fn tip(&self) -> std::result::Result<TipHeaders, String> {
        self.read_tip().await
    }
}

/// An element of `/findHeaderHexForHeights`'s value: the header at a height.
#[derive(Debug, Deserialize)]
struct HeaderAt {
    height: u32,
    hex: String,
}

/// The root each header of a `/findHeaderHexForHeights` answer names, by its
/// height. An answer with a header that cannot be read, or with two at one
/// height, is a failed read.
fn roots_of(
    answer: ChainTracksApiResponse<Vec<HeaderAt>>,
) -> std::result::Result<HashMap<u32, String>, String> {
    if answer.status != "success" {
        return Err(format!(
            "ChainTracks API returned status '{}'",
            answer.status
        ));
    }
    let held = answer
        .value
        .ok_or_else(|| "ChainTracks: no value for many heights".to_string())?;
    let mut roots = HashMap::with_capacity(held.len());
    for HeaderAt { height, hex } in held {
        let root = match headers_of_hex(&hex)?.as_slice() {
            [header] => header.merkle_root_hex(),
            _ => return Err(format!("ChainTracks: not one header at height {height}")),
        };
        if roots
            .insert(height, root.clone())
            .is_some_and(|r| r != root)
        {
            return Err(format!("ChainTracks: two headers at height {height}"));
        }
    }
    Ok(roots)
}

/// `/findChainTipHeaderHex`'s value: the tip header's fields the tip read
/// uses.
#[derive(Debug, Deserialize)]
struct ChainTracksTip {
    height: u32,
    hash: String,
}

impl ChainTracksProvider {
    /// One GET of the header service, its `value` as `T`.
    async fn get_value<T: serde::de::DeserializeOwned>(
        &self,
        route: &str,
    ) -> std::result::Result<T, String> {
        let url = format!("{}{}", self.base_url, route);
        let mut init = worker::RequestInit::new();
        init.with_method(worker::Method::Get);
        let request = worker::Request::new_with_init(&url, &init)
            .map_err(|e| format!("ChainTracks request error: {e}"))?;
        let mut response = worker::Fetch::Request(request)
            .send()
            .await
            .map_err(|e| format!("ChainTracks fetch error for {route}: {e}"))?;
        let status = response.status_code();
        if status >= 400 {
            return Err(format!("ChainTracks API error {status} for {route}"));
        }
        let api: ChainTracksApiResponse<T> = response
            .json()
            .await
            .map_err(|e| format!("Failed to parse ChainTracks response for {route}: {e}"))?;
        if api.status != "success" {
            return Err(format!("ChainTracks status '{}' for {route}", api.status));
        }
        api.value
            .ok_or_else(|| format!("ChainTracks: no value for {route}"))
    }
}

/// The headers of a `/getHeaders` answer: 80 bytes each, as hex.
pub fn headers_of_hex(
    hex_str: &str,
) -> std::result::Result<Vec<bsv_sdk::block::BlockHeader>, String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("headers: {e}"))?;
    if bytes.len() % bsv_sdk::block::HEADER_SIZE != 0 {
        return Err(format!(
            "headers: {} bytes is not whole headers",
            bytes.len()
        ));
    }
    bytes
        .chunks(bsv_sdk::block::HEADER_SIZE)
        .map(|h| bsv_sdk::block::BlockHeader::from_binary(h).map_err(|e| format!("header: {e}")))
        .collect()
}

impl ChainTracksProvider {
    /// The tip (`/findChainTipHeaderHex`), then the eleven headers that end
    /// at it (`/getHeaders?height=<tip - 10>&count=11`): two calls, both
    /// within [`crate::node_word::TIP_READ_LIMIT_MS`]; past it, no tip.
    pub async fn read_tip(&self) -> std::result::Result<TipHeaders, String> {
        let read = self.read_tip_unbounded();
        let limit = async {
            worker::Delay::from(std::time::Duration::from_millis(
                crate::node_word::TIP_READ_LIMIT_MS,
            ))
            .await;
            Err(format!(
                "the header service gave no tip within {} ms",
                crate::node_word::TIP_READ_LIMIT_MS
            ))
        };
        futures_util::pin_mut!(read, limit);
        match futures_util::future::select(read, limit).await {
            futures_util::future::Either::Left((r, _)) => r,
            futures_util::future::Either::Right((r, _)) => r,
        }
    }

    /// The two calls of [`Self::read_tip`], which bounds them.
    async fn read_tip_unbounded(&self) -> std::result::Result<TipHeaders, String> {
        let tip: ChainTracksTip = self.get_value("/findChainTipHeaderHex").await?;
        let from = tip
            .height
            .checked_sub(MEDIAN_SPAN - 1)
            .ok_or_else(|| format!("tip {} has fewer than {MEDIAN_SPAN} headers", tip.height))?;
        let hex_str: String = self
            .get_value(&format!("/getHeaders?height={from}&count={MEDIAN_SPAN}"))
            .await?;
        Ok(TipHeaders {
            height: tip.height,
            hash: tip.hash,
            headers: headers_of_hex(&hex_str)?,
        })
    }
}

// =============================================================================
// Enum wrapper for dynamic dispatch
// =============================================================================

/// Runtime-selected header service provider.
///
/// We use an enum instead of `Box<dyn HeaderService>` because `HeaderService`
/// uses `impl Future` return types (not object-safe). The enum dispatches
/// to the correct implementation at runtime.
///
/// Both variants read through one [`RootLedger`], built for one request or one
/// pass of the monitor.
pub enum HeaderProvider {
    /// WoC only (no ChainTracks configured)
    Woc(RootLedger<WocChainTracker>),
    /// ChainTracks, with WoC behind it
    ChainTracksWithFallback(RootLedger<ChainTracksProvider>),
}

impl HeaderService for HeaderProvider {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> std::result::Result<bool, String> {
        let result = match self {
            HeaderProvider::Woc(woc) => woc.is_valid_root_for_height(root, height).await,
            HeaderProvider::ChainTracksWithFallback(ct) => {
                ct.is_valid_root_for_height(root, height).await
            }
        };
        // A header the server learns of above the tip it holds ends that tip.
        if let Ok(true) = &result {
            crate::node_word::saw_header_at(height);
        }
        result
    }

    async fn gather(&self, heights: &[u32]) {
        match self {
            HeaderProvider::Woc(woc) => woc.gather(heights).await,
            HeaderProvider::ChainTracksWithFallback(ct) => ct.gather(heights).await,
        }
    }

    /// The header service's tip; with no header service named, none (the
    /// explorer is never asked for one).
    async fn tip_headers(&self) -> std::result::Result<TipHeaders, String> {
        match self {
            HeaderProvider::Woc(..) => Err("no header service is named".to_string()),
            HeaderProvider::ChainTracksWithFallback(ct) => ct.tip_headers().await,
        }
    }
}

// =============================================================================
// Factory function
// =============================================================================

/// Build the appropriate header provider based on configuration.
///
/// - If `chaintracks_url` is provided, uses ChainTracks with WoC fallback.
/// - Otherwise, uses WoC directly.
///
/// One is built for each request, and one for each pass of the monitor: what it
/// was answered is kept as long ([`RootLedger`]).
pub fn build_header_provider(
    chaintracks_url: Option<String>,
    woc_api_key: Option<String>,
) -> HeaderProvider {
    match chaintracks_url {
        Some(url) if !url.is_empty() => {
            let explorer = WocChainTracker::new().with_api_key(woc_api_key);
            HeaderProvider::ChainTracksWithFallback(RootLedger::new(
                ChainTracksProvider::new(url),
                Some(explorer),
            ))
        }
        _ => HeaderProvider::Woc(RootLedger::new(
            WocChainTracker::new().with_api_key(woc_api_key),
            None,
        )),
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // =========================================================================
    // RetryConfig tests
    // =========================================================================

    #[test]
    fn retry_config_default_is_1() {
        // 2026-04-15: reduced from 5 → 1 after WoC blanket-429'd us.
        // High retry counts amplify rate-limits into call storms.
        let config = RetryConfig::default();
        assert_eq!(config.max_retries, 1);
    }

    #[test]
    fn retry_config_custom() {
        let config = RetryConfig::new(5);
        assert_eq!(config.max_retries, 5);
    }

    #[test]
    fn retry_config_zero() {
        let config = RetryConfig::new(0);
        assert_eq!(config.max_retries, 0);
    }

    #[test]
    fn a_rate_limit_is_not_asked_again() {
        assert!(!RetryConfig::is_retryable_status(429));
    }

    #[test]
    fn retryable_status_500() {
        // BUG-005 FIX: WoC intermittently returns 500 on block header
        // lookups. This was causing x402 payment verification to fail
        // catastrophically instead of retrying. Must be retryable.
        assert!(RetryConfig::is_retryable_status(500));
    }

    #[test]
    fn retryable_status_502() {
        assert!(RetryConfig::is_retryable_status(502));
    }

    #[test]
    fn retryable_status_503() {
        assert!(RetryConfig::is_retryable_status(503));
    }

    #[test]
    fn retryable_status_504() {
        assert!(RetryConfig::is_retryable_status(504));
    }

    #[test]
    fn non_retryable_status_200() {
        assert!(!RetryConfig::is_retryable_status(200));
    }

    #[test]
    fn non_retryable_status_400() {
        assert!(!RetryConfig::is_retryable_status(400));
    }

    #[test]
    fn non_retryable_status_401() {
        assert!(!RetryConfig::is_retryable_status(401));
    }

    #[test]
    fn non_retryable_status_404() {
        // Block not found is NOT transient — don't retry.
        assert!(!RetryConfig::is_retryable_status(404));
    }

    #[test]
    fn non_retryable_status_403() {
        // Forbidden is NOT transient — retrying won't help.
        assert!(!RetryConfig::is_retryable_status(403));
    }

    #[test]
    fn all_5xx_retryable_except_501_and_505() {
        // Sanity: the 5xx codes we care about all retry.
        for status in [500, 502, 503, 504] {
            assert!(
                RetryConfig::is_retryable_status(status),
                "{status} should be retryable"
            );
        }
        // 501 (Not Implemented) and 505 (HTTP Version Not Supported) are
        // permanent failures — retrying is pointless.
        assert!(!RetryConfig::is_retryable_status(501));
        assert!(!RetryConfig::is_retryable_status(505));
    }

    // =========================================================================
    // WocChainTracker construction tests
    // =========================================================================

    #[test]
    fn woc_default_has_1_retry() {
        // 2026-04-15: reduced from 5 → 1 after WoC rate-limit incident.
        let woc = WocChainTracker::new();
        assert_eq!(woc.retry.max_retries, 1);
    }

    #[test]
    fn woc_with_custom_retries() {
        let woc = WocChainTracker::with_retries(5);
        assert_eq!(woc.retry.max_retries, 5);
    }

    #[test]
    fn woc_with_zero_retries() {
        let woc = WocChainTracker::with_retries(0);
        assert_eq!(woc.retry.max_retries, 0);
    }

    // =========================================================================
    // Existing tests (preserved)
    // =========================================================================

    #[test]
    fn test_chaintracks_provider_strips_trailing_slash() {
        let p = ChainTracksProvider::new("https://example.com/".to_string());
        assert_eq!(p.base_url, "https://example.com");
    }

    #[test]
    fn test_chaintracks_provider_no_trailing_slash() {
        let p = ChainTracksProvider::new("https://example.com".to_string());
        assert_eq!(p.base_url, "https://example.com");
    }

    #[test]
    fn test_chaintracks_response_merkle_root_camel_case() {
        let resp: ChainTracksHeaderResponse =
            serde_json::from_str(r#"{"merkleRoot": "abc123", "height": 800000}"#).unwrap();
        assert_eq!(resp.get_merkle_root(), Some("abc123"));
    }

    #[test]
    fn test_chaintracks_response_merkle_root_lowercase() {
        let resp: ChainTracksHeaderResponse =
            serde_json::from_str(r#"{"merkleroot": "def456", "height": 800001}"#).unwrap();
        assert_eq!(resp.get_merkle_root(), Some("def456"));
    }

    #[test]
    fn test_chaintracks_response_both_fields_prefers_camel_case() {
        let resp: ChainTracksHeaderResponse = serde_json::from_str(
            r#"{"merkleRoot": "camel", "merkleroot": "lower", "height": 800003}"#,
        )
        .unwrap();
        // camelCase (merkle_root) is checked first via serde rename
        assert_eq!(resp.get_merkle_root(), Some("camel"));
    }

    #[test]
    fn test_chaintracks_response_missing_merkle_root() {
        let resp: ChainTracksHeaderResponse =
            serde_json::from_str(r#"{"height": 800002}"#).unwrap();
        assert_eq!(resp.get_merkle_root(), None);
    }

    #[test]
    fn test_woc_block_header_deserialize() {
        let header: WocBlockHeaderByHeight = serde_json::from_str(
            r#"{"hash": "000abc", "height": 800000, "merkleroot": "root123"}"#,
        )
        .unwrap();
        assert_eq!(header.merkleroot, Some("root123".to_string()));
        assert_eq!(header.height, Some(800000));
    }

    #[test]
    fn test_build_header_provider_no_url() {
        let provider = build_header_provider(None, None);
        assert!(matches!(provider, HeaderProvider::Woc(..)));
    }

    #[test]
    fn test_build_header_provider_empty_url() {
        let provider = build_header_provider(Some(String::new()), None);
        assert!(matches!(provider, HeaderProvider::Woc(..)));
    }

    #[test]
    fn test_build_header_provider_with_url() {
        let provider =
            build_header_provider(Some("https://chaintracks.example.com".to_string()), None);
        assert!(matches!(
            provider,
            HeaderProvider::ChainTracksWithFallback(_)
        ));
    }

    #[test]
    fn test_chaintracks_api_response_wrapper_deserialize() {
        let json = r#"{
            "status": "success",
            "value": {
                "merkleRoot": "abc123def",
                "height": 800000
            }
        }"#;
        let resp: ChainTracksApiResponse<ChainTracksHeaderResponse> =
            serde_json::from_str(json).unwrap();
        assert_eq!(resp.status, "success");
        let header = resp.value.unwrap();
        assert_eq!(header.get_merkle_root(), Some("abc123def"));
        assert_eq!(header.height, Some(800000));
    }

    #[test]
    fn test_chaintracks_api_response_null_value() {
        let json = r#"{"status": "success", "value": null}"#;
        let resp: ChainTracksApiResponse<ChainTracksHeaderResponse> =
            serde_json::from_str(json).unwrap();
        assert_eq!(resp.status, "success");
        assert!(resp.value.is_none());
    }

    #[test]
    fn test_chaintracks_api_response_error() {
        let json = r#"{
            "status": "error",
            "code": "ERR_INTERNAL",
            "description": "Something went wrong"
        }"#;
        let resp: ChainTracksApiResponse<ChainTracksHeaderResponse> =
            serde_json::from_str(json).unwrap();
        assert_eq!(resp.status, "error");
        assert_eq!(resp.code.as_deref(), Some("ERR_INTERNAL"));
        assert!(resp.value.is_none());
    }

    #[test]
    fn test_merkle_root_case_insensitive_comparison() {
        // Simulate what the code does: eq_ignore_ascii_case
        let lower = "abc123def456";
        let upper = "ABC123DEF456";
        let mixed = "Abc123Def456";
        assert!(lower.eq_ignore_ascii_case(upper));
        assert!(lower.eq_ignore_ascii_case(mixed));
        assert!(upper.eq_ignore_ascii_case(mixed));
    }

    // =========================================================================
    // One request's reads of roots (RootLedger), its calls counted by route
    // =========================================================================

    /// The root this stub's chain has at `height`.
    fn root(height: u32) -> String {
        format!("{height:064x}")
    }

    /// A source that counts what it is asked, by route.
    #[derive(Default)]
    struct Stub {
        /// It has the route that takes many.
        takes_many: bool,
        /// The single read, counted from 1, that it refuses, and every later one.
        refuses_from: Option<u32>,
        /// The heights it does not hold.
        absent: Vec<u32>,
        /// Every question of many heights fails.
        many_fails: bool,
        many: RefCell<Vec<usize>>,
        one: RefCell<Vec<u32>>,
    }

    impl Stub {
        fn with_route() -> Self {
            Stub {
                takes_many: true,
                ..Stub::default()
            }
        }
        /// (questions of many, single reads)
        fn calls(&self) -> (usize, usize) {
            (self.many.borrow().len(), self.one.borrow().len())
        }
    }

    impl RootSource for Stub {
        async fn many(&self, heights: &[u32]) -> std::result::Result<ManyRoots, String> {
            self.many.borrow_mut().push(heights.len());
            if !self.takes_many {
                return Ok(ManyRoots::NoRoute);
            }
            if self.many_fails {
                return Err("429".to_string());
            }
            let held = heights.iter().filter(|h| !self.absent.contains(h));
            Ok(ManyRoots::Held(held.map(|h| (*h, root(*h))).collect()))
        }
        async fn one(&self, height: u32) -> std::result::Result<Option<String>, String> {
            self.one.borrow_mut().push(height);
            let nth = self.one.borrow().len() as u32;
            if self.refuses_from.is_some_and(|n| nth >= n) {
                return Err("429".to_string());
            }
            Ok((!self.absent.contains(&height)).then(|| root(height)))
        }
    }

    fn ledger(source: Stub) -> RootLedger<Stub, Stub> {
        RootLedger::new(source, Some(Stub::default()))
    }

    /// Gather `heights`, then check each one's root, in order: how many were
    /// confirmed before the first with no answer.
    async fn confirm(ledger: &RootLedger<Stub, Stub>, heights: &[u32]) -> usize {
        ledger.gather(heights).await;
        for (n, h) in heights.iter().enumerate() {
            match ledger.is_valid_root_for_height(&root(*h), *h).await {
                Ok(held) => assert!(held, "height {h}"),
                Err(_) => return n,
            }
        }
        heights.len()
    }

    const FROM: u32 = 900_000;

    #[tokio::test]
    async fn three_hundred_heights_are_one_question() {
        let l = ledger(Stub::with_route());
        let heights: Vec<u32> = (FROM..FROM + 300).collect();
        assert_eq!(confirm(&l, &heights).await, 300);
        assert_eq!(l.source.calls(), (1, 0));
        // Asked again in the same request, nothing is asked of the service.
        assert_eq!(confirm(&l, &heights).await, 300);
        assert_eq!(l.source.calls(), (1, 0));
        assert_eq!(l.explorer.as_ref().unwrap().calls(), (0, 0));
    }

    #[tokio::test]
    async fn without_the_route_each_height_is_read_once() {
        let l = ledger(Stub::default());
        let heights: Vec<u32> = (FROM..FROM + 300).collect();
        assert_eq!(confirm(&l, &heights).await, 300);
        assert_eq!(confirm(&l, &heights).await, 300);
        // The route is looked for once a request.
        assert_eq!(l.source.calls(), (1, 300));
        let mut read = l.source.one.borrow().clone();
        read.dedup();
        assert_eq!(read, heights);
        assert_eq!(l.explorer.as_ref().unwrap().calls(), (0, 0));
    }

    #[tokio::test]
    async fn nothing_is_asked_past_a_refusal() {
        let l = RootLedger::new(
            Stub {
                refuses_from: Some(10),
                ..Stub::default()
            },
            Some(Stub {
                refuses_from: Some(1),
                ..Stub::default()
            }),
        );
        let heights: Vec<u32> = (FROM..FROM + 300).collect();
        assert_eq!(confirm(&l, &heights).await, 9);
        // Every other height is unanswered, and is not asked for.
        for h in &heights[9..] {
            assert!(l.is_valid_root_for_height(&root(*h), *h).await.is_err());
        }
        assert_eq!(l.source.calls(), (1, 10));
        assert_eq!(l.explorer.as_ref().unwrap().calls(), (0, 1));
    }

    #[tokio::test]
    async fn a_refused_question_is_the_last() {
        let l = ledger(Stub {
            takes_many: true,
            many_fails: true,
            ..Stub::default()
        });
        let heights: Vec<u32> = (FROM..FROM + 1_500).collect();
        // The explorer answers the first unanswered height, and no other.
        assert_eq!(confirm(&l, &heights).await, 1);
        assert_eq!(l.source.calls(), (1, 0));
        assert_eq!(l.explorer.as_ref().unwrap().calls(), (0, 1));
    }

    #[tokio::test]
    async fn a_question_names_a_thousand_heights_at_most_each_once() {
        let l = ledger(Stub::with_route());
        let twice: Vec<u32> = (FROM..FROM + 2_500).chain(FROM..FROM + 2_500).collect();
        l.gather(&twice).await;
        assert_eq!(*l.source.many.borrow(), [1_000, 1_000, 500]);
        // All of them are kept: none is asked again.
        assert_eq!(confirm(&l, &twice).await, 5_000);
        assert_eq!(l.source.calls(), (3, 0));
    }

    #[tokio::test]
    async fn one_height_is_one_read() {
        let l = ledger(Stub::with_route());
        assert_eq!(confirm(&l, &[FROM, FROM]).await, 2);
        assert_eq!(l.source.calls(), (0, 1));
    }

    #[tokio::test]
    async fn a_height_not_held_is_no_verdict_and_is_not_asked_twice() {
        for route in [true, false] {
            let l = RootLedger::new(
                Stub {
                    takes_many: route,
                    absent: vec![FROM, FROM + 1],
                    ..Stub::default()
                },
                Some(Stub {
                    absent: vec![FROM],
                    ..Stub::default()
                }),
            );
            l.gather(&[FROM, FROM + 1, FROM + 2]).await;
            for _ in 0..2 {
                for h in [FROM, FROM + 1] {
                    assert!(l.is_valid_root_for_height(&root(h), h).await.is_err());
                }
                let held = l.is_valid_root_for_height(&root(FROM + 2), FROM + 2).await;
                assert_eq!(held, Ok(true));
            }
            // The explorer is asked for the first of them alone.
            assert_eq!(*l.explorer.as_ref().unwrap().one.borrow(), [FROM]);
            assert_eq!(l.source.calls(), (1, if route { 0 } else { 3 }));
        }
    }

    #[tokio::test]
    async fn a_root_denied_is_an_answer_and_is_kept() {
        let l = ledger(Stub::with_route());
        l.gather(&[FROM, FROM + 1]).await;
        for _ in 0..2 {
            let denied = l.is_valid_root_for_height("ab", FROM).await;
            assert_eq!(denied, Ok(false));
        }
        let upper = root(FROM).to_ascii_uppercase();
        assert_eq!(l.is_valid_root_for_height(&upper, FROM).await, Ok(true));
        assert_eq!(l.source.calls(), (1, 0));
        assert_eq!(l.explorer.as_ref().unwrap().calls(), (0, 0));
    }

    /// BUG-005: a source that fails leaves its first unanswered height to the
    /// explorer, whose answer stands and is kept.
    #[tokio::test]
    async fn the_explorer_answers_the_first_height_the_source_leaves() {
        let l = ledger(Stub {
            refuses_from: Some(1),
            ..Stub::default()
        });
        for _ in 0..2 {
            assert_eq!(l.is_valid_root_for_height(&root(7), 7).await, Ok(true));
            assert_eq!(l.is_valid_root_for_height("ab", 7).await, Ok(false));
        }
        assert_eq!(l.source.calls(), (0, 1));
        assert_eq!(l.explorer.as_ref().unwrap().calls(), (0, 1));
    }

    #[test]
    fn an_answer_of_many_is_one_header_for_each_height_it_holds() {
        let genesis = "0100000000000000000000000000000000000000000000000000000000000000\
                       000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa\
                       4b1e5e4a29ab5f49ffff001d1dac2b7c";
        let of = |value: serde_json::Value| {
            let answer = serde_json::json!({ "status": "success", "value": value });
            roots_of(serde_json::from_value(answer).expect("the contract's shape"))
        };
        let element = |hex: &str| serde_json::json!({ "height": 0, "hex": hex });
        assert_eq!(
            of(serde_json::json!([element(genesis), element(genesis)])),
            Ok(HashMap::from([(
                0,
                "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b".to_string()
            )]))
        );
        assert_eq!(of(serde_json::json!([])), Ok(HashMap::new()));
        let other = genesis
            .replace("29ab5f49", "29ab5f48")
            .replace("3ba3", "3ba4");
        for broken in [
            serde_json::json!([element(&genesis[2..])]),
            serde_json::json!([element("")]),
            serde_json::json!([element(&genesis.repeat(2))]),
            serde_json::json!([element(genesis), element(&other)]),
            serde_json::Value::Null,
        ] {
            assert!(of(broken.clone()).is_err(), "{broken}");
        }
    }
}
