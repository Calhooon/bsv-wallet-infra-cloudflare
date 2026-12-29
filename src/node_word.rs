//! The node's word for a payment's scripts: the rules a payment door judges a
//! spend by. Every live door judges a payment's scripts under the node's
//! word of the spend's era.
//!
//! The word is the library's own: `ChainParams::word_for_input` with the
//! standard word, the word bsv-rs names for a live wallet door (its
//! `docs/CONTRACTS.md`). The transaction's flags follow the spend's era: the
//! mining tip plus one for an unmined spend, or with no tip the latest era the
//! parameters know. The two coin bits follow the coin's own proven height.
//! An unproven coin's era is an interval (`crate::coin_era`): from the
//! highest height its creator's own proven ancestry gives, to the spend's
//! era. Each era it can lie in is read, and the payment doors take it only
//! when every reading passes. A spend or a coin from before Genesis has no
//! word here, and a door refuses it.
//!
//! [`NodeWord::of_this_server`] is the one place this server builds it, and
//! the two budgets below are the only figures of the server's own in a
//! script's judgment. Both payment doors hand the word and the budgets to the
//! library's stream verifier ([`NodeWord::verifier`], run by
//! `crate::beef_at_rest::read_at_rest`), which resolves the word for each
//! input itself, and `processAction` judges what it sends by the same
//! judgment;
//! its one-input check, where it judges no input BEEF, asks the library's
//! one-input door under the same word and budgets
//! ([`NodeWord::input_rules`]).
//!
//! The mining tip is a header fact: the height of the header service's tip
//! and the median time past of the eleven headers that end at it, the median
//! by the library's own function. One read serves many payments: the tip is
//! held in the isolate's memory for [`TIP_LIFETIME_MS`] and ended sooner by
//! a newer header the server learns of ([`saw_header_at`]). The read is
//! bounded by [`TIP_READ_LIMIT_MS`], one read in flight serves every request
//! waiting on it, and a read that ends with no tip is not asked again for
//! [`TIP_SILENT_MS`]. A payment's tip is never below a height its own
//! checked proofs give ([`no_older_than`]). With no tip (the
//! header service silent, or fewer than eleven linked headers) a lock time
//! or a coinbase's maturity the verifier cannot settle is not judged: a
//! payment door refuses it as such, and `processAction` sends it.

use std::cell::RefCell;
use std::rc::Rc;

use bsv_sdk::block::{median_time_past, ChainParams, HeaderLink};
use bsv_sdk::script::{NotJudgedCause, ScriptFlags, ScriptResource, ScriptResourceLimit, Word};
use bsv_sdk::transaction::beef_stream::ChainTip;
use bsv_sdk::transaction::{AsyncStreamVerifier, InputRules, WorkBudget};

use crate::services::chaintracker::{HeaderService, TipHeaders, MEDIAN_SPAN};

/// The memory budget of a payment's scripts, in bytes per input, on the
/// interpreter's own count: one budget over all a run holds at once (both
/// stacks, each element's bytes plus a fixed per-element overhead, a step's
/// working memory and the scripts' own headers), every growth charged
/// before it happens. This server's figure for both payment doors: the
/// library's own figure where none is named, a quarter of a 128 MB
/// isolate's ceiling. A run that would pass it is not judged, and the
/// payment is refused as not judged.
pub const SCRIPT_MEMORY_BUDGET: usize = 32_000_000;

/// The work figure, in the library's units (`Spend::work_spent`: one per
/// opcode reached, plus each byte fed to a hash, plus each byte a signature
/// check reads, plus each byte written to a stack): 2^32 units. It is a
/// figure of this stack's, not a constant of the node's: a byte copied and
/// then hashed is two units, so it holds 2^31 bytes of both. It holds at
/// the doors for one input and for one transaction's total alike, so it is
/// one figure, named once and used for both bounds of
/// [`SCRIPT_WORK_BUDGET`]: the two cannot drift apart.
pub const SCRIPT_WORK_FIGURE: u64 = 1 << 32;

/// The work budget of a payment's scripts: the library's own type, with
/// [`SCRIPT_WORK_FIGURE`] for each input (stopped as it runs) and for each
/// unproven transaction's total (charged after each input, in order, by the
/// library's `WorkBudget::charge`). A run that would pass either is not
/// judged (`workBudget`), and the payment is refused as not judged: never
/// as invalid, never taken.
pub const SCRIPT_WORK_BUDGET: WorkBudget = WorkBudget::new()
    .with_per_input(Some(SCRIPT_WORK_FIGURE))
    .with_per_transaction(Some(SCRIPT_WORK_FIGURE));

/// The chain's parameters and the mining tip a payment is judged at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeWord {
    chain: ChainParams,
    tip: Option<ChainTip>,
}

/// The chain's parameters this server judges with: mainnet's (the server
/// reads mainnet's services alone), a coin proven before Genesis left not
/// judged, whatever its scripts say. The one place this server makes them:
/// the word ([`NodeWord`]) and the reading at rest (`crate::beef_at_rest`)
/// both take theirs here.
#[must_use]
pub fn chain_params() -> ChainParams {
    ChainParams::mainnet().with_pre_genesis_coins_not_judged(true)
}

impl NodeWord {
    /// This server's word: mainnet's parameters (the server reads mainnet's
    /// services alone) at the mining tip `headers` serves
    /// ([`mining_tip`]). Every payment door and `processAction`'s check
    /// take their word here.
    pub async fn of_this_server<H: HeaderService>(headers: Option<&H>) -> Self {
        Self::at(match headers {
            Some(h) => mining_tip(h, now_ms).await,
            None => None,
        })
    }

    /// This server's parameters ([`chain_params`]) at `tip`.
    #[must_use]
    pub fn at(tip: Option<ChainTip>) -> Self {
        Self {
            chain: chain_params(),
            tip,
        }
    }

    /// The chain's parameters.
    #[must_use]
    pub fn chain(&self) -> &ChainParams {
        &self.chain
    }

    /// The mining tip, if one is named.
    #[must_use]
    pub fn tip(&self) -> Option<ChainTip> {
        self.tip
    }

    /// The library's stream verifier under this word and the budgets: the
    /// chain's parameters (the library resolves the standard word of the
    /// spend's era and each coin's from them, and from the tracker's tip), the
    /// memory budget, and both bounds of the work budget (an input's and an
    /// unproven transaction's total), each named here.
    #[must_use]
    pub fn verifier(&self) -> AsyncStreamVerifier {
        let mut verifier = AsyncStreamVerifier::new(None)
            .with_chain_params(self.chain.clone())
            .with_work_budget(SCRIPT_WORK_BUDGET.per_input)
            .with_transaction_work_budget(SCRIPT_WORK_BUDGET.per_transaction);
        verifier.set_memory_limit(Some(SCRIPT_MEMORY_BUDGET));
        verifier
    }

    /// The library's one-input door's rules for an input whose coin was
    /// proven at `source_height` (`None`: unproven, or not known): the word
    /// [`Self::for_input`] resolves, the memory budget and the work budget's
    /// per-input bound. The transaction's total is the caller's to charge,
    /// with [`SCRIPT_WORK_BUDGET`]'s `charge`, once per input in order.
    ///
    /// # Errors
    /// [`NotJudged`]: the library's [`NotJudgedCause`], as
    /// [`Self::for_input`]'s, or a word its door does not take.
    pub fn input_rules(&self, source_height: Option<u32>) -> Result<InputRules, NotJudged> {
        let word = self
            .for_input(source_height)
            .map_err(|c| NotJudged::of(&c))?;
        let rules = InputRules::under(word).map_err(|e| NotJudged {
            cause: OTHER,
            detail: e.to_string(),
        })?;
        let rules = rules.with_memory_limit(SCRIPT_MEMORY_BUDGET);
        Ok(match SCRIPT_WORK_BUDGET.per_input {
            Some(units) => rules.with_work_limit(units),
            None => rules,
        })
    }

    /// The word for one input of an unmined spend whose coin was proven at
    /// `source_height` (`None`: an unproven coin).
    ///
    /// # Errors
    /// The library's [`NotJudgedCause`]: a spend or a coin before Genesis, or
    /// a tip with no next height.
    pub fn for_input(&self, source_height: Option<u32>) -> Result<ScriptFlags, NotJudgedCause> {
        let spend_height = match self.tip {
            Some(tip) => Some(
                tip.height
                    .checked_add(1)
                    .ok_or(NotJudgedCause::TipHeightOverflow { tip: tip.height })?,
            ),
            None => None,
        };
        self.chain
            .word_for_input(Word::Standard, spend_height, source_height)
    }
}

// =============================================================================
// The mining tip
// =============================================================================

/// How long a tip read from the header service is held, in milliseconds: one
/// minute, the header service's own ingest interval. A held tip lags the
/// chain by at most this, and a lagging tip judges a lock time and a
/// coinbase's depth more strictly, never less. The value ends sooner when
/// the server learns of a header above it ([`saw_header_at`]); past this
/// age it is never used. A judgment never uses a tip below the highest
/// height the payment itself proves ([`no_older_than`]).
pub const TIP_LIFETIME_MS: i64 = 60_000;

/// The time limit of one read of the tip, in milliseconds: both calls to the
/// header service together, raced against a delay as the broadcaster's
/// client races its own (`crate::services::chaintracker`). Past it there is
/// no tip: what only a tip settles (a lock time, a coinbase's depth) is not
/// judged (`needsTip`), and every other payment is judged as with a tip.
pub const TIP_READ_LIMIT_MS: u64 = 1_500;

/// How long a failed or timed-out read of the tip is remembered, in
/// milliseconds: in that time no payment asks again and each is judged with
/// no tip, so a silent header service costs the first payment the time limit
/// and the next ones nothing. Only the fact "no answer just now" is kept,
/// never a stale tip.
pub const TIP_SILENT_MS: i64 = 10_000;

thread_local! {
    /// The tip held in this isolate, and when it was read (ms since epoch).
    static HELD_TIP: RefCell<Option<(ChainTip, i64)>> = const { RefCell::new(None) };
    /// When the last read failed or timed out (ms since epoch).
    static SILENT_SINCE: RefCell<Option<i64>> = const { RefCell::new(None) };
    /// The read in flight in this isolate, which every request waiting on a
    /// tip shares.
    static READING: RefCell<Option<Rc<RefCell<Reading>>>> = const { RefCell::new(None) };
    /// The highest height this isolate has seen confirmed: a root the
    /// header client checked, or a tip it read.
    static SEEN: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// How many reads of the tip this isolate has begun: each read's place
    /// in the order reads begin, whatever the clock says.
    static BEGUN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// The place of the newest read that has answered: only a read begun
    /// after it changes the held tip or the silence.
    static ANSWERED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How often a request waiting on another request's read looks for its
/// answer, in milliseconds. Each request waits on its own timer: a request
/// is never woken by another's, which the Worker runtime does not allow.
const TIP_WAIT_STEP_MS: u64 = 10;

/// A read of the tip in flight: when it began, and its answer once it is in.
struct Reading {
    started: i64,
    answer: Option<Option<ChainTip>>,
}

/// The reader's hold on the read in flight: its answer goes to every
/// request waiting on it, and a read abandoned (its request ended) answers
/// them no tip.
struct Reader(Rc<RefCell<Reading>>);

impl Reader {
    fn answer(&self, tip: Option<ChainTip>) {
        self.0.borrow_mut().answer = Some(tip);
        READING.with(|r| {
            let mut r = r.borrow_mut();
            if r.as_ref().is_some_and(|ours| Rc::ptr_eq(ours, &self.0)) {
                *r = None;
            }
        });
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        if self.0.borrow().answer.is_none() {
            self.answer(None);
        }
    }
}

/// A pause of `ms` on this request's own timer.
#[cfg(target_arch = "wasm32")]
async fn pause(ms: u64) {
    worker::Delay::from(std::time::Duration::from_millis(ms)).await;
}

/// Outside the Worker, a pause yields once to the other tasks.
#[cfg(not(target_arch = "wasm32"))]
async fn pause(_ms: u64) {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    struct Yield(bool);
    impl Future for Yield {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.0 {
                return Poll::Ready(());
            }
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
    Yield(false).await;
}

/// Milliseconds since the epoch.
#[must_use]
pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// The invalidation of the held tip: a header at `height` above it, which the
/// server has learned of (a root the header client confirmed), ends it, and
/// the height is the highest seen if it is above it ([`mining_tip`] never
/// holds a tip below that).
pub fn saw_header_at(height: u32) {
    SEEN.with(|seen| seen.set(seen.get().max(height)));
    HELD_TIP.with(|held| {
        let mut held = held.borrow_mut();
        if held.is_some_and(|(tip, _)| height > tip.height) {
            *held = None;
        }
    });
}

/// Forget the held tip and a remembered silence (a test's fresh isolate).
pub fn forget_tip() {
    HELD_TIP.with(|held| *held.borrow_mut() = None);
    SEEN.with(|seen| seen.set(0));
    SILENT_SINCE.with(|s| *s.borrow_mut() = None);
    ANSWERED.with(|a| a.set(0));
}

/// `tip`, never below `highest`, the highest checked height a payment
/// proves: the header service holds a block there, so the chain's tip is at
/// least that high. The median time past stays the tip's (an older one
/// judges a time lock more strictly, never less). No tip stays none.
#[must_use]
pub fn no_older_than(tip: Option<ChainTip>, highest: Option<u32>) -> Option<ChainTip> {
    match (tip, highest) {
        (Some(t), Some(h)) if h > t.height => {
            let mut lifted = t;
            lifted.height = h;
            Some(lifted)
        }
        _ => tip,
    }
}

/// The mining tip at `clock`'s time (ms): the held one while it is younger than
/// [`TIP_LIFETIME_MS`]; none while a failed read is younger than
/// [`TIP_SILENT_MS`]; else the read in flight, which every request waiting
/// on it shares for at most [`TIP_READ_LIMIT_MS`] by `clock`, or one read
/// of `headers` (two calls, bounded by [`TIP_READ_LIMIT_MS`] where they are
/// made). A read in flight longer than twice the limit is not waited on
/// (its request may have ended without answering). `None` when the header
/// service does not answer or its headers do not make a tip ([`tip_of`]).
/// A failed read's silence is counted from when it ended. Only a read begun
/// after the newest read to answer, in the order reads begin whatever the
/// clock says, changes the held tip or the silence: a read that ends late
/// changes neither, and a read begun after the clock steps backward
/// replaces the tip held before. A tip is never
/// below the highest height this isolate has seen confirmed
/// ([`saw_header_at`]): a read that answers below it (one begun before a
/// newer root was checked) is not held, and its answer is lifted to that
/// height for the payments in hand, as a payment's own proofs lift its tip
/// ([`no_older_than`]).
pub async fn mining_tip<H: HeaderService>(
    headers: &H,
    clock: impl Fn() -> i64,
) -> Option<ChainTip> {
    let now = clock();
    let held = HELD_TIP.with(|held| *held.borrow());
    if let Some((tip, at)) = held {
        if (0..TIP_LIFETIME_MS).contains(&(now - at)) {
            return Some(tip);
        }
    }
    let silent = SILENT_SINCE.with(|s| *s.borrow());
    if silent.is_some_and(|at| (0..TIP_SILENT_MS).contains(&(now - at))) {
        return None;
    }
    let fresh = |r: &Rc<RefCell<Reading>>| now - r.borrow().started < 2 * TIP_READ_LIMIT_MS as i64;
    let in_flight = READING.with(|r| r.borrow().clone()).filter(fresh);
    if let Some(reading) = in_flight {
        loop {
            if let Some(tip) = reading.borrow().answer {
                return tip;
            }
            if clock() - now >= TIP_READ_LIMIT_MS as i64 {
                return None;
            }
            pause(TIP_WAIT_STEP_MS).await;
        }
    }
    let place = BEGUN.with(|b| {
        b.set(b.get() + 1);
        b.get()
    });
    let reader = Reader(Rc::new(RefCell::new(Reading {
        started: now,
        answer: None,
    })));
    READING.with(|r| *r.borrow_mut() = Some(reader.0.clone()));
    let read = headers.tip_headers().await.ok().and_then(|t| tip_of(&t));
    let seen = SEEN.with(std::cell::Cell::get);
    // A read that began before the newest one to answer changes nothing
    // held: neither the tip that read holds nor its silence.
    let newest = ANSWERED.with(|a| {
        let newest = place > a.get();
        if newest {
            a.set(place);
        }
        newest
    });
    if newest {
        let current = read.filter(|t| t.height >= seen);
        HELD_TIP.with(|held| *held.borrow_mut() = current.map(|tip| (tip, now)));
        if let Some(t) = current {
            SEEN.with(|s| s.set(s.get().max(t.height)));
        }
        let ended = clock();
        SILENT_SINCE.with(|s| *s.borrow_mut() = if read.is_none() { Some(ended) } else { None });
    }
    let tip = no_older_than(read, (seen > 0).then_some(seen));
    reader.answer(tip);
    tip
}

/// The tip the header service's headers make: eleven headers, each linked to
/// the one before by its hash, the last the tip's own; its height, and the
/// median time past of the eleven by the library (`median_time_past`).
/// `None` for anything less.
#[must_use]
pub fn tip_of(t: &TipHeaders) -> Option<ChainTip> {
    if t.headers.len() != MEDIAN_SPAN as usize {
        return None;
    }
    let linked = t.headers.windows(2).all(|w| w[1].prev_hash == w[0].hash());
    let last = t.headers.last()?;
    if !linked || !last.id().eq_ignore_ascii_case(&t.hash) {
        return None;
    }
    let from = t.height.checked_sub(MEDIAN_SPAN - 1)?;
    let links: Vec<HeaderLink> = t
        .headers
        .iter()
        .zip(from..)
        .map(|(h, height)| HeaderLink {
            height,
            time: h.time,
            bits: h.bits,
        })
        .collect();
    let mtp = median_time_past(&links[..], t.height).ok()?;
    Some(ChainTip::new(t.height, u32::try_from(mtp).ok()?))
}

/// A spend this server did not judge: never "the script failed", never an
/// acceptance. `cause` is the word a caller reads in the refusal's
/// `data.cause`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotJudged {
    pub cause: &'static str,
    pub detail: String,
}

/// `data.cause` of a coin or a spend from before Genesis.
pub const BEFORE_GENESIS: &str = "beforeGenesis";
/// `data.cause` of a run that would pass either bound of [`SCRIPT_WORK_BUDGET`].
pub const WORK_BUDGET: &str = "workBudget";
/// `data.cause` of a run that would pass [`SCRIPT_MEMORY_BUDGET`].
pub const MEMORY_BUDGET: &str = "memoryBudget";
/// `data.cause` of a lock time or a coinbase's maturity, which only a mining
/// tip judges, when the header service gave none.
pub const NEEDS_TIP: &str = "needsTip";
/// `data.cause` of any other reason the library gives.
pub const OTHER: &str = "other";

impl NotJudged {
    /// The library's cause, with its word. The text of an unsettled era and
    /// of a transaction's total work is this server's sentence; any other
    /// cause's is the library's.
    #[must_use]
    pub fn of(cause: &NotJudgedCause) -> Self {
        let word = match cause {
            NotJudgedCause::PreGenesisCoin { .. } | NotJudgedCause::PreGenesisSpend { .. } => {
                BEFORE_GENESIS
            }
            NotJudgedCause::WorkBudgetExceeded { .. }
            | NotJudgedCause::TransactionWorkBudgetExceeded { .. } => WORK_BUDGET,
            // The library's finding that the eras an unproven coin's height
            // can lie in read it differently: the same finding as this
            // server's own (`crate::coin_era`), so the same word.
            NotJudgedCause::CoinEraUnsettled { .. } => crate::coin_era::COIN_ERA_UNSETTLED,
            _ => OTHER,
        };
        Self {
            cause: word,
            detail: match cause {
                NotJudgedCause::CoinEraUnsettled { .. } => {
                    crate::coin_era::COIN_ERA_UNSETTLED_TEXT.to_string()
                }
                NotJudgedCause::TransactionWorkBudgetExceeded { limit, total, .. } => format!(
                    "judging the transaction exceeded transaction work budget {limit} units \
                     after {total} units of work"
                ),
                _ => cause.to_string(),
            },
        }
    }

    /// A local budget the interpreter stopped at, with its word.
    #[must_use]
    pub fn of_budget(limit: Option<ScriptResourceLimit>, detail: String) -> Self {
        let word = match limit.map(|l| l.resource) {
            Some(ScriptResource::Work) => WORK_BUDGET,
            Some(_) => MEMORY_BUDGET,
            None => OTHER,
        };
        Self {
            cause: word,
            detail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::chaintracker::{headers_of_hex, FallbackChainTracker, HeaderProvider};
    use bsv_sdk::block::BlockHeader;
    use std::cell::Cell;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    const H: u32 = 950_000;

    /// Eleven linked headers ending at `H`, times 100..110 apart from
    /// `shuffle`d order; the tip's hash.
    fn chain(times: [u32; 11]) -> TipHeaders {
        let mut prev = [0u8; 32];
        let mut headers = Vec::new();
        for (k, time) in times.into_iter().enumerate() {
            let h = BlockHeader {
                version: 1,
                prev_hash: prev,
                merkle_root: [k as u8; 32],
                time,
                bits: 0x1d00_ffff,
                nonce: 0,
            };
            prev = h.hash();
            headers.push(h);
        }
        TipHeaders {
            height: H,
            hash: headers.last().unwrap().id(),
            headers,
        }
    }

    /// A header service that serves `answer` and counts the asks.
    struct Served {
        answer: Option<TipHeaders>,
        asked: Cell<u32>,
    }

    impl HeaderService for Served {
        async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
            Ok(true)
        }
        async fn tip_headers(&self) -> Result<TipHeaders, String> {
            self.asked.set(self.asked.get() + 1);
            self.answer.clone().ok_or_else(|| "silent".to_string())
        }
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn the_tip_is_the_height_and_the_median_of_eleven_headers() {
        // Times out of order: the median of the eleven, not the tip's own.
        let t = chain([7, 1, 9, 3, 11, 5, 2, 10, 4, 8, 6]);
        assert_eq!(tip_of(&t), Some(ChainTip::new(H, 6)));
    }

    #[test]
    fn fewer_than_eleven_or_unlinked_headers_make_no_tip() {
        let mut short = chain([1; 11]);
        short.headers.remove(0);
        assert_eq!(tip_of(&short), None);
        let mut broken = chain([1; 11]);
        broken.headers[5].nonce = 1;
        assert_eq!(tip_of(&broken), None);
        let mut other = chain([1; 11]);
        other.hash = "00".repeat(32);
        assert_eq!(tip_of(&other), None);
        assert!(headers_of_hex(&"00".repeat(79)).is_err());
    }

    #[test]
    fn one_read_serves_its_lifetime_and_a_newer_header_ends_it() {
        forget_tip();
        let served = Served {
            answer: Some(chain([5; 11])),
            asked: Cell::new(0),
        };
        let at = 1_000_000;
        assert_eq!(
            block_on(mining_tip(&served, || at)),
            Some(ChainTip::new(H, 5))
        );
        assert_eq!(
            block_on(mining_tip(&served, || at + TIP_LIFETIME_MS - 1)),
            Some(ChainTip::new(H, 5))
        );
        assert_eq!(served.asked.get(), 1, "a warm tip asks nothing");
        // Past its lifetime the tip is read again.
        block_on(mining_tip(&served, || at + TIP_LIFETIME_MS));
        assert_eq!(served.asked.get(), 2);
        // A header at the tip's height does not end it; one above does.
        saw_header_at(H);
        block_on(mining_tip(&served, || at + TIP_LIFETIME_MS + 1));
        assert_eq!(served.asked.get(), 2);
        saw_header_at(H + 1);
        block_on(mining_tip(&served, || at + TIP_LIFETIME_MS + 2));
        assert_eq!(served.asked.get(), 3);
        forget_tip();
    }

    #[test]
    fn a_silent_header_service_leaves_no_tip_and_never_a_stale_one() {
        forget_tip();
        let good = Served {
            answer: Some(chain([5; 11])),
            asked: Cell::new(0),
        };
        let silent = Served {
            answer: None,
            asked: Cell::new(0),
        };
        assert!(block_on(mining_tip(&good, || 0)).is_some());
        // Past the lifetime, a silent service: no tip, not the old one.
        let failed_at = TIP_LIFETIME_MS;
        assert_eq!(block_on(mining_tip(&silent, || failed_at)), None);
        // The silence is remembered: no payment asks again within it.
        assert_eq!(block_on(mining_tip(&silent, || failed_at + 1)), None);
        assert_eq!(
            block_on(mining_tip(&good, || failed_at + TIP_SILENT_MS - 1)),
            None
        );
        assert_eq!((silent.asked.get(), good.asked.get()), (1, 1));
        // Past it, the service is asked again, and its tip returns.
        assert!(block_on(mining_tip(&good, || failed_at + TIP_SILENT_MS)).is_some());
        assert_eq!(good.asked.get(), 2);
        forget_tip();
    }

    /// A header service whose answer waits until released.
    struct Held {
        answer: TipHeaders,
        asked: Cell<u32>,
        open: std::rc::Rc<Cell<bool>>,
    }

    struct Until(std::rc::Rc<Cell<bool>>);

    impl Future for Until {
        type Output = ();
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.0.get() {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    impl HeaderService for Held {
        async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
            Ok(true)
        }
        async fn tip_headers(&self) -> Result<TipHeaders, String> {
            self.asked.set(self.asked.get() + 1);
            Until(self.open.clone()).await;
            Ok(self.answer.clone())
        }
    }

    #[test]
    fn one_read_in_flight_serves_every_request_waiting_on_it() {
        forget_tip();
        let open = std::rc::Rc::new(Cell::new(false));
        let held = Held {
            answer: chain([5; 11]),
            asked: Cell::new(0),
            open: open.clone(),
        };
        let tips = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let first = mining_tip(&held, || 0);
                let second = mining_tip(&held, || 1);
                let third = mining_tip(&held, || 2);
                let release = async {
                    open.set(true);
                };
                let (a, b, c, ()) = futures_util::join!(first, second, third, release);
                [a, b, c]
            });
        assert_eq!(held.asked.get(), 1, "one read, three requests");
        assert!(tips.iter().all(|t| *t == Some(ChainTip::new(H, 5))));
        forget_tip();
    }

    /// A read begun before a newer root is checked, answering after it with
    /// the older tip: the older tip is not held, and the payment in hand,
    /// and the next one, meet a tip at the newer height.
    #[test]
    fn a_read_that_answers_below_a_height_seen_is_not_held() {
        forget_tip();
        let open = std::rc::Rc::new(Cell::new(false));
        let held = Held {
            answer: chain([5; 11]),
            asked: Cell::new(0),
            open: open.clone(),
        };
        let first = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let read = mining_tip(&held, || 0);
                let newer_root = async {
                    saw_header_at(H + 1);
                    open.set(true);
                };
                futures_util::join!(read, newer_root).0
            });
        assert_eq!(first.map(|t| t.height), Some(H + 1), "the payment in hand");
        let next = block_on(mining_tip(&held, || 1_000));
        assert_eq!(next.map(|t| t.height), Some(H + 1), "the next payment");
        assert_eq!(held.asked.get(), 2, "the older tip was not held");
        forget_tip();
    }

    /// A header service whose first read waits until released and then
    /// fails; every later read answers at once.
    struct LateFailure {
        answer: TipHeaders,
        asked: Cell<u32>,
        open: std::rc::Rc<Cell<bool>>,
    }

    impl HeaderService for LateFailure {
        async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
            Ok(true)
        }
        async fn tip_headers(&self) -> Result<TipHeaders, String> {
            self.asked.set(self.asked.get() + 1);
            if self.asked.get() == 1 {
                Until(self.open.clone()).await;
                return Err("no answer".to_string());
            }
            Ok(self.answer.clone())
        }
    }

    /// A read that fails after a newer read has answered changes nothing
    /// held: the newer tip stays held and no silence begins.
    #[test]
    fn a_read_that_fails_late_leaves_a_newer_tip_held() {
        forget_tip();
        let open = std::rc::Rc::new(Cell::new(false));
        let late = LateFailure {
            answer: chain([5; 11]),
            asked: Cell::new(0),
            open: open.clone(),
        };
        let past = 2 * TIP_READ_LIMIT_MS as i64 + 500;
        let (old, newer) = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let old = mining_tip(&late, || 0);
                let newer = async {
                    let tip = mining_tip(&late, || past).await;
                    open.set(true);
                    tip
                };
                futures_util::join!(old, newer)
            });
        assert_eq!(old, None, "the late read has no tip");
        assert_eq!(newer, Some(ChainTip::new(H, 5)));
        let next = block_on(mining_tip(&late, || past + 100));
        assert_eq!(next, Some(ChainTip::new(H, 5)), "the newer tip is held");
        assert_eq!(late.asked.get(), 2, "nothing asked again");
        forget_tip();
    }

    /// A clock that steps backward holds no older answer: a tip held at
    /// one time, the clock set back half an hour, a newer tip read then is
    /// the one held, and once the clock passes the first time again the
    /// older tip is not answered.
    #[test]
    fn a_clock_that_steps_backward_holds_no_older_tip() {
        forget_tip();
        let first = Served {
            answer: Some(chain([5; 11])),
            asked: Cell::new(0),
        };
        let newer = Served {
            answer: Some(chain([7; 11])),
            asked: Cell::new(0),
        };
        let t = 10_000_000;
        assert_eq!(
            block_on(mining_tip(&first, || t)),
            Some(ChainTip::new(H, 5))
        );
        let back = t - 1_800_000;
        assert_eq!(
            block_on(mining_tip(&newer, || back)),
            Some(ChainTip::new(H, 7))
        );
        assert_eq!(
            block_on(mining_tip(&newer, || back + 100)),
            Some(ChainTip::new(H, 7)),
            "the newer tip is held"
        );
        let asked = newer.asked.get();
        assert_eq!(
            block_on(mining_tip(&newer, || t + 10)),
            Some(ChainTip::new(H, 7)),
            "the older tip is not answered"
        );
        println!(
            "reads of the newer service: {asked} then {}",
            newer.asked.get()
        );
        forget_tip();
    }

    /// A header service whose answer comes after `polls` polls.
    struct Slow {
        answer: TipHeaders,
        polls: Cell<u32>,
    }

    struct After<'a>(&'a Cell<u32>);

    impl Future for After<'_> {
        type Output = ();
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.0.get() == 0 {
                return Poll::Ready(());
            }
            self.0.set(self.0.get() - 1);
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    impl HeaderService for Slow {
        async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
            Ok(true)
        }
        async fn tip_headers(&self) -> Result<TipHeaders, String> {
            After(&self.polls).await;
            Ok(self.answer.clone())
        }
    }

    /// The wait on another request's read is bounded by the clock: a waiter
    /// whose clock has not passed the limit keeps waiting however many times
    /// its timer fires, and one whose clock has passed it stops.
    #[test]
    fn the_wait_on_a_read_in_flight_is_bounded_by_the_clock() {
        let run = |step: i64| {
            forget_tip();
            let slow = Slow {
                answer: chain([5; 11]),
                polls: Cell::new(400),
            };
            let ticks = Cell::new(0i64);
            let tip = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(async {
                    let reader = mining_tip(&slow, || 0);
                    let waiter = mining_tip(&slow, || {
                        ticks.set(ticks.get() + 1);
                        ticks.get() * step
                    });
                    futures_util::join!(reader, waiter).1
                });
            forget_tip();
            tip
        };
        // A millisecond of clock a timer step: 400 steps are 400 ms, inside
        // the limit; the waiter has the reader's tip.
        assert_eq!(run(1), Some(ChainTip::new(H, 5)));
        // A hundred milliseconds a step: past the limit in sixteen steps.
        assert_eq!(run(100), None);
    }

    #[test]
    fn a_tip_is_never_below_a_height_the_payment_proves() {
        let tip = Some(ChainTip::new(H, 5));
        assert_eq!(
            no_older_than(tip, Some(H + 1)).map(|t| t.height),
            Some(H + 1)
        );
        assert_eq!(
            no_older_than(tip, Some(H + 1)).map(|t| t.median_time_past),
            Some(5)
        );
        assert_eq!(no_older_than(tip, Some(H - 1)), tip);
        assert_eq!(no_older_than(tip, None), tip);
        assert_eq!(no_older_than(None, Some(H)), None);
    }

    #[test]
    fn no_explorer_is_asked_for_a_tip() {
        // With no header service named, the explorer client serves no tip,
        // and nothing is fetched (a fetch would fail outside the Worker).
        let woc = crate::services::chaintracker::build_header_provider(None, None);
        assert!(matches!(woc, HeaderProvider::Woc(..)));
        assert!(block_on(woc.tip_headers()).is_err());
        // Behind a header service, the explorer is not asked when it fails.
        let behind = FallbackChainTracker::new(Served {
            answer: None,
            asked: Cell::new(0),
        });
        assert_eq!(block_on(behind.tip_headers()), Err("silent".to_string()));
        forget_tip();
        assert_eq!(block_on(NodeWord::of_this_server(Some(&woc))).tip(), None);
        assert_eq!(
            block_on(NodeWord::of_this_server::<HeaderProvider>(None)).tip(),
            None
        );
    }

    /// Every parameters value a judgment reads is [`chain_params`]'s: no
    /// other line of this server's source makes one.
    #[test]
    fn the_chains_parameters_are_made_in_one_place() {
        fn lines(dir: &std::path::Path, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let at = entry.unwrap().path();
                if at.is_dir() {
                    lines(&at, found);
                } else {
                    let text = std::fs::read_to_string(&at).unwrap();
                    let made = concat!("ChainParams", "::");
                    found.extend(
                        text.lines()
                            .filter(|l| l.contains(made) && !l.trim_start().starts_with("//"))
                            .map(|l| l.trim().to_string()),
                    );
                }
            }
        }
        let mut found = Vec::new();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        lines(&src, &mut found);
        assert_eq!(
            found,
            [concat!(
                "ChainParams",
                "::mainnet().with_pre_genesis_coins_not_judged(true)"
            )]
        );
        assert!(NodeWord::at(None).chain().pre_genesis_coins_not_judged);
    }

    #[test]
    fn with_no_tip_a_spend_takes_the_latest_era() {
        let word = NodeWord::at(None);
        let after = word.for_input(None).unwrap();
        assert!(after.contains(ScriptFlags::CHRONICLE));
        assert!(after.contains(ScriptFlags::UTXO_AFTER_CHRONICLE));
        let old_coin = word.for_input(Some(900_000)).unwrap();
        assert!(old_coin.contains(ScriptFlags::CHRONICLE));
        assert!(!old_coin.contains(ScriptFlags::UTXO_AFTER_CHRONICLE));
        assert!(word.for_input(Some(620_537)).is_err());
    }

    #[test]
    fn a_tip_names_the_spends_era() {
        let before = NodeWord::at(Some(ChainTip::new(943_814, 0)));
        assert!(!before
            .for_input(None)
            .unwrap()
            .contains(ScriptFlags::CHRONICLE));
        let at = NodeWord::at(Some(ChainTip::new(943_815, 0)));
        assert!(at.for_input(None).unwrap().contains(ScriptFlags::CHRONICLE));
        assert!(NodeWord::at(Some(ChainTip::new(620_536, 0)))
            .for_input(None)
            .is_err());
    }
}
