//! `internalizeAction` from bytes at rest (NL-7, the no-limits program).
//!
//! Beside the inline `tx`, the method takes a reference to an AtomicBEEF that
//! rests in an R2 bucket this Worker is bound to:
//!
//! ```json
//! { "beefAtRest": { "r2Key": "<key>", "size": 6200098, "etag": "<etag>",
//!                   "bucket": "bsv-messagebox-beefs" },
//!   "outputs": [..], "description": "..", "labels": [..] }
//! ```
//!
//! The inline door holds the BEEF many times over before its first D1 call
//! (the body, the parsed argument, its clone, the decoded bytes, the parsed
//! `Beef` and its clone): `tests/inline_beef_witness.rs` measures 275 MiB for a
//! 100,000-link payment of 6.2 MB, so the relay holds a fee over 8 MiB in its
//! ledger and never hands it over (rust-message-box `src/handoff.rs:350-356`).
//! Here the object is held to the reference (bucket, etag, size), read as its
//! body stream (`object.body().stream()`, never `bytes()`), and verified by
//! bsv-rs's `AsyncStreamVerifier` with the scripts, one element in hand
//! (`src/transaction/beef_stream/`). Beside it a second decoder
//! sees the same chunks and keeps the one thing the storage needs, the
//! subject transaction, and the place of each BUMP. Each root the reading
//! returns is then asked of the header service, as the inline path asks it
//! (`storage/beef_verification.rs`); a root not carried is refused at its
//! BUMP's offset, a lookup that fails is neither an acceptance nor a refusal.
//! A refusal names the offset and the kind (one of bsv-rs's nineteen) or the
//! refused spend.
//!
//! The reference is honoured only for the caller the object names (NL-7c):
//! the relay writes the recipient's identity key on every object it spools as
//! the custom metadata `recipient-identity-key`, and the object's head is held
//! to the signed-in caller's identity key before the body is asked for. A
//! missing or different key is refused by reason, with no body read and no
//! copy. An abuse bound (a caller reads its own payments and nothing else),
//! never a size.

use std::collections::HashMap;
use std::io;

use bsv_sdk::transaction::beef_stream::SpendRefusal;
use bsv_sdk::transaction::beef_stream::{
    display_hex, AsyncVerifyError, ChainTip, Hash32, Step, TxBody,
};
use bsv_sdk::transaction::{
    AsyncByteSource, BeefDecoder, ChainTracker, ChainTrackerError, Element, Verdict,
};
use bsv_sdk::wallet::InternalizeActionArgs;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::coin_era;
use crate::error::Error;
use crate::node_word::{self, NodeWord};
use crate::services::chaintracker::HeaderService;

/// Whether the door takes a subject as proven by the BUMP its entry names
/// (`bump_named`): a transaction of exactly 64 bytes is never taken as proven
/// by a merkle path: the library judges it as an unproven transaction, and so
/// does this door. Both forms of `internalizeAction` ask it, the inline and
/// the at-rest.
pub fn bump_proves_subject(raw_tx: &[u8], bump_named: bool) -> bool {
    bump_named && raw_tx.len() != 64
}

// =============================================================================
// The argument
// =============================================================================

/// A reference to an AtomicBEEF at rest in R2: the object at `r2_key` in
/// `bucket`, of `size` bytes, as uploaded with `etag`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BeefAtRest {
    pub r2_key: String,
    pub size: u64,
    pub etag: String,
    pub bucket: String,
}

/// The arguments of `internalizeAction`: the BEEF inline, or a reference to it
/// at rest beside the rest of the arguments (whose `tx` is then empty).
#[derive(Debug, Clone)]
pub enum InternalizeParams {
    Inline(InternalizeActionArgs),
    AtRest {
        reference: BeefAtRest,
        args: InternalizeActionArgs,
    },
}

/// A byte field as a caller writes it on the wire, read in both forms: an
/// array of numbers (the reference's portable JSON, as every BRC-100 wallet
/// writes it) or a hex text (this server's older callers). An element that
/// is not an integer from 0 to 255 is refused, never cut to a byte or left
/// out.
pub fn wire_bytes(field: &str, value: &Value) -> Result<Vec<u8>, Error> {
    match value {
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(at, item)| {
                item.as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| {
                        Error::ValidationError(format!(
                            "{field}: element {at} is not a byte (an integer from 0 to 255)"
                        ))
                    })
            })
            .collect(),
        // The hex reader's own words, as the typed read said them.
        Value::String(text) => hex::decode(text).map_err(|e| Error::ValidationError(e.to_string())),
        _ => Err(Error::ValidationError(format!(
            "{field}: expected an array of bytes or a hex text"
        ))),
    }
}

/// A member of a call's arguments, which a caller writes named (an object's
/// member) or positional (an array in the type's field order, `at` its
/// place).
pub(crate) fn member_mut<'a>(args: &'a mut Value, name: &str, at: usize) -> Option<&'a mut Value> {
    match args {
        Value::Object(members) => members.get_mut(name),
        Value::Array(places) => places.get_mut(at),
        _ => None,
    }
}

/// The members of one of `internalizeAction`'s outputs, in the type's field order.
const OUTPUT_MEMBERS: [&str; 4] = [
    "outputIndex",
    "protocol",
    "paymentRemittance",
    "insertionRemittance",
];

/// The typed arguments of what is left once the BEEF is taken out: the
/// library's type reads `tx` as an array alone, so it is handed an empty one
/// and the bytes read by [`wire_bytes`] are put in after.
///
/// A remittance member written as `null` is read as an absent one, as this
/// server has always read it (`docs/DIVERGENCES.md`): the library's type
/// refuses it, as the reference's validation does.
fn typed_args(mut args_val: Value, tx: Vec<u8>) -> Result<InternalizeActionArgs, Error> {
    match &mut args_val {
        Value::Object(args) => {
            args.insert("tx".to_string(), Value::Array(Vec::new()));
        }
        Value::Array(places) => {
            if let Some(place) = places.first_mut() {
                *place = Value::Array(Vec::new());
            }
        }
        _ => {}
    }
    let outputs = member_mut(&mut args_val, "outputs", 1).and_then(Value::as_array_mut);
    for output in outputs.into_iter().flatten() {
        // An output written positional, whole (its four places in the type's
        // field order), is read as the named one it says.
        if let Value::Array(places) = output {
            if places.len() == OUTPUT_MEMBERS.len() {
                let named = OUTPUT_MEMBERS
                    .iter()
                    .map(|name| name.to_string())
                    .zip(places.drain(..))
                    .collect();
                *output = Value::Object(named);
            }
        }
        if let Some(output) = output.as_object_mut() {
            output.retain(|name, value| {
                !(value.is_null() && (name == "paymentRemittance" || name == "insertionRemittance"))
            });
        }
    }
    let mut args: InternalizeActionArgs = serde_json::from_value(args_val)?;
    args.tx = tx;
    Ok(args)
}

/// Read `internalizeAction`'s params, positional (`[auth, args]`) or named.
/// `tx` and `beefAtRest` are each the BEEF: exactly one of them is given.
pub fn parse_internalize_params(params: &Value) -> Result<InternalizeParams, Error> {
    let mut args_val = crate::dispatch::extract_args(params, true);
    let reference = args_val
        .as_object_mut()
        .and_then(|args| args.remove("beefAtRest"));
    let Some(reference) = reference else {
        // The member is taken out, so its JSON form is let go before the
        // typed read; an absent `tx` is the typed read's own refusal.
        let tx = match &mut args_val {
            Value::Object(args) => args.remove("tx"),
            Value::Array(places) => places.first_mut().map(Value::take),
            _ => None,
        };
        let Some(tx) = tx else {
            return Ok(InternalizeParams::Inline(serde_json::from_value(args_val)?));
        };
        let bytes = wire_bytes("tx", &tx)?;
        drop(tx);
        return Ok(InternalizeParams::Inline(typed_args(args_val, bytes)?));
    };
    if args_val.get("tx").is_some() {
        return Err(Error::ValidationError(
            "internalizeAction takes the BEEF as `tx` or as `beefAtRest`, not both".to_string(),
        ));
    }
    let reference: BeefAtRest = serde_json::from_value(reference)
        .map_err(|e| Error::ValidationError(format!("beefAtRest: {e}")))?;
    for (field, value) in [
        ("r2Key", &reference.r2_key),
        ("etag", &reference.etag),
        ("bucket", &reference.bucket),
    ] {
        if value.is_empty() {
            return Err(Error::ValidationError(format!(
                "beefAtRest: `{field}` is empty"
            )));
        }
    }
    let args = typed_args(args_val, Vec::new())?;
    Ok(InternalizeParams::AtRest { reference, args })
}

// =============================================================================
// The reading
// =============================================================================

/// What the storage is handed of a BEEF at rest that was accepted: the
/// subject and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtRestReading {
    /// The subject's txid, display order.
    pub txid: String,
    pub raw_tx: Vec<u8>,
    pub version: u32,
    pub lock_time: u32,
    /// Each output's satoshis and locking script.
    pub outputs: Vec<(u64, Vec<u8>)>,
    /// The subject carries a BUMP of its own and is not 64 bytes long
    /// (`bump_proves_subject`).
    pub has_proof: bool,
    pub bytes_read: u64,
}

/// Why a BEEF at rest was not internalized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtRestError {
    /// The bytes are invalid: the offset of the byte and the kind.
    Refused {
        offset: u64,
        kind: String,
        reason: String,
    },
    /// The bytes are well formed and the interpreter refused a spend.
    SpendRefused {
        offset: u64,
        txid: String,
        input: Option<u32>,
        why: String,
    },
    /// The transaction is not final for the next block under the mining
    /// tip: its lock time is not passed (a height against the tip plus one,
    /// a time against the tip's median time past) and an input's sequence
    /// is not final. Never taken as paid; it may be presented again once
    /// final.
    NotFinal {
        offset: u64,
        txid: String,
        lock_time: u32,
    },
    /// An input spends a coinbase output that has not matured for the next
    /// block (100 blocks, counted from the tip plus one).
    ImmatureCoinbase {
        offset: u64,
        txid: String,
        input: Option<u32>,
        coinbase_height: u64,
    },
    /// The library declines for want of the mining tip (a lock time, a
    /// coinbase's maturity): the header service gave no tip, so the spend is
    /// not judged. Never a verdict on the bytes; nothing is written.
    Unverifiable {
        offset: u64,
        txid: String,
        input: Option<u32>,
        check: String,
    },
    /// The library declines to judge a spend (a budget passed, a coin or a
    /// spend before Genesis, a verdict this build does not name). Never a
    /// verdict on the bytes; refused, and nothing is written. `word` is the
    /// cause's word on the wire (`crate::node_word::NotJudged`).
    NotJudged {
        offset: u64,
        txid: String,
        input: Option<u32>,
        cause: String,
        word: &'static str,
    },
    /// No BRC-95 prefix names a subject.
    NotAtomic,
    /// The subject is a txid-only entry: no transaction to internalize.
    SubjectWithoutBody,
    /// The object is not as long as the reference says.
    Size { named: u64, read: u64 },
    /// The object store failed. Nothing about the bytes.
    Source(String),
    /// The header service failed. Nothing about the bytes.
    Headers(String),
}

/// `data.code` of a payment whose spend the node's word refuses: a script
/// fails, or the spend breaks the transaction's own rule (it pays a P2SH
/// output, creates value, spends an output twice or one not there).
pub const SPEND_REFUSED_CODE: &str = "ERR_SPEND_REFUSED";
/// `data.code` of a payment not final for the next block under the mining
/// tip; `data.lockTime` is its lock time.
pub const NOT_FINAL_CODE: &str = "ERR_NOT_FINAL";
/// `data.code` of a payment that spends a coinbase output not matured for
/// the next block; `data.coinbaseHeight` is the coinbase's height.
pub const IMMATURE_COINBASE_CODE: &str = "ERR_IMMATURE_COINBASE";
/// `data.code` of a payment whose spend this server did not judge (a coin or
/// a spend before Genesis, a budget passed, a check only a mining tip
/// answers); `data.cause` says which.
pub const NOT_JUDGED_CODE: &str = "ERR_NOT_JUDGED";

impl AtRestError {
    /// The refusal's reason with its data, when it is a refusal of the bytes.
    pub fn reason(&self) -> String {
        match self {
            AtRestError::Refused { reason, .. } => reason.clone(),
            _ => String::new(),
        }
    }

    /// The refusal's `data` on the wire, for a spend refused under the node's
    /// word (`ERR_SPEND_REFUSED`) or not judged (`ERR_NOT_JUDGED`, with its
    /// `cause`), each with the transaction and the input it names; `None` for
    /// every other arm. One shape at both payment doors.
    pub fn wire_data(&self) -> Option<Value> {
        match self {
            AtRestError::SpendRefused { txid, input, .. } => Some(serde_json::json!({
                "code": SPEND_REFUSED_CODE, "txid": txid, "input": input,
            })),
            AtRestError::NotJudged {
                txid, input, word, ..
            } => Some(serde_json::json!({
                "code": NOT_JUDGED_CODE, "cause": word, "txid": txid, "input": input,
            })),
            AtRestError::NotFinal {
                txid, lock_time, ..
            } => Some(serde_json::json!({
                "code": NOT_FINAL_CODE, "txid": txid, "input": null, "lockTime": lock_time,
            })),
            AtRestError::ImmatureCoinbase {
                txid,
                input,
                coinbase_height,
                ..
            } => Some(serde_json::json!({
                "code": IMMATURE_COINBASE_CODE, "txid": txid, "input": input,
                "coinbaseHeight": coinbase_height,
            })),
            AtRestError::Unverifiable { txid, input, .. } => Some(serde_json::json!({
                "code": NOT_JUDGED_CODE, "cause": node_word::NEEDS_TIP, "txid": txid, "input": input,
            })),
            _ => None,
        }
    }

    /// This refusal as the server answers it, under `message`: a typed
    /// refusal where it has [`Self::wire_data`], else a refused argument.
    pub fn into_error(self, message: String) -> Error {
        if matches!(self, AtRestError::Source(_) | AtRestError::Headers(_)) {
            return Error::InternalError(message);
        }
        match self.wire_data() {
            Some(data) => Error::Refused { message, data },
            None => Error::ValidationError(message),
        }
    }

    /// The spend's verdict in words, with no door named: what a door writes
    /// after its own prefix.
    pub fn verdict_words(&self) -> String {
        let at = |input: &Option<u32>, txid: &str| match input {
            Some(i) => format!("input {i} of {txid}"),
            None => txid.to_string(),
        };
        match self {
            AtRestError::SpendRefused {
                txid, input, why, ..
            } => format!("{} does not spend ({why})", at(input, txid)),
            AtRestError::NotJudged {
                txid, input, cause, ..
            } => format!("{} is not judged ({cause})", at(input, txid)),
            AtRestError::NotFinal {
                txid, lock_time, ..
            } => format!("{txid} is not final for the next block (lock time {lock_time})"),
            AtRestError::ImmatureCoinbase {
                txid,
                input,
                coinbase_height,
                ..
            } => format!(
                "{} spends a coinbase of height {coinbase_height} not matured for the next block",
                at(input, txid)
            ),
            AtRestError::Unverifiable {
                txid, input, check, ..
            } => format!(
                "{} cannot be judged without the mining tip ({check}); not judged",
                at(input, txid)
            ),
            other => other.to_string(),
        }
    }
}

impl std::fmt::Display for AtRestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AtRestError::Refused {
                offset,
                kind,
                reason,
            } => write!(
                f,
                "the BEEF at rest is refused at offset {offset}: {kind} ({reason})"
            ),
            AtRestError::SpendRefused {
                offset,
                txid,
                input,
                why,
            } => match input {
                Some(i) => write!(
                    f,
                    "the BEEF at rest is refused at offset {offset}: input {i} of {txid} does not spend ({why})"
                ),
                None => write!(
                    f,
                    "the BEEF at rest is refused at offset {offset}: {txid} does not spend ({why})"
                ),
            },
            AtRestError::NotFinal {
                offset,
                txid,
                lock_time,
            } => write!(
                f,
                "the BEEF at rest is refused at offset {offset}: {txid} is not final for the next block (lock time {lock_time})"
            ),
            AtRestError::ImmatureCoinbase {
                offset,
                txid,
                input,
                coinbase_height,
            } => write!(
                f,
                "the BEEF at rest is refused at offset {offset}: input {} of {txid} spends a coinbase of height {coinbase_height} not matured for the next block",
                input.map_or_else(|| "?".to_string(), |i| i.to_string())
            ),
            AtRestError::Unverifiable {
                offset,
                txid,
                input,
                check,
            } => match input {
                Some(i) => write!(
                    f,
                    "the BEEF at rest is declined at offset {offset}: input {i} of {txid} cannot be judged without the mining tip ({check}); not judged invalid"
                ),
                None => write!(
                    f,
                    "the BEEF at rest is declined at offset {offset}: {txid} cannot be judged without the mining tip ({check}); not judged invalid"
                ),
            },
            AtRestError::NotJudged {
                offset,
                txid,
                input,
                cause,
                ..
            } => match input {
                Some(i) => write!(
                    f,
                    "the BEEF at rest is declined at offset {offset}: input {i} of {txid} is not judged ({cause}); not judged invalid"
                ),
                None => write!(
                    f,
                    "the BEEF at rest is declined at offset {offset}: not judged ({cause}); not judged invalid"
                ),
            },
            AtRestError::NotAtomic => {
                write!(f, "the BEEF at rest is not AtomicBEEF (no subject prefix)")
            }
            AtRestError::SubjectWithoutBody => {
                write!(f, "the BEEF at rest names a txid-only subject")
            }
            AtRestError::Size { named, read } => write!(
                f,
                "the object at rest is not the one referenced: {read} bytes read where the reference names {named}"
            ),
            AtRestError::Source(e) => write!(f, "the object at rest could not be read: {e}"),
            AtRestError::Headers(e) => write!(f, "the header service could not answer: {e}"),
        }
    }
}

impl From<AtRestError> for Error {
    fn from(e: AtRestError) -> Self {
        let message = e.to_string();
        e.into_error(message)
    }
}

/// A payment's bytes in hand, handed to [`judge`] in chunks of 64 KiB, so
/// no second copy of the whole is made.
pub struct SliceSource<'a>(pub &'a [u8]);

impl AsyncByteSource for SliceSource<'_> {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let (chunk, rest) = self.0.split_at(self.0.len().min(64 * 1024));
        self.0 = rest;
        Ok(Some(chunk.to_vec()))
    }
}

/// How a door holds the heights of a payment's proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Roots {
    /// Every root is asked of the header service as its BUMP is read, before
    /// any transaction is judged: a checked height feeds the floors of the
    /// coins' eras ([`crate::coin_era`]) and the tip. The at-rest door, and
    /// the inline door under a strict `BEEF_VERIFICATION`.
    Checked,
    /// No root is asked here (the inline door under any other
    /// `BEEF_VERIFICATION`): no height feeds a floor or the tip.
    Unchecked,
}

/// Where a judgment's mining tip comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TipFrom {
    /// The header service's ([`node_word::mining_tip`]), taken once the
    /// payment's roots are checked.
    Headers,
    /// A tip named by the caller (a test's), held as the header service's
    /// would be.
    Held(Option<ChainTip>),
}

/// What the other readings of an unsettled input answered, run while the
/// bytes streamed: every era its coin's interval touches but the spend's.
#[derive(Debug)]
enum Others {
    AllPass,
    AllFail,
    Mixed,
    /// The interval reaches before Genesis: no reading is run.
    BeforeGenesis,
    /// A run the library's one-input door declined (a budget).
    Declined(node_word::NotJudged),
}

/// An input whose coin's interval touches more than one era.
struct Unsettled {
    /// The spending transaction's place in the stream and its txid.
    offset: u64,
    txid: Hash32,
    vin: u32,
    /// The spend's era is one of the coin's readings: the stream verifier's
    /// run is that reading.
    spend_in: bool,
    others: Others,
}

impl Unsettled {
    /// The rule's verdict, given the stream verifier's reading in the
    /// spend's era.
    fn verdict(&self, stream_pass: bool) -> coin_era::Verdict {
        use coin_era::Verdict as V;
        match (&self.others, self.spend_in, stream_pass) {
            (Others::BeforeGenesis, ..) => V::NotJudged(node_word::BEFORE_GENESIS),
            (Others::Declined(n), ..) => V::NotJudged(n.cause),
            (Others::AllPass, false, _) | (Others::AllPass, true, true) => V::Taken,
            (Others::AllFail, false, _) | (Others::AllFail, true, false) => V::Refused,
            _ => V::NotJudged(coin_era::COIN_ERA_UNSETTLED),
        }
    }
}
/// The source as the verifier reads it, with a second decoder watching the
/// same chunks for the subject, the BUMPs and each coin's era. Every BUMP's
/// root is asked of the header service before the chunk that holds it is
/// handed on, and the tip is taken once the BUMPs are read, before any
/// transaction is judged: so no height the verifier or a floor uses is
/// unchecked, and the tip a judgment uses is no older than the payment's
/// own proofs. An input whose coin's interval touches more than one era has
/// its other readings run here, as its transaction passes; only what they
/// answered is kept.
struct Tee<'s, 'h, S, H> {
    inner: &'s mut S,
    decoder: BeefDecoder,
    watching: bool,
    subject: Option<(Hash32, TxBody, bool)>,
    /// Each BUMP's offset, height, root and the txids it proves.
    bumps: Vec<(u64, u64, Hash32, Vec<Hash32>)>,
    /// How many BUMPs have been asked of the header service.
    asked: usize,
    /// The greatest checked height.
    highest: Option<u32>,
    headers: Option<&'h H>,
    roots: Roots,
    tip_from: TipFrom,
    /// The judgment's tip, once taken; shared with the verifier's tracker.
    tip: std::sync::Arc<std::sync::Mutex<Option<Option<ChainTip>>>>,
    /// Transactions decoded and not yet held.
    pending: Vec<(u64, Hash32, TxBody, Option<u64>)>,
    /// The creators whose era is before Chronicle (proven there, or
    /// unproven with a floor there or none), each with its outputs not yet
    /// spent, until none is left. A creator not held here gives a floor at
    /// Chronicle or after, or is not in the BEEF (or its outputs are all
    /// spent), and then the verifier refuses the transaction spending it.
    held: HashMap<Hash32, (coin_era::Creator, u32)>,
    /// The outputs of each unproven creator whose interval touches more than
    /// one era, until spent.
    coins: HashMap<(Hash32, u32), (u64, Vec<u8>)>,
    unsettled: Vec<Unsettled>,
    chain: bsv_sdk::block::ChainParams,
    /// Why the stream was stopped before the verifier's verdict.
    stopped: Option<AtRestError>,
    read: u64,
    named: u64,
    /// The source has said it has no more bytes.
    ended: bool,
}

impl<S, H: HeaderService> Tee<'_, '_, S, H> {
    fn watch(&mut self, mut input: &[u8]) {
        while self.watching {
            match self.decoder.next(&mut input) {
                Ok(Step::Element(Element::Tx {
                    offset,
                    txid,
                    body,
                    bump_index,
                    ..
                })) => {
                    if self.decoder.subject() == Some(txid) {
                        self.subject = Some((txid, body.clone(), bump_index.is_some()));
                    }
                    self.pending.push((offset, txid, body, bump_index));
                }
                Ok(Step::Element(Element::Bump(bump))) => {
                    let proven = bump.proven().copied().collect();
                    self.bumps
                        .push((bump.offset, bump.block_height, bump.root, proven));
                }
                Ok(Step::Element(Element::TxidOnly { .. })) => {}
                Ok(Step::NeedMore) | Ok(Step::Done) => break,
                // The verifier reads the same bytes and names the refusal.
                Err(_) => self.watching = false,
            }
        }
    }

    /// Ask the header service each root not yet asked.
    async fn check_roots(&mut self) -> Result<(), AtRestError> {
        while self.asked < self.bumps.len() {
            let (offset, height, root, _) = &self.bumps[self.asked];
            let (offset, height, root) = (*offset, *height, *root);
            self.asked += 1;
            if self.roots == Roots::Unchecked {
                continue;
            }
            let not_carried = || AtRestError::Refused {
                offset,
                kind: "RootNotCarried".to_string(),
                reason: format!(
                    "RootNotCarried {{ height: {height}, root: {} }}",
                    display_hex(&root)
                ),
            };
            let Ok(h) = u32::try_from(height) else {
                return Err(not_carried());
            };
            let Some(headers) = self.headers else {
                return Err(AtRestError::Headers(
                    "no header service to check a root".to_string(),
                ));
            };
            match headers
                .is_valid_root_for_height(&display_hex(&root), h)
                .await
            {
                Ok(true) => self.highest = self.highest.max(Some(h)),
                Ok(false) => return Err(not_carried()),
                Err(e) => return Err(AtRestError::Headers(format!("height {height}: {e}"))),
            }
        }
        Ok(())
    }

    /// Take the judgment's tip, once: a checked height above the held tip
    /// ends it first, and the tip is never below the highest height the
    /// payment proves.
    async fn take_tip(&mut self) -> Option<ChainTip> {
        if let Some(tip) = *self.tip.lock().expect("one thread") {
            return tip;
        }
        let tip = match self.tip_from {
            TipFrom::Held(tip) => tip,
            TipFrom::Headers => {
                if let Some(h) = self.highest {
                    node_word::saw_header_at(h);
                }
                match self.headers {
                    Some(headers) => node_word::mining_tip(headers, node_word::now_ms).await,
                    None => None,
                }
            }
        };
        let tip = node_word::no_older_than(tip, self.highest);
        *self.tip.lock().expect("one thread") = Some(tip);
        tip
    }

    /// The creator `txid` as a floor reads it.
    fn creator(&self, txid: &Hash32) -> coin_era::Creator {
        self.held.get(txid).map_or(
            coin_era::Creator::Proven(self.chain.chronicle_height),
            |h| h.0,
        )
    }

    /// Hold each decoded transaction as a coin's creator, and run the other
    /// readings of each of its inputs whose coin's interval touches more
    /// than one era.
    fn hold_pending(&mut self, tip: Option<ChainTip>) {
        let word = NodeWord::at(tip);
        let tip_height = tip.map(|t| t.height);
        let spend_era = coin_era::Era::at(
            tip_height.map_or(
                self.chain.genesis_height.max(self.chain.chronicle_height),
                |t| t.saturating_add(1),
            ),
            &self.chain,
        );
        for (offset, txid, body, bump_index) in std::mem::take(&mut self.pending) {
            let proof = bump_index
                .and_then(|i| self.bumps.get(usize::try_from(i).ok()?))
                .filter(|(.., proven)| proven.contains(&txid))
                .filter(|_| bump_proves_subject(&body.raw, true))
                .map(|(_, height, ..)| u32::try_from(*height).unwrap_or(0));
            let creator = match (proof, self.roots) {
                (Some(h), _) => coin_era::Creator::Proven(h),
                (None, Roots::Checked) => coin_era::Creator::Unproven {
                    floor: coin_era::floor_of(
                        body.inputs.iter().map(|i| Some(self.creator(&i.prev))),
                    ),
                },
                // No checked height feeds a floor.
                (None, Roots::Unchecked) => coin_era::Creator::Unproven { floor: None },
            };
            if matches!(creator, coin_era::Creator::Unproven { .. }) {
                for (vin, input) in body.inputs.iter().enumerate() {
                    let coin = self.creator(&input.prev);
                    if matches!(coin, coin_era::Creator::Proven(_)) {
                        continue;
                    }
                    let eras = coin_era::readings(
                        coin_era::interval(coin, tip_height, &self.chain),
                        &self.chain,
                    );
                    if eras.len() < 2 {
                        continue;
                    }
                    let others = if eras.contains(&coin_era::Era::BeforeGenesis) {
                        Others::BeforeGenesis
                    } else {
                        // An output not there: the verifier refuses it.
                        let Some((sats, lock)) = self.coins.remove(&(input.prev, input.vout))
                        else {
                            continue;
                        };
                        other_readings(&word, &eras, spend_era, &body.raw, vin, &lock, sats)
                    };
                    self.unsettled.push(Unsettled {
                        offset,
                        txid,
                        vin: vin as u32,
                        spend_in: eras.contains(&spend_era),
                        others,
                    });
                }
            }
            // Each output spent here is one fewer its creator holds.
            for input in &body.inputs {
                if let Some(held) = self.held.get_mut(&input.prev) {
                    held.1 = held.1.saturating_sub(1);
                    if held.1 == 0 {
                        self.held.remove(&input.prev);
                    }
                }
            }
            let era = coin_era::Era::at(creator.gives().unwrap_or(0), &self.chain);
            if era < coin_era::Era::AfterChronicle && !body.outputs.is_empty() {
                self.held.insert(txid, (creator, body.outputs.len() as u32));
            }
            let unsettled = matches!(creator, coin_era::Creator::Unproven { .. })
                && coin_era::readings(
                    coin_era::interval(creator, tip_height, &self.chain),
                    &self.chain,
                )
                .len()
                    > 1;
            if unsettled && self.roots == Roots::Checked {
                for (vout, o) in body.outputs.iter().enumerate() {
                    self.coins.insert(
                        (txid, vout as u32),
                        (o.satoshis, body.raw[o.script.clone()].to_vec()),
                    );
                }
            }
        }
    }
}

/// The readings of an unsettled input but the spend's era (the stream
/// verifier's), each a run of the library's one-input door at that era's
/// first height, under the same word and budgets
/// ([`NodeWord::input_rules`]).
fn other_readings(
    word: &NodeWord,
    eras: &[coin_era::Era],
    spend_era: coin_era::Era,
    raw: &[u8],
    vin: usize,
    lock: &[u8],
    sats: u64,
) -> Others {
    let (mut pass, mut fail) = (0, 0);
    for era in eras.iter().filter(|e| **e != spend_era) {
        let Some(h) = era.first_height(word.chain()) else {
            return Others::BeforeGenesis;
        };
        let rules = match word.input_rules(Some(h)) {
            Ok(rules) => rules,
            Err(n) => return Others::Declined(n),
        };
        match bsv_sdk::transaction::verify_input(lock, sats, raw, vin, &rules) {
            Ok(_) => pass += 1,
            Err(bsv_sdk::transaction::InputRefusal::Invalid(_)) => fail += 1,
            Err(bsv_sdk::transaction::InputRefusal::Declined(e)) => {
                return Others::Declined(node_word::NotJudged::of_budget(
                    e.resource_limit,
                    e.message.clone(),
                ))
            }
            Err(e) => {
                return Others::Declined(node_word::NotJudged {
                    cause: node_word::OTHER,
                    detail: e.to_string(),
                })
            }
        }
    }
    match (pass, fail) {
        (_, 0) => Others::AllPass,
        (0, _) => Others::AllFail,
        _ => Others::Mixed,
    }
}

impl<S: AsyncByteSource, H: HeaderService> AsyncByteSource for Tee<'_, '_, S, H> {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        let chunk = self.inner.next_chunk().await?;
        self.ended |= chunk.is_none();
        if let Some(chunk) = &chunk {
            self.read += chunk.len() as u64;
            if self.read > self.named {
                return Err(io::Error::new(io::ErrorKind::InvalidData, OVER_NAMED));
            }
            // A taken reading is kept only while the verifier may still stop
            // at its input: the transactions of the chunk it reads last.
            self.unsettled
                .retain(|u| !matches!(u.others, Others::AllPass));
            self.watch(chunk);
        }
        // Every root this chunk carries is checked before the verifier reads
        // it, and the tip is taken before the first transaction is judged.
        if let Err(e) = self.check_roots().await {
            self.stopped = Some(e);
            return Err(io::Error::new(io::ErrorKind::InvalidData, STOPPED));
        }
        if !self.pending.is_empty() || self.ended || !self.watching {
            let tip = self.take_tip().await;
            self.hold_pending(tip);
        }
        Ok(chunk)
    }
}

const OVER_NAMED: &str = "more bytes than the reference names";
const STOPPED: &str = "the reading was stopped before its verdict";

/// What the stream verifier asks of the chain while the bytes stream: every
/// root is carried (the door asks each one of the header service before the
/// verifier reads it, where that future runs: it is not `Send`), and the
/// mining tip is the one the door took.
struct WhileStreaming(std::sync::Arc<std::sync::Mutex<Option<Option<ChainTip>>>>);

impl WhileStreaming {
    fn at(tip: Option<ChainTip>) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(Some(tip))))
    }

    fn tip(&self) -> Option<ChainTip> {
        self.0.lock().expect("one thread").flatten()
    }
}

#[async_trait::async_trait]
impl ChainTracker for WhileStreaming {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, ChainTrackerError> {
        Ok(true)
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Ok(self.tip().map_or(0, |tip| tip.height))
    }

    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(self.tip())
    }
}

/// The one judgment of a payment's BEEF under the node's `word` and this
/// server's two budgets ([`NodeWord::verifier`]): the library's stream
/// verifier reads `source` to its end; every transaction the BEEF does not
/// prove is run, each input once, and one it proves is not (its roots are
/// handed back). A spend the word refuses is [`AtRestError::SpendRefused`];
/// one the library does not judge (a budget passed, a coin or a spend before
/// Genesis) is [`AtRestError::NotJudged`]; a lock time the tip has not
/// passed is [`AtRestError::NotFinal`], a coinbase not matured
/// [`AtRestError::ImmatureCoinbase`]; a check only a mining tip answers, with
/// none given, is [`AtRestError::Unverifiable`]. None is an acceptance.
/// `processAction` judges what it sends by it; the payment doors read a
/// payment through [`read_at_rest`], which holds each coin's era beside it.
pub async fn judge<S: AsyncByteSource>(
    source: &mut S,
    word: &NodeWord,
) -> Result<Vec<(u64, Hash32)>, AtRestError> {
    judge_with(source, word, &WhileStreaming::at(word.tip())).await
}

async fn judge_with<S: AsyncByteSource>(
    source: &mut S,
    word: &NodeWord,
    tracker: &WhileStreaming,
) -> Result<Vec<(u64, Hash32)>, AtRestError> {
    let verdict = match word.verifier().run(source, tracker).await {
        Ok(verdict) => verdict,
        Err(AsyncVerifyError::Source(e)) => return Err(AtRestError::Source(e.to_string())),
        Err(AsyncVerifyError::Headers(e)) => return Err(AtRestError::Headers(e.to_string())),
        // An error this build does not name is no verdict on the bytes.
        Err(e) => return Err(AtRestError::Source(e.to_string())),
    };
    match verdict {
        Verdict::Valid {
            subject: Some(_),
            roots,
        } => Ok(roots),
        Verdict::Valid { subject: None, .. } => Err(AtRestError::NotAtomic),
        Verdict::Invalid {
            offset,
            kind,
            reason,
        } => Err(AtRestError::Refused {
            offset,
            kind: format!("{kind:?}"),
            reason: format!("{reason:?}"),
        }),
        Verdict::Unverifiable {
            offset,
            txid,
            input,
            check,
        } => Err(AtRestError::Unverifiable {
            offset,
            txid: display_hex(&txid),
            input,
            check: format!("{check:?}"),
        }),
        // A local budget passed is a decline, never a verdict on the script.
        Verdict::SpendRefused {
            offset,
            txid,
            input,
            why,
        } if why.is_decline() => Err(AtRestError::NotJudged {
            offset,
            txid: display_hex(&txid),
            input,
            word: match &why {
                SpendRefusal::Resource(limit) => {
                    node_word::NotJudged::of_budget(Some(*limit), String::new()).cause
                }
                SpendRefusal::NotJudged { cause, .. } => node_word::NotJudged::of(cause).cause,
                _ => node_word::OTHER,
            },
            cause: why.to_string(),
        }),
        // Not final, or a coinbase not matured, under the tip: each its own
        // word, never "the script failed".
        Verdict::SpendRefused {
            offset,
            txid,
            why: SpendRefusal::NonFinal { lock_time },
            ..
        } => Err(AtRestError::NotFinal {
            offset,
            txid: display_hex(&txid),
            lock_time,
        }),
        Verdict::SpendRefused {
            offset,
            txid,
            input,
            why: SpendRefusal::PrematureCoinbase { height },
        } => Err(AtRestError::ImmatureCoinbase {
            offset,
            txid: display_hex(&txid),
            input,
            coinbase_height: height,
        }),
        Verdict::SpendRefused {
            offset,
            txid,
            input,
            why,
        } => Err(AtRestError::SpendRefused {
            offset,
            txid: display_hex(&txid),
            input,
            why: format!("{why:?}"),
        }),
        Verdict::NotJudged {
            offset,
            txid,
            input,
            cause,
        } => Err(AtRestError::NotJudged {
            offset,
            txid: display_hex(&txid),
            input: Some(input),
            word: node_word::NotJudged::of(&cause).cause,
            cause: cause.to_string(),
        }),
        // A verdict a later release adds is not an acceptance.
        other => Err(AtRestError::NotJudged {
            offset: 0,
            txid: String::new(),
            input: None,
            cause: format!("{other:?}"),
            word: node_word::OTHER,
        }),
    }
}

/// Read an AtomicBEEF from `source`, `named` bytes long, and judge it: the
/// one function both payment doors call. In this order: each BUMP's root is
/// asked of `headers` as it is read (under [`Roots::Checked`]); once the
/// BUMPs are read, a checked height above the held tip ends it, and the tip
/// is taken ([`TipFrom`]), never below the highest height the payment
/// proves; then the structure and the scripts are judged as the bytes
/// stream ([`judge`]), and each input whose coin's creator the payment does
/// not prove is judged under every era its interval of heights touches
/// ([`crate::coin_era`]): the stream verifier's run is the spend's era, the
/// others are run by the library's one-input door under the same word and
/// budgets. What is handed back is the subject alone.
pub async fn read_at_rest<S: AsyncByteSource, H: HeaderService>(
    source: &mut S,
    headers: Option<&H>,
    named: u64,
    roots: Roots,
    tip_from: TipFrom,
) -> Result<AtRestReading, AtRestError> {
    let tip = std::sync::Arc::new(std::sync::Mutex::new(None));
    let tracker = WhileStreaming(tip.clone());
    let mut tee = Tee {
        inner: source,
        decoder: BeefDecoder::new(),
        watching: true,
        subject: None,
        bumps: Vec::new(),
        asked: 0,
        highest: None,
        headers,
        roots,
        tip_from,
        tip,
        pending: Vec::new(),
        held: HashMap::new(),
        coins: HashMap::new(),
        unsettled: Vec::new(),
        chain: bsv_sdk::block::ChainParams::mainnet(),
        stopped: None,
        read: 0,
        named,
        ended: false,
    };
    // The verifier takes the chain's parameters from the word and the tip
    // from the tracker: the one the reading took.
    let judged = judge_with(&mut tee, &NodeWord::at(None), &tracker).await;
    if let Some(e) = tee.stopped.take() {
        return Err(e);
    }
    let size = AtRestError::Size {
        named,
        read: tee.read,
    };
    let judged = match judged {
        Err(AtRestError::Source(e)) if e == OVER_NAMED => return Err(size),
        // An object shorter than the reference is not the one referenced.
        _ if tee.ended && tee.read != named => return Err(size),
        Ok(_) if tee.read != named => return Err(size),
        // A verdict of the scripts or the structure stands, wherever in the
        // object the verifier came to it; each heights it used was checked.
        judged => judged,
    };
    let roots = settle(&tee.unsettled, judged)?;
    // Every root the verifier used was asked as its BUMP was read; one it
    // hands back that was not (none should be) is asked now.
    if tee.roots == Roots::Checked {
        for (height, root) in roots {
            if tee.bumps[..tee.asked]
                .iter()
                .any(|(_, h, r, _)| *h == height && *r == root)
            {
                continue;
            }
            let not_carried = AtRestError::Refused {
                offset: 0,
                kind: "RootNotCarried".to_string(),
                reason: format!(
                    "RootNotCarried {{ height: {height}, root: {} }}",
                    display_hex(&root)
                ),
            };
            let (Ok(h), Some(headers)) = (u32::try_from(height), tee.headers) else {
                return Err(not_carried);
            };
            match headers
                .is_valid_root_for_height(&display_hex(&root), h)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err(not_carried),
                Err(e) => return Err(AtRestError::Headers(format!("height {height}: {e}"))),
            }
        }
    }
    let Some((txid, body, has_proof)) = tee.subject else {
        return Err(AtRestError::SubjectWithoutBody);
    };
    let outputs = body
        .outputs
        .iter()
        .map(|o| (o.satoshis, body.raw[o.script.clone()].to_vec()))
        .collect();
    Ok(AtRestReading {
        txid: display_hex(&txid),
        version: body.version,
        lock_time: body.lock_time,
        outputs,
        has_proof: bump_proves_subject(&body.raw, has_proof),
        raw_tx: body.raw,
        bytes_read: tee.read,
    })
}

/// Where a verdict lies in the stream: the transaction it names (wire
/// order), its offset, and the input (`None`: the transaction as a whole);
/// `None` for a verdict that names no transaction.
fn place_of(e: &AtRestError) -> Option<(Hash32, u64, Option<u32>)> {
    let (offset, txid, input) = match e {
        AtRestError::SpendRefused {
            offset,
            txid,
            input,
            ..
        }
        | AtRestError::NotJudged {
            offset,
            txid,
            input,
            ..
        }
        | AtRestError::ImmatureCoinbase {
            offset,
            txid,
            input,
            ..
        }
        | AtRestError::Unverifiable {
            offset,
            txid,
            input,
            ..
        } => (*offset, txid, *input),
        AtRestError::NotFinal { offset, txid, .. } => (*offset, txid, None),
        _ => return None,
    };
    let mut wire: Hash32 = hex::decode(txid).ok()?.try_into().ok()?;
    wire.reverse();
    Some((wire, offset, input))
}

/// The stream's verdict with each coin's era settled: every input before
/// the verdict's place (all of them, for an acceptance) whose coin's
/// interval touches more than one era is judged under each; the first that
/// is not taken is the payment's answer. At the refused input itself, the
/// stream's refusal is its reading in the spend's era.
fn settle(
    unsettled: &[Unsettled],
    judged: Result<Vec<(u64, Hash32)>, AtRestError>,
) -> Result<Vec<(u64, Hash32)>, AtRestError> {
    if unsettled.is_empty() {
        return judged;
    }
    let at = match &judged {
        Ok(_) => None,
        Err(e) => match place_of(e) {
            Some(at) => Some(at),
            None => return judged,
        },
    };
    let refused_here = matches!(
        judged,
        Err(AtRestError::SpendRefused { input: Some(_), .. })
    );
    for u in unsettled {
        let here = match at {
            None => false,
            Some((txid, _, input)) if txid == u.txid => match input {
                Some(i) if u.vin < i => false,
                Some(i) if u.vin == i => true,
                _ => break,
            },
            Some((_, offset, _)) if u.offset > offset => break,
            Some(_) => false,
        };
        if here && !refused_here {
            break;
        }
        match u.verdict(!here) {
            coin_era::Verdict::Taken => {}
            // Every reading refuses: the stream's refusal stands.
            coin_era::Verdict::Refused if here => return judged,
            coin_era::Verdict::Refused => {
                return Err(AtRestError::SpendRefused {
                    offset: u.offset,
                    txid: display_hex(&u.txid),
                    input: Some(u.vin),
                    why: "the scripts fail in every era the coin's height can lie in".to_string(),
                })
            }
            coin_era::Verdict::NotJudged(word) => {
                let cause = match (&u.others, word) {
                    (Others::Declined(n), _) => n.detail.clone(),
                    (_, coin_era::COIN_ERA_UNSETTLED) => {
                        "the coin's creator is not proven and the eras its height can lie in \
                         read the coin differently: present the creator's proof, or present \
                         the payment again once the creator is mined"
                            .to_string()
                    }
                    _ => "the coin's creator is not proven and its height can lie before \
                          Genesis: present the creator's proof"
                        .to_string(),
                };
                return Err(AtRestError::NotJudged {
                    offset: u.offset,
                    txid: display_hex(&u.txid),
                    input: Some(u.vin),
                    cause,
                    word,
                });
            }
        }
    }
    judged
}

// =============================================================================
// The object in R2
// =============================================================================

/// The bucket references may name: the binding `BEEF_AT_REST` and the name of
/// the bucket bound there (`BEEF_AT_REST_BUCKET`; a binding does not say it).
pub struct AtRestBucket<'a> {
    pub bucket: &'a worker::Bucket,
    pub name: String,
}

/// An R2 body stream as the reader's source.
pub struct R2Body(pub worker::ByteStream);

impl AsyncByteSource for R2Body {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        use futures_util::StreamExt;
        match self.0.next().await {
            None => Ok(None),
            Some(Ok(chunk)) => Ok(Some(chunk)),
            Some(Err(e)) => Err(io::Error::other(e.to_string())),
        }
    }
}

/// The etag as R2 reports it, without the quotes of the HTTP form.
fn bare(etag: &str) -> &str {
    etag.trim_matches('"')
}

/// The custom metadata on a spooled object that names the identity key of the
/// caller it is for (the relay writes it, rust-message-box NL-7b).
pub const RECIPIENT_IDENTITY_KEY: &str = "recipient-identity-key";

/// Hold an object's head to the reference and the caller: the caller first,
/// so a refusal never says another caller's object's etag or size, and never
/// whose it is; then the etag and the size. Identity keys are compared as
/// the hex they are, in either case.
pub fn hold_to(
    r: &BeefAtRest,
    etag: &str,
    size: u64,
    metadata: &HashMap<String, String>,
    caller: &str,
) -> Result<(), Error> {
    match metadata.get(RECIPIENT_IDENTITY_KEY).map(String::as_str) {
        None | Some("") => {
            return Err(Error::ValidationError(format!(
                "beefAtRest: the object at {} names no recipient ({RECIPIENT_IDENTITY_KEY}); it is read only for the caller it names",
                r.r2_key
            )))
        }
        Some(named) if !named.eq_ignore_ascii_case(caller) => {
            return Err(Error::ValidationError(format!(
                "beefAtRest: the object at {} names another recipient than the caller; it is read only for the caller it names",
                r.r2_key
            )))
        }
        Some(_) => {}
    }
    if bare(etag) != bare(&r.etag) {
        return Err(Error::ValidationError(format!(
            "beefAtRest: another upload is at {} (etag {}, the reference names {})",
            r.r2_key, etag, r.etag
        )));
    }
    if size != r.size {
        return Err(Error::ValidationError(format!(
            "beefAtRest: the object at {} is {} bytes, the reference names {}",
            r.r2_key, size, r.size
        )));
    }
    Ok(())
}

fn custom_metadata(object: &worker::Object) -> Result<HashMap<String, String>, Error> {
    object
        .custom_metadata()
        .map_err(|e| Error::InternalError(format!("beefAtRest: the object's metadata: {e}")))
}

/// The object a reference names for `caller`, held to its bucket, the caller
/// it names, its etag and its size, with its body. The head is read first
/// and carries no body: an object for another caller is refused before its
/// body is asked for. The get is then conditional on the etag, and its head
/// is held again before the body is handed out. Another upload at the key is
/// never read as this one.
pub async fn open(
    store: &AtRestBucket<'_>,
    r: &BeefAtRest,
    caller: &str,
) -> Result<worker::Object, Error> {
    if r.bucket != store.name {
        return Err(Error::ValidationError(format!(
            "beefAtRest: bucket {} is not bound here (this Worker reads {})",
            r.bucket, store.name
        )));
    }
    let no_object = || Error::ValidationError(format!("beefAtRest: no object at {}", r.r2_key));
    let head = store
        .bucket
        .head(&r.r2_key)
        .await
        .map_err(|e| Error::InternalError(format!("beefAtRest: R2 head failed: {e}")))?
        .ok_or_else(no_object)?;
    hold_to(
        r,
        &head.etag(),
        head.size(),
        &custom_metadata(&head)?,
        caller,
    )?;
    let object = store
        .bucket
        .get(&r.r2_key)
        .only_if(worker::Conditional {
            etag_matches: Some(bare(&r.etag).to_string()),
            etag_does_not_match: None,
            uploaded_before: None,
            uploaded_after: None,
        })
        .execute()
        .await
        .map_err(|e| Error::InternalError(format!("beefAtRest: R2 get failed: {e}")))?
        .ok_or_else(no_object)?;
    hold_to(
        r,
        &object.etag(),
        object.size(),
        &custom_metadata(&object)?,
        caller,
    )?;
    if object.body().is_none() {
        return Err(Error::ValidationError(format!(
            "beefAtRest: another upload is at {} (etag {}, the reference names {})",
            r.r2_key,
            object.etag(),
            r.etag
        )));
    }
    Ok(object)
}

/// The object's body stream as the reader's source.
pub fn body_of(object: &worker::Object) -> Result<R2Body, Error> {
    let body = object
        .body()
        .ok_or_else(|| Error::InternalError("beefAtRest: the object has no body".to_string()))?;
    let stream = body
        .stream()
        .map_err(|e| Error::InternalError(format!("beefAtRest: the body stream: {e}")))?;
    Ok(R2Body(stream))
}

/// Copy the referenced object into `dest` at `key` as a stream, held to the
/// reference again: the bytes pass through one chunk at a time.
pub async fn copy_to(
    store: &AtRestBucket<'_>,
    r: &BeefAtRest,
    caller: &str,
    dest: &worker::Bucket,
    key: &str,
) -> Result<(), Error> {
    let object = open(store, r, caller).await?;
    let R2Body(stream) = body_of(&object)?;
    let fixed = worker::FixedLengthStream::wrap(stream, r.size);
    dest.put(key, worker::Data::Stream(fixed))
        .execute()
        .await
        .map_err(|e| Error::InternalError(format!("beefAtRest: R2 put of {key} failed: {e}")))?;
    Ok(())
}

/// The referenced object's bytes, read whole: for an object no larger than
/// the blob store keeps in D1 (`r2.rs`, 4,096 bytes), which goes the inline
/// way once it has been verified.
pub async fn read_small(
    store: &AtRestBucket<'_>,
    r: &BeefAtRest,
    caller: &str,
) -> Result<Vec<u8>, Error> {
    let object = open(store, r, caller).await?;
    let mut source = body_of(&object)?;
    let mut bytes = Vec::with_capacity(r.size as usize);
    while let Some(chunk) = source
        .next_chunk()
        .await
        .map_err(|e| Error::InternalError(format!("beefAtRest: {e}")))?
    {
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::bump_proves_subject;

    // Both payment doors judge under this per-stack memory budget, the opt-in
    // of GHSA-752g-c73c-cpq3: 8,000,000 bytes, a sixteenth of a 128 MB
    // isolate's ceiling (the calls themselves are pinned by
    // `tests/payment_doors_agree.rs`).
    #[test]
    fn the_payment_doors_judge_under_the_memory_budget() {
        assert_eq!(crate::node_word::SCRIPT_MEMORY_BUDGET, 8_000_000);
    }

    #[test]
    fn a_subject_of_exactly_64_bytes_is_never_proven_by_a_bump() {
        for len in [63usize, 64, 65] {
            let raw = vec![0u8; len];
            assert!(!bump_proves_subject(&raw, false), "{len} bytes, no BUMP");
            assert_eq!(
                bump_proves_subject(&raw, true),
                len != 64,
                "{len} bytes, a BUMP"
            );
        }
    }
}
