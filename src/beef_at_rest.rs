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

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;

use bsv_sdk::transaction::beef_stream::SpendRefusal;
use bsv_sdk::transaction::beef_stream::{
    display_hex, AsyncVerifyError, ChainTip, Hash32, Reason, Step, TxBody,
};
use bsv_sdk::transaction::{
    AsyncByteSource, BeefDecoder, ChainTracker, ChainTrackerError, Element, Verdict,
};
use bsv_sdk::wallet::InternalizeActionArgs;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bundle::{Facts, Input, Kept, Record};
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
    /// The bundle carries a transaction the subject does not rest on, each
    /// line ended at its first proven transaction ([`crate::rests_on`]). Not
    /// known, and `false`, past [`crate::bundle::RECORD_BOUND`]. No part of
    /// the judgment.
    pub carries_more: bool,
    pub bytes_read: u64,
}

/// Which rule a refused spend breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendRule {
    /// The interpreter refused the input's scripts (the library's
    /// `SpendRefusal::Script`).
    Script,
    /// The output the input names is not there to spend: its creator does not
    /// have it, or another transaction spends it.
    Output,
    /// An output is a pay-to-script-hash one, which only a transaction of a
    /// block before Genesis may have.
    P2shOutput,
    /// Another rule of the transaction's own.
    Own,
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
        rule: SpendRule,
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
    /// spend before Genesis, a parent given by its id alone, a verdict this
    /// build does not name), or the word is of a transaction the payment does
    /// not rest on, or refuses one the bundle shows is mined. Never a verdict on the bytes; refused, and
    /// nothing is written. `word` is the cause's word on the wire
    /// (`crate::node_word::NotJudged`).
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
/// output, creates value, spends more than the money range, spends an output
/// that is not there, one another of the payment's own spends, or one a mined
/// transaction of the bundle spent).
/// Never a spend not judged.
pub const SPEND_REFUSED_CODE: &str = "ERR_SPEND_REFUSED";
/// `data.code` of a payment not final for the next block under the mining
/// tip; `data.lockTime` is its lock time.
pub const NOT_FINAL_CODE: &str = "ERR_NOT_FINAL";
/// `data.code` of a payment that spends a coinbase output not matured for
/// the next block; `data.coinbaseHeight` is the coinbase's height.
pub const IMMATURE_COINBASE_CODE: &str = "ERR_IMMATURE_COINBASE";
/// `data.code` of a payment whose spend this server did not judge (a coin or
/// a spend before Genesis, a budget passed, a check only a mining tip
/// answers, a parent given without its bytes, a transaction the payment does
/// not rest on, a mined one without its own proof); `data.cause` says which.
pub const NOT_JUDGED_CODE: &str = "ERR_NOT_JUDGED";

/// What a refusal says (`cause` `other`) where the walk of the payment did
/// not place the subject.
pub const SUBJECT_NOT_PLACED_TEXT: &str =
    "the walk of the payment's transactions did not place the subject the verifier took";
/// What a refusal says (`cause` `other`) where the walk could not place a
/// transaction it came to.
pub const NOT_PLACED_TEXT: &str =
    "the walk of the payment's transactions could not place this transaction: the creator this \
     input names has no output left";
/// What a refusal says (`cause` `other`) of an input whose coin the walk does
/// not hold.
pub const COIN_NOT_CARRIED_TEXT: &str = "the coin's output is not in the payment";
/// What a refusal says (`cause` `other`) of an input whose parent was read by
/// its id alone: no script was run. The parent's bytes may be nowhere in the
/// bundle, or name no proof, or stand after the transaction that spends
/// them; the bytes of a parent of 64 bytes are read as an unproven
/// transaction's, whatever proof they name. The remedy holds for each.
pub const PARENT_BY_ID_ALONE_TEXT: &str =
    "the input's parent was read by its id alone and the payment was not judged: present the \
     same payment again with that parent's bytes, naming its proof, ahead of the transaction \
     that spends it (for a parent of 64 bytes, its own ancestry too), and do not pay a second \
     time";
/// What a refusal says (`cause` `other`) of a transaction beside the payment,
/// where the payment alone is refused nothing.
pub const BESIDE_THE_PAYMENT_TEXT: &str =
    "the payment does not rest on this transaction, and the payment was not judged: present \
     the same payment again with only what it rests on, each line ending at its first proven \
     transaction, and do not pay a second time";
/// What a refusal says (`cause` `other`) where the bundle passes
/// [`crate::bundle::RECORD_BOUND`] and a spend of it is refused.
pub const PAST_THE_RECORD_TEXT: &str =
    "a spend here is refused, and the bundle carries more than this server holds of one beside \
     its judgment, so the payment was not judged: present the same payment again with only what \
     it rests on, each line ending at its first proven transaction, and do not pay a second time";
/// What a refusal says (`cause` `other`) of a transaction the bundle shows is
/// mined: the rules asked of one not mined yet are not asked of it, and only
/// its own proof lets it be read so.
pub const MINED_TEXT: &str =
    "a rule for transactions not yet mined refuses this one, and the bundle's own proofs show it \
     is mined: the payment was not judged: present the same payment again with this \
     transaction's own proof and only what the payment rests on, and do not pay a second time";
/// What a refusal says (`cause` `beforeGenesis`) of an unproven transaction
/// with a pay-to-script-hash output, where the heights it can have reach
/// before Genesis.
pub const P2SH_BEFORE_GENESIS_TEXT: &str =
    "this transaction is not proven and its height can lie before Genesis, where its \
     pay-to-script-hash output is allowed: the payment was not judged: present the same payment \
     again with this transaction's own proof, and do not pay a second time";
/// What a refusal says of an input whose value, or the inputs' total with
/// it, passes the money range: this server's sentence, never the library's.
pub const INPUT_VALUE_TEXT: &str =
    "the input's value, or the inputs' total with it, is more than 21,000,000 coins";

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
            } => {
                let mut data = serde_json::json!({
                    "code": NOT_JUDGED_CODE, "cause": word, "txid": txid, "input": input,
                });
                // One that names no transaction has no `txid`, never an
                // empty one.
                if let (true, Some(data)) = (txid.is_empty(), data.as_object_mut()) {
                    data.remove("txid");
                }
                Some(data)
            }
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
            None if txid.is_empty() => "the payment".to_string(),
            None => txid.to_string(),
        };
        match self {
            AtRestError::Refused {
                offset,
                kind,
                reason,
            } => format!("the payment's bytes are refused at offset {offset}: {kind} ({reason})"),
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
                ..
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
                    "the BEEF at rest is declined at offset {offset}: {txid} is not judged ({cause}); not judged invalid"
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

/// A payment's bytes in hand, handed to [`read_at_rest`] in chunks of 64 KiB, so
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

/// A payment's bytes, as often as a judgment reads them: at most twice
/// ([`read_at_rest`]). A closure that gives a source is one.
pub trait Bytes {
    type Source: AsyncByteSource;

    /// The bytes from their start.
    fn open(&mut self) -> impl std::future::Future<Output = io::Result<Self::Source>>;
}

impl<S: AsyncByteSource, F: FnMut() -> S> Bytes for F {
    type Source = S;

    async fn open(&mut self) -> io::Result<S> {
        Ok(self())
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

/// What the other readings of an unsettled input answered: every era its
/// coin's interval touches but the spend's (the stream verifier's run).
#[derive(Debug, Clone)]
enum Others {
    AllPass,
    AllFail,
    Mixed,
    /// The interval reaches before Genesis: no reading is run.
    BeforeGenesis,
    /// A run the library's one-input door declined, or a reading of the
    /// transaction that passed a bound of the work budget.
    Declined(node_word::NotJudged),
}

/// An input whose coin's interval touches more than one era.
#[derive(Clone)]
struct Unsettled {
    /// The spending transaction's txid and its place in the stream.
    txid: Hash32,
    offset: u64,
    vin: u32,
    /// The eras the coin's interval touches.
    eras: Vec<coin_era::Era>,
    /// The coin: its amount and its lock.
    coin: Option<(u64, Vec<u8>)>,
}

impl Unsettled {
    /// The rule's verdict, given the other readings and the stream
    /// verifier's reading in the spend's era.
    fn verdict(
        &self,
        others: &Others,
        spend_era: coin_era::Era,
        stream_pass: bool,
    ) -> coin_era::Verdict {
        use coin_era::Verdict as V;
        let spend_in = self.eras.contains(&spend_era);
        match (others, spend_in, stream_pass) {
            (Others::BeforeGenesis, ..) => V::NotJudged(node_word::BEFORE_GENESIS),
            (Others::Declined(n), ..) => V::NotJudged(n.cause),
            (Others::AllPass, false, _) | (Others::AllPass, true, true) => V::Taken,
            (Others::AllFail, false, _) | (Others::AllFail, true, false) => V::Refused,
            _ => V::NotJudged(coin_era::COIN_ERA_UNSETTLED),
        }
    }
}

/// A transaction the walk has placed whose unsettled inputs wait for their
/// other readings.
struct Walked {
    txid: Hash32,
    raw: Box<[u8]>,
    inputs: Vec<Unsettled>,
}

/// A transaction that waits for its creators: how many of them are not yet
/// placed.
struct Held {
    offset: u64,
    body: TxBody,
    missing: usize,
}

/// A creator the walk has placed: what a floor reads of it, and which of
/// its outputs no transaction placed so far spends (each output once, so a
/// transaction written twice spends nothing twice). `again`: a copy of it
/// written later could be placed again once its outputs are all spent (a
/// BUMP carries it, or every creator it spends still had an output left
/// after it was placed).
struct Live {
    creator: coin_era::Creator,
    unspent: Vec<bool>,
    left: usize,
    again: bool,
}

/// What a transaction's entry claims of its proof, read as the library's
/// verifier reads it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Claim {
    /// The entry names a BUMP that carries its txid, and it is not of the
    /// 64-byte length: the payment proves it, and its scripts are not run.
    Proven,
    /// The entry names no BUMP (as the decoder reads the entry of a
    /// transaction of the 64-byte length: its path is set aside): the
    /// transaction is unproven and waits for every creator it spends, even
    /// where a BUMP carries it.
    Unproven,
    /// The entry names a BUMP the payment does not hold, or one that does not
    /// carry its txid: the verifier refuses the payment there.
    False,
}

/// The source as the verifier reads it, with a second decoder watching the
/// same chunks for the subject, the BUMPs and every transaction. Every
/// BUMP's root is asked of the header service before the chunk that holds
/// it is handed on, and the tip is taken once the BUMPs are read, before any
/// transaction is judged: so no height the verifier or a floor uses is
/// unchecked, and the tip a judgment uses is no older than the payment's
/// own proofs.
///
/// The walk places each transaction where the library's verifier folds it,
/// entry for entry: an entry whose named BUMP carries its txid is proven and
/// placed as it is read; any other (no BUMP named, even where a BUMP carries
/// its txid; a 64-byte transaction's path set aside) waits until every
/// creator it spends is placed, whatever their order on the wire, so each
/// floor is read from the whole of its ancestry; the transactions released
/// by one entry are placed in wire order before the next entry, as the
/// verifier releases them; an entry whose named BUMP is not there or does not
/// carry its txid ends the walk, where the verifier refuses the payment. A
/// coin's height is the first BUMP that carries its creator, as the
/// verifier reads it, whether or not the creator's entry names it. A
/// transaction written again is placed once: a copy of a placed transaction
/// is not taken, nor one whose outputs are all spent where a copy could
/// otherwise be placed again ([`Live::again`]); a copy of a waiting
/// transaction whose entry proves it places it proven there, and it waits no
/// more, as the verifier folds it. A door takes a payment only where the
/// walk placed the subject and read its inputs ([`Tee::settle`]). The walk
/// does one step of work for each transaction and each of its inputs,
/// whatever the order: the transactions that wait are keyed by txid, each
/// with the count of its creators not yet placed, and a creator's placing
/// wakes only the transactions that wait on it. An input whose coin's
/// interval touches more than one era has its other readings run once,
/// after the verifier has run its transaction and read two chunks past it
/// without a refusal, or at the end once the verifier has taken the payment
/// ([`Tee::settle`]): never for a transaction the verifier has not run or
/// has refused.
struct Tee<'s, 'h, S, H> {
    inner: &'s mut S,
    decoder: BeefDecoder,
    /// The first thing the decoder refused: the bytes' own fault.
    unread: Option<AtRestError>,
    /// The walk goes on: the decoder reads, and no entry's claim was false.
    walking: bool,
    subject: Option<(Hash32, TxBody)>,
    /// Every entry read, for what the whole bundle says ([`Facts`]).
    record: Record,
    /// The unproven transactions with a pay-to-script-hash output whose
    /// heights can lie before Genesis.
    old_p2sh: HashSet<Hash32>,
    /// Each BUMP's offset, height and root.
    bumps: Vec<(u64, u64, Hash32)>,
    /// The height of the first BUMP that carries each txid.
    proofs: HashMap<Hash32, u64>,
    /// Each txid a BUMP carries, with that BUMP's place among the BUMPs.
    carried: HashSet<(Hash32, usize)>,
    /// How many BUMPs have been asked of the header service.
    asked: usize,
    /// The greatest checked height.
    highest: Option<u32>,
    headers: Option<&'h H>,
    roots: Roots,
    tip_from: TipFrom,
    /// The judgment's tip, once taken; shared with the verifier's tracker.
    tip: std::sync::Arc<std::sync::Mutex<Option<Option<ChainTip>>>>,
    /// Transactions decoded and not yet placed, in wire order, each with the
    /// BUMP its entry names.
    decoded: Vec<(u64, Hash32, TxBody, Option<u64>)>,
    /// Transactions that wait for a creator not yet placed, by txid.
    held: HashMap<Hash32, Held>,
    /// For each creator not yet placed, the transactions that wait on it.
    wakes: HashMap<Hash32, Vec<Hash32>>,
    /// Held transactions whose every creator is placed, by offset.
    released: BTreeSet<(u64, Hash32)>,
    /// The creators placed with an output not yet spent.
    live: HashMap<Hash32, Live>,
    /// The transactions placed whose outputs are all spent and a copy of
    /// which could be placed again ([`Live::again`]): never placed again.
    spent: HashSet<Hash32>,
    /// The outputs of each unproven creator whose interval touches more than
    /// one era, until spent.
    coins: HashMap<(Hash32, u32), (u64, Vec<u8>)>,
    /// Placed transactions whose unsettled inputs wait for their other
    /// readings: placed during the last chunk, and during the one before it.
    walked: Vec<Walked>,
    ready: Vec<Walked>,
    /// The first input, in txid order, whose readings did not take it.
    worst: Option<(Unsettled, Others)>,
    chain: bsv_sdk::block::ChainParams,
    /// Why the stream was stopped before the verifier's verdict.
    stopped: Option<AtRestError>,
    read: u64,
    named: u64,
    /// The source has said it has no more bytes.
    ended: bool,
    /// An entry has been read: every BUMP has.
    entries_begun: bool,
    /// The walk has placed the subject.
    reached: bool,
    /// The first transaction the walk came to and could not place, and the
    /// input whose creator had no output left.
    unplaced: Option<(u64, Hash32, u32)>,
}

impl<'s, 'h, S, H: HeaderService> Tee<'s, 'h, S, H> {
    fn new(
        inner: &'s mut S,
        headers: Option<&'h H>,
        named: u64,
        roots: Roots,
        tip_from: TipFrom,
        tip: std::sync::Arc<std::sync::Mutex<Option<Option<ChainTip>>>>,
    ) -> Self {
        Tee {
            inner,
            decoder: BeefDecoder::new(),
            unread: None,
            walking: true,
            subject: None,
            record: Record::default(),
            old_p2sh: HashSet::new(),
            bumps: Vec::new(),
            proofs: HashMap::new(),
            carried: HashSet::new(),
            asked: 0,
            highest: None,
            headers,
            roots,
            tip_from,
            tip,
            decoded: Vec::new(),
            held: HashMap::new(),
            wakes: HashMap::new(),
            released: BTreeSet::new(),
            live: HashMap::new(),
            spent: HashSet::new(),
            coins: HashMap::new(),
            walked: Vec::new(),
            ready: Vec::new(),
            worst: None,
            chain: bsv_sdk::block::ChainParams::mainnet(),
            stopped: None,
            read: 0,
            named,
            ended: false,
            entries_begun: false,
            reached: false,
            unplaced: None,
        }
    }

    fn watch(&mut self, mut input: &[u8]) {
        while self.unread.is_none() {
            match self.decoder.next(&mut input) {
                Ok(Step::Element(Element::Tx {
                    offset,
                    txid,
                    bump_index,
                    body,
                })) => {
                    self.entries_begun = true;
                    // The first copy of the subject is the one kept, as the
                    // library keeps it; whether it is proven is the BUMPs'
                    // word on its txid, whichever copy names one.
                    if self.decoder.subject() == Some(txid) && self.subject.is_none() {
                        self.subject = Some((txid, body.clone()));
                    }
                    let proven = self.claim(&txid, bump_index) == Claim::Proven;
                    let carried = self.proven_at(&txid, &body).is_some();
                    let place = (offset, self.decoder.offset());
                    self.record.transaction(txid, &body, place, proven, carried);
                    if self.walking {
                        self.decoded.push((offset, txid, body, bump_index));
                    }
                }
                Ok(Step::Element(Element::Bump(bump))) => {
                    let at = self.bumps.len();
                    for txid in bump.proven() {
                        self.proofs.entry(*txid).or_insert(bump.block_height);
                        self.carried.insert((*txid, at));
                    }
                    self.record.bump(self.decoder.offset());
                    self.bumps.push((bump.offset, bump.block_height, bump.root));
                }
                Ok(Step::Element(Element::TxidOnly { offset, txid, .. })) => {
                    self.entries_begun = true;
                    let place = (offset, self.decoder.offset());
                    self.record.id_alone(txid, place);
                }
                Ok(Step::NeedMore) | Ok(Step::Done) => break,
                Err(e) => {
                    self.unread = Some(refused_bytes(e.offset, &e.reason));
                    self.walking = false;
                }
            }
        }
    }

    /// Ask the header service each root not yet asked, their heights in one
    /// question; the answer is the first root in the bytes' order that is not
    /// confirmed.
    async fn check_roots(&mut self) -> Result<(), AtRestError> {
        if let (Roots::Checked, Some(headers)) = (self.roots, self.headers) {
            let heights: Vec<u32> = self.bumps[self.asked..]
                .iter()
                .filter_map(|(_, height, _)| u32::try_from(*height).ok())
                .collect();
            headers.gather(&heights).await;
        }
        while self.asked < self.bumps.len() {
            let (offset, height, root) = self.bumps[self.asked];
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
                Ok(true) => {
                    // Every root is checked before the tip is taken: the
                    // spend's height is one value from the first
                    // transaction placed to the payment's answer.
                    debug_assert!(self.tip.lock().expect("one thread").is_none());
                    self.highest = self.highest.max(Some(h));
                }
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

    /// The judgment's tip, its spend's height ([`coin_era::spend_height`])
    /// and the spend's era.
    fn spend(&self) -> (Option<ChainTip>, u32, coin_era::Era) {
        let tip = self.tip.lock().expect("one thread").flatten();
        let spend = coin_era::spend_height(tip.map(|t| t.height), self.highest, &self.chain);
        (tip, spend, coin_era::Era::at(spend, &self.chain))
    }

    /// Place every decoded transaction whose creators are placed, in wire
    /// order, each followed by every held one it releases, earliest on the
    /// wire first, as the library folds them.
    fn place_decoded(&mut self) {
        let (_, spend, _) = self.spend();
        for (offset, txid, body, bump_index) in std::mem::take(&mut self.decoded) {
            if !self.walking {
                break;
            }
            self.admit(offset, txid, body, bump_index, spend);
            while let Some((_, next)) = self.released.pop_first() {
                if let Some(held) = self.held.remove(&next) {
                    self.place(held.offset, next, held.body, false, spend);
                }
            }
        }
    }

    /// The height of the first BUMP that carries `txid`, the library's coin
    /// height, whether or not its entry names that BUMP; never a 64-byte
    /// transaction's.
    fn proven_at(&self, txid: &Hash32, body: &TxBody) -> Option<u32> {
        self.proofs
            .get(txid)
            .filter(|_| bump_proves_subject(&body.raw, true))
            .map(|height| u32::try_from(*height).unwrap_or(0))
    }

    /// What an entry naming `bump_index` claims of its proof, in the
    /// library's order: no BUMP named, unproven (the decoder names none for a
    /// 64-byte transaction, whose path is set aside); a BUMP the payment does
    /// not hold, or one that does not carry the txid, false; otherwise
    /// proven.
    fn claim(&self, txid: &Hash32, bump_index: Option<u64>) -> Claim {
        let Some(index) = bump_index else {
            return Claim::Unproven;
        };
        let carried = usize::try_from(index)
            .ok()
            .filter(|i| *i < self.bumps.len())
            .is_some_and(|i| self.carried.contains(&(*txid, i)));
        if carried {
            Claim::Proven
        } else {
            Claim::False
        }
    }

    /// Take one decoded transaction, its entry's claim read first, as the
    /// verifier reads it: one whose entry's proof is false ends the walk,
    /// where the verifier refuses the payment; a transaction placed with an
    /// output left, or placed with its outputs spent where a copy could be
    /// placed again ([`Tee::spent`]), is the same bytes again, and is not
    /// taken twice; a copy of a held transaction is not taken unless its
    /// entry proves it, and then the transaction is placed proven here and
    /// waits no more, as the verifier folds it where that entry is read; one
    /// its entry proves, or whose every creator is placed with an output
    /// left, is placed; any other is held, counted against each creator it
    /// waits on.
    fn admit(
        &mut self,
        offset: u64,
        txid: Hash32,
        body: TxBody,
        bump_index: Option<u64>,
        spend: u32,
    ) {
        let claim = self.claim(&txid, bump_index);
        if claim == Claim::False {
            self.walking = false;
            return;
        }
        if self.live.contains_key(&txid) || self.spent.contains(&txid) {
            return;
        }
        if self.held.contains_key(&txid) {
            if claim != Claim::Proven {
                return;
            }
            // Its creators' placing finds it waiting no more; once placed it
            // is live or spent, so it is never held or placed again.
            self.held.remove(&txid);
        }
        if claim == Claim::Unproven {
            let mut creators: HashSet<Hash32> = HashSet::new();
            for input in &body.inputs {
                if !self.live.contains_key(&input.prev) && creators.insert(input.prev) {
                    self.wakes.entry(input.prev).or_default().push(txid);
                }
            }
            if !creators.is_empty() {
                let missing = creators.len();
                self.held.insert(
                    txid,
                    Held {
                        offset,
                        body,
                        missing,
                    },
                );
                return;
            }
        }
        self.place(offset, txid, body, claim == Claim::Proven, spend);
    }

    /// Place one transaction: one its entry proves (`proven`), as it is
    /// read; any other once every creator it spends is placed, each of its
    /// inputs read for its coin's interval. Its coin height for a spend of it
    /// is the first BUMP that carries it; with none, it is unproven, its
    /// floor the greatest height its creators give. Each transaction that
    /// waits on it and waits on nothing else is released. A transaction that
    /// spends a creator with no output left is not placed, and the payment
    /// is not judged ([`Tee::settle`]).
    fn place(&mut self, offset: u64, txid: Hash32, body: TxBody, proven: bool, spend: u32) {
        if !proven {
            if let Some(vin) = body
                .inputs
                .iter()
                .position(|i| !self.live.contains_key(&i.prev))
            {
                self.unplaced.get_or_insert((offset, txid, vin as u32));
                self.held.insert(
                    txid,
                    Held {
                        offset,
                        body,
                        missing: 0,
                    },
                );
                return;
            }
            let mut unsettled = Vec::new();
            for (vin, input) in body.inputs.iter().enumerate() {
                let Some(coin @ coin_era::Creator::Unproven { .. }) =
                    self.live.get(&input.prev).map(|l| l.creator)
                else {
                    continue;
                };
                let eras = coin_era::readings(coin_era::interval(coin, spend), &self.chain);
                if eras.len() > 1 {
                    unsettled.push(Unsettled {
                        txid,
                        offset,
                        vin: vin as u32,
                        eras,
                        coin: self.coins.get(&(input.prev, input.vout)).cloned(),
                    });
                }
            }
            if !unsettled.is_empty() {
                self.walked.push(Walked {
                    txid,
                    raw: body.raw.clone().into_boxed_slice(),
                    inputs: unsettled,
                });
            }
        }
        if self.decoder.subject() == Some(txid) {
            self.reached = true;
        }
        // The heights it can have itself reach from the greatest its creators
        // give.
        let floor = match self.roots {
            Roots::Checked => coin_era::floor_of(
                body.inputs
                    .iter()
                    .map(|i| self.live.get(&i.prev).map(|l| l.creator)),
            ),
            // No checked height feeds a floor.
            Roots::Unchecked => None,
        };
        let own = coin_era::interval(coin_era::Creator::Unproven { floor }, spend);
        if !proven
            && coin_era::Era::at(own.low, &self.chain) == coin_era::Era::BeforeGenesis
            && body
                .outputs
                .iter()
                .any(|o| pays_script_hash(&body.raw[o.script.clone()]))
        {
            self.old_p2sh.insert(txid);
        }
        let creator = match self.proven_at(&txid, &body) {
            Some(h) => coin_era::Creator::Proven(h),
            None => coin_era::Creator::Unproven { floor },
        };
        // Each output this spends is spent once; a creator with no output
        // left leaves the live set, and is remembered where a copy of it
        // could be placed again.
        for input in &body.inputs {
            self.coins.remove(&(input.prev, input.vout));
            if let Some(live) = self.live.get_mut(&input.prev) {
                if let Some(o) = live.unspent.get_mut(input.vout as usize) {
                    if std::mem::take(o) {
                        live.left -= 1;
                    }
                }
                if live.left == 0 {
                    if live.again {
                        self.spent.insert(input.prev);
                    }
                    self.live.remove(&input.prev);
                }
            }
        }
        // A copy of this transaction could be placed again once its outputs
        // are spent only if a copy could need no creator (a BUMP carries it,
        // which a copy's entry may name) or every creator it spends is still
        // live: a creator gone from the live set is never placed again.
        let again = self.proofs.contains_key(&txid)
            || body.inputs.iter().all(|i| self.live.contains_key(&i.prev));
        if let Some(waiting) = self.wakes.remove(&txid) {
            for w in waiting {
                if let Some(held) = self.held.get_mut(&w) {
                    held.missing -= 1;
                    if held.missing == 0 {
                        self.released.insert((held.offset, w));
                    }
                }
            }
        }
        let n = body.outputs.len();
        if n == 0 {
            return;
        }
        let several = matches!(creator, coin_era::Creator::Unproven { .. })
            && coin_era::readings(coin_era::interval(creator, spend), &self.chain).len() > 1;
        if several {
            for (vout, o) in body.outputs.iter().enumerate() {
                self.coins.insert(
                    (txid, vout as u32),
                    (o.satoshis, body.raw[o.script.clone()].to_vec()),
                );
            }
        }
        self.live.insert(
            txid,
            Live {
                creator,
                unspent: vec![true; n],
                left: n,
                again,
            },
        );
    }

    /// Run the other readings of `walked`, keeping the first input, in txid
    /// order, they do not take: an input whose coin the walk does not hold
    /// is not taken. A transaction's readings stop at its first input not
    /// taken ([`other_readings`]): no later input of it comes first.
    fn read_walked(&mut self, walked: Vec<Walked>) {
        let (tip, _, spend_era) = self.spend();
        let word = NodeWord::at(tip);
        for w in walked {
            // Each unsettled input is read up to the transaction's first
            // not taken: one whose coin the walk does not hold is not judged
            // (`other`).
            let inputs: Vec<&Unsettled> = w.inputs.iter().collect();
            let read = other_readings(
                &word,
                node_word::SCRIPT_WORK_BUDGET,
                spend_era,
                &w.raw,
                &inputs,
            );
            for (u, others) in inputs.into_iter().zip(read) {
                if u.verdict(&others, spend_era, true) == coin_era::Verdict::Taken {
                    continue;
                }
                let first = self
                    .worst
                    .as_ref()
                    .is_none_or(|(k, _)| (u.txid, u.vin) < (k.txid, k.vin));
                if first {
                    let mut kept = u.clone();
                    kept.coin = None;
                    self.worst = Some((kept, others));
                }
            }
        }
    }

    /// A finding that a coin's era is not settled, at the place this walk
    /// gives the transaction it names: the offset the walk's own finding of
    /// it carries. Any other verdict as it is.
    fn placed_as_walked(&self, mut e: AtRestError) -> AtRestError {
        let named = place_of(&e).map(|(txid, _, _)| txid);
        if let AtRestError::NotJudged { offset, word, .. } = &mut e {
            if *word == coin_era::COIN_ERA_UNSETTLED {
                let mut walked = self.ready.iter().chain(&self.walked);
                if let Some(u) = walked
                    .find(|w| Some(w.txid) == named)
                    .and_then(|w| w.inputs.first())
                {
                    *offset = u.offset;
                }
            }
        }
        e
    }

    /// What the verifier left unread of a bundle it refused, for the [`Record`]
    /// alone: it stops at the first thing it refuses, and what the bundle says
    /// of that is read from the whole of it. An error is one of the object or
    /// of the bytes, which no word on the payment stands ahead of.
    async fn read_on(&mut self) -> Result<(), AtRestError>
    where
        S: AsyncByteSource,
    {
        // The verifier takes a bundle at its end alone.
        self.walking &= self.ended;
        while self.unread.is_none() && !self.ended && self.read <= self.named {
            let chunk = self.inner.next_chunk().await;
            match chunk.map_err(|e| AtRestError::Source(e.to_string()))? {
                Some(chunk) => {
                    self.read += chunk.len() as u64;
                    self.watch(&chunk);
                }
                None => self.ended = true,
            }
        }
        if let Some(e) = self.unread.take() {
            return Err(e);
        }
        if self.read != self.named {
            return Err(AtRestError::Size {
                named: self.named,
                read: self.read,
            });
        }
        let ended = self.decoder.finish();
        ended.map_err(|e| refused_bytes(e.offset, &e.reason))
    }

    /// An answer that names no transaction, naming the subject where the
    /// bytes give one.
    fn of_the_subject(&self, mut e: AtRestError) -> AtRestError {
        if let (AtRestError::NotJudged { txid, .. }, Some(subject)) =
            (&mut e, self.decoder.subject())
        {
            if txid.is_empty() {
                *txid = display_hex(&subject);
            }
        }
        e
    }

    /// What the storage is handed of a payment that is taken, `roots` those the
    /// verifier used.
    async fn reading(&mut self, roots: Vec<(u64, Hash32)>) -> Result<AtRestReading, AtRestError> {
        // Every root the verifier used was asked once the BUMPs were read; one it
        // hands back that was not (none should be) is asked now.
        for (height, root) in roots {
            let asked = self.bumps[..self.asked]
                .iter()
                .any(|(_, h, r)| *h == height && *r == root);
            if asked || self.roots == Roots::Unchecked {
                continue;
            }
            self.bumps.push((0, height, root));
            self.asked = self.bumps.len() - 1;
            self.check_roots().await?;
        }
        let Some((txid, body)) = self.subject.take() else {
            return Err(AtRestError::SubjectWithoutBody);
        };
        let has_proof = self.proofs.contains_key(&txid);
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
            carries_more: false,
            raw_tx: body.raw,
            bytes_read: self.read,
        })
    }

    /// The stream's verdict with each coin's era settled. A payment the
    /// verifier refused for anything but a failing script at an unsettled
    /// input keeps that refusal: its structure, an output's shape, finality,
    /// a coinbase's depth, a budget, and a script whose coin has one era are
    /// each what the node says in every era. A failing script at an
    /// unsettled input is that input's reading in the spend's era, and its
    /// other readings settle it. An accepted payment is taken only where the
    /// walk placed the subject and every transaction it came to, and has
    /// every unsettled input's other readings run; the first, in txid order,
    /// that is not taken (an input whose coin the walk does not hold is not)
    /// is the payment's answer.
    fn settle(
        &mut self,
        judged: Result<Vec<(u64, Hash32)>, AtRestError>,
    ) -> Result<Vec<(u64, Hash32)>, AtRestError> {
        let (_, _, spend_era) = self.spend();
        let judged = judged.map_err(|e| self.placed_as_walked(self.of_the_subject(e)));
        let (u, others, stream_pass) = match &judged {
            // A door takes a payment only where its own walk reached the
            // subject, as the verifier did: otherwise the payment is not
            // judged. (A transaction still waiting for a creator at the
            // stream's end is refused by the verifier, and that refusal
            // stands.)
            Ok(_) if !self.reached || !self.walking => {
                return Err(AtRestError::NotJudged {
                    offset: 0,
                    txid: self
                        .decoder
                        .subject()
                        .map(|t| display_hex(&t))
                        .unwrap_or_default(),
                    input: None,
                    cause: SUBJECT_NOT_PLACED_TEXT.to_string(),
                    word: node_word::OTHER,
                });
            }
            // A door takes a payment only where its walk placed every
            // transaction it came to and read each input it owes a reading.
            Ok(_) if self.unplaced.is_some() => {
                let (offset, txid, vin) = self.unplaced.expect("checked");
                return Err(AtRestError::NotJudged {
                    offset,
                    txid: display_hex(&txid),
                    input: Some(vin),
                    cause: NOT_PLACED_TEXT.to_string(),
                    word: node_word::OTHER,
                });
            }
            Ok(_) => {
                let mut walked = std::mem::take(&mut self.ready);
                walked.append(&mut self.walked);
                self.read_walked(walked);
                match self.worst.take() {
                    Some((u, others)) => (u, others, true),
                    None => return judged,
                }
            }
            // Only a refusal of the input's script is that input's reading in
            // the spend's era; a refusal of another kind at the input (an
            // amount out of range, an output not there) is the same in every
            // era and stands.
            Err(
                e @ AtRestError::SpendRefused {
                    input: Some(_),
                    rule: SpendRule::Script,
                    ..
                },
            ) => {
                let Some((txid, _, Some(vin))) = place_of(e) else {
                    return judged;
                };
                let found = self
                    .ready
                    .iter()
                    .chain(&self.walked)
                    .find(|w| w.txid == txid)
                    .and_then(|w| {
                        let u = w.inputs.iter().find(|u| u.vin == vin && u.coin.is_some())?;
                        Some((u.clone(), &w.raw[..]))
                    });
                let Some((u, raw)) = found else {
                    return judged;
                };
                let (tip, _, _) = self.spend();
                let others = other_readings(
                    &NodeWord::at(tip),
                    node_word::SCRIPT_WORK_BUDGET,
                    spend_era,
                    raw,
                    &[&u],
                )
                .remove(0);
                (u, others, false)
            }
            Err(_) => return judged,
        };
        match u.verdict(&others, spend_era, stream_pass) {
            coin_era::Verdict::Taken => judged,
            // Every reading refuses: the stream's refusal stands.
            coin_era::Verdict::Refused if !stream_pass => judged,
            coin_era::Verdict::Refused => Err(AtRestError::SpendRefused {
                offset: u.offset,
                txid: display_hex(&u.txid),
                input: Some(u.vin),
                why: "the scripts fail in every era the coin's height can lie in".to_string(),
                rule: SpendRule::Script,
            }),
            coin_era::Verdict::NotJudged(word) => {
                let cause = match (&others, word) {
                    (Others::Declined(n), _) => n.detail.clone(),
                    (_, coin_era::COIN_ERA_UNSETTLED) => {
                        coin_era::COIN_ERA_UNSETTLED_TEXT.to_string()
                    }
                    _ => "the coin's creator is not proven and its height can lie before \
                          Genesis: present the creator's proof"
                        .to_string(),
                };
                Err(AtRestError::NotJudged {
                    offset: u.offset,
                    txid: display_hex(&u.txid),
                    input: Some(u.vin),
                    cause,
                    word,
                })
            }
        }
    }
}

thread_local! {
    /// How many transactions' other readings this thread has run.
    static OTHER_READINGS_RUN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many transactions' other readings this thread has run, each reading
/// of every era but the spend's counted once ([`other_readings`]): a count
/// a test reads before and after a judgment.
#[must_use]
pub fn other_readings_run() -> u64 {
    OTHER_READINGS_RUN.with(std::cell::Cell::get)
}

/// The work of the other readings this thread has run ([`other_readings`])
/// since the last [`take_readings_spent`], in the work budget's units. A
/// transaction's other readings charge each input that passes to the
/// transaction's one total, held to the budget's per-transaction bound, and
/// stop at the first input that is not taken, which runs inside the
/// per-input bound: they spend at most the per-transaction bound and one
/// input's bound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadingsSpent {
    /// Each run of an input in an era but the spend's.
    pub inputs: u64,
    /// The units charged to transactions' totals, by inputs that pass.
    pub charged: u64,
    /// The most units charged to one transaction's total.
    pub most_charged: u64,
    /// The most runs of one transaction's inputs not charged to its total.
    pub most_uncharged: u64,
}

thread_local! {
    static READINGS_SPENT: std::cell::Cell<ReadingsSpent> = const {
        std::cell::Cell::new(ReadingsSpent {
            inputs: 0,
            charged: 0,
            most_charged: 0,
            most_uncharged: 0,
        })
    };
}

/// The work of the other readings this thread has run since the last call
/// ([`ReadingsSpent`]); the next call counts from here.
pub fn take_readings_spent() -> ReadingsSpent {
    READINGS_SPENT.with(|s| s.replace(ReadingsSpent::default()))
}

/// One transaction's other readings, added to this thread's
/// [`ReadingsSpent`].
fn spent_on(one: ReadingsSpent) {
    READINGS_SPENT.with(|s| {
        let mut all = s.get();
        all.inputs += one.inputs;
        all.charged += one.charged;
        all.most_charged = all.most_charged.max(one.charged);
        all.most_uncharged = all.most_uncharged.max(one.most_uncharged);
        s.set(all);
    });
}

/// The other readings of one transaction's unsettled inputs (`inputs`, in
/// order; `raw` the transaction), up to and including the first input that
/// is not taken: each input, for each era but the spend's, a run of the
/// library's one-input door at that era's first height under the same word
/// and memory budget ([`NodeWord::input_rules`]), bounded as the
/// verifier's own pass is by the work budget's two bounds: each input's
/// run, and the transaction's one total, charged after each input that
/// passes, in order, by the library's own rule (`budget`:
/// [`node_word::SCRIPT_WORK_BUDGET`]). An input past a bound is not judged
/// (`workBudget`), never taken. The readings stop at the first input that
/// does not pass every reading (refused, not judged, before Genesis, or
/// its coin not in the payment): the payment's answer is the least
/// transaction and input not taken, so no later input of this transaction
/// can be it. So a transaction's other readings spend at most the
/// per-transaction bound in inputs that pass and one input's bound in the
/// input that ends them ([`ReadingsSpent`]).
fn other_readings(
    word: &NodeWord,
    budget: bsv_sdk::transaction::WorkBudget,
    spend_era: coin_era::Era,
    raw: &[u8],
    inputs: &[&Unsettled],
) -> Vec<Others> {
    use coin_era::Era;
    if !inputs.is_empty() {
        OTHER_READINGS_RUN.with(|n| n.set(n.get() + 1));
    }
    // The transaction is read once and its signature-hash midstates shared
    // by every input's run, as the verifier's own pass shares them.
    let prepared = bsv_sdk::transaction::SpendingTransaction::from_bytes(raw)
        .map_err(bsv_sdk::transaction::InputRefusal::Transaction);
    let mut spent = ReadingsSpent::default();
    let mut total: u64 = 0;
    let mut read = Vec::with_capacity(inputs.len());
    for u in inputs {
        // (passes, fails) of the input, or why it is not judged.
        let mut tally: Result<(u32, u32), Others> = if u.eras.contains(&Era::BeforeGenesis) {
            Err(Others::BeforeGenesis)
        } else if u.coin.is_none() {
            Err(Others::Declined(node_word::NotJudged {
                cause: node_word::OTHER,
                detail: COIN_NOT_CARRIED_TEXT.to_string(),
            }))
        } else {
            Ok((0, 0))
        };
        for era in [Era::AfterGenesis, Era::AfterChronicle] {
            if era == spend_era || !u.eras.contains(&era) {
                continue;
            }
            let Some(h) = era.first_height(word.chain()) else {
                continue;
            };
            let (Ok((pass, fail)), Some((sats, lock))) = (&mut tally, &u.coin) else {
                break;
            };
            let rules = match word.input_rules(Some(h)) {
                Ok(rules) => rules,
                Err(n) => {
                    tally = Err(Others::Declined(n));
                    break;
                }
            };
            let run = match &prepared {
                Ok(tx) => tx.verify_input(u.vin as usize, lock, *sats, &rules),
                Err(e) => Err(e.clone()),
            };
            spent.inputs += 1;
            let n = match run {
                Ok(done) => match budget.charge(&mut total, u.vin, done.work_spent) {
                    Ok(()) => {
                        spent.charged += done.work_spent;
                        *pass += 1;
                        continue;
                    }
                    Err(cause) => node_word::NotJudged::of(&cause),
                },
                Err(bsv_sdk::transaction::InputRefusal::Invalid(_)) => {
                    spent.most_uncharged += 1;
                    *fail += 1;
                    continue;
                }
                Err(bsv_sdk::transaction::InputRefusal::Declined(e)) => {
                    node_word::NotJudged::of_budget(e.resource_limit, e.message.clone())
                }
                Err(e) => node_word::NotJudged {
                    cause: node_word::OTHER,
                    detail: e.to_string(),
                },
            };
            spent.most_uncharged += 1;
            tally = Err(Others::Declined(n));
            break;
        }
        let others = match tally {
            Err(others) => others,
            Ok((_, 0)) => Others::AllPass,
            Ok((0, _)) => Others::AllFail,
            Ok(_) => Others::Mixed,
        };
        let ends = !matches!(others, Others::AllPass);
        read.push(others);
        if ends {
            break;
        }
    }
    spent_on(spent);
    read
}

impl<S: AsyncByteSource, H: HeaderService> AsyncByteSource for Tee<'_, '_, S, H> {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        // The verifier asks for more: it has read the chunks handed on
        // without a refusal. The transactions placed two chunks back have
        // their other readings now.
        let ready = std::mem::replace(&mut self.ready, std::mem::take(&mut self.walked));
        self.read_walked(ready);
        let chunk = self.inner.next_chunk().await?;
        self.ended |= chunk.is_none();
        if let Some(chunk) = &chunk {
            self.read += chunk.len() as u64;
            if self.read > self.named {
                return Err(io::Error::new(io::ErrorKind::InvalidData, OVER_NAMED));
            }
            self.watch(chunk);
        }
        // Once every BUMP is read, and before the verifier reads an entry,
        // every root is checked and then the tip is taken. An entry that is
        // an id alone begins the entries as any other: where a chunk ends
        // moves nothing.
        if self.entries_begun || self.ended || !self.walking {
            if let Err(e) = self.check_roots().await {
                self.stopped = Some(e);
                return Err(io::Error::new(io::ErrorKind::InvalidData, STOPPED));
            }
            self.take_tip().await;
            self.place_decoded();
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
/// verifier reads `source` to its end, asking `tracker` for the tip; every
/// transaction the BEEF does not prove is run, each input once, and one it
/// proves is not (its roots are handed back). A spend the word refuses is
/// [`AtRestError::SpendRefused`]; one the library does not judge (a budget
/// passed, a coin or a spend before Genesis, a parent given by its id alone,
/// a refusal this build does not name) is [`AtRestError::NotJudged`];
/// a lock time the tip has not passed is [`AtRestError::NotFinal`], a
/// coinbase not matured [`AtRestError::ImmatureCoinbase`]; a check only a
/// mining tip answers, with none given, is [`AtRestError::Unverifiable`].
/// None is an acceptance. Every judgment reads through [`read_at_rest`],
/// which holds each coin's era beside it.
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
        Verdict::Invalid { offset, reason, .. } => Err(refused_bytes(offset, &reason)),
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
            cause: match &why {
                SpendRefusal::NotJudged { cause, .. } => node_word::NotJudged::of(cause).detail,
                _ => why.to_string(),
            },
        }),
        // No output of the parent is read, so no script is run.
        Verdict::SpendRefused {
            offset,
            txid,
            input,
            why: SpendRefusal::ParentIsTxidOnly,
        } => Err(AtRestError::NotJudged {
            offset,
            txid: display_hex(&txid),
            input,
            cause: PARENT_BY_ID_ALONE_TEXT.to_string(),
            word: node_word::OTHER,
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
        // Each refusal that is a judgment, by name: a script that failed, or
        // the transaction's own rule. One a later release adds is not one.
        Verdict::SpendRefused {
            offset,
            txid,
            input,
            why:
                why @ (SpendRefusal::Script(_)
                | SpendRefusal::OutputNotAvailable { .. }
                | SpendRefusal::CreatesValue
                | SpendRefusal::InputValueOutOfRange
                | SpendRefusal::P2shOutput { .. }),
        } => Err(AtRestError::SpendRefused {
            offset,
            txid: display_hex(&txid),
            input,
            rule: match why {
                SpendRefusal::Script(_) => SpendRule::Script,
                SpendRefusal::OutputNotAvailable { .. } => SpendRule::Output,
                SpendRefusal::P2shOutput { .. } => SpendRule::P2shOutput,
                _ => SpendRule::Own,
            },
            why: match why {
                SpendRefusal::InputValueOutOfRange => INPUT_VALUE_TEXT.to_string(),
                why => format!("{why:?}"),
            },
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
            cause: node_word::NotJudged::of(&cause).detail,
        }),
        // A verdict a later release adds is not an acceptance. It names no
        // transaction this build can read: the walk names the subject
        // ([`Tee::of_the_subject`]).
        other => Err(AtRestError::NotJudged {
            offset: 0,
            txid: String::new(),
            input: None,
            cause: format!("{other:?}"),
            word: node_word::OTHER,
        }),
    }
}

/// The library's refusal of the bytes at `offset`.
fn refused_bytes(offset: u64, reason: &Reason) -> AtRestError {
    AtRestError::Refused {
        offset,
        kind: format!("{:?}", reason.kind()),
        reason: format!("{reason:?}"),
    }
}

/// Whether a locking script is the pay-to-script-hash form.
fn pays_script_hash(script: &[u8]) -> bool {
    matches!(script, [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20)
}

/// A refusal's word held to what the bundle says of the transaction it names
/// (`facts`, `old_p2sh`): one the bundle shows is mined owes no rule of one not
/// mined, and one that can be of a block before Genesis may have the output
/// that is refused later, so neither is refused, and neither is judged.
fn of_one_not_mined(
    word: AtRestError,
    facts: &Facts<'_>,
    old_p2sh: &HashSet<Hash32>,
) -> AtRestError {
    let Some((named, offset, _)) = place_of(&word).filter(|_| refuses_a_spend(&word)) else {
        return word;
    };
    let not_judged = |cause: &str, word| AtRestError::NotJudged {
        offset,
        txid: display_hex(&named),
        input: None,
        cause: cause.to_string(),
        word,
    };
    let p2sh =
        matches!(&word, AtRestError::SpendRefused { rule, .. } if *rule == SpendRule::P2shOutput);
    if facts.is_mined(&named) {
        not_judged(MINED_TEXT, node_word::OTHER)
    } else if p2sh && old_p2sh.contains(&named) {
        not_judged(P2SH_BEFORE_GENESIS_TEXT, node_word::BEFORE_GENESIS)
    } else {
        word
    }
}

/// Judge the AtomicBEEF `bytes` gives, `named` bytes long: the one function
/// both payment doors and `processAction`'s judgment of what it sends call.
///
/// The bundle is read once ([`read_once`]) and to its end, and then the first
/// of these that speaks is the answer, whatever the order its entries are
/// written in:
///
/// 0. a root the header service cannot answer for, or a store that fails: no
///    verdict; a root it denies: the bytes are refused;
/// 1. bytes that cannot be read to their end;
/// 2. a mined transaction of the bundle spent a coin that one of the payment's
///    own, not mined, spends ([`Facts::spent_by_a_mined`]): asked only of
///    checked proofs, since a claim refuses nobody;
/// 3. two of the payment's own spend one output, or one spends an output its
///    creator does not have ([`Facts::spends_what_is_not_there`]);
/// 4. the reading's word, where it is of the payment's own and no other
///    transaction of the bundle spends a coin of theirs ([`of_one_not_mined`]
///    holds a refusal to what the bundle says of the transaction);
/// 5. else the word on the payment ALONE: the same bytes read once more with
///    every entry it does not rest on left out ([`Facts::kept`]), under the
///    first reading's roots and tip. Where that is refused nothing, the payment
///    is not judged, and the answer names what to leave out.
///
/// Past [`crate::bundle::RECORD_BOUND`] the bundle is not held, so none but the
/// first two and the reading's word can be asked: a passing word stands, and no
/// spend is refused.
pub async fn read_at_rest<B: Bytes, H: HeaderService>(
    bytes: B,
    headers: Option<&H>,
    named: u64,
    roots: Roots,
    tip_from: TipFrom,
) -> Result<AtRestReading, AtRestError> {
    read_own(bytes, headers, named, roots, tip_from, &HashSet::new()).await
}

/// [`read_at_rest`] of a bundle cut from a larger one, `mined` the
/// transactions the larger one shows to be mined (wire order): `processAction`
/// judges the cut of its own stored bundle.
pub async fn read_own<B: Bytes, H: HeaderService>(
    mut bytes: B,
    headers: Option<&H>,
    named: u64,
    roots: Roots,
    tip_from: TipFrom,
    mined: &HashSet<Hash32>,
) -> Result<AtRestReading, AtRestError> {
    let source = bytes.open().await;
    let source = source.map_err(|e| AtRestError::Source(e.to_string()))?;
    let whole = read_once(source, headers, named, roots, tip_from).await?;
    let Some(subject) = whole.subject else {
        return whole.word;
    };
    let Some(facts) = Facts::of(&whole.record, subject, mined) else {
        return whole.word.map_err(past_the_record);
    };
    if roots == Roots::Checked {
        if let Some((input, by)) = facts.spent_by_a_mined() {
            let why = format!("a mined transaction, {}, spent this coin", display_hex(&by));
            return Err(not_there(input, why));
        }
    }
    if let Some((input, vout)) = facts.spends_what_is_not_there() {
        let why = format!("{:?}", SpendRefusal::OutputNotAvailable { vout });
        return Err(not_there(input, why));
    }
    let of_a_member = match &whole.word {
        Ok(_) => true,
        Err(e) => match (place_of(e), e) {
            (Some((named, ..)), _) => facts.is_member(&named),
            (None, AtRestError::Refused { offset, .. }) => facts
                .entry_holding(*offset)
                .is_none_or(|txid| facts.is_member(&txid)),
            (None, _) => true,
        },
    };
    if of_a_member && !facts.is_contested() {
        return match whole.word {
            Ok(reading) => Ok(AtRestReading {
                carries_more: facts.carries_more(),
                ..reading
            }),
            Err(e) => Err(of_one_not_mined(e, &facts, &whole.old_p2sh)),
        };
    }
    let kept = facts.kept();
    let alone = read_alone(&mut bytes, &kept, roots, whole.tip).await?;
    if let Err(e) = alone.word {
        return Err(of_one_not_mined(e, &facts, &alone.old_p2sh));
    }
    // A word on the whole that is not the payment's own is of an outsider.
    let (outsider, offset) = facts.outsider().unwrap_or((subject, 0));
    Err(AtRestError::NotJudged {
        offset,
        txid: display_hex(&outsider),
        input: None,
        cause: BESIDE_THE_PAYMENT_TEXT.to_string(),
        word: node_word::OTHER,
    })
}

/// The payment alone read, `tip` the tip of the reading of its whole bundle.
/// Every root was asked then and none is asked again, every offset is the
/// whole bundle's, and a failure to read what was read a moment ago is one of
/// the store.
async fn read_alone<B: Bytes>(
    bytes: &mut B,
    kept: &Kept,
    roots: Roots,
    tip: Option<ChainTip>,
) -> Result<Reading, AtRestError> {
    let source = bytes.open().await;
    let source = source.map_err(|e| AtRestError::Source(e.to_string()))?;
    let tip = TipFrom::Held(tip);
    let read = read_once(kept.of(source), Some(&AsCarried), kept.size(), roots, tip).await;
    let mut alone = read.map_err(|e| match e {
        AtRestError::Size { .. } => AtRestError::Source(
            "the object at rest was not read a second time as it was read first".to_string(),
        ),
        e => e,
    })?;
    if let Some(offset) = alone.word.as_mut().err().and_then(offset_of) {
        *offset = kept.in_the_bundle(*offset);
    }
    Ok(alone)
}

/// A refusal of a spend whose bundle passed the record: not judged. Any other
/// word as it is.
fn past_the_record(word: AtRestError) -> AtRestError {
    if !refuses_a_spend(&word) {
        return word;
    }
    match place_of(&word) {
        Some((txid, offset, input)) => AtRestError::NotJudged {
            offset,
            txid: display_hex(&txid),
            input,
            cause: PAST_THE_RECORD_TEXT.to_string(),
            word: node_word::OTHER,
        },
        None => word,
    }
}

/// Whether a word refuses the transaction it names, under the rules of one not
/// mined yet.
fn refuses_a_spend(word: &AtRestError) -> bool {
    matches!(
        word,
        AtRestError::SpendRefused { .. }
            | AtRestError::NotFinal { .. }
            | AtRestError::ImmatureCoinbase { .. }
    )
}

/// The refusal of an input whose output is not there to spend.
fn not_there(input: Input, why: String) -> AtRestError {
    AtRestError::SpendRefused {
        offset: input.offset,
        txid: display_hex(&input.txid),
        input: Some(input.vin),
        why,
        rule: SpendRule::Output,
    }
}

/// A header service that carries every root: of a bundle whose roots were
/// asked before, or that the wallet stored.
pub(crate) struct AsCarried;

impl HeaderService for AsCarried {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
        Ok(true)
    }
}

/// One reading of a bundle to its end: its word, and what the lines of
/// [`read_at_rest`] ask beside it.
struct Reading {
    word: Result<AtRestReading, AtRestError>,
    /// The transaction the bundle is of, where its bytes name one.
    subject: Option<Hash32>,
    record: Record,
    /// [`Tee::old_p2sh`].
    old_p2sh: HashSet<Hash32>,
    /// The tip it judged at.
    tip: Option<ChainTip>,
}

/// Read a bundle from `source`, `named` bytes long. In this order: once the
/// BUMPs are read, their roots are asked of `headers` together (under
/// [`Roots::Checked`]); a checked height above the held tip ends it, and the tip
/// is taken ([`TipFrom`]), never below the highest height the payment proves;
/// then the structure and the scripts are judged as the bytes stream
/// ([`judge_with`]); then, from every transaction the payment carries whatever
/// their order on the wire, each input whose coin's creator the payment does
/// not prove is judged under every era its interval of heights touches
/// ([`crate::coin_era`]): the stream verifier's run is the spend's era, the
/// others are run by the library's one-input door under the same word, each
/// reading of a transaction inside the work budget's two bounds, and only for
/// a payment the verifier has not refused for a reason every era shares; then
/// what is left of a bundle the verifier refused is read. An error is a
/// failure or a fault no word on the payment stands ahead of: the header
/// service's, the object's, or the bytes' own.
async fn read_once<S: AsyncByteSource, H: HeaderService>(
    mut source: S,
    headers: Option<&H>,
    named: u64,
    roots: Roots,
    tip_from: TipFrom,
) -> Result<Reading, AtRestError> {
    let tip = std::sync::Arc::new(std::sync::Mutex::new(None));
    let tracker = WhileStreaming(tip.clone());
    let mut tee = Tee::new(&mut source, headers, named, roots, tip_from, tip);
    // The verifier takes the chain's parameters from the word and the tip
    // from the tracker: the one the reading took.
    let judged = judge_with(&mut tee, &NodeWord::at(None), &tracker).await;
    if let Some(e) = tee.stopped.take() {
        return Err(e);
    }
    // A reading that ended among the BUMPs asks for those it read: a root not
    // confirmed stands ahead of every fault of the bytes.
    tee.check_roots().await?;
    // A store that failed gives no word, and nothing the bundle says stands
    // ahead of a fault of its proofs.
    let ends = match &judged {
        Err(AtRestError::Source(e)) => e != OVER_NAMED,
        Err(AtRestError::Refused { offset, .. }) => tee.record.is_ahead_of_the_entries(*offset),
        _ => false,
    };
    if let (Err(e), true) = (&judged, ends) {
        return Err(e.clone());
    }
    tee.read_on().await?;
    let word = match tee.settle(judged) {
        Ok(roots) => Ok(tee.reading(roots).await?),
        Err(e) => Err(e),
    };
    let (tip, _, _) = tee.spend();
    Ok(Reading {
        word,
        subject: tee.decoder.subject(),
        record: tee.record,
        old_p2sh: tee.old_p2sh,
        tip,
    })
}

/// The place in the stream a word names.
fn offset_of(e: &mut AtRestError) -> Option<&mut u64> {
    match e {
        AtRestError::Refused { offset, .. }
        | AtRestError::SpendRefused { offset, .. }
        | AtRestError::NotFinal { offset, .. }
        | AtRestError::ImmatureCoinbase { offset, .. }
        | AtRestError::Unverifiable { offset, .. }
        | AtRestError::NotJudged { offset, .. } => Some(offset),
        _ => None,
    }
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

/// The referenced object as the judgment reads it: the body already open, and
/// the object opened again, held to its reference as the first time, for a
/// second reading.
pub struct AtRestBytes<'a> {
    pub store: &'a AtRestBucket<'a>,
    pub reference: &'a BeefAtRest,
    pub caller: &'a str,
    pub first: Option<R2Body>,
}

impl Bytes for AtRestBytes<'_> {
    type Source = R2Body;

    async fn open(&mut self) -> io::Result<R2Body> {
        if let Some(body) = self.first.take() {
            return Ok(body);
        }
        let object = open(self.store, self.reference, self.caller).await;
        object
            .and_then(|object| body_of(&object))
            .map_err(|e| io::Error::other(e.to_string()))
    }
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

    /// Each other reading of a transaction is bounded as the verifier's own
    /// pass is: its inputs charged in order to one total, and an input past
    /// the total not judged (`workBudget`), never taken, and the last read.
    #[test]
    fn a_reading_of_a_transaction_stops_at_its_total() {
        use super::{coin_era, node_word, other_readings, ChainTip, NodeWord, Others, Unsettled};
        use bsv_sdk::transaction::WorkBudget;
        let mut raw = 1u32.to_le_bytes().to_vec();
        raw.push(3);
        for vout in 0..3u32 {
            raw.extend_from_slice(&[7u8; 32]);
            raw.extend_from_slice(&vout.to_le_bytes());
            raw.push(0);
            raw.extend_from_slice(&u32::MAX.to_le_bytes());
        }
        raw.push(1);
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&[1, 0x51]);
        raw.extend_from_slice(&0u32.to_le_bytes());
        let eras = vec![coin_era::Era::AfterGenesis, coin_era::Era::AfterChronicle];
        // `OP_1 OP_DROP` four times, then `OP_1`.
        let mut lock = [0x51, 0x75].repeat(4);
        lock.push(0x51);
        let inputs: Vec<Unsettled> = (0..3)
            .map(|vin| Unsettled {
                txid: [7; 32],
                offset: 0,
                vin,
                eras: eras.clone(),
                coin: Some((10, lock.clone())),
            })
            .collect();
        let refs: Vec<&Unsettled> = inputs.iter().collect();
        let word = NodeWord::at(Some(ChainTip::new(967_896, 1_700_000_000)));
        let spend = coin_era::Era::AfterChronicle;
        let all = other_readings(&word, node_word::SCRIPT_WORK_BUDGET, spend, &raw, &refs);
        assert!(all.iter().all(|o| matches!(o, Others::AllPass)), "{all:?}");
        // A total of one input's work stops the reading at the second.
        let rules = word.input_rules(Some(620_538)).unwrap();
        let one = bsv_sdk::transaction::verify_input(&lock, 10, &raw, 0, &rules)
            .unwrap()
            .work_spent;
        assert!(one > 0);
        let narrow = WorkBudget::new()
            .with_per_input(Some(1 << 31))
            .with_per_transaction(Some(one));
        let read = other_readings(&word, narrow, spend, &raw, &refs);
        assert_eq!(read.len(), 2, "{read:?}");
        assert!(matches!(read[0], Others::AllPass), "{read:?}");
        assert!(
            matches!(&read[1], Others::Declined(n) if n.cause == node_word::WORK_BUDGET),
            "{read:?}"
        );
        assert_eq!(
            inputs[1].verdict(&read[1], spend, true),
            coin_era::Verdict::NotJudged(node_word::WORK_BUDGET)
        );
    }

    // Both payment doors judge under this per-stack memory budget, the opt-in
    // of GHSA-752g-c73c-cpq3: 8,000,000 bytes, a sixteenth of a 128 MB
    // isolate's ceiling (the calls themselves are pinned by
    // `tests/payment_doors_agree.rs`).
    #[test]
    fn the_payment_doors_judge_under_the_memory_budget() {
        assert_eq!(crate::node_word::SCRIPT_MEMORY_BUDGET, 8_000_000);
    }

    /// A door takes a payment only where its own walk reached the subject:
    /// a walk the verifier's acceptance finds without the subject placed
    /// answers not judged (`other`), never a taking.
    #[test]
    fn a_walk_that_has_not_placed_the_subject_is_not_judged() {
        use super::{node_word, AtRestError, HeaderService, Roots, SliceSource, Tee, TipFrom};
        struct NoHeaders;
        impl HeaderService for NoHeaders {
            async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
                Ok(false)
            }
        }
        let mut source = SliceSource(&[]);
        let tip = std::sync::Arc::new(std::sync::Mutex::new(Some(None)));
        let mut tee: Tee<'_, '_, _, NoHeaders> = Tee::new(
            &mut source,
            None,
            0,
            Roots::Checked,
            TipFrom::Held(None),
            tip,
        );
        assert!(!tee.reached);
        match tee.settle(Ok(Vec::new())) {
            Err(AtRestError::NotJudged {
                word, input: None, ..
            }) => assert_eq!(word, node_word::OTHER),
            other => panic!("{other:?}"),
        }
    }

    /// A walk at rest with the subject placed and the tip taken, as the
    /// verifier's acceptance finds it.
    fn placed_walk<'s>(
        source: &'s mut super::SliceSource<'static>,
    ) -> super::Tee<'s, 'static, super::SliceSource<'static>, NoRoots> {
        use super::{ChainTip, Roots, Tee, TipFrom};
        let tip = std::sync::Arc::new(std::sync::Mutex::new(Some(Some(ChainTip::new(
            967_896,
            1_700_000_000,
        )))));
        let mut tee = Tee::new(source, None, 0, Roots::Checked, TipFrom::Held(None), tip);
        tee.reached = true;
        tee
    }

    struct NoRoots;
    impl super::HeaderService for NoRoots {
        async fn is_valid_root_for_height(&self, _: &str, _: u32) -> Result<bool, String> {
            Ok(false)
        }
    }

    /// The answer a walk's acceptance gives: not judged (`other`), naming
    /// the transaction and the input.
    fn not_judged_at(
        answer: Result<Vec<(u64, super::Hash32)>, super::AtRestError>,
        txid: super::Hash32,
        vin: u32,
    ) {
        match answer {
            Err(super::AtRestError::NotJudged {
                word,
                txid: named,
                input,
                ..
            }) => {
                assert_eq!(word, super::node_word::OTHER);
                assert_eq!(named, super::display_hex(&txid));
                assert_eq!(input, Some(vin));
            }
            other => panic!("{other:?}"),
        }
    }

    /// A door takes a payment only where its walk read every input it owes
    /// a reading: an unsettled input whose coin the walk does not hold is not
    /// judged (`other`), never taken.
    #[test]
    fn an_unsettled_input_without_its_coin_is_not_judged() {
        use super::{coin_era, SliceSource, Unsettled, Walked};
        let mut source = SliceSource(&[]);
        let mut tee = placed_walk(&mut source);
        tee.walked.push(Walked {
            txid: [9; 32],
            raw: vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0].into_boxed_slice(),
            inputs: vec![Unsettled {
                txid: [9; 32],
                offset: 0,
                vin: 1,
                eras: vec![coin_era::Era::AfterGenesis, coin_era::Era::AfterChronicle],
                coin: None,
            }],
        });
        not_judged_at(tee.settle(Ok(Vec::new())), [9; 32], 1);
    }

    /// A door takes a payment only where its walk placed every transaction
    /// it came to: one whose creator has no output left when its turn comes
    /// is not judged (`other`), naming that transaction and input.
    #[test]
    fn a_transaction_the_walk_cannot_place_is_not_judged() {
        use super::{SliceSource, TxBody};
        use bsv_sdk::transaction::beef_stream::InputRef;
        let mut source = SliceSource(&[]);
        let mut tee = placed_walk(&mut source);
        let input = |prev: [u8; 32]| InputRef {
            at: 0,
            prev,
            vout: 0,
            script: 0..0,
            sequence: u32::MAX,
        };
        let body = TxBody {
            raw: Vec::new(),
            version: 1,
            inputs: vec![input([7; 32]), input([6; 32])],
            outputs: Vec::new(),
            lock_time: 0,
        };
        let (_, spend, _) = tee.spend();
        tee.place(40, [8; 32], body, false, spend);
        not_judged_at(tee.settle(Ok(Vec::new())), [8; 32], 0);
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
