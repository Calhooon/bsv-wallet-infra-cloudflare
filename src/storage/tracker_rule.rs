//! The server's script verdict and request history (#72, #73).
//! A post result is a hint. Missing bytes never fail a tx; a spend the
//! server did not judge is no verdict, never a failed script.
use bsv_sdk::transaction::{
    Beef, InputRefusal, MerkleHash, SpendingTransaction, Transaction, TransactionOutput, Txid,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::StorageD1;
use crate::beef_at_rest::{
    confiscation_marker_sql, confiscation_words, holds_confiscation_marker, is_confiscation_form,
};
use crate::coin_era::COIN_ERA_UNSETTLED;
use crate::d1::{batch::BatchCollector, QVal, Query};
use crate::door::beef_measure::{TX_TOO_LARGE, TX_UNREADABLE};
use crate::door::scripts::Scripts;
use crate::error::{Error, Result};
use crate::node_word::{NodeWord, NotJudged, SCRIPT_WORK_BUDGET};

/// An input's coin: the output it spends and the height its transaction is
/// proven at, if a proof of it is held (`None`: no proof held, so its era is
/// not known).
#[derive(Debug, Clone)]
pub struct Coin {
    pub output: TransactionOutput,
    pub proven_height: Option<u32>,
}

/// Why the local script check does not take a signed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptRefusal {
    /// An input's scripts fail under the node's word: `input N: <the
    /// interpreter's words>`.
    Fails(String),
    /// An input this server did not judge (a coin with no proof held, a coin
    /// or a spend before Genesis, a budget passed).
    NotJudged { input: usize, not_judged: NotJudged },
}

impl ScriptRefusal {
    /// The refusal in words, as the request's history keeps them.
    pub fn words(&self) -> String {
        match self {
            ScriptRefusal::Fails(reason) => reason.clone(),
            ScriptRefusal::NotJudged { input, not_judged } => format!(
                "input {input}: not judged ({}: {})",
                not_judged.cause, not_judged.detail
            ),
        }
    }
}

/// The local script check of `processAction`: each input of the signed
/// transaction `raw_tx` against its coin, by the library's one-input door
/// under the node's `word` of the spend's era and the coin's, and this
/// server's budgets ([`NodeWord::input_rules`]), each input once, its work
/// charged to the transaction's total by the library's own rule
/// ([`SCRIPT_WORK_BUDGET`]'s `charge`). Only a coin whose proof is held has
/// a known era: a coin with none may be from before Genesis, which this
/// server does not judge, so it is not judged ([`COIN_ERA_UNSETTLED`]), and
/// neither is a coin proven before Genesis. Absent input context (a coin
/// per input, a coin's amount, bytes that are one transaction) is no
/// verdict.
pub fn script_refusal(word: &NodeWord, raw_tx: &[u8], coins: &[Coin]) -> Option<ScriptRefusal> {
    let tx = SpendingTransaction::from_bytes(raw_tx).ok()?;
    if tx.input_count() == 0 || coins.len() != tx.input_count() {
        return None;
    }
    let mut total = 0;
    // Every input is read: one this server does not judge is kept as the
    // answer, and the inputs after it are still run, so a failing script at
    // any coin whose proof is held ends the action.
    let mut not_judged: Option<ScriptRefusal> = None;
    for (vin, coin) in coins.iter().enumerate() {
        let Some(satoshis) = coin.output.satoshis else {
            return not_judged;
        };
        let Some(proven_height) = coin.proven_height else {
            not_judged.get_or_insert(ScriptRefusal::NotJudged {
                input: vin,
                not_judged: NotJudged {
                    cause: COIN_ERA_UNSETTLED,
                    detail: "no proof of the coin is held: its era is not known".into(),
                },
            });
            continue;
        };
        let rules = match word.input_rules(Some(proven_height)) {
            Ok(rules) => rules,
            Err(n) => {
                not_judged.get_or_insert(ScriptRefusal::NotJudged {
                    input: vin,
                    not_judged: n,
                });
                continue;
            }
        };
        let lock = coin.output.locking_script.to_binary();
        match tx.verify_input(vin, &lock, satoshis, &rules) {
            Ok(done) => {
                let charged = SCRIPT_WORK_BUDGET.charge(
                    &mut total,
                    u32::try_from(vin).ok()?,
                    done.work_spent,
                );
                // Past the transaction's total no later input is run.
                if let Err(cause) = charged {
                    return not_judged.or(Some(ScriptRefusal::NotJudged {
                        input: vin,
                        not_judged: NotJudged::of(&cause),
                    }));
                }
            }
            Err(InputRefusal::Invalid(e)) => {
                return Some(ScriptRefusal::Fails(format!("input {vin}: {}", e.message)))
            }
            Err(InputRefusal::Declined(e)) => {
                return not_judged.or(Some(ScriptRefusal::NotJudged {
                    input: vin,
                    not_judged: NotJudged::of_budget(e.resource_limit, e.message.clone()),
                }))
            }
            Err(_) => return not_judged,
        }
    }
    not_judged
}

/// `raw` as the one transaction it must be, or the refusal of bytes that are
/// not: what the test below cannot read it does not pass.
fn readable(raw: &[u8]) -> Result<Transaction> {
    Transaction::from_binary(raw).map_err(|_| Error::ValidationError(TX_UNREADABLE.to_string()))
}

/// The txid of `tx`, if it is of the node's confiscation form
/// ([`is_confiscation_form`]).
fn of_the_form(tx: &Transaction) -> Option<String> {
    let first = tx.outputs().first().map(|o| o.locking_script.to_binary());
    is_confiscation_form(first.as_deref()).then(|| tx.id())
}

/// The txid of the transaction `raw`, if it is of the node's confiscation
/// form; bytes that are not one transaction are refused.
pub fn confiscating(raw: &[u8]) -> Result<Option<String>> {
    readable(raw).map(|tx| of_the_form(&tx))
}

/// Each txid a BUMP of `beef` holds, with that BUMP's place.
fn proofs_of(beef: &Beef) -> HashSet<(MerkleHash, usize)> {
    let of_one = |(at, bump): (usize, &bsv_sdk::transaction::MerklePath)| {
        let leaves = bump.path.first().into_iter().flatten();
        leaves
            .filter_map(|leaf| leaf.hash())
            .map(|hash| (hash, at))
            .collect::<Vec<_>>()
    };
    beef.bumps().iter().enumerate().flat_map(of_one).collect()
}

/// `txid` as a leaf of a BUMP.
fn leaf(txid: Txid) -> MerkleHash {
    MerkleHash::from_display_bytes(txid.to_display_bytes())
}

/// The first transaction of the node's confiscation form that an action
/// carries with no proof: the action's own transaction `raw_tx`, or an entry
/// of its input BEEF, whether or not the action spends it, that names no BUMP
/// carrying it. The whole input BEEF is read, as the whole of it is sent.
/// Bytes of `raw_tx` that are not one transaction are for the caller to refuse
/// ([`parents_to_ask`] does); a BEEF holds no entry of such bytes.
pub fn confiscation_carried(raw_tx: &[u8], input_beef: Option<&Beef>) -> Option<String> {
    let of_the_beef = |beef: &Beef| {
        let proofs = proofs_of(beef);
        beef.txs()
            .iter()
            .filter(|entry| {
                let named = entry.bump_index();
                !named.is_some_and(|at| proofs.contains(&(leaf(entry.txid()), at)))
            })
            .find_map(|entry| confiscating(entry.raw_tx()?).ok().flatten())
    };
    let own = confiscating(raw_tx).ok().flatten();
    own.or_else(|| input_beef.and_then(of_the_beef))
}

/// Refuses, for `method`, an action that carries a transaction of the node's
/// confiscation form with no proof ([`confiscation_carried`]) or bytes this
/// server cannot read, its own or its input BEEF's, and answers the txids
/// whose stored bytes are still to be asked for: those it spends, or its input
/// BEEF names, where the BEEF holds neither their bytes nor their proof.
pub fn parents_to_ask(
    method: &str,
    raw_tx: &[u8],
    input_beef: Option<&[u8]>,
) -> Result<BTreeSet<String>> {
    let tx = readable(raw_tx)?;
    let beef = input_beef
        .map(Beef::from_binary)
        .transpose()
        .map_err(|_| Error::ValidationError(TX_TOO_LARGE.to_string()))?;
    if let Some(txid) = confiscation_carried(raw_tx, beef.as_ref()) {
        return Err(confiscation_refused(method, &txid));
    }
    let mut named: HashSet<Txid> = tx.inputs().iter().filter_map(|i| i.source_txid).collect();
    if let Some(beef) = &beef {
        let proven: HashSet<_> = proofs_of(beef).into_iter().map(|(hash, _)| hash).collect();
        named.extend(beef.txs().iter().map(|entry| entry.txid()));
        named.retain(|txid| {
            beef.find_txid(*txid).is_none_or(|e| e.is_txid_only()) && !proven.contains(&leaf(*txid))
        });
    }
    Ok(named.iter().map(|txid| txid.to_string()).collect())
}

/// A stored transaction's bytes, read whole: none kept anywhere is the
/// server's internal error, as a failed read is.
pub(super) fn held_bytes(transaction_id: i64, read: Option<Vec<u8>>) -> Result<Vec<u8>> {
    read.ok_or_else(|| {
        Error::InternalError(format!(
            "R2 object transactions/{transaction_id}/raw_tx not found"
        ))
    })
}

/// The most txids one statement asks for, as one bound JSON array: under
/// D1's 2 MB to a bound value.
const ASKED_AT_ONCE: usize = 10_000;

/// The most bytes of transactions one statement answers: as hex, under D1's
/// 2 MB to a value. A longer one is read from the bucket.
const READ_AT_ONCE: u64 = 900_000;

/// What a transaction whose bytes only the bucket holds is taken for among
/// the [`READ_AT_ONCE`] bytes of [`tested_parents_sql`]: 20 of them at most.
const BUCKET_READ: u64 = READ_AT_ONCE / 20;

/// A stored transaction's bytes where a row holds them: its own (`t`), else
/// its broadcast request's.
const BYTES_IN_A_ROW: &str = "CASE WHEN length(t.raw_tx) > 0 THEN t.raw_tx \
     ELSE (SELECT r.raw_tx FROM proven_tx_reqs r WHERE r.txid = t.txid) END";

/// The caller's stored transactions among the txids asked, the first row of
/// each. The `+` keeps the lookup on the txids, not on every row of the
/// caller's. Binds: user_id, the txids.
fn first_rows_sql(asked: &str) -> String {
    format!(
        "first_rows AS (SELECT MIN(t.transaction_id) AS id FROM transactions t \
         WHERE +t.user_id = ? AND {asked} GROUP BY t.txid)"
    )
}

/// Of each stored parent asked: its row, whether its proof is stored and at
/// what height, and the length of its bytes where a row holds them; never the
/// bytes. Binds: user_id, the txids.
fn parents_sql(asked: &str) -> String {
    format!(
        "WITH {} SELECT t.txid, t.transaction_id, p.txid IS NOT NULL AS proven, p.height, \
         length(CAST({BYTES_IN_A_ROW} AS BLOB)) AS bytes \
         FROM first_rows f JOIN transactions t ON t.transaction_id = f.id \
         LEFT JOIN proven_txs p ON p.txid = t.txid",
        first_rows_sql(asked)
    )
}

/// The bytes of the stored transactions `asked`, by their row's id.
fn bytes_sql(asked: &str) -> String {
    format!(
        "SELECT t.transaction_id, hex({BYTES_IN_A_ROW}) AS raw_tx \
         FROM transactions t WHERE {asked}"
    )
}

/// Of the stored parents asked, with no stored proof, those whose bytes hold
/// the form's marker or are in no row, one after another while they are at
/// most the bytes bound together; then one more, `fits` 0 and no bytes of
/// it, where there are more. Binds: user_id, the txids, the bytes three times.
fn tested_parents_sql(asked: &str) -> String {
    format!(
        "WITH {}, \
         tested AS (SELECT t.transaction_id, \
            coalesce(nullif(length(CAST({BYTES_IN_A_ROW} AS BLOB)), 0), {BUCKET_READ}) AS bytes \
            FROM first_rows f JOIN transactions t ON t.transaction_id = f.id \
            WHERE NOT EXISTS (SELECT 1 FROM proven_txs p WHERE p.txid = t.txid) \
              AND (coalesce(length({BYTES_IN_A_ROW}), 0) = 0 \
                   OR instr(CAST({BYTES_IN_A_ROW} AS BLOB), {}) > 0)), \
         summed AS (SELECT transaction_id, bytes, \
            SUM(bytes) OVER (ORDER BY transaction_id) AS upto FROM tested) \
         SELECT t.transaction_id, s.bytes, s.upto <= ? AS fits, \
            CASE WHEN s.upto <= ? THEN hex({BYTES_IN_A_ROW}) END AS raw_tx \
         FROM summed s JOIN transactions t ON t.transaction_id = s.transaction_id \
         WHERE s.upto - s.bytes <= ? ORDER BY s.upto",
        first_rows_sql(asked),
        confiscation_marker_sql()
    )
}

/// The refusal by `method` of an action that carries `txid`, a transaction of
/// the node's confiscation form with no proof: a refused argument.
pub fn confiscation_refused(method: &str, txid: &str) -> Error {
    Error::ValidationError(format!("{method}: {}", confiscation_words(txid)))
}

/// The judgment of a transaction `processAction` is about to send, before
/// anything is written ([`judgment_before_send`]).
#[derive(Debug)]
pub enum SendJudgment {
    /// Every spend runs under the node's word, and the transaction is final
    /// for the next block with every coinbase it spends matured: it is sent.
    Taken,
    /// The node's word refuses it, typed as the payment doors type it: a
    /// spend (`ERR_SPEND_REFUSED`: a script, an output's shape, value
    /// created, an output not there), a lock time (`ERR_NOT_FINAL`), a
    /// coinbase (`ERR_IMMATURE_COINBASE`). The call is refused with it.
    Refused(Error),
    /// This server did not judge it (a coin or a spend before Genesis, a
    /// budget passed, no mining tip to settle a lock time or a coinbase's
    /// depth, bytes the verifier does not read). No verdict: the
    /// transaction is sent and the network judges it. The words say why.
    NotJudged(String),
}

/// `processAction`'s one judgment of a transaction it is about to send: the
/// stored input BEEF with the signed transaction `raw_tx` merged, cut to the
/// transaction and its ancestors (an AtomicBEEF, the form a payment door
/// reads), judged by the payment doors' own judgment
/// ([`crate::beef_at_rest::read_at_rest`]) under the node's word at the tip
/// of `word`, never below the highest height the bundle proves, whether or
/// not an entry names that proof, as the doors take theirs. Each coin's era
/// is settled as at the doors: a coin the bundle proves at the height of its
/// proof, one it does not under every era its creator's interval of heights
/// touches. The bundle's proofs are the signer's own, each root taken as
/// carried. The answers map by the signer's rule ([`SendJudgment`]): a spend every reading refuses, not
/// final, or spending a coinbase not matured is refused before anything is
/// written; a spend whose readings differ, or that reaches before Genesis,
/// or that the judgment does not judge for any other cause, is sent with no
/// verdict, and the network judges it. `None` when the input BEEF and the
/// signed transaction do not make one BEEF, so there is no BEEF to judge.
pub async fn judgment_before_send(
    input_beef: &[u8],
    raw_tx: &[u8],
    word: &NodeWord,
) -> Option<SendJudgment> {
    let bundle = bundle_to_send(input_beef, raw_tx)?;
    Some(judge_bundle(&bundle, word).await)
}

/// The BEEF [`judgment_before_send`] judges, and the highest height it proves.
pub(super) struct SendBundle {
    bytes: Vec<u8>,
    highest: Option<u32>,
}

impl SendBundle {
    /// The scripts [`judge_bundle`] runs, read into the call's.
    pub(super) fn read_into(&self, scripts: &mut Scripts) {
        scripts.beef(&self.bytes);
    }
}

/// The coins the one-input check of a stored transaction judges it against
/// ([`script_refusal`]), one for each of its inputs.
pub(super) struct LocalCoins(Vec<Coin>);

impl LocalCoins {
    /// The scripts [`script_refusal`] runs for `raw`, read into the call's:
    /// the inputs whose coin has a stored proof. `raw` decoded when its coins
    /// were read.
    pub(super) fn read_into(&self, raw: &[u8], scripts: &mut Scripts) {
        let Ok(tx) = bsv_sdk::transaction::Transaction::from_binary(raw) else {
            return;
        };
        for (input, coin) in tx.inputs().iter().zip(&self.0) {
            if coin.proven_height.is_some() {
                let unlock = input.unlocking_script.as_ref();
                scripts.input(
                    &unlock.map(|s| s.to_binary()).unwrap_or_default(),
                    &coin.output.locking_script.to_binary(),
                );
            }
        }
    }
}

/// The caller's own stored parents of one transaction, each once, their bytes
/// not read ([`StorageD1::local_parents`]).
#[derive(Default)]
pub(super) struct LocalParents {
    /// An upper bound of the scripts' bytes that the one-input check can run:
    /// the transaction's own length and each stored parent's, once however
    /// many of the parent's outputs it spends (and once more for each time
    /// one output is named again). 0: a parent's bytes are not held, so no
    /// script is run.
    pub(super) weight: u64,
    parents: Vec<LocalParent>,
}

struct LocalParent {
    txid: String,
    transaction_id: i64,
    bytes: u64,
    /// Its bytes are read from a row, not from the bucket.
    in_a_row: bool,
    proven: bool,
    height: Option<u32>,
}

impl LocalParents {
    /// The parents in turn, as many together as [`READ_AT_ONCE`] bytes of
    /// them, and never fewer than one.
    fn at_once(&self) -> Vec<&[LocalParent]> {
        let mut parts = Vec::new();
        let (mut from, mut bytes) = (0, 0u64);
        for (at, parent) in self.parents.iter().enumerate() {
            if at > from && bytes.saturating_add(parent.bytes) > READ_AT_ONCE {
                parts.push(&self.parents[from..at]);
                (from, bytes) = (at, 0);
            }
            bytes = bytes.saturating_add(parent.bytes);
        }
        if from < self.parents.len() {
            parts.push(&self.parents[from..]);
        }
        parts
    }
}

/// Stored parents with no stored proof, by txid, as the test of the node's
/// confiscation form found each: the txid of one of the form, or the refusal
/// of bytes that cannot be read.
pub(super) type Tested = BTreeMap<String, Result<Option<String>>>;

/// What the one read of a call's stored parents gives
/// ([`StorageD1::read_parents`]).
pub(super) struct ReadParents {
    /// The coins of the one-input check; `None`: it has no verdict. A read
    /// that failed runs nothing.
    pub(super) coins: Result<Option<LocalCoins>>,
    pub(super) tested: Tested,
}

/// The stored input BEEF with the signed transaction merged, cut to the
/// transaction and its ancestors; `None` when the two do not make one BEEF.
pub(super) fn bundle_to_send(input_beef: &[u8], raw_tx: &[u8]) -> Option<SendBundle> {
    bsv_sdk::transaction::Beef::from_binary(input_beef)
        .and_then(|mut beef| {
            // Every proof the bundle carries, read before the cut, which
            // keeps only those an entry it keeps names.
            let highest = beef.bumps().iter().map(|b| b.block_height).max();
            let txid = beef.merge_raw_tx(raw_tx.to_vec(), None)?.txid();
            Ok(SendBundle {
                bytes: beef.to_binary_atomic(txid)?,
                highest,
            })
        })
        .ok()
}

async fn judge_bundle(bundle: &SendBundle, word: &NodeWord) -> SendJudgment {
    use crate::beef_at_rest::{read_at_rest, AtRestError, Roots, SliceSource, TipFrom};
    let SendBundle { bytes, highest } = bundle;
    let mut source = SliceSource(bytes);
    let judged = read_at_rest(
        &mut source,
        Some(&OwnProofs),
        bytes.len() as u64,
        Roots::Checked,
        TipFrom::Held(crate::node_word::no_older_than(word.tip(), *highest)),
    )
    .await;
    match judged {
        Ok(_) => SendJudgment::Taken,
        Err(
            e @ (AtRestError::SpendRefused { .. }
            | AtRestError::NotFinal { .. }
            | AtRestError::ImmatureCoinbase { .. }
            | AtRestError::ConfiscationForm { .. }),
        ) => {
            let message = format!("processAction: {}", e.verdict_words());
            SendJudgment::Refused(e.into_error(message))
        }
        Err(e) => SendJudgment::NotJudged(e.verdict_words()),
    }
}

/// The signer's own bundle: every root it carries is taken as carried, as
/// the wallet stored it.
struct OwnProofs;

impl crate::services::chaintracker::HeaderService for OwnProofs {
    async fn is_valid_root_for_height(&self, _: &str, _: u32) -> std::result::Result<bool, String> {
        Ok(true)
    }
}

/// Append against the current DB value, so concurrent posts cannot lose notes.
/// Preserve other history keys and keep the newest 32 notes, as toolbox v0.7.4.
pub(crate) const APPEND_NOTE_SQL: &str = "UPDATE proven_tx_reqs SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), history = json_set(\
    CASE WHEN json_valid(history) AND json_type(history) = 'object' THEN history \
         ELSE json_object('previous', history) END, '$.notes', \
    json((SELECT json_group_array(json(value)) FROM (\
        SELECT value FROM json_each(CASE WHEN json_valid(history) AND json_type(history, '$.notes') = 'array' \
             THEN json_extract(history, '$.notes') ELSE '[]' END) \
        WHERE key >= json_array_length(CASE WHEN json_valid(history) AND json_type(history, '$.notes') = 'array' \
             THEN json_extract(history, '$.notes') ELSE '[]' END) - 31 \
        UNION ALL SELECT ?)))) WHERE txid = ?";

/// A broadcaster's take of the txid (its answer to this server's own send,
/// or the second source's word that the network holds it), kept under the
/// history's own `broadcastTaken` key, never among the bounded notes.
/// Binds: when, by (the method or task that read the take), txid.
pub(crate) const RECORD_TAKEN_SQL: &str = "UPDATE proven_tx_reqs SET history = json_set(\
    CASE WHEN json_valid(history) AND json_type(history) = 'object' THEN history \
         ELSE json_object('previous', history) END, \
    '$.broadcastTaken', json_object('when', ?, 'by', ?)) WHERE txid = ?";

/// Why a broadcast request was marked refused (`invalid`, `doubleSpend`),
/// under the history's own `refusal` key: `{when, by, outcome, detail,
/// secondSource}`. `outcome` is `invalidTx`, `doubleSpend` or `aborted`;
/// `detail` the broadcaster's words as `kept_words` keeps them, the check's
/// or the monitor's, at most `REFUSAL_DETAIL_MAX` characters, none for an
/// abort; `secondSource` what the second source
/// answered, where it was asked. Written only onto the request the mark
/// itself moved: its status is the mark's and its `updated_at` the mark's own.
/// Binds: when, by, outcome, detail, second_source, txid, status, updated_at.
pub(crate) const RECORD_REFUSAL_SQL: &str = "UPDATE proven_tx_reqs SET history = json_set(\
    CASE WHEN json_valid(history) AND json_type(history) = 'object' THEN history \
         ELSE json_object('previous', history) END, \
    '$.refusal', json_object('when', ?, 'by', ?, 'outcome', ?, 'detail', ?, 'secondSource', ?)) \
     WHERE txid = ? AND status = ? AND updated_at = ?";

/// The most characters of a refusal's `detail`.
pub(crate) const REFUSAL_DETAIL_MAX: usize = 512;

/// The most characters kept of a broadcaster's words.
pub(crate) const KEPT_WORDS_MAX: usize = 160;

/// What is kept of a broadcaster's or a second source's words: its status
/// word and its short reason. From an answer in JSON, only its own
/// top-level `txStatus`, `status`, `title`, `error`, `detail`, `extraInfo`,
/// `reason` and `message`. A URL is kept without its query or fragment; a
/// word that names a token, a key, a secret, a signature, a cookie, an
/// authorization or a header is dropped with the word after it; a word that
/// carries `=`, `?` or `&`, or is longer than 24 characters, is dropped. At
/// most `KEPT_WORDS_MAX` characters.
pub(crate) fn kept_words(text: &str) -> String {
    const OWN_FIELDS: [&str; 8] = [
        "txStatus",
        "status",
        "title",
        "error",
        "detail",
        "extraInfo",
        "reason",
        "message",
    ];
    const NAMES: [&str; 9] = [
        "token",
        "key",
        "secret",
        "signature",
        "cookie",
        "authorization",
        "bearer",
        "password",
        "x-",
    ];
    let mut words: Vec<String> = Vec::new();
    let push_words = |part: &str, words: &mut Vec<String>| {
        let mut skip_next = false;
        for word in part.split_whitespace() {
            // A URL without its query or fragment.
            let w = match word.find("://") {
                Some(at) => &word[..word[at..].find(['?', '#']).map_or(word.len(), |e| at + e)],
                None => word,
            };
            let lower = w.to_lowercase();
            let names = NAMES.iter().any(|n| lower.contains(n));
            if std::mem::take(&mut skip_next) || names {
                skip_next = names;
                continue;
            }
            let core = w.trim_matches(|c: char| !c.is_alphanumeric());
            if !w.contains("://") && (w.contains(['=', '?', '&']) || core.chars().count() > 24) {
                continue;
            }
            words.push(w.to_string());
        }
    };
    let json_at = text.find('{');
    let parsed = json_at.and_then(|at| {
        serde_json::from_str::<serde_json::Map<String, Value>>(&text[at..text.rfind('}')? + 1]).ok()
    });
    match (json_at, parsed) {
        (Some(at), Some(own)) => {
            push_words(&text[..at], &mut words);
            for field in OWN_FIELDS {
                match own.get(field) {
                    Some(Value::String(v)) => push_words(v, &mut words),
                    Some(Value::Number(n)) => words.push(n.to_string()),
                    _ => {}
                }
            }
        }
        _ => push_words(text, &mut words),
    }
    words.join(" ").chars().take(KEPT_WORDS_MAX).collect()
}

/// The binds of `RECORD_REFUSAL_SQL` for the mark of `txid` to `status` at
/// `when` (the mark's own `updated_at`).
pub(crate) fn refusal_record(
    when: &str,
    by: &str,
    outcome: &str,
    detail: Option<&str>,
    second_source: Option<&str>,
    txid: &str,
    status: &str,
) -> Vec<QVal> {
    let detail: Option<String> =
        detail.map(|d| d.chars().take(REFUSAL_DETAIL_MAX).collect::<String>());
    vec![
        QVal::Text(when.to_string()),
        QVal::Text(by.to_string()),
        QVal::Text(outcome.to_string()),
        detail.into(),
        second_source.map(str::to_string).into(),
        QVal::Text(txid.to_string()),
        QVal::Text(status.to_string()),
        QVal::Text(when.to_string()),
    ]
}

/// Runs `RECORD_REFUSAL_SQL` with `refusal_record`'s binds; an error is
/// logged, never answered.
pub(crate) async fn record_refusal(db: &worker::D1Database, binds: Vec<QVal>) {
    let mut q = Query::new(RECORD_REFUSAL_SQL);
    for b in binds {
        q = q.bind(b);
    }
    if let Err(e) = q.execute(db).await {
        worker::console_error!("the refusal of a broadcast request was not recorded: {}", e);
    }
}

pub(crate) async fn append_note(db: &worker::D1Database, txid: &str, note: Value) -> Result<()> {
    Query::new(APPEND_NOTE_SQL)
        .bind(note.to_string())
        .bind(txid)
        .execute(db)
        .await?;
    Ok(())
}

impl<B: crate::services::BroadcastService + crate::services::ProofService> StorageD1<'_, B> {
    /// Refuses, for `method`, an action one of whose `parents`
    /// ([`parents_to_ask`]) the caller has stored, with no stored proof, and is
    /// of the node's confiscation form, or keeps bytes that cannot be read. A
    /// txid the caller has not stored is no refusal. One this call has `read`
    /// ([`read_parents`](Self::read_parents)) is tested by those bytes. The
    /// others are asked for in one statement (one for each [`ASKED_AT_ONCE`]
    /// of them), whatever they are in number or in bytes: where those that
    /// hold the form's marker are more than [`READ_AT_ONCE`] bytes together,
    /// what is not read is not passed. The bucket is read only for a
    /// transaction whose bytes are in no row.
    pub(super) async fn refuse_stored_confiscation(
        &self,
        user_id: i64,
        method: &str,
        parents: &BTreeSet<String>,
        mut read: Tested,
    ) -> Result<()> {
        #[derive(Deserialize)]
        struct Stored {
            transaction_id: f64,
            bytes: f64,
            fits: f64,
            raw_tx: Option<String>,
        }
        let mut others = Vec::new();
        for txid in parents {
            match read.remove(txid) {
                Some(tested) => {
                    if let Some(txid) = tested? {
                        return Err(confiscation_refused(method, &txid));
                    }
                }
                None => others.push(QVal::Text(txid.clone())),
            }
        }
        let mut room = READ_AT_ONCE;
        for asked in others.chunks(ASKED_AT_ONCE) {
            let (among, txids) = crate::d1::chunks::json_in("t.txid", asked);
            let rows: Vec<Stored> = Query::new(tested_parents_sql(&among))
                .bind(user_id)
                .bind(txids)
                .bind(room as i64)
                .bind(room as i64)
                .bind(room as i64)
                .fetch_all(self.db)
                .await?;
            for row in &rows {
                if row.fits == 0.0 {
                    return Err(Error::ValidationError(TX_TOO_LARGE.to_string()));
                }
                room = room.saturating_sub(row.bytes as u64);
                let id = row.transaction_id as i64;
                let in_row = row.raw_tx.as_deref().unwrap_or_default();
                let raw = held_bytes(id, self.stored_raw_tx(id, in_row).await?)?;
                if let Some(txid) = confiscating(&raw)? {
                    return Err(confiscation_refused(method, &txid));
                }
            }
        }
        Ok(())
    }

    /// A stored transaction's bytes: its row's (`in_row`, as hex), else the
    /// bucket's; `None` where neither holds them.
    pub(super) async fn stored_raw_tx(
        &self,
        transaction_id: i64,
        in_row: &str,
    ) -> Result<Option<Vec<u8>>> {
        let inline = hex::decode(in_row).map_err(|e| Error::InternalError(e.to_string()))?;
        if !inline.is_empty() {
            return Ok(Some(inline));
        }
        crate::r2::BlobStore::new(self.blobs)
            .get("transactions", transaction_id, "raw_tx", None)
            .await
    }

    /// The one-input check of the caller's own `raw` transaction, where no
    /// input BEEF is judged ([`judgment_before_send`]): each input against
    /// its coin ([`read_parents`](Self::read_parents)). No coins: no verdict.
    pub(super) async fn local_script_refusal(
        &self,
        raw: &[u8],
        coins: Option<LocalCoins>,
    ) -> Option<ScriptRefusal> {
        let LocalCoins(coins) = coins?;
        let word = NodeWord::of_this_server(self.header_provider).await;
        script_refusal(&word, raw, &coins)
    }

    /// The caller's own stored parents of `raw`: where the bytes of each are
    /// and how many, and its stored proof's height; the bytes themselves are
    /// not read. One statement (one for each [`ASKED_AT_ONCE`] of them), and a
    /// head of the bucket's object for a parent whose bytes are in no row.
    pub(super) async fn local_parents(&self, user_id: i64, raw: &[u8]) -> Result<LocalParents> {
        #[derive(Deserialize)]
        struct Row {
            txid: String,
            transaction_id: f64,
            proven: f64,
            height: Option<f64>,
            bytes: Option<f64>,
        }
        let none = LocalParents::default();
        let Ok(tx) = Transaction::from_binary(raw) else {
            return Ok(none);
        };
        let mut named: BTreeMap<String, BTreeMap<u32, u64>> = BTreeMap::new();
        for input in tx.inputs() {
            let Some(txid) = input.source_txid.map(|t| t.to_string()) else {
                return Ok(none);
            };
            *named
                .entry(txid)
                .or_default()
                .entry(input.source_output_index)
                .or_default() += 1;
        }
        drop(tx);
        let txids: Vec<QVal> = named.keys().cloned().map(QVal::Text).collect();
        let mut rows: BTreeMap<String, Row> = BTreeMap::new();
        for asked in txids.chunks(ASKED_AT_ONCE) {
            let (among, txids) = crate::d1::chunks::json_in("t.txid", asked);
            let some: Vec<Row> = Query::new(parents_sql(&among))
                .bind(user_id)
                .bind(txids)
                .fetch_all(self.db)
                .await?;
            rows.extend(some.into_iter().map(|row| (row.txid.clone(), row)));
        }
        if rows.len() < named.len() {
            return Ok(none);
        }
        let mut weight = raw.len() as u64;
        let mut parents = Vec::with_capacity(rows.len());
        for (txid, row) in rows {
            let id = row.transaction_id as i64;
            let in_a_row = row.bytes.is_some_and(|n| n > 0.0);
            let bytes = self
                .stored_len(row.bytes, "transactions", id, "raw_tx")
                .await?;
            let Some(bytes) = bytes else {
                return Ok(none);
            };
            let times = named.get(&txid).and_then(|n| n.values().copied().max());
            weight = weight.saturating_add(bytes.saturating_mul(times.unwrap_or(1)));
            parents.push(LocalParent {
                txid,
                transaction_id: id,
                bytes,
                in_a_row: in_a_row && bytes <= READ_AT_ONCE,
                proven: row.proven != 0.0,
                height: row.height.and_then(|h| u32::try_from(h as i64).ok()),
            });
        }
        Ok(LocalParents { weight, parents })
    }

    /// The one read of the stored `parents` of `raw`
    /// ([`local_parents`](Self::local_parents)): the coins
    /// [`local_script_refusal`](Self::local_script_refusal) judges it against,
    /// whose scripts the call's class is read from, and the test of the
    /// confiscation form for each parent with no stored proof. Never a network
    /// index or explorer. A parent's proven height is its txid's stored proof
    /// (`proven_txs`); with none the coin's era is not known and it is not
    /// judged ([`script_refusal`]). Statements of at most [`READ_AT_ONCE`]
    /// bytes each, so never more than the parents; the bucket is read for a
    /// parent whose bytes are in no row.
    pub(super) async fn read_parents(
        &self,
        raw: &[u8],
        parents: &LocalParents,
    ) -> Result<ReadParents> {
        #[derive(Deserialize)]
        struct Bytes {
            transaction_id: f64,
            raw_tx: String,
        }
        let mut read = ReadParents {
            coins: Ok(None),
            tested: Tested::new(),
        };
        let Ok(tx) = Transaction::from_binary(raw) else {
            return Ok(read);
        };
        let mut spent: BTreeMap<String, BTreeMap<u32, Option<TransactionOutput>>> = BTreeMap::new();
        for input in tx.inputs() {
            let txid = input.source_txid.map(|t| t.to_string()).unwrap_or_default();
            let outputs = spent.entry(txid).or_default();
            outputs.insert(input.source_output_index, None);
        }
        let mut failed: BTreeMap<&str, String> = BTreeMap::new();
        for some in parents.at_once() {
            let ids: Vec<QVal> = some
                .iter()
                .filter(|p| p.in_a_row)
                .map(|p| QVal::Int(p.transaction_id))
                .collect();
            let mut in_rows: BTreeMap<i64, String> = BTreeMap::new();
            if !ids.is_empty() {
                let (among, ids) = crate::d1::chunks::json_in("t.transaction_id", &ids);
                let query = Query::new(bytes_sql(&among)).bind(ids);
                for row in query.fetch_all::<Bytes>(self.db).await? {
                    in_rows.insert(row.transaction_id as i64, row.raw_tx);
                }
            }
            for parent in some {
                let id = parent.transaction_id;
                let in_row = in_rows.remove(&id).unwrap_or_default();
                let bytes = match self.stored_raw_tx(id, &in_row).await {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        let words = match e {
                            Error::InternalError(words) => words,
                            e => e.to_string(),
                        };
                        if !parent.proven {
                            let e = Error::InternalError(words.clone());
                            read.tested.insert(parent.txid.clone(), Err(e));
                        }
                        failed.insert(&parent.txid, words);
                        continue;
                    }
                };
                if !parent.proven {
                    // As the statement of the others asks: bytes a row holds
                    // are of the form only where they hold its marker.
                    let tested = match &bytes {
                        Some(raw) if !in_row.is_empty() && !holds_confiscation_marker(raw) => {
                            Ok(None)
                        }
                        Some(raw) => confiscating(raw),
                        None => held_bytes(id, None).map(|_| None),
                    };
                    read.tested.insert(parent.txid.clone(), tested);
                }
                let one = bytes.and_then(|b| Transaction::from_binary(&b).ok());
                let one = one.filter(|one| one.id() == parent.txid);
                if let (Some(one), Some(outputs)) = (one, spent.get_mut(&parent.txid)) {
                    for (vout, output) in outputs {
                        *output = one.outputs().get(*vout as usize).cloned();
                    }
                }
            }
        }
        let heights: BTreeMap<&str, Option<u32>> = parents
            .parents
            .iter()
            .map(|p| (p.txid.as_str(), p.height))
            .collect();
        // Input after input: the first with no coin there leaves no verdict,
        // the first whose read failed is the check's own failure.
        let mut coins = Vec::with_capacity(tx.inputs().len());
        for input in tx.inputs() {
            let txid = input.source_txid.map(|t| t.to_string()).unwrap_or_default();
            if let Some(words) = failed.get(txid.as_str()) {
                read.coins = Err(Error::InternalError(words.clone()));
                return Ok(read);
            }
            let output = spent
                .get(&txid)
                .and_then(|outputs| outputs.get(&input.source_output_index)?.clone());
            let (Some(output), Some(height)) = (output, heights.get(txid.as_str())) else {
                return Ok(read);
            };
            coins.push(Coin {
                output,
                proven_height: *height,
            });
        }
        let run: usize = coins
            .iter()
            .map(|c| c.output.locking_script.to_binary().len())
            .sum();
        // Never more than was weighed.
        if (raw.len() + run) as u64 <= parents.weight {
            read.coins = Ok(Some(LocalCoins(coins)));
        }
        Ok(read)
    }

    /// The length of a stored blob: `in_row` where its column holds it, else
    /// the bucket object's own; `None`: neither holds it.
    pub(super) async fn stored_len(
        &self,
        in_row: Option<f64>,
        table: &str,
        id: i64,
        column: &str,
    ) -> Result<Option<u64>> {
        match in_row {
            Some(n) if n > 0.0 => Ok(Some(n as u64)),
            _ => {
                crate::r2::BlobStore::new(self.blobs)
                    .size(table, id, column)
                    .await
            }
        }
    }

    /// The judgment of a bundle in hand, under this server's word.
    pub(super) async fn judge_bundle(&self, bundle: &SendBundle) -> SendJudgment {
        judge_bundle(
            bundle,
            &NodeWord::of_this_server(self.header_provider).await,
        )
        .await
    }

    pub(super) async fn record_hint(
        &self,
        txid: &str,
        what: &str,
        outcome: &str,
        words: Value,
        retry: bool,
    ) -> Result<()> {
        let mut batch = BatchCollector::new(self.db);
        batch.add(
            APPEND_NOTE_SQL,
            vec![
                QVal::Text(
                    json!({
                        "when": Utc::now().to_rfc3339(), "what": what, "outcome": outcome,
                        "words": words, "nextReaskMinutes": if retry { Some(5) } else { None },
                    })
                    .to_string(),
                ),
                QVal::Text(txid.into()),
            ],
        )?;
        if retry {
            batch.add("UPDATE proven_tx_reqs SET status = 'unsent', attempts = attempts + 1, updated_at = ? WHERE txid = ? AND status IN ('unsent', 'sending', 'unprocessed')", vec![QVal::Text(Utc::now().to_rfc3339()), QVal::Text(txid.into())])?;
        }
        batch.execute().await?;
        Ok(())
    }

    /// The caller's own transaction `txid` ended by a script that fails under
    /// the node's word (`reason`): failed, its request invalid, its inputs
    /// released. A spend the server did not judge never comes here.
    pub(super) async fn fail_local_script(
        &self,
        user_id: i64,
        txid: &str,
        reason: &str,
        by: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let outcome = "invalidTx";
        let mut batch = BatchCollector::new(self.db);
        batch.add(APPEND_NOTE_SQL, vec![QVal::Text(json!({"when": now, "what": "localScriptVerdict", "outcome": "invalid", "words": [reason]}).to_string()), QVal::Text(txid.into())])?;
        // A checked proof or an earlier host retirement stands. All book writes
        // share the same status guard, in one D1 batch.
        const IDS: &str = "SELECT transaction_id FROM transactions WHERE txid = ? AND user_id = ? AND status IN ('unsigned', 'unprocessed', 'sending', 'nosend', 'nonfinal') AND NOT EXISTS (SELECT 1 FROM proven_tx_reqs r WHERE r.txid = transactions.txid AND r.status IN ('completed', 'doubleSpend'))";
        batch.add(&format!("UPDATE outputs SET spendable = 1, spent_by = NULL, spending_description = NULL, updated_at = ? WHERE spent_by IN ({IDS}) AND basket_id IS NOT NULL"), vec![QVal::Text(now.clone()), QVal::Text(txid.into()), QVal::Int(user_id)])?;
        batch.add(
            &format!(
                "UPDATE outputs SET spendable = 0, updated_at = ? WHERE transaction_id IN ({IDS}) AND {}",
                crate::monitor::by_proof::taken_back!()
            ),
            vec![
                QVal::Text(now.clone()),
                QVal::Text(txid.into()),
                QVal::Int(user_id),
            ],
        )?;
        batch.add(&format!("UPDATE proven_tx_reqs SET status = 'invalid', updated_at = ? WHERE txid = ? AND status NOT IN ('completed', 'doubleSpend') AND EXISTS (SELECT 1 FROM transactions WHERE transaction_id IN ({IDS}))"), vec![QVal::Text(now.clone()), QVal::Text(txid.into()), QVal::Text(txid.into()), QVal::Int(user_id)])?;
        batch.add(
            RECORD_REFUSAL_SQL,
            refusal_record(&now, by, outcome, Some(reason), None, txid, "invalid"),
        )?;
        batch.add(&format!("UPDATE transactions SET status = 'failed', updated_at = ? WHERE transaction_id IN ({IDS})"), vec![QVal::Text(now), QVal::Text(txid.into()), QVal::Int(user_id)])?;
        batch.execute().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv_sdk::script::{LockingScript, UnlockingScript};

    #[test]
    fn a_broadcasters_words_keep_the_status_word_and_the_short_reason_alone() {
        let echoed = r#"Arcade submit HTTP 400: {"error":"local structural refusal","request":{"url":"https://arcade.test/tx?callbackToken=abc","headers":{"X-CallbackToken":"abc"}}}"#;
        assert_eq!(
            kept_words(echoed),
            "Arcade submit HTTP 400: local structural refusal"
        );
        let plain = "ARC 461 : Malformed X-CallbackToken: abc Authorization: Bearer abc https://h.test/v1/tx?token=abc k=v deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        assert_eq!(
            kept_words(plain),
            "ARC 461 : Malformed https://h.test/v1/tx"
        );
        assert!(kept_words(&"word ".repeat(100)).chars().count() <= KEPT_WORDS_MAX);
    }
    use crate::node_word::{MEMORY_BUDGET, SCRIPT_MEMORY_BUDGET};
    use bsv_sdk::transaction::{Transaction, TransactionInput};

    fn subject(unlock: &[u8]) -> Vec<u8> {
        Transaction::with_params(
            1,
            vec![TransactionInput {
                source_txid: Some(bsv_sdk::Txid::from_hex(&"ab".repeat(32)).unwrap()),
                source_output_index: 0,
                unlocking_script: Some(UnlockingScript::from_binary(unlock).unwrap()),
                sequence: u32::MAX,
                ..Default::default()
            }],
            vec![TransactionOutput {
                satoshis: Some(1000),
                locking_script: LockingScript::from_binary(&[0x51]).unwrap(),
                change: false,
            }],
            0,
        )
        .to_binary()
    }

    fn coin(lock: &[u8]) -> Coin {
        Coin {
            output: TransactionOutput {
                satoshis: Some(1000),
                locking_script: LockingScript::from_binary(lock).unwrap(),
                change: false,
            },
            proven_height: Some(AFTER_CHRONICLE),
        }
    }

    /// A height after Chronicle, the era of a spend with no tip.
    const AFTER_CHRONICLE: u32 = 950_000;

    fn check(unlock: &[u8], lock: &[u8]) -> Option<ScriptRefusal> {
        script_refusal(&NodeWord::at(None), &subject(unlock), &[coin(lock)])
    }

    /// A minimal push of a positive script number.
    fn push_num(script: &mut Vec<u8>, n: usize) {
        let mut bytes = n.to_le_bytes().to_vec();
        while bytes.last() == Some(&0) {
            bytes.pop();
        }
        if bytes.last().is_some_and(|b| b & 0x80 != 0) {
            bytes.push(0);
        }
        script.push(bytes.len() as u8);
        script.extend_from_slice(&bytes);
    }

    /// `OP_1 <size> OP_NUM2BIN OP_DROP OP_0`: one element of `size` bytes, then
    /// a false result. Within the budget the script's own verdict is a refusal.
    fn element_then_false(size: usize) -> Vec<u8> {
        let mut lock = vec![0x51];
        push_num(&mut lock, size);
        lock.extend_from_slice(&[0x80, 0x75, 0x00]);
        lock
    }

    fn not_judged_for_memory(r: Option<ScriptRefusal>) -> bool {
        matches!(r, Some(ScriptRefusal::NotJudged { input: 0, ref not_judged }) if not_judged.cause == MEMORY_BUDGET)
    }

    #[test]
    fn a_stack_over_the_budget_is_not_judged() {
        // `<8 KB> (OP_DUP OP_CAT) x 11 OP_DROP OP_0`: the stack passes the
        // budget, so the check refuses it as not judged, never as a failed
        // script and never as taken.
        let mut unlock = vec![0x4d, 0x00, 0x20];
        unlock.extend_from_slice(&[0x42; 8 * 1024]);
        let mut lock = Vec::new();
        for _ in 0..11 {
            lock.extend_from_slice(&[0x76, 0x7e]);
        }
        lock.extend_from_slice(&[0x75, 0x00]);
        assert!(not_judged_for_memory(check(&unlock, &lock)));
    }

    #[test]
    fn a_small_script_keeps_its_verdict_under_the_budget() {
        assert_eq!(check(&[], &[0x51]), None);
        assert!(matches!(
            check(&[], &element_then_false(1024)),
            Some(ScriptRefusal::Fails(_))
        ));
    }

    #[test]
    fn the_check_runs_under_the_named_budget() {
        // One element and its per-element overhead fill the budget exactly; one
        // byte more is not judged. Fails if the call passes another budget.
        let overhead = bsv_sdk::script::flags::STACK_ELEMENT_OVERHEAD;
        let at = SCRIPT_MEMORY_BUDGET - overhead;
        assert!(matches!(
            check(&[], &element_then_false(at)),
            Some(ScriptRefusal::Fails(_))
        ));
        assert!(not_judged_for_memory(check(
            &[],
            &element_then_false(at + 1)
        )));
    }

    #[test]
    fn a_coin_with_no_proof_held_is_not_judged() {
        let mut unproven = coin(&[0x00]);
        unproven.proven_height = None;
        let r = script_refusal(&NodeWord::at(None), &subject(&[]), &[unproven]);
        assert!(
            matches!(r, Some(ScriptRefusal::NotJudged { input: 0, ref not_judged }) if not_judged.cause == COIN_ERA_UNSETTLED),
            "{r:?}"
        );
    }

    /// A failing script off the ordinary list, in each place of a stored
    /// transaction and its coins: read exactly when the check runs it.
    #[test]
    fn a_stored_transactions_scripts_are_read_where_the_check_runs_them() {
        // `OP_1 OP_2MUL OP_1 OP_EQUALVERIFY OP_1`.
        const FAILS: &[u8] = &[0x51, 0x8d, 0x51, 0x88, 0x51];
        let read = |unlock: &[u8], coin: Coin| {
            let mut scripts = Scripts::new();
            LocalCoins(vec![coin]).read_into(&subject(unlock), &mut scripts);
            scripts.ordinary()
        };
        for (unlock, lock) in [(&[][..], FAILS), (FAILS, &[0x51][..])] {
            assert!(matches!(check(unlock, lock), Some(ScriptRefusal::Fails(_))));
            assert!(!read(unlock, coin(lock)));
            // With no proof of the coin held, the input is not run.
            let mut unproven = coin(lock);
            unproven.proven_height = None;
            let refusal =
                script_refusal(&NodeWord::at(None), &subject(unlock), &[unproven.clone()]);
            assert!(matches!(refusal, Some(ScriptRefusal::NotJudged { .. })));
            assert!(read(unlock, unproven));
        }
        assert!(read(&[], coin(&[0x51])));
    }

    /// What a send judges, the action's own or a companion's, is its stored
    /// BEEF cut to its ancestry: a script outside the cut is not read.
    #[tokio::test]
    async fn a_bundle_is_read_as_it_is_judged() {
        use bsv_sdk::transaction::{Beef, MerklePath, MerklePathLeaf};
        const FAILS: &[u8] = &[0x51, 0x8d, 0x51, 0x88, 0x51];
        let output = |lock: &[u8]| TransactionOutput {
            satoshis: Some(1000),
            locking_script: LockingScript::from_binary(lock).unwrap(),
            change: false,
        };
        let spend = |of: &Transaction, vout: u32| TransactionInput {
            source_txid: Some(of.txid()),
            source_output_index: vout,
            unlocking_script: Some(UnlockingScript::from_binary(&[]).unwrap()),
            sequence: u32::MAX,
            ..Default::default()
        };
        // The parent's two outputs: output 0 or output 1 fails; the subject
        // spends output 0.
        for (locks, fails) in [([FAILS, &[0x51]], true), ([&[0x51], FAILS], false)] {
            let mut root = Transaction::from_binary(&subject(&[])).unwrap();
            root = Transaction::with_params(
                1,
                root.inputs().to_vec(),
                locks.iter().map(|l| output(l)).collect(),
                0,
            );
            // Beside it, a transaction the subject does not reach.
            let other =
                Transaction::with_params(1, vec![spend(&root, 1)], vec![output(&[0x51])], 0);
            let own = Transaction::with_params(1, vec![spend(&root, 0)], vec![output(&[0x51])], 0);
            let mut beef = Beef::new();
            let leaf = MerklePathLeaf::new_txid(0, root.txid().to_string().parse().unwrap());
            let at = beef.merge_bump(MerklePath::new(AFTER_CHRONICLE, vec![vec![leaf]]).unwrap());
            beef.merge_raw_tx(root.to_binary(), Some(at)).unwrap();
            beef.merge_raw_tx(other.to_binary(), None).unwrap();
            let bundle = bundle_to_send(&beef.to_binary().unwrap(), &own.to_binary()).unwrap();
            let mut scripts = Scripts::new();
            bundle.read_into(&mut scripts);
            assert_eq!(!scripts.ordinary(), fails);
            let judged = judge_bundle(&bundle, &NodeWord::at(None)).await;
            assert_eq!(
                matches!(judged, SendJudgment::Refused(_)),
                fails,
                "{judged:?}"
            );
            assert_eq!(matches!(judged, SendJudgment::Taken), !fails, "{judged:?}");
        }
    }

    /// The test's one statement, over the repository's own tables: of the
    /// caller's stored parents asked, those with no stored proof whose bytes
    /// hold the marker or are in no row, as many as fit, and the first that
    /// does not; found by their txids, whatever else the caller has stored.
    #[test]
    fn the_tested_parents_are_read_in_one_statement_as_many_as_fit() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let mut files: Vec<_> = std::fs::read_dir("migrations")
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|f| f.extension().is_some_and(|e| e == "sql"))
            .collect();
        files.sort();
        for file in files {
            db.execute_batch(&std::fs::read_to_string(file).unwrap())
                .unwrap();
        }
        db.execute_batch(
            "INSERT INTO users (user_id, identity_key) VALUES (1, 'a'), (2, 'b');
             PRAGMA foreign_keys = OFF;",
        )
        .unwrap();
        // 100 bytes that hold the marker, or do not.
        let marked = [vec![0x11; 93], hex::decode("006a0463667478").unwrap()].concat();
        let plain = vec![0x11; 100];
        let put = |user: i64, txid: &str, raw: Option<&[u8]>| {
            db.execute(
                "INSERT INTO transactions (user_id, status, reference, is_outgoing, description, txid, raw_tx) \
                 VALUES (?, 'completed', hex(randomblob(8)), 0, '', ?, ?)",
                rusqlite::params![user, txid, raw],
            )
            .unwrap();
        };
        let request = |txid: &str, raw: &[u8]| {
            db.execute(
                "INSERT INTO proven_tx_reqs (txid, raw_tx, status) VALUES (?, ?, 'unmined')",
                rusqlite::params![txid, raw],
            )
            .unwrap();
        };
        put(1, "a", Some(&marked));
        put(1, "b", Some(&plain));
        put(1, "c", None);
        request("c", &marked);
        put(1, "d", None);
        put(2, "e", Some(&marked));
        put(1, "f", Some(&marked));
        db.execute(
            "INSERT INTO proven_txs (txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) \
             VALUES ('f', 1, 0, '', '', X'00', X'00')",
            [],
        )
        .unwrap();
        put(1, "g", Some(&marked));
        put(1, "not asked", Some(&marked));
        let sql = tested_parents_sql("t.txid IN (SELECT value FROM json_each(?))");
        let asked = r#"["a","b","c","d","e","f","g"]"#;
        let read = |room: i64| -> Vec<(i64, i64, bool, Option<String>)> {
            db.prepare(&sql)
                .unwrap()
                .query_map(rusqlite::params![1, asked, room, room, room], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        let hexed = Some(hex::encode_upper(&marked));
        let bucket = BUCKET_READ as i64;
        let (a, c) = ((1, 100, true, hexed.clone()), (3, 100, true, hexed.clone()));
        // In no row: the bucket's to give, its hex empty.
        let d = |fits: bool| (4, bucket, fits, fits.then(String::new));
        let g = (7, 100, true, hexed);
        assert_eq!(
            read(READ_AT_ONCE as i64),
            [a.clone(), c.clone(), d(true), g.clone()]
        );
        assert_eq!(read(bucket + 300), [a.clone(), c.clone(), d(true), g]);
        assert_eq!(
            read(bucket + 299),
            [a.clone(), c.clone(), d(true), (7, 100, false, None)]
        );
        assert_eq!(read(200), [a, c, d(false)]);
        assert_eq!(read(99), [(1, 100, false, None)]);
        for sql in [
            sql,
            parents_sql("t.txid IN (SELECT value FROM json_each(?))"),
        ] {
            let unbound = sql.replace('?', "'1'");
            let plan: Vec<String> = db
                .prepare(&format!("EXPLAIN QUERY PLAN {unbound}"))
                .unwrap()
                .query_map([], |r| r.get(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            let by_txid = |step: &String| step.contains("idx_transactions_txid (txid=?)");
            assert!(plan.iter().any(by_txid), "{plan:#?}");
            assert!(
                !plan.iter().any(|step| step.starts_with("SCAN t")),
                "{plan:#?}"
            );
        }
    }

    /// A spend whose stored parent is not held has no coin: with one missing no
    /// script of the transaction is run; with each there, the script is.
    #[test]
    fn no_script_is_run_where_a_parent_is_not_held() {
        const FAILS: &[u8] = &[0x51, 0x8d, 0x51, 0x88, 0x51];
        let raw = subject(&[]);
        assert!(matches!(
            script_refusal(&NodeWord::at(None), &raw, &[coin(FAILS)]),
            Some(ScriptRefusal::Fails(_))
        ));
        assert_eq!(script_refusal(&NodeWord::at(None), &raw, &[]), None);
        // What is run is read, and nothing where nothing is.
        for (coins, ordinary) in [(vec![coin(FAILS)], false), (vec![], true)] {
            let mut scripts = Scripts::new();
            LocalCoins(coins).read_into(&raw, &mut scripts);
            assert_eq!(scripts.ordinary(), ordinary);
        }
    }

    /// The test's one statement at its bounds: 900,000 bytes that hold the
    /// marker are read and one more is not; 10,000 names are one statement and
    /// 10,001 are two, the last name asked for like the first.
    #[test]
    fn the_tested_parents_are_asked_for_up_to_both_bounds() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE transactions (transaction_id INTEGER PRIMARY KEY, user_id INTEGER, txid TEXT, raw_tx BLOB);
             CREATE INDEX idx_transactions_txid ON transactions (txid);
             CREATE TABLE proven_txs (txid TEXT UNIQUE);
             CREATE TABLE proven_tx_reqs (txid TEXT UNIQUE, raw_tx BLOB);",
        )
        .unwrap();
        let put = |txid: &str, raw: &[u8]| {
            db.execute(
                "INSERT INTO transactions (user_id, txid, raw_tx) VALUES (1, ?, ?)",
                rusqlite::params![txid, raw],
            )
            .unwrap();
        };
        let marker = hex::decode("006a0463667478").unwrap();
        let marked = |bytes: usize| [vec![0x11; bytes - marker.len()], marker.clone()].concat();
        let sql = tested_parents_sql("t.txid IN (SELECT value FROM json_each(?))");
        let read = |names: &[String]| -> Vec<(i64, bool)> {
            let (names, room) = (json!(names).to_string(), READ_AT_ONCE as i64);
            db.prepare(&sql)
                .unwrap()
                .query_map(rusqlite::params![1, names, room, room, room], |r| {
                    Ok((r.get(1)?, r.get(2)?))
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        for (n, bytes) in [450_000, 450_000, 450_001].into_iter().enumerate() {
            put(&format!("large {n}"), &marked(bytes));
        }
        let large = |n: &[usize]| n.iter().map(|n| format!("large {n}")).collect::<Vec<_>>();
        assert_eq!(read(&large(&[0, 1])), [(450_000, true), (450_000, true)]);
        assert_eq!(read(&large(&[0, 2])), [(450_000, true), (450_001, false)]);

        db.execute_batch("BEGIN").unwrap();
        let names: Vec<String> = (0..=ASKED_AT_ONCE).map(|n| format!("{n:064}")).collect();
        for (n, name) in names.iter().enumerate() {
            let last = n + 1 >= ASKED_AT_ONCE;
            put(
                name,
                &if last {
                    marked(100 + n)
                } else {
                    vec![0x11; 100]
                },
            );
        }
        db.execute_batch("COMMIT").unwrap();
        let asked = |names: &[String]| -> Vec<Vec<(i64, bool)>> {
            names.chunks(ASKED_AT_ONCE).map(read).collect()
        };
        assert_eq!(asked(&names[..10_000]), [[(10_099, true)]]);
        assert_eq!(asked(&names), [[(10_099, true)], [(10_100, true)]]);
    }

    /// The parents of one read, in as few parts as their bytes allow and never
    /// more than one a parent.
    #[test]
    fn the_parents_are_read_as_many_at_once_as_fit() {
        let sizes = |bytes: &[u64]| -> Vec<usize> {
            let parents = bytes
                .iter()
                .map(|bytes| LocalParent {
                    txid: String::new(),
                    transaction_id: 0,
                    bytes: *bytes,
                    in_a_row: true,
                    proven: false,
                    height: None,
                })
                .collect();
            let held = LocalParents { weight: 1, parents };
            held.at_once().iter().map(|part| part.len()).collect()
        };
        assert!(sizes(&[]).is_empty());
        assert_eq!(sizes(&[200; 4_500]), [4_500]);
        assert_eq!(sizes(&[200; 4_501]), [4_500, 1]);
        assert_eq!(
            sizes(&[READ_AT_ONCE * 2, 1, READ_AT_ONCE - 1, 1]),
            [1, 2, 1]
        );
        assert_eq!(sizes(&[READ_AT_ONCE; 3]), [1, 1, 1]);
    }

    #[test]
    fn a_coin_from_before_genesis_is_not_judged() {
        let mut old = coin(&[0x51]);
        old.proven_height = Some(600_000);
        let r = script_refusal(&NodeWord::at(None), &subject(&[]), &[old]);
        assert!(
            matches!(r, Some(ScriptRefusal::NotJudged { input: 0, ref not_judged }) if not_judged.cause == crate::node_word::BEFORE_GENESIS),
            "{r:?}"
        );
    }
}
