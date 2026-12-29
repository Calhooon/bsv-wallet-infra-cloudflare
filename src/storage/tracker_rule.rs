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
use crate::beef_at_rest::{confiscation_marker_sql, confiscation_words, is_confiscation_form};
use crate::coin_era::COIN_ERA_UNSETTLED;
use crate::d1::{batch::BatchCollector, QVal, Query};
use crate::door::beef_measure::{TX_TOO_LARGE, TX_UNREADABLE};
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

/// The most rows of [`stored_parents_sql`] read at once.
const ROWS_AT_ONCE: usize = 20;

/// Of the caller's stored transactions among the txids asked, with no stored
/// proof, those whose bytes hold the form's marker or are in no row: the
/// transaction's row, else its broadcast request's. The `+` keeps the lookup
/// on the txids, not on every row of the caller's. Binds: user_id, the txids.
fn stored_parents_sql(asked: &str) -> String {
    format!(
        "WITH parents AS (SELECT t.transaction_id, t.txid, \
            CASE WHEN length(t.raw_tx) > 0 THEN t.raw_tx \
                 ELSE (SELECT r.raw_tx FROM proven_tx_reqs r WHERE r.txid = t.txid) END AS raw_tx \
            FROM transactions t WHERE +t.user_id = ? AND {asked} \
              AND NOT EXISTS (SELECT 1 FROM proven_txs p WHERE p.txid = t.txid)) \
         SELECT transaction_id, txid, hex(raw_tx) AS raw_tx FROM parents \
         WHERE coalesce(length(raw_tx), 0) = 0 OR instr(CAST(raw_tx AS BLOB), {}) > 0 \
         ORDER BY txid, transaction_id LIMIT {ROWS_AT_ONCE}",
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
    /// txid the caller has not stored is no refusal. Reads only: one statement,
    /// and one more for each [`ROWS_AT_ONCE`] rows whose bytes hold the form's
    /// marker; the bucket only for a transaction whose bytes are in no row.
    pub(super) async fn refuse_stored_confiscation(
        &self,
        user_id: i64,
        method: &str,
        parents: &BTreeSet<String>,
    ) -> Result<()> {
        #[derive(Deserialize)]
        struct Stored {
            transaction_id: f64,
            txid: String,
            raw_tx: String,
        }
        let parents: Vec<QVal> = parents.iter().cloned().map(QVal::Text).collect();
        for mut asked in parents.chunks(ASKED_AT_ONCE) {
            while !asked.is_empty() {
                let (among, txids) = crate::d1::chunks::json_in("t.txid", asked);
                let rows: Vec<Stored> = Query::new(stored_parents_sql(&among))
                    .bind(user_id)
                    .bind(txids)
                    .fetch_all(self.db)
                    .await?;
                for row in &rows {
                    let id = row.transaction_id as i64;
                    let raw = held_bytes(id, self.stored_raw_tx(id, &row.raw_tx).await?)?;
                    if let Some(txid) = confiscating(&raw)? {
                        return Err(confiscation_refused(method, &txid));
                    }
                }
                // The txids after the last one read.
                asked = match rows.last() {
                    Some(last) if rows.len() == ROWS_AT_ONCE => {
                        let read = |v: &QVal| matches!(v, QVal::Text(t) if *t <= last.txid);
                        &asked[asked.partition_point(read)..]
                    }
                    _ => &[],
                };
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
    /// the caller's own stored parent. Only locally stored parents are read,
    /// never a network index or explorer. A parent's proven height is its
    /// txid's stored proof (`proven_txs`); with none the coin's era is not
    /// known and it is not judged ([`script_refusal`]). `weighed` is what
    /// [`local_script_weight`](Self::local_script_weight) answered for `raw`
    /// in this call: scripts of more bytes, of a parent stored since, are not
    /// run, and are no verdict, as the parent's bytes missing are none.
    pub(super) async fn local_script_refusal(
        &self,
        user_id: i64,
        raw: &[u8],
        weighed: u64,
    ) -> Result<Option<ScriptRefusal>> {
        let Ok(tx) = bsv_sdk::transaction::Transaction::from_binary(raw) else {
            return Ok(None);
        };
        let mut coins = Vec::with_capacity(tx.inputs().len());
        #[derive(Deserialize)]
        struct Source {
            transaction_id: f64,
            raw_tx: String,
            height: Option<f64>,
        }
        for input in tx.inputs() {
            let Some(txid) = input.source_txid.map(|t| t.to_string()) else {
                return Ok(None);
            };
            let txid = txid.as_str();
            let row: Option<Source> = Query::new("SELECT t.transaction_id, hex(t.raw_tx) AS raw_tx, p.height FROM transactions t LEFT JOIN proven_txs p ON p.txid = t.txid WHERE t.txid = ? AND t.user_id = ? ORDER BY t.transaction_id LIMIT 1")
                .bind(txid).bind(user_id).fetch_optional(self.db).await?;
            let Some(row) = row else { return Ok(None) };
            let inline =
                hex::decode(&row.raw_tx).map_err(|e| Error::InternalError(e.to_string()))?;
            let bytes = if inline.is_empty() {
                crate::r2::BlobStore::new(self.blobs)
                    .get("transactions", row.transaction_id as i64, "raw_tx", None)
                    .await?
            } else {
                Some(inline)
            };
            let Some(bytes) = bytes else { return Ok(None) };
            let Ok(parent) = bsv_sdk::transaction::Transaction::from_binary(&bytes) else {
                return Ok(None);
            };
            if parent.id() != txid {
                return Ok(None);
            }
            let Some(output) = parent.outputs().get(input.source_output_index as usize) else {
                return Ok(None);
            };
            coins.push(Coin {
                output: output.clone(),
                proven_height: row.height.and_then(|h| u32::try_from(h as i64).ok()),
            });
        }
        let run: usize = coins
            .iter()
            .map(|c| c.output.locking_script.to_binary().len())
            .sum();
        if (raw.len() + run) as u64 > weighed {
            return Ok(None);
        }
        let word = NodeWord::of_this_server(self.header_provider).await;
        Ok(script_refusal(&word, raw, &coins))
    }

    /// An upper bound of the scripts' bytes that
    /// [`local_script_refusal`](Self::local_script_refusal) can run for `raw`:
    /// its own length and each stored parent's, once however many of the
    /// parent's outputs it spends (and once more for each time one output is
    /// named again). Lengths alone are read. 0: a parent's bytes are not
    /// held, so no script is run.
    pub(super) async fn local_script_weight(&self, user_id: i64, raw: &[u8]) -> Result<u64> {
        #[derive(Deserialize)]
        struct Parent {
            txid: String,
            transaction_id: f64,
            bytes: Option<f64>,
        }
        let Ok(tx) = bsv_sdk::transaction::Transaction::from_binary(raw) else {
            return Ok(0);
        };
        let mut named: BTreeMap<String, BTreeMap<u32, u64>> = BTreeMap::new();
        for input in tx.inputs() {
            let Some(txid) = input.source_txid.map(|t| t.to_string()) else {
                return Ok(0);
            };
            *named
                .entry(txid)
                .or_default()
                .entry(input.source_output_index)
                .or_default() += 1;
        }
        drop(tx);
        let txids: Vec<String> = named.keys().cloned().collect();
        let mut parents: BTreeMap<String, Parent> = BTreeMap::new();
        for some in crate::d1::chunks::bind_chunks(&txids, 1) {
            let mut query = Query::new(format!(
                "SELECT txid, transaction_id, length(CAST(raw_tx AS BLOB)) AS bytes FROM transactions \
                 WHERE user_id = ? AND txid IN ({}) ORDER BY transaction_id",
                crate::d1::chunks::placeholders(some.len())
            ))
            .bind(user_id);
            for txid in some {
                query = query.bind(txid.as_str());
            }
            // The first row of a txid is the one the check reads.
            for row in query.fetch_all::<Parent>(self.db).await? {
                parents.entry(row.txid.clone()).or_insert(row);
            }
        }
        let mut weight = raw.len() as u64;
        for (txid, outputs) in &named {
            let Some(parent) = parents.get(txid) else {
                return Ok(0);
            };
            let bytes = self
                .stored_len(
                    parent.bytes,
                    "transactions",
                    parent.transaction_id as i64,
                    "raw_tx",
                )
                .await?;
            let Some(bytes) = bytes else { return Ok(0) };
            let times = outputs.values().copied().max().unwrap_or(1);
            weight = weight.saturating_add(bytes.saturating_mul(times));
        }
        Ok(weight)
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

    /// [`judgment_before_send`] under this server's word.
    pub(super) async fn judgment_before_send(
        &self,
        input_beef: &[u8],
        raw_tx: &[u8],
    ) -> Option<SendJudgment> {
        judgment_before_send(
            input_beef,
            raw_tx,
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
                "UPDATE outputs SET spendable = 0, updated_at = ? WHERE transaction_id IN ({IDS})"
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
