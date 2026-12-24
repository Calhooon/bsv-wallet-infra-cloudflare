//! The server's script verdict and request history (#72, #73).
//! A post result is a hint. Missing bytes never fail a tx; a spend the
//! server did not judge is no verdict, never a failed script.
use std::collections::{HashMap, HashSet};

use bsv_sdk::transaction::beef_stream::SpendRefusal;
use bsv_sdk::transaction::{InputRefusal, SpendingTransaction, TransactionOutput, Txid};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use super::StorageD1;
use crate::beef_at_rest::{bump_proves_subject, AtRestError, SpendRule};
use crate::coin_era::COIN_ERA_UNSETTLED;
use crate::d1::{batch::BatchCollector, QVal, Query};
use crate::error::{Error, Result};
use crate::node_word::{NodeWord, NotJudged, SCRIPT_WORK_BUDGET};
use crate::rests_on::{Outgoing, StoredProof};
use crate::services::chaintracker::HeaderService;

/// An input's coin: the output it spends and the height its transaction is
/// proven at, if a proof of it is held (`None`: no proof held, so its era is
/// not known).
#[derive(Debug, Clone)]
pub struct Coin {
    pub output: TransactionOutput,
    pub proven_height: Option<u32>,
}

/// The most distinct stored parents one call reads for the signer's checks,
/// its own transaction's and its `sendWith` companions' together: one
/// statement each and at most three reads of the bucket. D1 answers 1,000
/// statements an invocation, and the call's own writes and its companions'
/// reads need the rest. An input past the figure is not judged.
pub const STORED_PARENTS_A_CALL: usize = 400;

/// A parent as this server holds it: its bytes and a proof.
/// Binds: txid, user_id.
pub(crate) const STORED_COIN_SQL: &str = "SELECT t.transaction_id, p.proven_tx_id, \
     hex(p.merkle_path) AS merkle_path_hex, \
     CASE WHEN length(p.raw_tx) > 0 THEN hex(p.raw_tx) \
          WHEN length(t.raw_tx) > 0 THEN hex(t.raw_tx) \
          ELSE (SELECT hex(r.raw_tx) FROM proven_tx_reqs r WHERE r.txid = t.txid) END AS raw_tx \
     FROM transactions t JOIN proven_txs p ON p.txid = t.txid \
     WHERE t.txid = ? AND t.user_id = ? \
     ORDER BY COALESCE(length(t.raw_tx), 0) > 0 DESC, t.transaction_id LIMIT 1";

/// The stored heights of `n` txids.
pub(crate) fn stored_heights_sql(n: usize) -> String {
    format!(
        "SELECT height FROM proven_txs WHERE txid IN ({})",
        crate::d1::chunks::placeholders(n)
    )
}

/// A stored parent read ([`StorageD1::stored_coin`]).
struct StoredCoin {
    outputs: Vec<TransactionOutput>,
    /// The height of its stored path; none for a transaction of 64 bytes,
    /// which no path proves ([`bump_proves_subject`]).
    proven_height: Option<u32>,
    proof: StoredProof,
}

impl StoredCoin {
    /// `None` where `raw` is not the bytes of `txid`.
    fn of(raw: &[u8], txid: Txid, proof: StoredProof) -> Option<Self> {
        if !crate::rests_on::is_of(raw, txid) {
            return None;
        }
        let parent = bsv_sdk::transaction::Transaction::from_binary(raw).ok()?;
        Some(Self {
            outputs: parent.outputs().to_vec(),
            proven_height: bump_proves_subject(raw, true).then_some(proof.path.block_height),
            proof,
        })
    }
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

/// What one input's scripts answer over its coin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputWord {
    Passes,
    /// The interpreter's words.
    Fails(String),
    /// This server did not judge it (a coin with no proof held, a coin or a
    /// spend before Genesis).
    NotJudged(NotJudged),
    /// No later input is run: a budget is passed, or nothing is said here.
    Ends(Option<NotJudged>),
}

/// The inputs of one signed transaction, run one at a time against their
/// coins by the library's one-input door under the node's `word` of the
/// spend's era and the coin's, and this server's budgets
/// ([`NodeWord::input_rules`]), the work charged to the transaction's total
/// by the library's own rule ([`SCRIPT_WORK_BUDGET`]'s `charge`).
///
/// Only a coin whose proof is held has a known era: a coin with none may be
/// from before Genesis, which this server does not judge, so it is not judged
/// ([`COIN_ERA_UNSETTLED`]), and neither is a coin proven before Genesis.
pub struct SpendRun<'w> {
    word: &'w NodeWord,
    tx: SpendingTransaction,
    total: u64,
}

impl<'w> SpendRun<'w> {
    /// `None` for bytes that are not one transaction with an input.
    pub fn of(word: &'w NodeWord, raw_tx: &[u8]) -> Option<Self> {
        let tx = SpendingTransaction::from_bytes(raw_tx).ok()?;
        (tx.input_count() > 0).then_some(Self { word, tx, total: 0 })
    }

    pub fn input(&mut self, vin: usize, coin: &Coin) -> InputWord {
        let Some(satoshis) = coin.output.satoshis else {
            return InputWord::Ends(None);
        };
        let Some(proven_height) = coin.proven_height else {
            return InputWord::NotJudged(NotJudged {
                cause: COIN_ERA_UNSETTLED,
                detail: "no proof of the coin is held: its era is not known".into(),
            });
        };
        let rules = match self.word.input_rules(Some(proven_height)) {
            Ok(rules) => rules,
            Err(n) => return InputWord::NotJudged(n),
        };
        let lock = coin.output.locking_script.to_binary();
        match self.tx.verify_input(vin, &lock, satoshis, &rules) {
            Ok(done) => {
                let Ok(at) = u32::try_from(vin) else {
                    return InputWord::Ends(None);
                };
                match SCRIPT_WORK_BUDGET.charge(&mut self.total, at, done.work_spent) {
                    Ok(_) => InputWord::Passes,
                    // Past the transaction's total no later input is run.
                    Err(cause) => InputWord::Ends(Some(NotJudged::of(&cause))),
                }
            }
            Err(InputRefusal::Invalid(e)) => InputWord::Fails(e.message.to_string()),
            Err(InputRefusal::Declined(e)) => InputWord::Ends(Some(NotJudged::of_budget(
                e.resource_limit,
                e.message.clone(),
            ))),
            Err(_) => InputWord::Ends(None),
        }
    }
}

/// Every input of the signed transaction `raw_tx` against its coin, in turn
/// ([`SpendRun`]): an input this server does not judge is kept as the answer
/// and the inputs after it are still run, so a failing script at any coin
/// whose proof is held is the answer. Absent input context (a coin per input,
/// a coin's amount, bytes that are one transaction) is no verdict.
pub fn script_refusal(word: &NodeWord, raw_tx: &[u8], coins: &[Coin]) -> Option<ScriptRefusal> {
    let mut run = SpendRun::of(word, raw_tx)?;
    if coins.len() != run.tx.input_count() {
        return None;
    }
    let mut first: Option<ScriptRefusal> = None;
    for (input, coin) in coins.iter().enumerate() {
        let (not_judged, ends) = match run.input(input, coin) {
            InputWord::Passes => continue,
            InputWord::Fails(why) => {
                return Some(ScriptRefusal::Fails(format!("input {input}: {why}")))
            }
            InputWord::NotJudged(n) => (Some(n), false),
            InputWord::Ends(n) => (n, true),
        };
        first = first.or_else(|| {
            not_judged.map(|not_judged| ScriptRefusal::NotJudged { input, not_judged })
        });
        if ends {
            break;
        }
    }
    first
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
/// ([`crate::beef_at_rest::read_own`]) under the node's word at the tip
/// of `word`, never below the highest height the bundle proves, whether or
/// not an entry names that proof, as the doors take theirs. Each coin's era
/// is settled as at the doors: a coin the bundle proves at the height of its
/// proof, one it does not under every era its creator's interval of heights
/// touches. The bundle's proofs are the signer's own, each root taken as
/// carried until an action would be refused for it; what they show to be mined is read before the cut
/// ([`Outgoing::mined`]). The answers map by the signer's rule ([`SendJudgment`]): a spend every reading refuses, not
/// final, or spending a coinbase not matured is refused before anything is
/// written; a spend whose readings differ, or that reaches before Genesis,
/// or that the judgment does not judge for any other cause, is sent with no
/// verdict, and the network judges it. A refusal that rests on a proof stands
/// only where `headers` confirms, when it is made, the root of every proof it
/// rests on ([`Outgoing::grounds`]): one denied, or not answered, and the
/// action is sent. No root is asked of an action that is not refused. `None`
/// when the input BEEF and the signed transaction do not make one BEEF, so
/// there is no BEEF to judge.
pub async fn judgment_before_send<H: HeaderService>(
    input_beef: &[u8],
    raw_tx: &[u8],
    word: &NodeWord,
    headers: Option<&H>,
) -> Option<SendJudgment> {
    let mut outgoing = Outgoing::of(input_beef, raw_tx).ok()?;
    judge_outgoing(&mut outgoing, word, headers).await
}

/// Whether every proof the refusal `e` of `outgoing` rests on is one `headers`
/// confirms: their heights in one question.
async fn stands_on_the_chain<H: HeaderService>(
    e: &AtRestError,
    outgoing: &Outgoing,
    headers: Option<&H>,
) -> bool {
    let (txid, input, conflict) = match e {
        // What the bytes alone say.
        AtRestError::NotFinal { .. }
        | AtRestError::SpendRefused {
            rule: SpendRule::Own,
            ..
        } => return true,
        AtRestError::SpendRefused {
            txid, input, rule, ..
        } => (txid, *input, *rule == SpendRule::Output),
        AtRestError::ImmatureCoinbase { txid, input, .. } => (txid, *input, false),
        _ => return false,
    };
    let Ok(txid) = Txid::from_hex(txid) else {
        return false;
    };
    let Some(grounds) = outgoing.grounds(txid, input, conflict) else {
        return false;
    };
    if grounds.is_empty() {
        return true;
    }
    let Some(headers) = headers else {
        return false;
    };
    let heights: Vec<u32> = grounds.iter().map(|(height, _)| *height).collect();
    headers.gather(&heights).await;
    for (height, root) in &grounds {
        if headers.is_valid_root_for_height(root, *height).await != Ok(true) {
            return false;
        }
    }
    true
}

async fn judge_outgoing<H: HeaderService>(
    outgoing: &mut Outgoing,
    word: &NodeWord,
    headers: Option<&H>,
) -> Option<SendJudgment> {
    use crate::beef_at_rest::{read_own, AsCarried, Roots, SliceSource, TipFrom};
    let bytes = outgoing.judged().ok()?;
    let judged = read_own(
        || SliceSource(&bytes),
        Some(&AsCarried),
        bytes.len() as u64,
        Roots::Checked,
        TipFrom::Held(crate::node_word::no_older_than(
            word.tip(),
            outgoing.highest,
        )),
        &outgoing.mined,
    )
    .await;
    Some(match judged {
        Ok(_) => SendJudgment::Taken,
        Err(
            e @ (AtRestError::SpendRefused { .. }
            | AtRestError::NotFinal { .. }
            | AtRestError::ImmatureCoinbase { .. }),
        ) if stands_on_the_chain(&e, outgoing, headers).await => SendJudgment::Refused(refused(e)),
        Err(e) => SendJudgment::NotJudged(e.verdict_words()),
    })
}

/// `processAction`'s refusal of a transaction it is about to send, typed as
/// the payment doors type it.
fn refused(e: AtRestError) -> Error {
    let message = format!("processAction: {}", e.verdict_words());
    e.into_error(message)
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
    /// The first input of the caller's own signed `raw_tx` whose script fails
    /// over a parent this server holds, with the interpreter's words. `only`
    /// names the parents to read (`None`: every one); `highest` is the height
    /// the action's own bundle proves; `parents` is what is left of the call's
    /// reads ([`STORED_PARENTS_A_CALL`]).
    ///
    /// ITS LIMIT: it ends only an own action the node would refuse, and
    /// nothing of it runs at a payment door. So it answers only what is
    /// certain, input by input, and an input it cannot judge hides nothing
    /// beside it:
    ///
    /// - the parent is one the user has a row of, its bytes are bound to the
    ///   named id by their hash, and its proof is a stored path
    ///   ([`Self::stored_coin`]);
    /// - the header service confirms, when the refusal is made, the root that
    ///   path computes from the parent's own id at the path's height. It is
    ///   asked only for a parent whose reading would refuse;
    /// - the spend's height is never below a stored height of the parents
    ///   read, nor below `highest`.
    ///
    /// Everything else is not judged, and the action is sent: a parent not
    /// held, one with no stored path, a root the header service denies, a
    /// header service that does not answer, a read that fails, a parent past
    /// the bound. This server's own fault never fails an action.
    async fn stored_refusal(
        &self,
        user_id: i64,
        raw_tx: &[u8],
        only: Option<&HashSet<Txid>>,
        highest: Option<u32>,
        parents: &mut usize,
    ) -> Option<(usize, String)> {
        let headers = self.header_provider?;
        let spends = crate::rests_on::outpoints(raw_tx);
        // Each distinct parent once, with the inputs that spend it.
        let mut read: Vec<(Txid, Vec<usize>)> = Vec::new();
        let mut place: HashMap<Txid, usize> = HashMap::new();
        for (vin, (prev, _)) in spends.iter().enumerate() {
            if only.is_some_and(|only| !only.contains(prev)) {
                continue;
            }
            match place.get(prev) {
                Some(&at) => read[at].1.push(vin),
                None if read.len() < *parents => {
                    place.insert(*prev, read.len());
                    read.push((*prev, vec![vin]));
                }
                None => {}
            }
        }
        *parents -= read.len();
        if read.is_empty() {
            return None;
        }
        let ids: Vec<String> = read.iter().map(|(txid, _)| txid.to_string()).collect();
        let stored = match self.stored_heights(&ids).await {
            Ok(stored) => stored,
            Err(e) => {
                worker::console_log!("the stored parents were not read: {}", e);
                return None;
            }
        };
        let tip = NodeWord::of_this_server(self.header_provider).await.tip();
        let word = NodeWord::at(crate::node_word::no_older_than(
            tip,
            highest.max(stored.iter().max().copied()),
        ));
        let mut run = SpendRun::of(&word, raw_tx)?;
        for (txid, inputs) in read {
            let coin = match self.stored_coin(user_id, txid).await {
                Ok(Some(coin)) => coin,
                Ok(None) => continue,
                Err(e) => {
                    worker::console_log!("the stored parent {} was not read: {}", txid, e);
                    continue;
                }
            };
            for vin in inputs {
                let Some(output) = coin.outputs.get(spends[vin].1 as usize) else {
                    continue;
                };
                let judged = run.input(
                    vin,
                    &Coin {
                        output: output.clone(),
                        proven_height: coin.proven_height,
                    },
                );
                match judged {
                    InputWord::Passes | InputWord::NotJudged(_) => {}
                    InputWord::Ends(_) => return None,
                    InputWord::Fails(why) => {
                        // The parents' heights in one question, the first time.
                        headers.gather(&stored).await;
                        match coin.proof.confirmed(headers).await {
                            Some(true) => return Some((vin, why)),
                            // Nothing over this parent is judged.
                            Some(false) => break,
                            None => return None,
                        }
                    }
                }
            }
        }
        None
    }

    /// The heights `proven_txs` holds for `txids`.
    async fn stored_heights(&self, txids: &[String]) -> Result<Vec<u32>> {
        #[derive(Deserialize)]
        struct Row {
            height: Option<f64>,
        }
        let rows: Vec<Row> =
            crate::d1::chunks::fetch_all_chunked(self.db, txids, stored_heights_sql).await?;
        Ok(rows
            .into_iter()
            .filter_map(|r| u32::try_from(r.height? as i64).ok())
            .collect())
    }

    /// The one reading of a parent this server holds, for both of the
    /// signer's checks: the user has a row of `txid` ([`STORED_COIN_SQL`]),
    /// and a stored path computes a root from it. The bytes are the proven
    /// row's, or wherever else the store still holds them, and hash to `txid`.
    /// `None` for anything less: another user's parent is answered as one
    /// nobody holds.
    async fn stored_coin(&self, user_id: i64, txid: Txid) -> Result<Option<StoredCoin>> {
        #[derive(Deserialize)]
        struct Row {
            transaction_id: f64,
            proven_tx_id: f64,
            merkle_path_hex: Option<String>,
            raw_tx: Option<String>,
        }
        let row: Option<Row> = Query::new(STORED_COIN_SQL)
            .bind(txid.to_string())
            .bind(user_id)
            .fetch_optional(self.db)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let blobs = crate::r2::BlobStore::new(self.blobs);
        let proven_id = row.proven_tx_id as i64;
        let Some(proof) = StoredProof::read(&blobs, proven_id, row.merkle_path_hex, txid).await?
        else {
            return Ok(None);
        };
        let mut raw = row
            .raw_tx
            .and_then(|h| hex::decode(h).ok())
            .filter(|raw| !raw.is_empty());
        if raw.is_none() {
            raw = blobs.get("proven_txs", proven_id, "raw_tx", None).await?;
        }
        if raw.is_none() {
            raw = blobs
                .get("transactions", row.transaction_id as i64, "raw_tx", None)
                .await?;
        }
        Ok(raw.and_then(|raw| StoredCoin::of(&raw, txid, proof)))
    }

    /// The check of the caller's own `raw` transaction where no input BEEF is
    /// judged ([`judgment_before_send`]): each input against the caller's own
    /// stored parent ([`Self::stored_refusal`]), never a network index or
    /// explorer. The refusal in words, `input N: <the interpreter's words>`.
    pub(super) async fn local_script_refusal(
        &self,
        user_id: i64,
        raw: &[u8],
        parents: &mut usize,
    ) -> Option<String> {
        self.stored_refusal(user_id, raw, None, None, parents)
            .await
            .map(|(vin, why)| format!("input {vin}: {why}"))
    }

    /// [`judgment_before_send`] under this server's word; and where that does
    /// not judge the transaction and the stored bundle gives a parent of the
    /// transaction's own inputs by its id alone, in whatever order its rows
    /// stand, those inputs against the parent as this server holds it
    /// ([`Self::stored_refusal`]).
    pub(super) async fn judgment_before_send(
        &self,
        user_id: i64,
        input_beef: &[u8],
        raw_tx: &[u8],
        parents: &mut usize,
    ) -> Option<SendJudgment> {
        let mut outgoing = Outgoing::of(input_beef, raw_tx).ok()?;
        let word = NodeWord::of_this_server(self.header_provider).await;
        let judged = judge_outgoing(&mut outgoing, &word, self.header_provider).await;
        if !matches!(judged, Some(SendJudgment::NotJudged(_))) {
            return judged;
        }
        let by_id = outgoing.own_parents_by_id();
        if by_id.is_empty() {
            return judged;
        }
        match self
            .stored_refusal(user_id, raw_tx, Some(&by_id), outgoing.highest, parents)
            .await
        {
            Some((vin, why)) => Some(SendJudgment::Refused(refused(AtRestError::SpendRefused {
                offset: 0,
                txid: outgoing.txid().to_string(),
                input: u32::try_from(vin).ok(),
                // The same words as over a parent the bundle gives by its bytes.
                why: format!("{:?}", SpendRefusal::Script(why)),
                rule: SpendRule::Script,
            }))),
            None => judged,
        }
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
