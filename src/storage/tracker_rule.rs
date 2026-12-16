//! The server's script verdict and request history (#72, #73).
//! A post result is a hint. Missing bytes, era context or resources never fail a tx.
use bsv_sdk::primitives::bsv::sighash::{TxInput, TxOutput};
use bsv_sdk::script::{ProtocolEra, ScriptFlags, Spend, SpendParams};
use bsv_sdk::transaction::{Transaction, TransactionOutput};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use super::StorageD1;
use crate::d1::{batch::BatchCollector, QVal, Query};
use crate::error::{Error, Result};

/// The stack-memory budget of the local script check, in bytes, on the
/// interpreter's own count under a flag word: one budget over the main and the
/// alt stack, each element's bytes plus a fixed per-element overhead, every
/// growth charged before it happens. A script whose stacks would pass it is
/// declined by the interpreter as a resource limit, which
/// [`script_refusal`] answers as no verdict, so the broadcaster's answer decides.
/// A host that verifies a caller's script in a memory-limited isolate sets such
/// a budget at or below a sixteenth of the isolate's ceiling (GHSA-7vx5-cf5p-5c48).
const SCRIPT_MEMORY_LIMIT: usize = 1_000_000;

/// The rules a local script check judges an input by.
#[derive(Debug, Clone)]
pub enum Rules {
    /// With no stored creation heights: refuse only a script that fails
    /// under every supported block era and both UTXO eras. Policy flags are
    /// never applied. The inline door and `processAction` judge by these.
    EveryEra,
    /// The node's word of the spend's era and each coin's
    /// (`crate::node_word`), the word the at-rest door judges by; a coin
    /// whose height has no word is refused.
    Node(crate::node_word::NodeWord),
}

/// An input's coin: the output it spends and the height its transaction is
/// proven at, if it is (`None`: unproven, or not known here).
#[derive(Debug, Clone)]
pub struct Coin {
    pub output: TransactionOutput,
    pub proven_height: Option<u32>,
}

/// [`refusal`] under [`Rules::EveryEra`], each source's height unknown.
/// A local resource refusal or absent input context is no consensus verdict.
pub fn script_refusal(tx: &Transaction, sources: &[TransactionOutput]) -> Option<String> {
    let coins: Vec<Coin> = sources
        .iter()
        .map(|output| Coin {
            output: output.clone(),
            proven_height: None,
        })
        .collect();
    refusal(&Rules::EveryEra, tx, &coins)
}

/// The local script check: each input of `tx` against its coin under
/// `rules`. A local resource refusal or absent input context is no verdict.
pub fn refusal(rules: &Rules, tx: &Transaction, coins: &[Coin]) -> Option<String> {
    if tx.inputs().is_empty() || coins.len() != tx.inputs().len() {
        return None;
    }
    let inputs: Vec<TxInput> = tx
        .inputs()
        .iter()
        .map(|i| {
            Some(TxInput {
                txid: i.get_source_txid_bytes().ok()?,
                output_index: i.source_output_index,
                script: i.unlocking_script.as_ref()?.to_binary(),
                sequence: i.sequence,
            })
        })
        .collect::<Option<_>>()?;
    let outputs: Vec<TxOutput> = tx
        .outputs()
        .iter()
        .map(|o| {
            Some(TxOutput {
                satoshis: o.satoshis?,
                script: o.locking_script.to_binary(),
            })
        })
        .collect::<Option<_>>()?;
    for (vin, (input, coin)) in tx.inputs().iter().zip(coins).enumerate() {
        let source = &coin.output;
        let words: Vec<(ScriptFlags, Option<bool>)> = match rules {
            Rules::EveryEra => [ProtocolEra::PostGenesis, ProtocolEra::PostChronicle]
                .into_iter()
                .flat_map(|era| [false, true].map(|after| (ScriptFlags::block(era), Some(after))))
                .collect(),
            Rules::Node(word) => match word.for_input(coin.proven_height) {
                Ok(flags) => vec![(flags, None)],
                Err(cause) => return Some(format!("input {vin}: {cause}")),
            },
        };
        let mut refused = true;
        let mut reason = String::new();
        for (flags, after) in words {
            let mut spend = Spend::new(SpendParams {
                source_txid: inputs[vin].txid,
                source_output_index: input.source_output_index,
                source_satoshis: source.satoshis?,
                locking_script: source.locking_script.clone(),
                transaction_version: tx.version() as i32,
                other_inputs: inputs
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != vin)
                    .map(|(_, i)| i.clone())
                    .collect(),
                outputs: outputs.clone(),
                input_index: vin,
                unlocking_script: input.unlocking_script.as_ref()?.clone(),
                input_sequence: input.sequence,
                lock_time: tx.lock_time(),
                memory_limit: Some(SCRIPT_MEMORY_LIMIT),
                work_limit: None,
            });
            spend.set_flags(flags);
            if let Some(after) = after {
                spend.set_utxo_after_chronicle(after);
            }
            match spend.validate() {
                Ok(true) => refused = false,
                Ok(false) => reason = "script did not succeed".into(),
                Err(e) if e.is_resource_limit() => return None,
                Err(e) => reason = e.message,
            }
        }
        if refused {
            return Some(format!("input {vin}: {reason}"));
        }
    }
    None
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
    /// Only locally stored parents are read, never a network index or explorer.
    pub(super) async fn local_script_refusal(&self, raw: &[u8]) -> Result<Option<String>> {
        let Ok(tx) = Transaction::from_binary(raw) else {
            return Ok(None);
        };
        let mut sources = Vec::with_capacity(tx.inputs().len());
        #[derive(Deserialize)]
        struct Source {
            transaction_id: f64,
            raw_tx: String,
        }
        for input in tx.inputs() {
            let Some(txid) = input.source_txid.map(|t| t.to_string()) else {
                return Ok(None);
            };
            let txid = txid.as_str();
            let row: Option<Source> = Query::new("SELECT transaction_id, hex(raw_tx) AS raw_tx FROM transactions WHERE txid = ? ORDER BY transaction_id LIMIT 1")
                .bind(txid).fetch_optional(self.db).await?;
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
            let Ok(parent) = Transaction::from_binary(&bytes) else {
                return Ok(None);
            };
            if parent.id() != txid {
                return Ok(None);
            }
            let Some(output) = parent.outputs().get(input.source_output_index as usize) else {
                return Ok(None);
            };
            sources.push(output.clone());
        }
        Ok(script_refusal(&tx, &sources))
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

    pub(super) async fn fail_local_script(
        &self,
        user_id: i64,
        txid: &str,
        reason: &str,
        by: &str,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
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
            refusal_record(&now, by, "invalidTx", Some(reason), None, txid, "invalid"),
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
    use bsv_sdk::transaction::TransactionInput;

    fn subject(unlock: &[u8]) -> Transaction {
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
    }

    fn source(lock: &[u8]) -> TransactionOutput {
        TransactionOutput {
            satoshis: Some(1000),
            locking_script: LockingScript::from_binary(lock).unwrap(),
            change: false,
        }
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

    #[test]
    fn a_stack_over_the_budget_is_no_verdict() {
        // `<8 KB> (OP_DUP OP_CAT) x 8 OP_DROP OP_0`: the stack passes the
        // budget, so the check gives no verdict instead of the script's own.
        let mut unlock = vec![0x4d, 0x00, 0x20];
        unlock.extend_from_slice(&[0x42; 8 * 1024]);
        let mut lock = Vec::new();
        for _ in 0..8 {
            lock.extend_from_slice(&[0x76, 0x7e]);
        }
        lock.extend_from_slice(&[0x75, 0x00]);
        assert_eq!(script_refusal(&subject(&unlock), &[source(&lock)]), None);
    }

    #[test]
    fn a_small_script_keeps_its_verdict_under_the_budget() {
        // The honest verdicts are pinned in tests/tracker_rule.rs
        // (`true_script_is_not_a_refusal`, `false_source_script_is_a_local_refusal`);
        // a small element is judged on its own result.
        assert_eq!(script_refusal(&subject(&[]), &[source(&[0x51])]), None);
        assert!(script_refusal(&subject(&[]), &[source(&element_then_false(1024))]).is_some());
    }

    #[test]
    fn the_check_runs_under_the_named_budget() {
        // One element and its per-element overhead fill the budget exactly; one
        // byte more is declined. Fails if the call site passes another budget.
        let overhead = bsv_sdk::script::flags::STACK_ELEMENT_OVERHEAD;
        let at = SCRIPT_MEMORY_LIMIT - overhead;
        assert!(script_refusal(&subject(&[]), &[source(&element_then_false(at))]).is_some());
        assert_eq!(
            script_refusal(&subject(&[]), &[source(&element_then_false(at + 1))]),
            None
        );
    }
}
