//! What the store holds of one transaction for every user who holds it: the
//! record of its posts, what a take and a stored proof write, what holds a
//! maker's abort, and the coins its bytes can still spend.
//!
//! A transaction has one broadcast request (`proven_tx_reqs`) and one
//! `transactions` row for each user who holds it. A user's word moves that
//! user's rows alone; a take and a proof are facts about the transaction and
//! are written for every holder, in one batch.

use super::StorageD1;
use crate::d1::batch::BatchCollector;
use crate::d1::{QVal, Query};
use crate::error::Result;
use crate::services::Kept;
use chrono::Utc;
use serde_json::{json, Map, Value};
use worker::D1Database;

/// How long a payment another user of the store received holds its maker's
/// abort, from its presentation: the time eight re-asks of it take. The waits
/// after the first post are 1, 2, 4, 8, 16, 24, 24 and 24 hours, each
/// `min(3,600 * 2^n, 86,400)` seconds for n = 0 to 7: 370,800 seconds, 103
/// hours. A count of time alone: this server counts no re-ask of its own.
pub(crate) const RECEIVED_HOLDS_SECS: i64 = 370_800;

/// The label a user reads on its own action that its `abortAction` ended.
pub(crate) const ENDED_BY_ABORT: &str = "ended by abortAction";
/// The label a user reads on its own action whose end a take undid.
pub(crate) const UNDONE_BY_TAKE: &str = "its end was undone: the network took it";
/// The label a user reads on its own action whose end a stored proof undid.
pub(crate) const UNDONE_BY_PROOF: &str = "its end was undone: its proof is held";

/// The `history` object of request `r`, `{}` where it is none.
macro_rules! history {
    () => {
        "CASE WHEN json_valid(r.history) AND json_type(r.history) = 'object' THEN r.history ELSE '{}' END"
    };
}

/// Holds while the signed bytes of request `r`'s transaction have left the
/// store, by its own record: it is in flight or proven, a broadcaster's take
/// is recorded, or its `posts` record holds a post with no written answer or
/// an instance that does not keep nothing. A request with no `posts` record
/// has left where it reads as being sent, or a note of a post tells of
/// anything but a refusal; one written and not posted yet (`unprocessed`) has
/// not, since a post is recorded before its bytes leave.
pub(crate) const HANDED_OVER: &str = concat!(
    "COALESCE(r.status NOT IN ('nosend', 'unsent', 'unprocessed', 'sending', 'invalid', 'doubleSpend') \
      OR json_type(",
    history!(),
    ", '$.broadcastTaken') = 'object' \
      OR CASE WHEN json_type(",
    history!(),
    ", '$.posts') = 'object' \
         THEN json_extract(",
    history!(),
    ", '$.posts.open') > 0 \
              OR EXISTS (SELECT 1 FROM json_each(",
    history!(),
    ", '$.posts.at') k WHERE k.value != 'none') \
         ELSE r.status = 'sending' \
              OR EXISTS (SELECT 1 FROM json_each(",
    history!(),
    ", '$.notes') n \
                 WHERE json_extract(n.value, '$.what') IN \
                       ('monitorBroadcastHint', 'immediateBroadcastHint', 'internalizeBroadcastHint') \
                   AND COALESCE(json_extract(n.value, '$.outcome'), '') \
                       NOT IN ('invalidTx', 'policyRefusal', 'conflictHint')) END, 0)"
);

/// Holds unless transaction `a`'s signed bytes have left its user's hands:
/// handed over by the record of its posts, or held as received by another
/// user no longer than `RECEIVED_HOLDS_SECS`. A received row that reads
/// `failed` is not a holding. A condition of an abort's every write, so all
/// of them are made or none. Binds: transaction_id.
pub(crate) fn bytes_not_left() -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM transactions a WHERE a.transaction_id = ? AND (\
            EXISTS (SELECT 1 FROM proven_tx_reqs r WHERE r.txid = a.txid AND {HANDED_OVER}) \
            OR EXISTS (SELECT 1 FROM transactions o WHERE o.txid = a.txid AND o.user_id != a.user_id \
                 AND o.is_outgoing = 0 AND o.status != 'failed' \
                 AND unixepoch(o.created_at) >= unixepoch('now') - {RECEIVED_HOLDS_SECS})))"
    )
}

// =============================================================================
// The record of posts
// =============================================================================

/// A post of the transaction begins: written before its bytes leave. A post
/// of a waiting request (`?` 1) begins only while the request still waits.
/// Binds: waiting, txid.
const POST_OPENS_SQL: &str = concat!(
    "UPDATE proven_tx_reqs AS r SET history = json_set(",
    history!(),
    ", '$.posts', json_object('open', COALESCE(json_extract(",
    history!(),
    ", '$.posts.open'), 0) + 1, 'at', json(COALESCE(json_extract(",
    history!(),
    ", '$.posts.at'), '{}')))) \
      WHERE (? = 0 OR r.status IN ('unsent', 'sending')) AND r.txid = ?"
);

/// What each instance answered a post: `taken`, `none` (it keeps nothing) or
/// `unsaid`. An instance's `taken` stays; its other words are its latest.
/// Binds: how many posts end, the answers (a JSON object), txid.
const POST_ANSWERED_SQL: &str = concat!(
    "UPDATE proven_tx_reqs AS r SET history = json_set(",
    history!(),
    ", '$.posts', json_object('open', MAX(COALESCE(json_extract(",
    history!(),
    ", '$.posts.open'), 0) - ?, 0), 'at', json(json_patch(json_patch(COALESCE(json_extract(",
    history!(),
    ", '$.posts.at'), '{}'), ?), \
        COALESCE((SELECT json_group_object(k.key, k.value) FROM json_each(",
    history!(),
    ", '$.posts.at') k WHERE k.value = 'taken'), '{}'))))) WHERE r.txid = ?"
);

/// Record that a post of `txid` begins; with `waiting`, of a request that
/// waits on its send. `Ok(false)`: no such request stands. An error is a post
/// that must not be made.
pub(crate) async fn post_opens(db: &D1Database, txid: &str, waiting: bool) -> Result<bool> {
    Ok(Query::new(POST_OPENS_SQL)
        .bind(i64::from(waiting))
        .bind(txid)
        .execute(db)
        .await?
        .changes
        > 0)
}

/// Record what the instances answered a post (`opened`: it was recorded as
/// begun). An error is logged: the post then stands with no answer.
pub(crate) async fn post_answered(
    db: &D1Database,
    txid: &str,
    opened: bool,
    answers: Vec<(String, Kept)>,
) {
    let at: Map<String, Value> = answers
        .into_iter()
        .map(|(instance, kept)| (instance, json!(kept.word())))
        .collect();
    let written = Query::new(POST_ANSWERED_SQL)
        .bind(i64::from(opened))
        .bind(Value::Object(at).to_string())
        .bind(txid)
        .execute(db)
        .await;
    if let Err(e) = written {
        worker::console_error!(
            "the answers to the post of {} were not recorded: {}",
            txid,
            e
        );
    }
}

impl<B: crate::services::BroadcastService + crate::services::ProofService> StorageD1<'_, B> {
    /// Post through `post`, recorded on the request for `txid` before the
    /// bytes leave and once the instances answered. Not recorded, not posted.
    pub(super) async fn recorded_post<F>(
        &self,
        txid: &str,
        post: F,
    ) -> std::result::Result<crate::services::BroadcastResult, crate::services::BroadcastError>
    where
        F: std::future::Future<
            Output = std::result::Result<
                crate::services::BroadcastResult,
                crate::services::BroadcastError,
            >,
        >,
    {
        let opened = post_opens(self.db, txid, false).await.map_err(|e| {
            crate::services::BroadcastError::ServiceError(format!("the post was not recorded: {e}"))
        })?;
        let answer = post.await;
        post_answered(self.db, txid, opened, self.broadcast.answers()).await;
        answer
    }
}

// =============================================================================
// The coins a transaction spends
// =============================================================================

/// The rows `o` of every user at the outpoints of a JSON array of
/// `[txid, vout]`, found by the transaction that made each. Binds: outpoints.
const AT_OUTPOINTS: &str = "SELECT o.output_id FROM json_each(?) i \
     CROSS JOIN transactions p ON p.txid = json_extract(i.value, '$[0]') \
     CROSS JOIN outputs o ON o.transaction_id = p.transaction_id \
          AND o.vout = json_extract(i.value, '$[1]')";

/// Begins the hidden tag that names the transaction a coin's bytes were
/// signed for. It is never listed: the tag and its map read `is_deleted`.
const SPENDER_TAG: &str = "spender ";

/// Holds for output `o` while a transaction that can still spend it, or did,
/// is recorded on it: `createAction` picks no such coin. One whose request
/// reads refused holds none, once every instance it was posted to answered
/// and keeps nothing.
pub(crate) fn withheld() -> String {
    format!(
        "EXISTS (SELECT 1 FROM output_tags_map wm JOIN output_tags w ON w.output_tag_id = wm.output_tag_id \
              WHERE wm.output_id = o.output_id AND w.is_deleted = 1 \
                AND substr(w.tag, 1, 8) = '{SPENDER_TAG}' \
                AND NOT EXISTS (SELECT 1 FROM proven_tx_reqs r WHERE r.txid = substr(w.tag, 9) \
                      AND r.status IN ('invalid', 'doubleSpend') AND NOT {HANDED_OVER}))"
    )
}

/// Adds the record of `spender` on each output `rows` selects.
/// `rows` is a condition on outputs `o`, with its `binds`.
pub(crate) fn name_spender(
    batch: &mut BatchCollector,
    spender: &str,
    rows: &str,
    binds: &[QVal],
) -> Result<()> {
    let mut bound = vec![QVal::Text(format!("{SPENDER_TAG}{spender}"))];
    bound.extend(binds.iter().cloned());
    batch.add(
        &format!(
            "INSERT INTO output_tags (user_id, tag, is_deleted) \
             SELECT DISTINCT o.user_id, ?, 1 FROM outputs o WHERE {rows} \
             ON CONFLICT DO NOTHING"
        ),
        bound.clone(),
    )?;
    batch.add(
        &format!(
            "INSERT INTO output_tags_map (output_tag_id, output_id, is_deleted) \
             SELECT w.output_tag_id, o.output_id, 1 FROM outputs o \
             JOIN output_tags w ON w.user_id = o.user_id AND w.tag = ? WHERE {rows} \
             ON CONFLICT DO NOTHING"
        ),
        bound,
    )
}

/// Adds, before the release of what the transactions `ended` (a list or a
/// subquery of ids, with its `binds`) hold, the pass of each coin whose
/// recorded spender the network took or a proof holds: it is spent by that
/// transaction, under its user's own row of it where there is one, and the
/// release then finds nothing to free.
pub(crate) fn pass_to_spender(
    batch: &mut BatchCollector,
    ended: &str,
    binds: &[QVal],
    now: &str,
) -> Result<()> {
    const SPENDER_STANDS: &str = "FROM output_tags_map wm \
         JOIN output_tags w ON w.output_tag_id = wm.output_tag_id AND w.is_deleted = 1 \
         JOIN proven_tx_reqs r ON r.txid = substr(w.tag, 9) \
         LEFT JOIN transactions t ON t.txid = r.txid AND t.user_id = outputs.user_id \
         WHERE wm.output_id = outputs.output_id AND substr(w.tag, 1, 8) = 'spender ' \
           AND r.status IN ('unmined', 'unknown', 'unconfirmed', 'callback', 'reorg', 'completed') \
           AND COALESCE(t.transaction_id, 0) != outputs.spent_by";
    let mut all = vec![QVal::Text(now.to_string())];
    all.extend(binds.iter().cloned());
    batch.add(
        &format!(
            "UPDATE outputs SET spendable = 0, spent_by = (SELECT t.transaction_id {SPENDER_STANDS} LIMIT 1), \
                 updated_at = ? \
             WHERE spent_by IN ({ended}) AND EXISTS (SELECT 1 {SPENDER_STANDS})"
        ),
        all,
    )
}

// =============================================================================
// A take, a proof
// =============================================================================

/// Adds what the user of each row of `txid` that had ended reads on it:
/// `label` in the place of its own abort's. Before the row is moved.
fn label_undone(batch: &mut BatchCollector, txid: &str, label: &str) -> Result<()> {
    let bind = |values: &[&str]| values.iter().map(|v| QVal::Text(v.to_string())).collect();
    batch.add(
        "DELETE FROM tx_labels_map WHERE transaction_id IN \
             (SELECT transaction_id FROM transactions WHERE txid = ? AND status = 'failed') \
           AND tx_label_id IN (SELECT tx_label_id FROM tx_labels WHERE label = ?)",
        bind(&[txid, ENDED_BY_ABORT]),
    )?;
    add_label_to(
        batch,
        "t.txid = ? AND t.status = 'failed'",
        &[QVal::Text(txid.to_string())],
        label,
    )
}

/// Adds `label` to each transaction `t` that `rows` (with its `binds`)
/// selects, as its user's own.
pub(crate) fn add_label_to(
    batch: &mut BatchCollector,
    rows: &str,
    binds: &[QVal],
    label: &str,
) -> Result<()> {
    let mut all = vec![QVal::Text(label.to_string())];
    all.extend(binds.iter().cloned());
    batch.add(
        &format!(
            "INSERT INTO tx_labels (user_id, label) SELECT DISTINCT t.user_id, ? \
             FROM transactions t WHERE {rows} \
             ON CONFLICT (label, user_id) DO UPDATE SET is_deleted = 0"
        ),
        all.clone(),
    )?;
    batch.add(
        &format!(
            "INSERT INTO tx_labels_map (tx_label_id, transaction_id) \
             SELECT l.tx_label_id, t.transaction_id FROM transactions t \
             JOIN tx_labels l ON l.user_id = t.user_id AND l.label = ? WHERE {rows} \
             ON CONFLICT (tx_label_id, transaction_id) DO UPDATE SET is_deleted = 0"
        ),
        all,
    )
}

/// The outpoints a transaction's own bytes spend, as `AT_OUTPOINTS` binds
/// them; none where the bytes are not the transaction's.
fn outpoints(txid: &str, raw_tx_hex: &str) -> QVal {
    let spent = crate::monitor::outpoints_spent_by(&Some(raw_tx_hex.to_string()), txid);
    QVal::Text(json!(spent).to_string())
}

/// Adds the record of `txid` on each coin it spends that another action
/// holds, or that belongs to a user who does not hold `txid`.
pub(crate) fn name_spender_of_inputs(
    batch: &mut BatchCollector,
    txid: &str,
    raw_tx_hex: &str,
) -> Result<()> {
    name_spender(
        batch,
        txid,
        &format!(
            "o.output_id IN ({AT_OUTPOINTS}) AND NOT EXISTS (SELECT 1 FROM transactions t \
             WHERE t.txid = ? AND t.user_id = o.user_id AND t.transaction_id = o.spent_by)"
        ),
        &[outpoints(txid, raw_tx_hex), QVal::Text(txid.to_string())],
    )
}

/// The mark of a coin of a user who holds a transactions row for the spender
/// itself, when the broadcaster takes that spender: a coin that reads free is
/// spent by it. The row of a user who holds none is left to the proof's store
/// (`PROOF_MARK_SPENT_INPUT_SQL`), and a coin another action holds is that
/// action's. Binds: spender txid, updated_at, spender txid, outpoints.
pub(crate) fn taken_mark_own_inputs_sql() -> String {
    format!(
        "UPDATE outputs SET spendable = 0, \
            spent_by = (SELECT t.transaction_id FROM transactions t \
                 WHERE t.txid = ? AND t.user_id = outputs.user_id), \
            updated_at = ? \
         WHERE spendable = 1 AND spent_by IS NULL \
           AND EXISTS (SELECT 1 FROM transactions t \
                 WHERE t.txid = ? AND t.user_id = outputs.user_id) \
           AND output_id IN ({AT_OUTPOINTS})"
    )
}

/// Adds a take of `txid` to `batch`, however the store came to hear it: the
/// record of it, its request in flight, and for every holder, in the one
/// batch, its row in flight, its own outputs offered and its free input spent
/// by it. A row that had ended reads that its end was undone. A request that
/// is `completed` keeps its rows.
pub(crate) fn add_take(
    batch: &mut BatchCollector,
    txid: &str,
    raw_tx_hex: &str,
    by: &str,
    now: &str,
) -> Result<()> {
    let text = |v: &str| QVal::Text(v.to_string());
    batch.add(
        super::tracker_rule::RECORD_TAKEN_SQL,
        vec![text(now), text(by), text(txid)],
    )?;
    batch.add(
        "UPDATE proven_tx_reqs SET attempts = CASE WHEN status IN ('invalid', 'doubleSpend', 'unfail') \
              THEN 0 ELSE attempts END, status = 'unmined', updated_at = ? \
         WHERE txid = ? AND status IN \
              ('nosend', 'unsent', 'sending', 'unprocessed', 'invalid', 'doubleSpend', 'unfail')",
        vec![text(now), text(txid)],
    )?;
    label_undone(batch, txid, UNDONE_BY_TAKE)?;
    batch.add(
        "UPDATE transactions SET status = 'unproven', updated_at = ? \
         WHERE txid = ? AND status IN ('sending', 'nosend', 'unprocessed', 'failed')",
        vec![text(now), text(txid)],
    )?;
    batch.add(
        &format!(
            "{} AND basket_id IS NOT NULL",
            crate::monitor::REMARK_FREED_OUTPUTS_SQL
        ),
        vec![text(now), text(txid)],
    )?;
    batch.add(
        &taken_mark_own_inputs_sql(),
        vec![
            text(txid),
            text(now),
            text(txid),
            outpoints(txid, raw_tx_hex),
        ],
    )?;
    name_spender_of_inputs(batch, txid, raw_tx_hex)
}

/// Record a take of `txid` in one batch (`add_take`).
pub(crate) async fn take(db: &D1Database, txid: &str, raw_tx_hex: &str, by: &str) -> Result<()> {
    let mut batch = BatchCollector::new(db);
    add_take(&mut batch, txid, raw_tx_hex, by, &Utc::now().to_rfc3339())?;
    batch.execute().await.map(|_| ())
}

/// Adds, to the store of `txid`'s checked proof and before its rows are
/// moved, what the user of a row that had ended reads, and the record of
/// `txid` on each coin it spends that another action holds.
pub(crate) fn add_proof_words(
    batch: &mut BatchCollector,
    txid: &str,
    raw_tx_hex: &str,
) -> Result<()> {
    label_undone(batch, txid, UNDONE_BY_PROOF)?;
    name_spender_of_inputs(batch, txid, raw_tx_hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "aa";

    /// The real migrations, one user with `status`'s row and a request.
    fn store(history: &str, status: &str) -> rusqlite::Connection {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        for sql in [
            include_str!("../../migrations/0001_initial.sql"),
            include_str!("../../migrations/0002_add_indexes.sql"),
        ] {
            conn.execute_batch(sql).unwrap();
        }
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        conn.execute(
            "INSERT INTO proven_tx_reqs (txid, status, history, notify, raw_tx) VALUES (?, ?, ?, '{}', x'00')",
            [T, status, history],
        )
        .unwrap();
        conn
    }

    fn handed(conn: &rusqlite::Connection) -> bool {
        conn.query_row(
            &format!("SELECT {HANDED_OVER} FROM proven_tx_reqs r WHERE r.txid = ?"),
            [T],
            |r| r.get(0),
        )
        .unwrap()
    }

    #[test]
    fn the_bound_is_the_sum_of_eight_waits_after_the_first_post() {
        let sum: i64 = (0..8).map(|n| (3_600i64 << n).min(86_400)).sum();
        assert_eq!(RECEIVED_HOLDS_SECS, sum);
    }

    #[test]
    fn a_post_is_handed_over_until_each_instance_answers_that_it_keeps_nothing() {
        let conn = store("{}", "unsent");
        assert!(!handed(&conn));
        let opens = |waiting: i64| {
            conn.execute(POST_OPENS_SQL, rusqlite::params![waiting, T])
                .unwrap()
        };
        let answers = |at: &str| {
            conn.execute(POST_ANSWERED_SQL, rusqlite::params![1, at, T])
                .unwrap()
        };
        assert_eq!(opens(1), 1);
        assert!(handed(&conn), "no answer yet");
        answers(r#"{"one":"unsaid"}"#);
        assert!(handed(&conn), "an answer that does not say");
        opens(1);
        answers(r#"{"one":"none","two":"none"}"#);
        assert!(!handed(&conn), "each keeps nothing");
        opens(1);
        answers(r#"{"two":"taken"}"#);
        opens(1);
        answers(r#"{"two":"none"}"#);
        assert!(handed(&conn), "a take stays");
        conn.execute("UPDATE proven_tx_reqs SET status = 'invalid'", [])
            .unwrap();
        assert_eq!((opens(1), opens(0)), (0, 1));
    }

    #[test]
    fn a_request_with_no_record_of_posts_reads_its_notes() {
        let note = |outcome: &str| {
            format!(r#"{{"notes":[{{"what":"monitorBroadcastHint","outcome":"{outcome}"}}]}}"#)
        };
        for (history, status, expected) in [
            (note("serviceError"), "unsent", true),
            (note("doubleSpend"), "unsent", true),
            (note("invalidTx"), "unsent", false),
            (note("policyRefusal"), "unsent", false),
            ("not json".to_string(), "unsent", false),
            ("{}".to_string(), "unprocessed", false),
            ("{}".to_string(), "unmined", true),
            ("{}".to_string(), "completed", true),
            (r#"{"broadcastTaken":{}}"#.to_string(), "nosend", true),
        ] {
            assert_eq!(
                handed(&store(&history, status)),
                expected,
                "{history} {status}"
            );
        }
    }

    #[test]
    fn the_coins_at_an_outpoint_are_found_by_keys_never_by_a_walk_of_outputs() {
        let conn = store("{}", "unsent");
        for sql in [
            taken_mark_own_inputs_sql(),
            format!(
                "SELECT 1 FROM outputs o WHERE o.output_id = ? AND NOT {}",
                withheld()
            ),
        ] {
            let mut plan = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let binds = vec!["[]"; plan.parameter_count()];
            let steps: Vec<String> = plan
                .query_map(rusqlite::params_from_iter(binds), |r| r.get(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            // The lists walked are the JSON ones the statement is handed.
            assert!(
                !steps
                    .iter()
                    .any(|s| s.starts_with("SCAN") && !s.contains("VIRTUAL TABLE")),
                "{sql}: {steps:?}"
            );
        }
    }
}
