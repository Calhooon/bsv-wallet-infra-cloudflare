//! What is written beside a row's completion by its proof.
//!
//! When a proof this server checked completes a transaction's row, the same
//! batch, before the row's own status moves, offers the outputs the row held
//! and writes the label [`RECOVERED_LABEL`] on a row that read `failed`. Each
//! statement asks what the row reads now, so with the row completed last the
//! same batch run again changes nothing. The repair of a row's link writes the
//! same, with the marks of the transaction's inputs.
//!
//! Never offered: an output in no basket, an output with a spender recorded,
//! and an own transaction's output that is neither change nor carries
//! instructions.

use serde::Deserialize;
use worker::D1Database;

use crate::d1::batch::BatchCollector;
use crate::d1::{QVal, Query};
use crate::error::Result;

/// The label of a row that read `failed` and was completed by its checked
/// proof.
pub const RECOVERED_LABEL: &str = "recovered by its proof";

/// One statement of a batch and its binds.
pub(crate) type Write = (&'static str, Vec<QVal>);

/// The outputs of a `failed` row that its completion offers, over an output's
/// own columns and the `is_outgoing` of its row: held, not spent, in a basket;
/// of a received row what it received, of an own row its change and what
/// carries instructions. (`+spendable` keeps the read on the row's own
/// outputs, by the table's unique key.)
macro_rules! recoverable {
    () => {
        "+spendable = 0 AND spent_by IS NULL AND basket_id IS NOT NULL \
         AND CASE is_outgoing WHEN 0 THEN purpose = 'receive' \
             ELSE (change = 1 OR custom_instructions IS NOT NULL) END"
    };
}
pub(crate) use recoverable;

/// The held outputs of every row of the txid that reads `failed`, offered.
/// Runs before the write that takes the row out of `failed`.
/// Binds: updated_at, txid.
pub(crate) const OFFER_RECOVERED_SQL: &str = concat!(
    "UPDATE outputs SET spendable = 1, updated_at = ? \
     WHERE transaction_id IN (SELECT transaction_id FROM transactions \
             WHERE txid = ? AND status = 'failed') \
       AND EXISTS (SELECT 1 FROM transactions t \
             WHERE t.transaction_id = outputs.transaction_id AND ",
    recoverable!(),
    ")"
);

/// The held outputs of one row whose link is repaired, offered while the row
/// is not `completed`: change and what carries instructions; what a received
/// row holds without instructions, only while the row reads `failed`.
/// Binds: updated_at, transaction_id.
const LINK_OFFER_SQL: &str = "UPDATE outputs SET spendable = 1, updated_at = ? \
     WHERE transaction_id = ? AND +spendable = 0 AND spent_by IS NULL AND basket_id IS NOT NULL \
       AND EXISTS (SELECT 1 FROM transactions t \
             WHERE t.transaction_id = outputs.transaction_id AND t.status != 'completed' \
               AND (change = 1 OR custom_instructions IS NOT NULL \
                    OR (t.status = 'failed' AND t.is_outgoing = 0 AND purpose = 'receive')))";

/// The label, for each user whose row reads `failed`.
/// Binds: created_at, updated_at, the row.
macro_rules! label_sql {
    ($rows:literal) => {
        concat!(
            "INSERT INTO tx_labels (user_id, label, created_at, updated_at) \
             SELECT DISTINCT t.user_id, 'recovered by its proof', ?, ? FROM transactions t \
             WHERE ",
            $rows,
            " AND t.status = 'failed' \
             ON CONFLICT(label, user_id) DO UPDATE \
               SET is_deleted = 0, updated_at = excluded.updated_at WHERE is_deleted != 0"
        )
    };
}

/// The label on each such row. Binds: created_at, updated_at, the row.
macro_rules! label_row_sql {
    ($rows:literal) => {
        concat!(
            "INSERT INTO tx_labels_map (tx_label_id, transaction_id, created_at, updated_at) \
             SELECT l.tx_label_id, t.transaction_id, ?, ? FROM transactions t \
             JOIN tx_labels l ON l.user_id = t.user_id \
               AND l.label = 'recovered by its proof' AND l.is_deleted = 0 \
             WHERE ",
            $rows,
            " AND t.status = 'failed' \
             ON CONFLICT(tx_label_id, transaction_id) DO UPDATE \
               SET is_deleted = 0, updated_at = excluded.updated_at WHERE is_deleted != 0"
        )
    };
}

const LABEL_OF_TXID_SQL: &str = label_sql!("t.txid = ?");
const LABEL_ROWS_OF_TXID_SQL: &str = label_row_sql!("t.txid = ?");
const LABEL_OF_ROW_SQL: &str = label_sql!("t.transaction_id = ?");
const LABEL_ROW_SQL: &str = label_row_sql!("t.transaction_id = ?");

/// The row whose link is repaired: completed and linked to its stored proof.
/// Binds: proven_tx_id, updated_at, transaction_id.
const LINK_ROW_SQL: &str = "UPDATE transactions \
     SET status = 'completed', proven_tx_id = ?, updated_at = ? WHERE transaction_id = ?";

/// The bytes a stored proof keeps. Binds: proven_tx_id.
const PROVEN_BYTES_SQL: &str =
    "SELECT hex(raw_tx) AS raw_tx FROM proven_txs WHERE proven_tx_id = ?";

/// What a proof's store writes before it completes the rows of `txid`: the
/// offer, and the label on each row that reads `failed`.
pub(crate) fn before_completion(now: &str, txid: &str) -> Vec<Write> {
    let text = |s: &str| QVal::Text(s.to_string());
    vec![
        (OFFER_RECOVERED_SQL, vec![text(now), text(txid)]),
        (LABEL_OF_TXID_SQL, vec![text(now), text(now), text(txid)]),
        (
            LABEL_ROWS_OF_TXID_SQL,
            vec![text(now), text(now), text(txid)],
        ),
    ]
}

/// The marks of the coins a proven transaction spends, read from its own
/// bytes (`PROOF_MARK_SPENT_INPUT_SQL`).
pub(crate) fn input_marks(now: &str, txid: &str, raw_tx_hex: &Option<String>) -> Vec<Write> {
    super::outpoints_spent_by(raw_tx_hex, txid)
        .into_iter()
        .map(|(prev_txid, prev_vout)| {
            (
                super::PROOF_MARK_SPENT_INPUT_SQL,
                vec![
                    QVal::Text(txid.to_string()),
                    QVal::Text(now.to_string()),
                    QVal::Text(prev_txid),
                    QVal::Int(prev_vout as i64),
                    QVal::Text(txid.to_string()),
                ],
            )
        })
        .collect()
}

/// What completes one row by its stored proof: the offer, the label where the
/// row reads `failed`, and the row itself, last.
fn link_writes(now: &str, transaction_id: i64, proven_tx_id: i64) -> Vec<Write> {
    let now = || QVal::Text(now.to_string());
    let row = || QVal::Int(transaction_id);
    vec![
        (LINK_OFFER_SQL, vec![now(), row()]),
        (LABEL_OF_ROW_SQL, vec![now(), now(), row()]),
        (LABEL_ROW_SQL, vec![now(), now(), row()]),
        (LINK_ROW_SQL, vec![QVal::Int(proven_tx_id), now(), row()]),
    ]
}

/// The most statements D1 runs as one batch.
const BATCH_MAX: usize = 100;

/// Splits the marks from the rest where the two do not fit one batch.
fn batches(marks: Vec<Write>, rest: Vec<Write>) -> Vec<Vec<Write>> {
    if marks.len() + rest.len() <= BATCH_MAX {
        return vec![marks.into_iter().chain(rest).collect()];
    }
    vec![marks, rest]
}

/// Writes the marks of a proven transaction's inputs and then `rest`, in one
/// batch. A transaction with more inputs than one batch holds has its marks
/// written first; `rest` is always whole in one batch.
pub(crate) async fn write_with_marks(
    db: &D1Database,
    marks: Vec<Write>,
    rest: Vec<Write>,
) -> Result<()> {
    for writes in batches(marks, rest) {
        let mut batch = BatchCollector::new(db);
        for (sql, binds) in writes {
            batch.add(sql, binds)?;
        }
        batch.execute().await?;
    }
    Ok(())
}

/// Repairs one row's link: its outputs offered, its transaction's inputs
/// marked spent and the row completed, in the same write. `Ok(false)`: the
/// proof's bytes were not read, and the row is left for the next run.
pub(crate) async fn repair_link(
    db: &D1Database,
    now: &str,
    transaction_id: i64,
    proven_tx_id: i64,
    txid: &str,
) -> Result<bool> {
    #[derive(Deserialize)]
    struct Bytes {
        raw_tx: Option<String>,
    }
    let stored: Bytes = match Query::new(PROVEN_BYTES_SQL)
        .bind(proven_tx_id)
        .fetch_one(db)
        .await
    {
        Ok(stored) => stored,
        Err(e) => {
            worker::console_error!("link repair: {}: its proof's bytes not read: {}", txid, e);
            return Ok(false);
        }
    };
    if super::raw_tx_matches_txid(&stored.raw_tx, txid) != Some(true) {
        worker::console_error!(
            "link repair: {}: its proof keeps no bytes of it, no input marked",
            txid
        );
    }
    write_with_marks(
        db,
        input_marks(now, txid, &stored.raw_tx),
        link_writes(now, transaction_id, proven_tx_id),
    )
    .await?;
    Ok(true)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rusqlite::types::Value;
    use rusqlite::Connection;

    pub(crate) const NOW: &str = "2026-12-29T10:00:00.000+00:00";
    pub(crate) const LONG_AGO: &str = "2026-01-02T00:00:00.000+00:00";

    /// The repository's own migrations, two users with a default basket each.
    pub(crate) fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        for m in [
            include_str!("../../migrations/0001_initial.sql"),
            include_str!("../../migrations/0002_add_indexes.sql"),
            include_str!("../../migrations/0003_add_output_reservations.sql"),
            include_str!("../../migrations/0004_proven_txs_height_pair_index.sql"),
        ] {
            conn.execute_batch(m).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO users (user_id, identity_key) VALUES (1, '02aa'), (2, '02bb');
             INSERT INTO output_baskets (basket_id, user_id, name) VALUES (1, 1, 'default'), (2, 2, 'default');",
        )
        .unwrap();
        conn
    }

    /// A statement's binds as D1 takes them: a whole number travels as a
    /// double.
    pub(crate) fn binds(values: &[QVal]) -> Vec<Value> {
        values
            .iter()
            .map(|v| match v {
                QVal::Null => Value::Null,
                QVal::Int(i) => Value::Real(*i as f64),
                QVal::Float(f) => Value::Real(*f),
                QVal::Text(s) => Value::Text(s.clone()),
                QVal::Bool(b) => Value::Real(*b as i64 as f64),
                QVal::Blob(b) => Value::Blob(b.clone()),
            })
            .collect()
    }

    /// Runs the writes as D1 runs a batch: all, or none.
    pub(crate) fn run(conn: &mut Connection, writes: &[Write]) -> rusqlite::Result<usize> {
        let batch = conn.transaction()?;
        let mut changed = 0;
        for (sql, values) in writes {
            changed += batch.execute(sql, rusqlite::params_from_iter(binds(values)))?;
        }
        batch.commit()?;
        Ok(changed)
    }

    pub(crate) struct Row<'a> {
        pub id: i64,
        pub user: i64,
        pub status: &'a str,
        pub outgoing: bool,
        pub txid: &'a str,
        pub raw_tx: &'a [u8],
    }

    pub(crate) fn transaction(conn: &Connection, row: &Row) {
        conn.execute(
            "INSERT INTO transactions (transaction_id, user_id, status, reference, is_outgoing, description, txid, raw_tx, updated_at) \
             VALUES (?1, ?2, ?3, 'ref' || ?1, ?4, 'a payment', ?5, ?6, ?7)",
            rusqlite::params![row.id, row.user, row.status, row.outgoing, row.txid, row.raw_tx, LONG_AGO],
        )
        .unwrap();
    }

    /// An output of the row, held; `kind` names what it is.
    pub(crate) fn output(conn: &Connection, of: &Row, vout: i64, kind: &str) -> i64 {
        let (basket, change, instructions, purpose, spent_by) = match kind {
            "payment" => (Some(of.user), 1, None, "receive", None),
            "insertion" => (Some(of.user), 0, None, "receive", None),
            "instructed insertion" => (Some(of.user), 0, Some("i"), "receive", None),
            "given up" => (None, 1, None, "receive", None),
            "spent" => (Some(of.user), 1, None, "receive", Some(900)),
            "change" => (Some(of.user), 1, None, "change", None),
            "instructed" => (Some(of.user), 0, Some("i"), "", None),
            "to someone else" => (Some(of.user), 0, None, "", None),
            other => panic!("{other}"),
        };
        conn.execute(
            "INSERT INTO outputs (user_id, transaction_id, basket_id, spendable, change, vout, satoshis, provided_by, \
               purpose, type, txid, custom_instructions, spent_by, locking_script, updated_at) \
             VALUES (?, ?, ?, 0, ?, ?, 1000, 'storage', ?, 'P2PKH', ?, ?, ?, X'51', ?)",
            rusqlite::params![of.user, of.id, basket, change, vout, purpose, of.txid, instructions, spent_by, LONG_AGO],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    pub(crate) fn proof(conn: &Connection, id: i64, txid: &str, raw_tx: &[u8]) {
        conn.execute(
            "INSERT INTO proven_txs (proven_tx_id, txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) \
             VALUES (?, ?, 800000, 0, 'bb', 'cc', X'00', ?)",
            rusqlite::params![id, txid, raw_tx],
        )
        .unwrap();
    }

    pub(crate) fn one<T: rusqlite::types::FromSql>(conn: &Connection, sql: &str) -> T {
        conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    pub(crate) fn spendable(conn: &Connection, output_id: i64) -> i64 {
        one(
            conn,
            &format!("SELECT spendable FROM outputs WHERE output_id = {output_id}"),
        )
    }

    /// Every row of the tables a completion may touch.
    pub(crate) fn tables(conn: &Connection) -> Vec<Vec<Value>> {
        let mut all = Vec::new();
        for t in [
            "proven_txs",
            "proven_tx_reqs",
            "transactions",
            "outputs",
            "tx_labels",
            "tx_labels_map",
        ] {
            let mut read = conn.prepare(&format!("SELECT * FROM {t}")).unwrap();
            let n = read.column_count();
            all.extend(
                read.query_map([], |r| (0..n).map(|i| r.get(i)).collect())
                    .unwrap()
                    .map(|row| row.unwrap()),
            );
        }
        all
    }

    /// The transactions rows that carry the label.
    pub(crate) fn labelled(conn: &Connection) -> Vec<i64> {
        conn.prepare(
            "SELECT m.transaction_id FROM tx_labels_map m \
             JOIN tx_labels l ON l.tx_label_id = m.tx_label_id \
             JOIN transactions t ON t.transaction_id = m.transaction_id AND t.user_id = l.user_id \
             WHERE l.label = ? AND l.is_deleted = 0 AND m.is_deleted = 0 ORDER BY 1",
        )
        .unwrap()
        .query_map([RECOVERED_LABEL], |r| r.get(0))
        .unwrap()
        .map(|id| id.unwrap())
        .collect()
    }

    /// The re-check's page: 1,000 kept requests made long ago, all due, do not
    /// delay a young one; they are asked after it, the longest unasked first,
    /// and once in thirty days.
    #[test]
    fn a_young_request_is_asked_before_a_thousand_old_kept_ones() {
        let conn = db();
        let ago = |days: i64| -> String {
            one(
                &conn,
                &format!("SELECT strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now', '-{days} days')"),
            )
        };
        let request = |id: i64, made: i64, asked: i64, own: bool| {
            let txid = format!("{id:064}");
            transaction(
                &conn,
                &Row {
                    outgoing: own,
                    txid: &txid,
                    ..received(id, 1, "failed")
                },
            );
            conn.execute(
                "INSERT INTO proven_tx_reqs (txid, status, attempts, raw_tx, created_at, updated_at) \
                 VALUES (?, 'invalid', 99, X'00', ?, ?)",
                rusqlite::params![txid, ago(made), ago(asked)],
            )
            .unwrap();
        };
        for id in 1..=1000 {
            request(id, 400, 31 + id % 300, false);
        }
        request(2001, 29, 2, false);
        let page = || -> Vec<i64> {
            conn.prepare(super::super::REFUSED_PAGE_SQL)
                .unwrap()
                .query_map([], |r| r.get::<_, String>(1))
                .unwrap()
                .map(|txid| txid.unwrap().parse().unwrap())
                .collect()
        };
        let first = page();
        assert_eq!((first.len(), first[0]), (20, 2001));
        // 330 days unasked, then 329, and so on.
        assert_eq!(
            first[1..4].iter().map(|id| id % 300).collect::<Vec<_>>(),
            [299; 3]
        );

        // Asked two days ago: an old kept one is not due, a young one and an
        // own row's are.
        conn.execute("UPDATE proven_tx_reqs SET updated_at = ?", [ago(2)])
            .unwrap();
        request(2002, 400, 3, true);
        assert_eq!(page(), [2001, 2002]);
        for step in plan(&conn, super::super::REFUSED_PAGE_SQL) {
            assert!(!step.starts_with("SCAN"), "{step}");
        }
    }

    /// A statement's query plan, one line for each step.
    pub(crate) fn plan(conn: &Connection, sql: &str) -> Vec<String> {
        let mut read = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let n = read.parameter_count();
        read.query_map(
            rusqlite::params_from_iter(std::iter::repeat_n(Value::Null, n)),
            |r| r.get(3),
        )
        .unwrap()
        .map(|step| step.unwrap())
        .collect()
    }

    /// One transaction of one input (`prev`, output 0) and one output.
    pub(crate) fn raw_tx(prev: u8, satoshis: u64) -> (Vec<u8>, String) {
        let mut raw = vec![1, 0, 0, 0, 1];
        raw.extend([prev; 32]);
        raw.extend([0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1]);
        raw.extend(satoshis.to_le_bytes());
        raw.extend([1, 0x51, 0, 0, 0, 0]);
        let mut id = bsv_sdk::sha256d(&raw).to_vec();
        id.reverse();
        (raw, hex::encode(id))
    }

    fn received<'a>(id: i64, user: i64, status: &'a str) -> Row<'a> {
        Row {
            id,
            user,
            status,
            outgoing: false,
            txid: "aa",
            raw_tx: &[],
        }
    }

    /// The writes a proof's store makes on the rows of "aa", its completion
    /// last.
    fn completion() -> Vec<Write> {
        let mut writes = before_completion(NOW, "aa");
        writes.push((
            "UPDATE transactions SET status = 'completed', proven_tx_id = ?, updated_at = ? WHERE txid = ?",
            vec![QVal::Int(5), QVal::Text(NOW.into()), QVal::Text("aa".into())],
        ));
        writes
    }

    #[test]
    fn a_failed_received_row_is_offered_and_labelled_by_its_completion_once() {
        let mut conn = db();
        proof(&conn, 5, "aa", &[]);
        let row = received(1, 1, "failed");
        transaction(&conn, &row);
        let kinds = [
            ("payment", 1),
            ("insertion", 1),
            ("instructed insertion", 1),
            ("given up", 0),
            ("spent", 0),
        ];
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        let ids: Vec<i64> = (0..)
            .zip(kinds)
            .map(|(vout, (kind, _))| output(&conn, &row, vout, kind))
            .collect();
        run(&mut conn, &completion()).unwrap();
        for (id, (kind, offered)) in ids.iter().zip(kinds) {
            assert_eq!(spendable(&conn, *id), offered, "{kind}");
        }
        assert_eq!(labelled(&conn), [1]);

        // The same batch again, after the user has given one up and spent one.
        conn.execute_batch(&format!(
            "UPDATE outputs SET spendable = 0, basket_id = NULL WHERE output_id = {};
             UPDATE outputs SET spendable = 0 WHERE output_id = {};",
            ids[0], ids[1]
        ))
        .unwrap();
        let before = tables(&conn);
        for (sql, values) in before_completion(NOW, "aa") {
            let changed = conn
                .execute(sql, rusqlite::params_from_iter(binds(&values)))
                .unwrap();
            assert_eq!(changed, 0, "{sql}");
        }
        assert_eq!(tables(&conn), before);
    }

    #[test]
    fn an_own_failed_row_offers_its_change_and_what_carries_instructions() {
        let mut conn = db();
        proof(&conn, 5, "aa", &[]);
        let row = Row {
            outgoing: true,
            ..received(1, 1, "failed")
        };
        transaction(&conn, &row);
        let change = output(&conn, &row, 0, "change");
        let instructed = output(&conn, &row, 1, "instructed");
        let theirs = output(&conn, &row, 2, "to someone else");
        run(&mut conn, &completion()).unwrap();
        assert_eq!(
            [change, instructed, theirs].map(|id| spendable(&conn, id)),
            [1, 1, 0]
        );
        assert_eq!(labelled(&conn), [1]);
    }

    #[test]
    fn two_users_of_one_transaction_are_written_together() {
        let mut conn = db();
        proof(&conn, 5, "aa", &[]);
        let rows = [received(1, 1, "failed"), received(2, 2, "failed")];
        let ids = rows.map(|row| {
            transaction(&conn, &row);
            output(&conn, &row, 0, "payment")
        });
        run(&mut conn, &completion()).unwrap();
        assert_eq!(ids.map(|id| spendable(&conn, id)), [1, 1]);
        assert_eq!(labelled(&conn), [1, 2]);
        assert_eq!(one::<i64>(&conn, "SELECT COUNT(*) FROM tx_labels"), 2);
    }

    #[test]
    fn a_row_that_does_not_read_failed_is_neither_offered_nor_labelled() {
        for status in ["unproven", "sending", "nosend", "completed"] {
            let mut conn = db();
            let row = received(1, 1, status);
            transaction(&conn, &row);
            output(&conn, &row, 0, "insertion");
            output(&conn, &row, 1, "payment");
            let before = tables(&conn);
            run(&mut conn, &before_completion(NOW, "aa")).unwrap();
            assert_eq!(tables(&conn), before, "{status}");
        }
    }

    #[test]
    fn the_label_a_user_took_away_is_given_again() {
        let mut conn = db();
        proof(&conn, 5, "aa", &[]);
        transaction(&conn, &received(1, 1, "failed"));
        conn.execute_batch(
            "INSERT INTO tx_labels (tx_label_id, user_id, label, is_deleted) VALUES (7, 1, 'recovered by its proof', 1);",
        )
        .unwrap();
        run(&mut conn, &completion()).unwrap();
        assert_eq!(labelled(&conn), [1]);
        assert_eq!(one::<i64>(&conn, "SELECT COUNT(*) FROM tx_labels"), 1);
    }

    /// The repair of row 1's link, its proof (id 5) keeping `raw`.
    fn repair(raw: &[u8], txid: &str) -> Vec<Write> {
        input_marks(NOW, txid, &Some(hex::encode(raw)))
            .into_iter()
            .chain(link_writes(NOW, 1, 5))
            .collect()
    }

    /// A row of a real transaction, and a coin of user 2 that it spends.
    fn linked(status: &str, outgoing: bool, kinds: &[&str]) -> (Connection, Vec<Write>, i64) {
        let conn = db();
        let (raw, txid) = raw_tx(0x22, 1000);
        proof(&conn, 5, &txid, &raw);
        let row = Row {
            id: 1,
            user: 1,
            status,
            outgoing,
            txid: &txid,
            raw_tx: &raw,
        };
        transaction(&conn, &row);
        for (vout, kind) in (0..).zip(kinds) {
            output(&conn, &row, vout, kind);
        }
        let prev = "22".repeat(32);
        let spent = Row {
            id: 2,
            user: 2,
            status: "completed",
            outgoing: false,
            txid: &prev,
            raw_tx: &[],
        };
        transaction(&conn, &spent);
        let input = output(&conn, &spent, 0, "payment");
        conn.execute(
            "UPDATE outputs SET spendable = 1 WHERE output_id = ?",
            [input],
        )
        .unwrap();
        let writes = repair(&raw, &txid);
        (conn, writes, input)
    }

    /// The outputs of row 1, by vout: whether each is offered.
    fn offered(conn: &Connection) -> Vec<i64> {
        conn.prepare("SELECT spendable FROM outputs WHERE transaction_id = 1 ORDER BY vout")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|s| s.unwrap())
            .collect()
    }

    #[test]
    fn a_repaired_link_offers_the_row_s_outputs_and_marks_its_inputs() {
        for (status, outgoing, kinds, after, label) in [
            (
                "failed",
                false,
                &["payment", "insertion", "given up"][..],
                &[1, 1, 0][..],
                true,
            ),
            (
                "failed",
                true,
                &["change", "instructed", "to someone else"],
                &[1, 1, 0],
                true,
            ),
            (
                "unproven",
                false,
                &["payment", "insertion", "instructed insertion"],
                &[1, 0, 1],
                false,
            ),
            ("sending", false, &["payment"], &[1], false),
            (
                "sending",
                true,
                &["change", "to someone else"],
                &[1, 0],
                false,
            ),
        ] {
            let (mut conn, writes, input) = linked(status, outgoing, kinds);
            run(&mut conn, &writes).unwrap();
            assert_eq!(offered(&conn), after, "{status} {kinds:?}");
            assert_eq!(spendable(&conn, input), 0, "{status}: its input");
            assert_eq!(labelled(&conn).len(), label as usize, "{status}");
            let row: (String, i64) = conn
                .query_row(
                    "SELECT status, proven_tx_id FROM transactions WHERE transaction_id = 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(row, ("completed".to_string(), 5));
        }
    }

    #[test]
    fn a_repaired_link_of_a_completed_row_offers_nothing() {
        let (mut conn, writes, _) = linked("completed", false, &["payment", "insertion"]);
        run(&mut conn, &writes).unwrap();
        assert_eq!(offered(&conn), [0, 0]);
        assert_eq!(labelled(&conn), [0i64; 0]);
        // Repaired already: again writes the row's own stamp and link alone.
        let before = tables(&conn);
        run(&mut conn, &writes).unwrap();
        assert_eq!(tables(&conn), before);
    }

    #[test]
    fn a_repair_that_fails_part_way_leaves_every_row() {
        let (mut conn, writes, _) = linked("failed", false, &["payment"]);
        conn.execute_batch(
            "CREATE TRIGGER stop BEFORE UPDATE OF status ON transactions \
             BEGIN SELECT RAISE(ABORT, 'stopped'); END;",
        )
        .unwrap();
        let before = tables(&conn);
        assert!(run(&mut conn, &writes).is_err());
        assert_eq!(tables(&conn), before);
    }

    #[test]
    fn the_marks_and_the_rest_are_one_batch_where_they_fit() {
        let marks = |n: usize| -> Vec<Write> { (0..n).map(|_| ("mark", vec![])).collect() };
        let rest = || -> Vec<Write> { vec![("rest", vec![]), ("last", vec![])] };
        let sizes = |n| -> Vec<usize> { batches(marks(n), rest()).iter().map(Vec::len).collect() };
        assert_eq!(sizes(0), [2]);
        assert_eq!(sizes(98), [100]);
        assert_eq!(sizes(99), [99, 2]);
        let one = batches(marks(98), rest());
        assert_eq!(one[0].last().unwrap().0, "last");
    }

    #[test]
    fn the_purge_keeps_a_request_a_failed_received_row_needs_and_deletes_the_others() {
        let conn = db();
        for (id, status, outgoing, txid) in [
            (1, "failed", false, "needed"),
            (2, "failed", true, "own"),
            (3, "completed", false, "done"),
        ] {
            transaction(
                &conn,
                &Row {
                    status,
                    outgoing,
                    txid,
                    ..received(id, 1, status)
                },
            );
        }
        for (sql, status) in [
            (super::super::PURGE_REFUSED_REQS_SQL, "invalid"),
            (super::super::PURGE_REFUSED_REQS_SQL, "doubleSpend"),
            (super::super::PURGE_COMPLETED_REQS_SQL, "completed"),
        ] {
            conn.execute("DELETE FROM proven_tx_reqs", []).unwrap();
            conn.execute("INSERT OR IGNORE INTO proven_txs (proven_tx_id, txid, height, idx, block_hash, merkle_root, merkle_path, raw_tx) VALUES (5, 'p', 1, 0, 'b', 'r', X'00', X'00')", []).unwrap();
            for txid in ["needed", "own", "done", "no row"] {
                conn.execute(
                    "INSERT INTO proven_tx_reqs (txid, status, raw_tx, proven_tx_id, updated_at) VALUES (?, ?, X'00', 5, ?)",
                    [txid, status, "2025-01-01T00:00:00.000+00:00"],
                )
                .unwrap();
            }
            assert_eq!(conn.execute(sql, ["-30 days"]).unwrap(), 3, "{status}");
            assert_eq!(
                one::<String>(&conn, "SELECT txid FROM proven_tx_reqs"),
                "needed"
            );
        }
    }

    #[test]
    fn a_withdrawn_coin_leaves_its_event() {
        let mut conn = db();
        let rows = [received(1, 1, "completed"), received(2, 2, "completed")];
        let ids = rows.map(|row| {
            transaction(&conn, &row);
            output(&conn, &row, 0, "payment")
        });
        conn.execute(
            "UPDATE outputs SET spendable = 1 WHERE output_id = ?",
            [ids[0]],
        )
        .unwrap();
        let writes = super::super::withdraw_writes(NOW, "aa", 0, "dd");
        run(&mut conn, &writes).unwrap();
        assert_eq!(ids.map(|id| spendable(&conn, id)), [0, 0]);
        let details: String = one(
            &conn,
            "SELECT group_concat(details) FROM monitor_events WHERE event = 'coin_withdrawn'",
        );
        let event: serde_json::Value = serde_json::from_str(&details).unwrap();
        assert_eq!(
            event,
            serde_json::json!({ "outputId": ids[0], "userId": 1, "txid": "aa", "vout": 0, "satoshis": 1000, "spendingTxid": "dd" })
        );
    }

    #[test]
    fn a_completion_reads_only_the_rows_of_its_transaction() {
        let conn = db();
        for sql in [
            OFFER_RECOVERED_SQL,
            LINK_OFFER_SQL,
            LABEL_OF_TXID_SQL,
            LABEL_ROWS_OF_TXID_SQL,
            LABEL_OF_ROW_SQL,
            LABEL_ROW_SQL,
            super::super::PURGE_REFUSED_REQS_SQL,
        ] {
            for step in plan(&conn, sql) {
                assert!(!step.starts_with("SCAN"), "{step}: {sql}");
                assert!(!step.contains("idx_outputs_spendable"), "{step}: {sql}");
            }
        }
    }
}
