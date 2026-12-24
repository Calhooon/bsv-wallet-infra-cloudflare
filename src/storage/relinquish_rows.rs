//! `relinquishCertificate` and `relinquishOutput` on SQLite: the actual
//! migrations and the actual statements the two methods send, run one at a
//! time as D1 runs them, so two calls for one row can be placed read, read,
//! write, write (the pattern of `internalize_action.rs`'s harness).

use rusqlite::types::Value;
use serde_json::json;

use crate::d1::{QVal, Query};
use crate::dispatch::relinquish_answer;
use crate::error::Result;

use super::certificates::{
    relinquish_certificate_lookup, relinquish_certificate_update, RelinquishCertificateArgs,
};
use super::relinquish_output::{
    relinquish_output_lookup, relinquish_output_update, RelinquishOutputArgs,
};

const SERIAL: &str = "c2VyaWFsLW9mLXR3by11c2Vycy0wMDAwMDAwMDAwMDA=";
const CERT_TYPE: &str = "dHlwZS1vZi10d28tdXNlcnMtMDAwMDAwMDAwMDAwMDA=";
const CERTIFIER: &str = "02c0fd91c68461e3062180c30b69b75333693f51e8ab3b23f6cb2d13243e3e9baf";
const TXID: &str = "aabbccdd00112233445566778899aabbccddeeff00112233445566778899aabb";

/// Users 1, 2 and 3. Users 1 and 2 each hold a certificate of one type,
/// certifier and serial number (ids 1 and 2); user 3 holds none. User 1
/// holds output 1 at `TXID`.0 in its basket `default`.
fn db() -> rusqlite::Connection {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    for sql in [
        include_str!("../../migrations/0001_initial.sql"),
        include_str!("../../migrations/0002_add_indexes.sql"),
        include_str!("../../migrations/0003_add_output_reservations.sql"),
        include_str!("../../migrations/0004_proven_txs_height_pair_index.sql"),
    ] {
        conn.execute_batch(sql).unwrap();
    }
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    conn.execute_batch(
        "INSERT INTO users (user_id, identity_key) VALUES (1, '02aa'), (2, '02bb'), (3, '02cc');
         INSERT INTO output_baskets (basket_id, user_id, name) VALUES (1, 1, 'default');",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO transactions (transaction_id, user_id, status, reference, is_outgoing, description, txid)
         VALUES (1, 1, 'completed', 'r1', 0, 'd1', ?1)",
        [TXID],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO outputs (output_id, user_id, transaction_id, basket_id, spendable, change, vout, satoshis,
                              provided_by, purpose, type, txid, locking_script)
         VALUES (1, 1, 1, 1, 1, 0, 0, 1000, 'you', '', 'custom', ?1, X'51')",
        [TXID],
    )
    .unwrap();
    for (id, user) in [(1, 1), (2, 2)] {
        conn.execute(
            "INSERT INTO certificates (certificate_id, user_id, serial_number, type, certifier,
                                       subject, revocation_outpoint, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, 'subject', 'outpoint.0', 'sig')",
            rusqlite::params![id, user, SERIAL, CERT_TYPE, CERTIFIER],
        )
        .unwrap();
    }
    conn
}

fn to_value(v: &QVal) -> Value {
    match v {
        QVal::Null => Value::Null,
        QVal::Int(i) => Value::Integer(*i),
        QVal::Text(s) => Value::Text(s.clone()),
        QVal::Bool(b) => Value::Integer(i64::from(*b)),
        QVal::Blob(b) => Value::Blob(b.clone()),
        QVal::Float(f) => Value::Real(*f),
    }
}

/// The first row of `query`'s answer, its named integer columns.
fn read(conn: &rusqlite::Connection, query: Query, columns: &[&str]) -> Option<Vec<i64>> {
    let (sql, params) = query.into_parts();
    let params: Vec<Value> = params.iter().map(to_value).collect();
    let mut stmt = conn.prepare(&sql).unwrap();
    let mut rows = stmt.query(rusqlite::params_from_iter(params)).unwrap();
    rows.next().unwrap().map(|row| {
        columns
            .iter()
            .map(|c| row.get::<_, i64>(*c).unwrap())
            .collect()
    })
}

/// The number of rows `query` changed.
fn write(conn: &rusqlite::Connection, query: Query) -> usize {
    let (sql, params) = query.into_parts();
    let params: Vec<Value> = params.iter().map(to_value).collect();
    conn.execute(&sql, rusqlite::params_from_iter(params))
        .unwrap()
}

fn cert_args(serial: &str) -> RelinquishCertificateArgs {
    serde_json::from_value(json!({
        "type": CERT_TYPE,
        "serialNumber": serial,
        "certifier": CERTIFIER,
    }))
    .unwrap()
}

/// `relinquish_certificate`'s read: the certificate it would change.
fn cert_read(
    conn: &rusqlite::Connection,
    user: i64,
    args: &RelinquishCertificateArgs,
) -> Result<Option<i64>> {
    Ok(read(
        conn,
        relinquish_certificate_lookup(user, args)?,
        &["certificate_id"],
    )
    .map(|r| r[0]))
}

/// `relinquish_certificate`'s write: whether it changed the row.
fn cert_write(conn: &rusqlite::Connection, user: i64, certificate_id: i64) -> bool {
    write(
        conn,
        relinquish_certificate_update(chrono::Utc::now(), certificate_id, user),
    ) > 0
}

/// `relinquish_certificate` whole, as the caller is answered.
fn relinquish_certificate(
    conn: &rusqlite::Connection,
    user: i64,
    args: &RelinquishCertificateArgs,
) -> Result<serde_json::Value> {
    let relinquished = match cert_read(conn, user, args)? {
        Some(id) => cert_write(conn, user, id),
        None => false,
    };
    Ok(relinquish_answer(relinquished))
}

fn is_deleted(conn: &rusqlite::Connection, certificate_id: i64) -> i64 {
    conn.query_row(
        "SELECT is_deleted FROM certificates WHERE certificate_id = ?1",
        [certificate_id],
        |r| r.get(0),
    )
    .unwrap()
}

#[test]
fn two_users_of_one_serial_each_relinquish_their_own() {
    let conn = db();
    let args = cert_args(SERIAL);

    // User 2 first: the row of the lower id is user 1's.
    assert_eq!(relinquish_certificate(&conn, 2, &args).unwrap(), json!(1));
    assert_eq!(is_deleted(&conn, 2), 1);
    assert_eq!(is_deleted(&conn, 1), 0, "user 1's row is untouched");

    assert_eq!(relinquish_certificate(&conn, 1, &args).unwrap(), json!(1));
    assert_eq!(is_deleted(&conn, 1), 1);
}

#[test]
fn a_serial_number_alone_finds_the_callers_own_row() {
    let conn = db();
    let args: RelinquishCertificateArgs =
        serde_json::from_value(json!({ "serialNumber": SERIAL })).unwrap();
    assert_eq!(relinquish_certificate(&conn, 2, &args).unwrap(), json!(1));
    assert_eq!((is_deleted(&conn, 1), is_deleted(&conn, 2)), (0, 1));
}

#[test]
fn a_type_or_certifier_of_another_certificate_finds_none() {
    let conn = db();
    for other in [
        json!({ "serialNumber": SERIAL, "type": "b3RoZXI=", "certifier": CERTIFIER }),
        json!({ "serialNumber": SERIAL, "type": CERT_TYPE, "certifier": "03aa" }),
    ] {
        let args: RelinquishCertificateArgs = serde_json::from_value(other).unwrap();
        assert_eq!(relinquish_certificate(&conn, 2, &args).unwrap(), json!(0));
    }
    assert_eq!((is_deleted(&conn, 1), is_deleted(&conn, 2)), (0, 0));
}

#[test]
fn a_user_who_holds_none_is_answered_0() {
    let conn = db();
    // A serial number no one holds: 0, as before.
    let nobodys = cert_args("bm8tb25lLWhvbGRzLXRoaXMtc2VyaWFsLTAwMDAwMDA=");
    assert_eq!(
        relinquish_certificate(&conn, 3, &nobodys).unwrap(),
        json!(0)
    );
    // One that others hold: 0 too, and their rows untouched.
    assert_eq!(
        relinquish_certificate(&conn, 3, &cert_args(SERIAL)).unwrap(),
        json!(0)
    );
    assert_eq!((is_deleted(&conn, 1), is_deleted(&conn, 2)), (0, 0));
}

#[test]
fn a_certificate_id_finds_the_callers_own_row_alone() {
    let conn = db();
    let by_id = |id: i64| -> RelinquishCertificateArgs {
        serde_json::from_value(json!({ "certificateId": id })).unwrap()
    };
    // Of user 1's id and an id no row has, user 2 is answered one thing.
    for id in [1, 999] {
        assert_eq!(
            relinquish_certificate(&conn, 2, &by_id(id)).unwrap(),
            json!(0)
        );
    }
    assert_eq!((is_deleted(&conn, 1), is_deleted(&conn, 2)), (0, 0));
    assert_eq!(
        relinquish_certificate(&conn, 2, &by_id(2)).unwrap(),
        json!(1)
    );
    assert_eq!((is_deleted(&conn, 1), is_deleted(&conn, 2)), (0, 1));
}

#[test]
fn the_second_of_two_certificate_relinquishes_at_once_answers_0() {
    let conn = db();
    let args = cert_args(SERIAL);
    // Two calls of user 1 at the same moment: each reads before either writes.
    let first = cert_read(&conn, 1, &args).unwrap().unwrap();
    let second = cert_read(&conn, 1, &args).unwrap().unwrap();
    assert_eq!(first, second);
    assert_eq!(relinquish_answer(cert_write(&conn, 1, first)), json!(1));
    assert_eq!(relinquish_answer(cert_write(&conn, 1, second)), json!(0));
    assert_eq!((is_deleted(&conn, 1), is_deleted(&conn, 2)), (1, 0));
}

#[test]
fn the_second_of_two_output_relinquishes_at_once_answers_0() {
    let conn = db();
    let args: RelinquishOutputArgs =
        serde_json::from_value(json!({ "basket": "default", "output": format!("{TXID}.0") }))
            .unwrap();
    // Two calls at the same moment: each reads the output in its basket
    // before either writes.
    let first = read(&conn, relinquish_output_lookup(1, &args), &["output_id"]).unwrap()[0];
    let second = read(&conn, relinquish_output_lookup(1, &args), &["output_id"]).unwrap()[0];
    assert_eq!((first, second), (1, 1));
    let now = chrono::Utc::now().to_rfc3339();
    let changed = |id| write(&conn, relinquish_output_update(&now, id, 1)) > 0;
    assert_eq!(relinquish_answer(changed(first)), json!(1));
    assert_eq!(relinquish_answer(changed(second)), json!(0));
    let (basket, spendable): (Option<i64>, i64) = conn
        .query_row(
            "SELECT basket_id, spendable FROM outputs WHERE output_id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((basket, spendable), (None, 0));
    // A third call finds it out of every basket: 0, as before.
    assert!(read(&conn, relinquish_output_lookup(1, &args), &["output_id"]).is_none());
}
