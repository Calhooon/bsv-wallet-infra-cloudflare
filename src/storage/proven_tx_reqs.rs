//! Authenticated request history reads (#73), scoped through wallet transactions.
use super::StorageD1;
use crate::d1::Query;
use crate::entities::TableProvenTxReq;
use crate::error::{Error, Result};
use crate::types::FindProvenTxReqsArgs;
use chrono::{DateTime, Utc};
use serde::Deserialize;

#[derive(Deserialize)]
struct Row {
    proven_tx_req_id: f64,
    txid: String,
    status: String,
    attempts: f64,
    history: String,
    notified: f64,
    notify: String,
    raw_tx: String,
    input_beef: String,
    beef_answered: f64,
    proven_tx_id: Option<f64>,
    batch: Option<String>,
    created_at: String,
    updated_at: String,
}
fn date(s: &str) -> Result<DateTime<Utc>> {
    Ok(super::writers::parse_datetime_pub(&Some(s.to_string())))
}
impl<B: crate::services::BroadcastService + crate::services::ProofService> StorageD1<'_, B> {
    pub async fn find_proven_tx_reqs(
        &self,
        user_id: i64,
        args: FindProvenTxReqsArgs,
    ) -> Result<Vec<TableProvenTxReq>> {
        let (sql, values) = find_sql(user_id, &args);
        let mut query = Query::new(sql);
        for value in values {
            query = query.bind(value);
        }
        let rows: Vec<Row> = query.fetch_all(self.db).await?;
        let store = crate::r2::BlobStore::new(self.blobs);
        let mut result = Vec::with_capacity(rows.len());
        for r in rows {
            let id = r.proven_tx_req_id as i64;
            let decode = |s: &str| -> Result<Option<Vec<u8>>> {
                if s.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(
                        hex::decode(s).map_err(|e| Error::InternalError(e.to_string()))?,
                    ))
                }
            };
            result.push(TableProvenTxReq {
                proven_tx_req_id: id,
                txid: r.txid,
                status: serde_json::from_value(serde_json::Value::String(r.status))?,
                attempts: r.attempts as i32,
                history: r.history,
                notified: r.notified != 0.0,
                notify: r.notify,
                raw_tx: store
                    .get("proven_tx_reqs", id, "raw_tx", decode(&r.raw_tx)?)
                    .await?,
                input_beef: if r.beef_answered != 0.0 {
                    store
                        .get("proven_tx_reqs", id, "input_beef", decode(&r.input_beef)?)
                        .await?
                } else {
                    None
                },
                proven_tx_id: r.proven_tx_id.map(|v| v as i64),
                batch: r.batch,
                created_at: date(&r.created_at)?,
                updated_at: date(&r.updated_at)?,
            });
        }
        Ok(result)
    }
}

/// Whether a request `r`'s stored input BEEF is the user's own: the stored
/// `notify` names a transaction of the user's (the call that stored the BEEF
/// names its own); where it names none, the user's transaction is the first
/// recorded of the txid. What it answers a user does not move as another
/// comes to hold the transaction. Binds: user_id twice.
pub(super) const BEEF_ANSWERED: &str = "CASE \
     WHEN EXISTS (SELECT 1 FROM transactions n WHERE n.txid = r.txid AND n.transaction_id IN \
         (SELECT value FROM json_each(CASE WHEN json_valid(r.notify) THEN r.notify ELSE '{}' END, '$.transactionIds'))) \
     THEN EXISTS (SELECT 1 FROM transactions m WHERE m.txid = r.txid AND m.user_id = ? AND m.transaction_id IN \
         (SELECT value FROM json_each(CASE WHEN json_valid(r.notify) THEN r.notify ELSE '{}' END, '$.transactionIds'))) \
     ELSE (SELECT o.user_id FROM transactions o WHERE o.txid = r.txid ORDER BY o.transaction_id LIMIT 1) IS ? END";

/// The statement of `find_proven_tx_reqs` and its parameters: a filter list
/// of any length binds as one JSON array. A request is one row for every user
/// who holds its transaction, and is answered to each of them: its `notify`
/// names the caller's own transactions of that txid, and its `history` is
/// answered without its `notes`, its `refusal` record and its `refusalHeld`
/// and `sendRefused` records and its `queuedBehind`; its other keys stay. Its `input_beef` is
/// answered where `BEEF_ANSWERED` holds, else null.
pub(crate) fn find_sql(
    user_id: i64,
    args: &FindProvenTxReqsArgs,
) -> (String, Vec<crate::d1::QVal>) {
    let mut sql = format!("SELECT r.proven_tx_req_id, r.txid, r.status, r.attempts, CASE WHEN json_valid(r.history) THEN json_remove(r.history, '$.notes', '$.refusal', '$.refusalHeld', '$.sendRefused', '$.queuedBehind') ELSE '{{}}' END AS history, r.notified, (SELECT json_object('transactionIds', json_group_array(own.transaction_id)) FROM (SELECT t.transaction_id FROM transactions t WHERE t.txid = r.txid AND t.user_id = ? ORDER BY t.transaction_id) own) AS notify, hex(r.raw_tx) AS raw_tx, hex(r.input_beef) AS input_beef, {BEEF_ANSWERED} AS beef_answered, r.proven_tx_id, r.batch, r.created_at, r.updated_at FROM proven_tx_reqs r WHERE EXISTS (SELECT 1 FROM transactions t WHERE t.txid = r.txid AND t.user_id = ?)");
    // The user of `notify`, of `beef_answered` twice, then of the scope.
    let mut values: Vec<crate::d1::QVal> = (0..4).map(|_| user_id.into()).collect();
    for (column, filter) in [
        ("r.txid", args.txids.clone()),
        (
            "r.status",
            args.status
                .as_ref()
                .map(|s| s.iter().map(|s| s.as_str().to_string()).collect()),
        ),
    ] {
        if let Some(filter) = filter {
            if filter.is_empty() {
                continue;
            }
            // One JSON array, one parameter: a filter of any length (D1 binds 100).
            let filter: Vec<crate::d1::QVal> =
                filter.into_iter().map(crate::d1::QVal::Text).collect();
            let (clause, param) = crate::d1::chunks::json_in(column, &filter);
            sql.push_str(&format!(" AND {clause}"));
            values.push(param);
        }
    }
    if let Some(since) = args.base.since {
        sql.push_str(" AND julianday(r.updated_at) > julianday(?)");
        values.push(crate::d1::QVal::Text(since.to_rfc3339()));
    }
    let direction = if args.base.order_descending.unwrap_or(false) {
        "DESC"
    } else {
        "ASC"
    };
    sql.push_str(&format!(
        " ORDER BY julianday(r.updated_at) {direction}, r.proven_tx_req_id {direction} LIMIT ? OFFSET ?"
    ));
    let paged = args.base.paged.clone().unwrap_or_default();
    values.push(crate::d1::QVal::Int(i64::from(
        paged
            .limit
            .unwrap_or(crate::door::bounds::DEFAULT_LIST_LIMIT),
    )));
    values.push(crate::d1::QVal::Int(paged.offset.unwrap_or(0) as i64));
    (sql, values)
}
