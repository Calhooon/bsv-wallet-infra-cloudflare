//! An output's locking script answered whole, whatever its length.
//!
//! A script over `crate::r2::THRESHOLD` bytes is kept in the bucket, its row's
//! column `NULL` and its length recorded (`crate::r2::BlobStore::put`). Every
//! method that answers a script passes what its statement read through
//! [`StorageD1::whole_scripts`], which reads those from the bucket: one read
//! for each, no other output read.

use std::collections::HashMap;

use futures_util::{stream, StreamExt, TryStreamExt};
use serde::Deserialize;

use super::process_action::script_from_bucket;
use super::StorageD1;
use crate::d1::chunks::{fetch_all_chunked, placeholders};
use crate::door::bounds::{response_size_error, MAX_RESPONSE_BYTES};
use crate::error::{Error, Result};

/// The bucket reads in flight at once, the connections a Worker's request may
/// hold open.
const READS_AT_ONCE: usize = 6;

/// An output and the `hex(locking_script)` its row gave, empty for a script
/// that is not in the row.
pub(crate) type RowScript = (i64, Option<String>);

/// The outputs, of `n` named, whose script is in the bucket and its length:
/// `stored_script_at`'s rule as a statement.
pub(crate) fn bucket_scripts_sql(n: usize) -> String {
    format!(
        "SELECT output_id, script_length FROM outputs \
         WHERE output_id IN ({}) AND locking_script IS NULL AND script_length > {}",
        placeholders(n),
        crate::r2::THRESHOLD
    )
}

#[derive(Debug, Deserialize)]
struct BucketScriptRow {
    output_id: Option<f64>,
    script_length: Option<f64>,
}

/// Whether the scripts, each byte two characters of the answer, are alone past
/// the response bound: `in_rows` the characters the rows gave, `in_bucket` the
/// bytes the bucket holds.
pub(crate) fn past_the_response_bound(in_rows: u64, in_bucket: u64) -> bool {
    in_rows.saturating_add(in_bucket.saturating_mul(2)) > MAX_RESPONSE_BYTES
}

impl<'a, B: crate::services::BroadcastService + crate::services::ProofService> StorageD1<'a, B> {
    /// `scripts` in their order, each one the bucket keeps read from there, as
    /// the upper-case hex the rows give.
    ///
    /// The lengths are summed before the first read: scripts that would pass
    /// the response bound are answered as the bound answers, none read, so a
    /// call reads at most `MAX_RESPONSE_BYTES / (2 * (THRESHOLD + 1))` (1,023)
    /// of them. One that cannot be read is the server's internal error for the
    /// whole call, its key in the log.
    pub(crate) async fn whole_scripts(
        &self,
        mut scripts: Vec<RowScript>,
    ) -> Result<Vec<Option<String>>> {
        let not_in_row = |s: &Option<String>| s.as_deref().unwrap_or_default().is_empty();
        let ids: Vec<i64> = scripts
            .iter()
            .filter(|(_, s)| not_in_row(s))
            .map(|(id, _)| *id)
            .collect();
        if !ids.is_empty() {
            let kept: Vec<BucketScriptRow> =
                fetch_all_chunked(self.db, &ids, bucket_scripts_sql).await?;
            let kept: Vec<(i64, u64)> = kept
                .iter()
                .filter_map(|r| Some((r.output_id? as i64, r.script_length? as u64)))
                .collect();
            let in_rows = scripts
                .iter()
                .map(|(_, s)| s.as_ref().map_or(0, |s| s.len() as u64))
                .sum();
            if past_the_response_bound(in_rows, kept.iter().map(|(_, n)| n).sum()) {
                return Err(response_size_error());
            }
            let blobs = crate::r2::BlobStore::new(self.blobs);
            let blobs = &blobs;
            let mut read: HashMap<i64, String> = stream::iter(kept)
                .map(|(id, _)| async move {
                    let bytes = blobs.get("outputs", id, "locking_script", None).await?;
                    Ok::<_, Error>((id, hex::encode_upper(script_from_bucket(id, bytes)?)))
                })
                .buffer_unordered(READS_AT_ONCE)
                .try_collect()
                .await?;
            for (id, script) in &mut scripts {
                if let Some(whole) = read.remove(id) {
                    *script = Some(whole);
                }
            }
        }
        Ok(scripts.into_iter().map(|(_, script)| script).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bucket_statement_takes_the_rows_the_bucket_keeps() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE outputs (output_id INTEGER, locking_script BLOB, script_length INTEGER);
             INSERT INTO outputs VALUES (1, x'51', 1), (2, NULL, 4097), (3, NULL, 0),
                (4, NULL, NULL), (5, x'', 0), (6, NULL, 5000);",
        )
        .unwrap();
        let mut statement = conn.prepare(&bucket_scripts_sql(5)).unwrap();
        let rows: Vec<(i64, i64)> = statement
            .query_map([1, 2, 3, 4, 5], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(rows, [(2, 4097)]);
    }

    #[test]
    fn scripts_past_the_response_bound_are_known_before_they_are_read() {
        let largest = MAX_RESPONSE_BYTES / 2;
        assert!(!past_the_response_bound(0, largest));
        assert!(past_the_response_bound(0, largest + 1));
        assert!(past_the_response_bound(1, largest));
        // The most scripts a call can read: the smallest the bucket keeps.
        let smallest = crate::r2::THRESHOLD as u64 + 1;
        assert!(!past_the_response_bound(0, 1023 * smallest));
        assert!(past_the_response_bound(0, 1024 * smallest));
    }
}
