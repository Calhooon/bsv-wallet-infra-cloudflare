//! Stored transactions through the readers `createAction` and `listOutputs`
//! (with entire transactions) use on them: both build their BEEF in
//! `build_input_beef` (`src/storage/create_action.rs`), which reads a stored
//! `input_beef` with `Beef::from_binary` (`get_stored_beef`,
//! `entry_of_stored_beef`), merges it whole with `Beef::merge_beef`, takes the
//! entry and its BUMP out of it (`find_txid`, `find_bump`, `to_binary`), and
//! reads a stored `raw_tx` with `Beef::merge_raw_tx`. Where a row holds both,
//! the walk merges the stored BEEF and then, if it does not hold the row's
//! transaction, the raw transaction into the same BEEF.
//!
//! The rows are an export (JSON lines: `txid`, `raw_tx`, `input_beef`, hex);
//! the test is skipped unless `STORED_TX_ROWS` names the file. Every refusal
//! is printed with the row's txid and the reader's words, and the test fails
//! if there is any.

use bsv_sdk::transaction::{Beef, Txid};

fn read_row(txid: &str, raw: &[u8], stored: &[u8]) -> Result<(), String> {
    let mut beef = Beef::new();
    if !stored.is_empty() {
        let parsed = Beef::from_binary(stored).map_err(|e| format!("input_beef: {e}"))?;
        if let Ok(id) = Txid::from_hex(txid) {
            if let Some(bump) = parsed.find_txid(id).and_then(|_| parsed.find_bump(id)) {
                bump.to_binary()
                    .map_err(|e| format!("input_beef, its BUMP: {e}"))?;
            }
        }
        beef.merge_beef(&parsed)
            .map_err(|e| format!("input_beef, merged: {e}"))?;
    }
    if !raw.is_empty() {
        let held = Txid::from_hex(txid)
            .ok()
            .and_then(|id| beef.find_txid(id))
            .is_some();
        if !held {
            beef.merge_raw_tx(raw.to_vec(), None).map_err(|e| {
                let what = if stored.is_empty() {
                    "raw_tx"
                } else {
                    "raw_tx, merged"
                };
                format!("{what}: {e}")
            })?;
        }
        // On its own, as a row with no stored BEEF is read.
        Beef::new()
            .merge_raw_tx(raw.to_vec(), None)
            .map_err(|e| format!("raw_tx: {e}"))?;
    }
    beef.to_binary().map_err(|e| format!("written: {e}"))?;
    Ok(())
}

#[test]
fn stored_transactions_are_read() {
    let Ok(file) = std::env::var("STORED_TX_ROWS") else {
        println!("STORED_TX_ROWS is not set: skipped");
        return;
    };
    let text = std::fs::read_to_string(file).expect("the rows file reads");
    let (mut rows, mut with_beef, mut with_raw, mut read) = (0, 0, 0, 0);
    let mut refused = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).expect("a JSON row");
        let txid = row["txid"].as_str().unwrap_or_default().to_string();
        let hex_of = |k: &str| hex::decode(row[k].as_str().unwrap_or_default());
        rows += 1;
        let (raw, stored) = match (hex_of("raw_tx"), hex_of("input_beef")) {
            (Ok(r), Ok(s)) => (r, s),
            _ => {
                refused.push(format!("{txid}: a member is not hex"));
                continue;
            }
        };
        with_beef += usize::from(!stored.is_empty());
        with_raw += usize::from(!raw.is_empty());
        match read_row(&txid, &raw, &stored) {
            Ok(()) => read += 1,
            Err(e) => refused.push(format!("{txid}: {e}")),
        }
    }
    println!(
        "{rows} rows, {with_beef} with a BEEF, {with_raw} with a raw transaction, {read} read, {} refused",
        refused.len()
    );
    for r in &refused {
        println!("REFUSED {r}");
    }
    assert!(refused.is_empty(), "{} rows refused", refused.len());
}
