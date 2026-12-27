//! The amounts of a call, in satoshis: each is a whole number, each and their
//! total at most the coin's whole supply ([`MAX_SATOSHIS`]), and every sum is
//! checked. The door holds a call's amounts here before anything is written
//! ([`check_amounts`]); the storage adds and casts amounts through the same
//! functions.

use bsv_sdk::wallet::MAX_SATOSHIS;
use serde_json::Value;

use crate::error::{Error, Result};

/// The amounts a `createAction` names, as a refusal names them.
pub const OUTPUTS: &str = "outputs[].satoshis";

/// The amounts of the coins an action spends, as a refusal names them.
pub const SOURCES: &str = "source satoshis";

/// The amounts of a transaction given to be processed, as a refusal names them.
pub const SIGNED: &str = "rawTx output satoshis";

/// `total` and `amount` together, each at most the supply; `what` names the
/// amounts in the refusal.
pub fn add(what: &str, total: u64, amount: u64) -> std::result::Result<u64, String> {
    if amount > MAX_SATOSHIS {
        return Err(format!("{what} must be at most {MAX_SATOSHIS}"));
    }
    total
        .checked_add(amount)
        .filter(|sum| *sum <= MAX_SATOSHIS)
        .ok_or_else(|| format!("the total of {what} must be at most {MAX_SATOSHIS}"))
}

/// The total of `amounts`, each and together at most the supply.
pub fn total(what: &str, amounts: impl IntoIterator<Item = u64>) -> Result<u64> {
    amounts
        .into_iter()
        .try_fold(0, |sum, amount| add(what, sum, amount))
        .map_err(Error::ValidationError)
}

/// The sum of amounts that rows hold. Over time they can pass the supply, the
/// same coins received again, so the sum is held to its type alone.
pub fn sum_of_stored(sum: u64, amount: u64) -> Result<u64> {
    sum.checked_add(amount)
        .ok_or_else(|| cannot_hold("the total of the stored amounts"))
}

/// What an action's inputs must cover: its outputs' total and the fee.
pub fn with_fee(outputs: u64, fee: u64) -> Result<u64> {
    outputs
        .checked_add(fee)
        .ok_or_else(|| cannot_hold("the outputs and the fee"))
}

/// `amount` as the signed type a column holds.
pub fn signed(amount: u64) -> Result<i64> {
    i64::try_from(amount).map_err(|_| cannot_hold("an amount"))
}

/// An amount as a row gives it: none is 0, and one that is no amount of the
/// coin is refused.
pub fn stored(amount: Option<f64>) -> Result<u64> {
    match amount {
        None => Ok(0),
        Some(n) if (0.0..=MAX_SATOSHIS as f64).contains(&n) => Ok(n as u64),
        Some(_) => Err(cannot_hold(SOURCES)),
    }
}

/// The refusal of a sum, a product or a cast of amounts that does not hold.
pub fn cannot_hold(what: &str) -> Error {
    Error::ValidationError(format!("{what} cannot be held as satoshis"))
}

/// Holds the amounts `method` is given in `params`: each output of a
/// `createAction` names one, written as a JSON integer, never negative, each
/// and together at most the supply. The interface lets no output leave its
/// amount out (`CreateActionOutput.satoshis`, `Wallet.interfaces.ts`).
pub fn check_amounts(method: &str, params: &Value) -> std::result::Result<(), String> {
    if method != "createAction" {
        return Ok(());
    }
    let args = crate::dispatch::text_args(method, params);
    let mut sum = Ok(0);
    super::text::visit(args, "outputs@3[]", &mut |output| {
        let mut amount = None;
        super::text::visit(output, "satoshis@1", &mut |value| {
            // A number past `u64` is read as a float.
            let past = value.as_f64().is_some_and(|n| n > MAX_SATOSHIS as f64);
            amount = value.as_u64().or(past.then_some(u64::MAX));
        });
        if let Ok(so_far) = sum {
            sum = amount
                .ok_or_else(|| format!("{OUTPUTS} must be a whole number, at most {MAX_SATOSHIS}"))
                .and_then(|amount| add(OUTPUTS, so_far, amount));
        }
    });
    sum.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_total_is_held_to_the_supply() {
        assert_eq!(total(OUTPUTS, []).unwrap(), 0);
        assert_eq!(total(OUTPUTS, [1_000, 2_000]).unwrap(), 3_000);
        assert_eq!(total(OUTPUTS, [MAX_SATOSHIS - 1, 1]).unwrap(), MAX_SATOSHIS);
        for amounts in [
            vec![MAX_SATOSHIS + 1],
            vec![u64::MAX],
            vec![u64::MAX, 1],
            vec![MAX_SATOSHIS, 1],
            vec![MAX_SATOSHIS; 8_785],
        ] {
            assert!(matches!(
                total(OUTPUTS, amounts),
                Err(Error::ValidationError(_))
            ));
        }
    }

    #[test]
    fn a_sum_or_a_cast_that_cannot_hold_is_refused() {
        assert_eq!(with_fee(MAX_SATOSHIS, 7).unwrap(), MAX_SATOSHIS + 7);
        assert!(with_fee(u64::MAX, 1).is_err());
        assert_eq!(signed(MAX_SATOSHIS).unwrap(), 2_100_000_000_000_000);
        assert_eq!(signed(i64::MAX as u64).unwrap(), i64::MAX);
        assert!(signed(i64::MAX as u64 + 1).is_err());
    }

    #[test]
    fn a_rows_amount_is_read_whole_or_refused() {
        assert_eq!(stored(None).unwrap(), 0);
        assert_eq!(stored(Some(0.0)).unwrap(), 0);
        assert_eq!(stored(Some(50_000.0)).unwrap(), 50_000);
        assert_eq!(stored(Some(MAX_SATOSHIS as f64)).unwrap(), MAX_SATOSHIS);
        for amount in [-1.0, MAX_SATOSHIS as f64 + 1.0, f64::INFINITY, f64::NAN] {
            assert!(stored(Some(amount)).is_err(), "{amount}");
        }
    }
}
