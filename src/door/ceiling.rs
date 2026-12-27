//! The store's ceiling: the database's size at which the store takes on no
//! more.
//!
//! The size is a setting of the deployment, the var [`SETTING`] in bytes;
//! where it is not set there is no ceiling. The database's own size comes
//! with the result of the user's lookup that starts a call
//! (`StorageD1::find_or_insert_user`), so it is this call's reading, kept
//! nowhere after it. A size that cannot be read is not a full store.
//!
//! At or over the ceiling the store refuses ([`Error::StoreFull`], `-32004`
//! with `data.code` [`CODE`]), before the call's first write:
//!
//! - every call of a caller that has no wallet here, which would be given a
//!   row (`StorageD1::find_or_insert_user`);
//! - a claim that only adds: an `internalizeAction` with no wallet payment
//!   among its outputs, of a transaction the wallet does not hold
//!   (`StorageD1::internalize_subject`);
//! - a certificate (`StorageD1::insert_certificate`).
//!
//! Everything else is served at any size: a payment, a call that carries a
//! payment beside a claim, spending, and an existing wallet's reads.
//!
//! [`Error::StoreFull`]: crate::error::Error::StoreFull

use std::sync::atomic::{AtomicBool, Ordering};

/// The Worker's setting (a var in `[vars]`) that names the ceiling in bytes.
pub const SETTING: &str = "STORE_CEILING_BYTES";

/// The typed code of the refusal.
pub const CODE: &str = "ERR_STORE_FULL";

/// The JSON-RPC code of the refusal.
pub const STORE_FULL: i32 = -32004;

/// The refusal's sentence.
pub const DESCRIPTION: &str = "This store is full: it takes no new wallet, basket insertion or certificate now. Wallets it holds receive and spend as before.";

/// The ceiling the setting's value names: a positive whole number of bytes.
/// `Ok(None)` where the setting is missing or empty; `Err` where a value is
/// given that names no ceiling, so there is none.
pub fn ceiling_from(value: Option<&str>) -> Result<Option<u64>, String> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => match text.parse::<u64>() {
            Ok(n) if n > 0 => Ok(Some(n)),
            _ => Err(format!(
                "setting.malformed {SETTING} is not a positive whole number of bytes; there is no ceiling"
            )),
        },
    }
}

/// Whether a store of `size` bytes is full under `ceiling`: at it or over
/// it. With no ceiling, or a size that could not be read, it is not.
pub fn is_full(size: Option<u64>, ceiling: Option<u64>) -> bool {
    matches!((size, ceiling), (Some(size), Some(ceiling)) if size >= ceiling)
}

/// Log `line` the first time it is said in this isolate; `said` keeps that.
pub fn log_once(said: &AtomicBool, line: impl FnOnce() -> String) {
    if !said.swap(true, Ordering::Relaxed) {
        worker::console_log!("{}", line());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_setting_names_a_ceiling_and_unset_there_is_none() {
        assert_eq!(ceiling_from(None), Ok(None));
        assert_eq!(ceiling_from(Some("")), Ok(None));
        assert_eq!(ceiling_from(Some("3500000000")), Ok(Some(3_500_000_000)));
        assert_eq!(ceiling_from(Some(" 5000000000 ")), Ok(Some(5_000_000_000)));
        for malformed in ["0", "-1", "3.5e9", "3_500_000_000", "3.5 GB"] {
            let said = ceiling_from(Some(malformed)).unwrap_err();
            assert!(said.contains(SETTING), "{malformed}: {said}");
        }
    }

    #[test]
    fn a_store_is_full_at_its_ceiling_and_over_it() {
        let ceiling = Some(5_000_000_000);
        assert!(!is_full(Some(4_999_999_999), ceiling));
        assert!(is_full(Some(5_000_000_000), ceiling));
        assert!(is_full(Some(5_000_000_001), ceiling));
    }

    #[test]
    fn a_size_not_read_or_a_ceiling_not_set_is_not_a_full_store() {
        assert!(!is_full(None, Some(1)));
        assert!(!is_full(Some(u64::MAX), None));
        assert!(!is_full(None, None));
    }
}
