//! StorageD1 — the core storage implementation backed by Cloudflare D1 + R2.

pub mod abort_action;
pub mod beef_verification;
pub mod certificates;
pub mod create_action;
pub mod internalize_action;
pub mod process_action;
pub mod proven_tx_reqs;
pub mod readers;
pub mod relinquish_output;
pub mod reserve_outputs;
pub mod tracker_rule;
pub mod writers;

#[cfg(test)]
mod list_binds;
#[cfg(test)]
mod relinquish_rows;

use std::cell::Cell;
use std::sync::atomic::AtomicBool;

use worker::{Bucket, D1Database};

use crate::beef_at_rest::AtRestBucket;
use crate::door::ceiling;
use crate::entities::TableSettings;
use crate::error::{Error, Result};
use crate::services::chaintracker::HeaderProvider;
use crate::services::{BroadcastService, ProofService};
use crate::types::BeefVerificationMode;

/// Main storage struct. Holds references to D1, R2, and broadcast service bindings.
pub struct StorageD1<'a, B: BroadcastService + ProofService = crate::services::woc::WocProvider> {
    db: &'a D1Database,
    blobs: &'a Bucket,
    broadcast: &'a B,
    settings: Option<TableSettings>,
    beef_verification_mode: BeefVerificationMode,
    header_provider: Option<&'a HeaderProvider>,
    /// The setting `INTERNALIZE_ZERO_CONF`, read and kept: it moves nothing. A
    /// payment is credited, unconfirmed too, when a node is known to hold it
    /// (`services::NODE_HELD_STATUSES`, or a network source's known or mined),
    /// or when it carries its proof, under either value.
    internalize_zero_conf: bool,
    /// The bucket `internalizeAction` may read a BEEF at rest from (NL-7):
    /// the binding `BEEF_AT_REST` and its bucket's name. `None`: the
    /// reference form is refused.
    beef_at_rest: Option<&'a AtRestBucket<'a>>,
    /// The most bytes of a payment a door reads (`crate::door::payment`,
    /// the Worker's setting `MAX_PAYMENT_BYTES`).
    payment_budget: u64,
    /// The database's size at which the store takes on no more
    /// (`crate::door::ceiling`, the Worker's setting `STORE_CEILING_BYTES`).
    /// `None`: no ceiling.
    ceiling: Option<u64>,
    /// The database's size as this call's lookup of its user read it. This
    /// storage is made for one call, so the reading is never another's.
    size: Cell<Option<u64>>,
}

/// Set once this isolate's log has said that the store is full, and that a
/// lookup's result carried no size.
static FULL_SAID: AtomicBool = AtomicBool::new(false);
static UNREAD_SAID: AtomicBool = AtomicBool::new(false);

impl<'a, B: BroadcastService + ProofService> StorageD1<'a, B> {
    pub fn new(db: &'a D1Database, blobs: &'a Bucket, broadcast: &'a B) -> Self {
        Self {
            db,
            blobs,
            broadcast,
            settings: None,
            beef_verification_mode: BeefVerificationMode::default(),
            header_provider: None,
            internalize_zero_conf: false,
            beef_at_rest: None,
            payment_budget: crate::door::payment::DEFAULT_MAX_PAYMENT_BYTES,
            ceiling: None,
            size: Cell::new(None),
        }
    }

    /// The database's size at which the store takes on no more (the setting
    /// `STORE_CEILING_BYTES`).
    pub fn with_ceiling(mut self, ceiling: Option<u64>) -> Self {
        self.ceiling = ceiling;
        self
    }

    /// Keep the size this call's lookup of its user read.
    fn note_size(&self, size: Option<u64>) {
        self.size.set(size);
        if self.ceiling.is_some() && size.is_none() {
            ceiling::log_once(&UNREAD_SAID, || {
                "store.size_unread the database's result carries no size; the store is not taken to be full"
                    .to_string()
            });
        }
    }

    /// Refuse a call that would add to a store at its ceiling
    /// (`crate::door::ceiling`): asked before the call's first write.
    fn refuse_if_full(&self) -> Result<()> {
        if !ceiling::is_full(self.size.get(), self.ceiling) {
            return Ok(());
        }
        ceiling::log_once(&FULL_SAID, || {
            format!(
                "store.full code={} size={} ceiling={}",
                ceiling::CODE,
                self.size.get().unwrap_or_default(),
                self.ceiling.unwrap_or_default()
            )
        });
        Err(Error::StoreFull)
    }

    /// The setting `INTERNALIZE_ZERO_CONF`, which moves nothing (see the field).
    pub fn with_internalize_zero_conf(mut self, enabled: bool) -> Self {
        self.internalize_zero_conf = enabled;
        self
    }

    /// The bucket a reference to a BEEF at rest may name (NL-7).
    pub fn with_beef_at_rest(mut self, bucket: &'a AtRestBucket<'a>) -> Self {
        self.beef_at_rest = Some(bucket);
        self
    }

    /// The most bytes of a payment a door reads (the setting `MAX_PAYMENT_BYTES`).
    pub fn with_payment_budget(mut self, budget: u64) -> Self {
        self.payment_budget = budget;
        self
    }

    /// The figure in force for a payment's bytes.
    pub fn payment_budget(&self) -> u64 {
        self.payment_budget
    }

    pub fn internalize_zero_conf(&self) -> bool {
        self.internalize_zero_conf
    }

    /// Set the BEEF verification mode and header provider for SPV verification.
    pub fn with_beef_verification(
        mut self,
        mode: BeefVerificationMode,
        header_provider: &'a HeaderProvider,
    ) -> Self {
        self.beef_verification_mode = mode;
        self.header_provider = Some(header_provider);
        self
    }

    pub fn db(&self) -> &D1Database {
        self.db
    }

    pub fn blobs(&self) -> &Bucket {
        self.blobs
    }

    pub fn broadcast(&self) -> &B {
        self.broadcast
    }

    pub fn settings(&self) -> Option<&TableSettings> {
        self.settings.as_ref()
    }

    pub fn set_settings(&mut self, settings: TableSettings) {
        self.settings = Some(settings);
    }

    pub fn beef_verification_mode(&self) -> BeefVerificationMode {
        self.beef_verification_mode
    }

    pub fn header_provider(&self) -> Option<&HeaderProvider> {
        self.header_provider
    }
}
