//! The node's word for a payment's scripts: the rules a payment door judges a
//! spend by (the stack's rule 22, "every live door judges under the node's
//! word").
//!
//! The word is the library's own: `ChainParams::word_for_input` with the
//! standard word, the word bsv-rs names for a live wallet door (its
//! `docs/CONTRACTS.md`). The transaction's flags follow the spend's era: the
//! mining tip plus one for an unmined spend, or with no tip the latest era the
//! parameters know. The two coin bits follow the coin's own proven height,
//! and an unproven coin takes the spend's era. A spend or a coin from before
//! Genesis has no word here, and a door refuses it.
//!
//! [`NodeWord::of_this_server`] is the one place this server builds it, and
//! the two budgets below are the only figures of the server's own in a
//! script's judgment. Both payment doors hand the word and the budgets to the
//! library's stream verifier ([`NodeWord::verifier`], run by
//! `crate::beef_at_rest::judge`), which resolves the word for each input
//! itself; `processAction`'s local check, which holds a signed transaction
//! and its stored parents rather than a BEEF, asks the library's one-input
//! door under the same word and budgets ([`NodeWord::input_rules`]).

use bsv_sdk::block::ChainParams;
use bsv_sdk::script::{NotJudgedCause, ScriptFlags, ScriptResource, ScriptResourceLimit, Word};
use bsv_sdk::transaction::beef_stream::ChainTip;
use bsv_sdk::transaction::{AsyncStreamVerifier, InputRules};

/// The stack-memory budget of a payment's scripts, in bytes per input, on
/// the interpreter's own count: one budget over the main and the alt stack,
/// each element's bytes plus a fixed per-element overhead, every growth
/// charged before it happens. The owner's figure for both payment doors
/// (2026-12-09): a sixteenth of a 128 MB isolate's ceiling. A run that would
/// pass it is not judged, and the payment is refused as not judged.
pub const SCRIPT_MEMORY_BUDGET: usize = 8_000_000;

/// The work budget of a payment's scripts, per input, in the library's units
/// (`Spend::work_spent`: one per reached opcode, plus each byte hashed). A
/// run that would pass it is not judged, and the payment is refused as not
/// judged.
pub const SCRIPT_WORK_BUDGET: u64 = 64_000_000;

/// The chain's parameters and the mining tip a payment is judged at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeWord {
    chain: ChainParams,
    tip: Option<ChainTip>,
}

impl NodeWord {
    /// This server's word: mainnet's parameters (the server reads mainnet's
    /// services alone), and no mining tip. A tip, to the library's stream
    /// verifier, is the tip's height and its median time past together, and
    /// the verifier's finality check reads the time; this server reads the
    /// chain's height but not that time, so it names no tip, and the spend
    /// takes the latest era the parameters know, which is mainnet's era at
    /// every height from Chronicle's (943,816) on.
    #[must_use]
    pub fn of_this_server() -> Self {
        Self::at(None)
    }

    /// Mainnet's parameters at `tip`.
    #[must_use]
    pub fn at(tip: Option<ChainTip>) -> Self {
        Self {
            chain: ChainParams::mainnet(),
            tip,
        }
    }

    /// The chain's parameters.
    #[must_use]
    pub fn chain(&self) -> &ChainParams {
        &self.chain
    }

    /// The mining tip, if one is named.
    #[must_use]
    pub fn tip(&self) -> Option<ChainTip> {
        self.tip
    }

    /// The library's stream verifier under this word and both budgets: the
    /// chain's parameters (the library resolves the standard word of the
    /// spend's era and each coin's from them, and from the tracker's tip), the
    /// memory budget and the work budget, each named here.
    #[must_use]
    pub fn verifier(&self) -> AsyncStreamVerifier {
        let mut verifier = AsyncStreamVerifier::new(None)
            .with_chain_params(self.chain.clone())
            .with_work_budget(Some(SCRIPT_WORK_BUDGET));
        verifier.set_memory_limit(Some(SCRIPT_MEMORY_BUDGET));
        verifier
    }

    /// The library's one-input door's rules for an input whose coin was
    /// proven at `source_height` (`None`: unproven, or not known): the word
    /// [`Self::for_input`] resolves, and both budgets.
    ///
    /// # Errors
    /// [`NotJudged`]: the library's [`NotJudgedCause`], as
    /// [`Self::for_input`]'s, or a word its door does not take.
    pub fn input_rules(&self, source_height: Option<u32>) -> Result<InputRules, NotJudged> {
        let word = self
            .for_input(source_height)
            .map_err(|c| NotJudged::of(&c))?;
        let rules = InputRules::under(word).map_err(|e| NotJudged {
            cause: OTHER,
            detail: e.to_string(),
        })?;
        Ok(rules
            .with_memory_limit(SCRIPT_MEMORY_BUDGET)
            .with_work_limit(SCRIPT_WORK_BUDGET))
    }

    /// The word for one input of an unmined spend whose coin was proven at
    /// `source_height` (`None`: an unproven coin).
    ///
    /// # Errors
    /// The library's [`NotJudgedCause`]: a spend or a coin before Genesis, or
    /// a tip with no next height.
    pub fn for_input(&self, source_height: Option<u32>) -> Result<ScriptFlags, NotJudgedCause> {
        let spend_height = match self.tip {
            Some(tip) => Some(
                tip.height
                    .checked_add(1)
                    .ok_or(NotJudgedCause::TipHeightOverflow { tip: tip.height })?,
            ),
            None => None,
        };
        self.chain
            .word_for_input(Word::Standard, spend_height, source_height)
    }
}

/// A spend this server did not judge: never "the script failed", never an
/// acceptance. `cause` is the word a caller reads in the refusal's
/// `data.cause`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotJudged {
    pub cause: &'static str,
    pub detail: String,
}

/// `data.cause` of a coin or a spend from before Genesis.
pub const BEFORE_GENESIS: &str = "beforeGenesis";
/// `data.cause` of a run that would pass [`SCRIPT_WORK_BUDGET`].
pub const WORK_BUDGET: &str = "workBudget";
/// `data.cause` of a run that would pass [`SCRIPT_MEMORY_BUDGET`].
pub const MEMORY_BUDGET: &str = "memoryBudget";
/// `data.cause` of a lock time or a coinbase's maturity, which only a mining
/// tip judges, and this server names none.
pub const NEEDS_TIP: &str = "needsTip";
/// `data.cause` of any other reason the library gives.
pub const OTHER: &str = "other";

impl NotJudged {
    /// The library's cause, with its word.
    #[must_use]
    pub fn of(cause: &NotJudgedCause) -> Self {
        let word = match cause {
            NotJudgedCause::PreGenesisCoin { .. } | NotJudgedCause::PreGenesisSpend { .. } => {
                BEFORE_GENESIS
            }
            NotJudgedCause::WorkBudgetExceeded { .. }
            | NotJudgedCause::TransactionWorkBudgetExceeded { .. } => WORK_BUDGET,
            _ => OTHER,
        };
        Self {
            cause: word,
            detail: cause.to_string(),
        }
    }

    /// A local budget the interpreter stopped at, with its word.
    #[must_use]
    pub fn of_budget(limit: Option<ScriptResourceLimit>, detail: String) -> Self {
        let word = match limit.map(|l| l.resource) {
            Some(ScriptResource::Work) => WORK_BUDGET,
            Some(_) => MEMORY_BUDGET,
            None => OTHER,
        };
        Self {
            cause: word,
            detail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_no_tip_a_spend_takes_the_latest_era() {
        let word = NodeWord::of_this_server();
        let after = word.for_input(None).unwrap();
        assert!(after.contains(ScriptFlags::CHRONICLE));
        assert!(after.contains(ScriptFlags::UTXO_AFTER_CHRONICLE));
        let old_coin = word.for_input(Some(900_000)).unwrap();
        assert!(old_coin.contains(ScriptFlags::CHRONICLE));
        assert!(!old_coin.contains(ScriptFlags::UTXO_AFTER_CHRONICLE));
        assert!(word.for_input(Some(620_537)).is_err());
    }

    #[test]
    fn a_tip_names_the_spends_era() {
        let before = NodeWord::at(Some(ChainTip::new(943_814, 0)));
        assert!(!before
            .for_input(None)
            .unwrap()
            .contains(ScriptFlags::CHRONICLE));
        let at = NodeWord::at(Some(ChainTip::new(943_815, 0)));
        assert!(at.for_input(None).unwrap().contains(ScriptFlags::CHRONICLE));
        assert!(NodeWord::at(Some(ChainTip::new(620_536, 0)))
            .for_input(None)
            .is_err());
    }
}
