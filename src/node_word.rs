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
//! [`NodeWord::of_this_server`] is the one place this server builds it. The
//! at-rest door hands its chain parameters and its tip to the library's
//! stream verifier (`crate::beef_at_rest::read_at_rest`), which resolves the
//! word for each input itself; [`NodeWord::for_input`] resolves the same word
//! for one input, for a door that judges inputs one at a time.

use bsv_sdk::block::ChainParams;
use bsv_sdk::script::{NotJudgedCause, ScriptFlags, Word};
use bsv_sdk::transaction::beef_stream::ChainTip;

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
