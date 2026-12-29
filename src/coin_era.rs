//! A coin's era at a payment door: the interval of heights the coin's
//! creator can have, and every era that interval touches.
//!
//! A coin's era is the era of the block its creator was mined in (a coin
//! created in the mempool takes the next block's, the tip plus one). A door
//! reads that height only from a proof whose root it checked against its
//! headers; for a creator the payment does not prove, "unproven" is not
//! "unmined", so the door holds an interval:
//!
//! - **floor**: a proven creator's proof height (its ceiling is the same:
//!   one height); an unproven creator's floor is the greatest checked height
//!   among the creators of its own inputs, an unproven one of those giving
//!   its own floor, recursively (a transaction is mined no earlier than any
//!   coin it spends). With none, the floor is unknown: below Genesis.
//! - **ceiling**, for an unproven creator: the spend's height, never below
//!   the floor: the tip plus one (with no tip, the latest activation the
//!   chain's parameters know), and never below the highest height the
//!   payment's checked proofs give plus one ([`spend_height`]).
//! - **readings**: the eras from the floor's to the ceiling's. One era is
//!   one reading. Several are each run: all pass, the spend is taken; all
//!   fail, it is refused; otherwise it is not judged
//!   ([`COIN_ERA_UNSETTLED`]), never taken on a reading another refuses.
//! - **before Genesis**: an interval that reaches before Genesis is not
//!   judged ([`crate::node_word::BEFORE_GENESIS`]) whatever its other
//!   readings say.
//!
//! A height feeds a floor only from a path whose root was checked against
//! the headers before any judgment, never from a path proving a 64-byte
//! transaction; a door whose root check is off takes no floor at all. A
//! floor is read from every transaction the payment carries, whatever their
//! order on the wire and however often one is repeated: a creator the
//! payment does not carry gives none. The functions here are the rule alone; `crate::beef_at_rest` holds the
//! payment's heights and runs the readings through the library.

use bsv_sdk::block::ChainParams;

/// `data.cause` of a spend whose coin's creator the payment does not prove
/// and whose readings across the eras its height can lie in differ: one
/// passes, another fails. The cure: present the creator's proof, or present
/// the payment again once the creator is mined.
pub const COIN_ERA_UNSETTLED: &str = "coinEraUnsettled";

/// What the refusal's message says of [`COIN_ERA_UNSETTLED`], whichever
/// reading finds it: this server's sentence, never the library's.
pub const COIN_ERA_UNSETTLED_TEXT: &str =
    "the coin's creator is not proven and the eras its height can lie in read the coin \
     differently: present the creator's proof, or present the payment again once the creator is \
     mined";

/// The era of a coin: before Genesis, after Genesis (before Chronicle), or
/// after Chronicle; ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Era {
    BeforeGenesis,
    AfterGenesis,
    AfterChronicle,
}

impl Era {
    /// The era of a block at `height` under `chain`'s activations.
    #[must_use]
    pub fn at(height: u32, chain: &ChainParams) -> Self {
        if height < chain.genesis_height {
            Era::BeforeGenesis
        } else if height < chain.chronicle_height {
            Era::AfterGenesis
        } else {
            Era::AfterChronicle
        }
    }

    /// A height of this era under `chain`: its first block (`None` before
    /// Genesis, which no door runs).
    #[must_use]
    pub fn first_height(self, chain: &ChainParams) -> Option<u32> {
        match self {
            Era::BeforeGenesis => None,
            Era::AfterGenesis => Some(chain.genesis_height),
            Era::AfterChronicle => Some(chain.chronicle_height),
        }
    }
}

/// What a door knows of a coin's creator: proven at a checked height, or
/// unproven with a floor (`None`: unknown).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Creator {
    Proven(u32),
    Unproven { floor: Option<u32> },
}

impl Creator {
    /// The height this creator gives the floor of a transaction spending
    /// it: its proof's, or its own floor.
    #[must_use]
    pub fn gives(self) -> Option<u32> {
        match self {
            Creator::Proven(h) => Some(h),
            Creator::Unproven { floor } => floor,
        }
    }
}

/// The floor of an unproven transaction whose inputs spend `creators` (one
/// each; `None` where the payment does not carry the creator): the greatest
/// height any of them gives, or unknown.
pub fn floor_of(creators: impl IntoIterator<Item = Option<Creator>>) -> Option<u32> {
    creators
        .into_iter()
        .filter_map(|c| c.and_then(Creator::gives))
        .max()
}

/// The interval of heights a coin's creator can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interval {
    /// The floor; `None` where unknown.
    pub floor: Option<u32>,
    /// The low end: the floor, zero where unknown.
    pub low: u32,
    /// The high end.
    pub high: u32,
}

/// The spend's own height: the greater of the door's tip plus one (with no
/// tip, the latest activation the chain's parameters know) and the highest
/// height the payment's checked proofs give plus one. A payment's proof is
/// of a block the chain already holds, so the next block is above it.
#[must_use]
pub fn spend_height(tip: Option<u32>, highest: Option<u32>, chain: &ChainParams) -> u32 {
    let by_tip = match tip {
        Some(t) => t.saturating_add(1),
        None => chain.genesis_height.max(chain.chronicle_height),
    };
    by_tip.max(highest.map_or(0, |h| h.saturating_add(1)))
}

/// The interval of `creator` for a spend at `spend` ([`spend_height`]).
#[must_use]
pub fn interval(creator: Creator, spend: u32) -> Interval {
    match creator {
        Creator::Proven(h) => Interval {
            floor: Some(h),
            low: h,
            high: h,
        },
        Creator::Unproven { floor } => {
            let low = floor.unwrap_or(0);
            Interval {
                floor,
                low,
                high: spend.max(low),
            }
        }
    }
}

/// The eras `interval` touches, in era order.
#[must_use]
pub fn readings(interval: Interval, chain: &ChainParams) -> Vec<Era> {
    let (low, high) = (Era::at(interval.low, chain), Era::at(interval.high, chain));
    [Era::BeforeGenesis, Era::AfterGenesis, Era::AfterChronicle]
        .into_iter()
        .filter(|e| (low..=high).contains(e))
        .collect()
}

/// The rule's verdict on one input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Taken,
    Refused,
    /// Not judged, with the cause's word on the wire.
    NotJudged(&'static str),
}

/// The rule's verdict on an input whose coin's interval touches `eras`,
/// `passes` answering each reading run. A reading before Genesis is never
/// run: the input is not judged.
pub fn verdict(eras: &[Era], mut passes: impl FnMut(Era) -> bool) -> Verdict {
    if eras.contains(&Era::BeforeGenesis) {
        return Verdict::NotJudged(crate::node_word::BEFORE_GENESIS);
    }
    let mut pass = 0;
    for era in eras {
        if passes(*era) {
            pass += 1;
        }
    }
    if pass == eras.len() {
        Verdict::Taken
    } else if pass == 0 {
        Verdict::Refused
    } else {
        Verdict::NotJudged(COIN_ERA_UNSETTLED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn main() -> ChainParams {
        crate::node_word::chain_params()
    }

    #[test]
    fn a_proven_creator_is_one_height_and_one_reading() {
        let i = interval(Creator::Proven(900_000), 960_001);
        assert_eq!((i.low, i.high), (900_000, 900_000));
        assert_eq!(readings(i, &main()), vec![Era::AfterGenesis]);
    }

    #[test]
    fn the_ceiling_is_never_below_the_floor() {
        let i = interval(
            Creator::Unproven {
                floor: Some(943_816),
            },
            spend_height(Some(943_814), None, &main()),
        );
        assert_eq!((i.low, i.high), (943_816, 943_816));
        assert_eq!(readings(i, &main()), vec![Era::AfterChronicle]);
    }

    #[test]
    fn an_unknown_floor_reaches_before_genesis_and_is_not_judged() {
        let i = interval(
            Creator::Unproven { floor: None },
            spend_height(None, None, &main()),
        );
        assert_eq!(i.low, 0);
        assert_eq!(i.high, 943_816);
        let eras = readings(i, &main());
        assert_eq!(eras.len(), 3);
        assert_eq!(
            verdict(&eras, |_| true),
            Verdict::NotJudged(crate::node_word::BEFORE_GENESIS)
        );
    }

    #[test]
    fn the_spend_is_above_the_tip_and_above_every_proof() {
        let c = main();
        assert_eq!(spend_height(Some(943_810), Some(943_815), &c), 943_816);
        assert_eq!(spend_height(Some(967_896), Some(700_000), &c), 967_897);
        assert_eq!(spend_height(None, Some(700_000), &c), 943_816);
        assert_eq!(spend_height(None, Some(950_000), &c), 950_001);
        assert_eq!(spend_height(None, None, &c), 943_816);
    }

    #[test]
    fn readings_that_differ_are_not_judged() {
        let eras = [Era::AfterGenesis, Era::AfterChronicle];
        assert_eq!(verdict(&eras, |_| true), Verdict::Taken);
        assert_eq!(verdict(&eras, |_| false), Verdict::Refused);
        assert_eq!(
            verdict(&eras, |e| e == Era::AfterChronicle),
            Verdict::NotJudged(COIN_ERA_UNSETTLED)
        );
    }

    #[test]
    fn the_floor_is_the_greatest_height_its_inputs_give() {
        assert_eq!(floor_of([None, None]), None);
        assert_eq!(
            floor_of([
                Some(Creator::Proven(700_000)),
                Some(Creator::Unproven {
                    floor: Some(950_000)
                }),
                Some(Creator::Unproven { floor: None }),
            ]),
            Some(950_000)
        );
    }
}
