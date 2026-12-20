//! Supply-cap-aware block issuance primitives.
//!
//! All values are integer atomic units (100,000,000 units per ANA).
//! This module does not yet validate transactions, fees, balances, or blocks.
//! A future consensus validator must derive `issued_total` from validated
//! chain state and call this function for every accepted block.

pub const ATOMIC_UNITS_PER_ANA: u64 = 100_000_000;
pub const MAX_SUPPLY_ATOMIC: u64 = 21_000_000 * ATOMIC_UNITS_PER_ANA;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockIssuance {
    /// Newly created coins. This is the only amount that increases supply.
    pub subsidy: u64,
    /// Fees transferred from existing transaction inputs; not newly minted.
    pub fees: u64,
    /// Amount payable to the miner before any future payout-splitting rules.
    pub miner_reward: u64,
    /// Total coins issued after this block.
    pub issued_total_after: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssuanceError {
    IssuedSupplyExceedsMaximum,
    MinerRewardOverflow,
}

impl BlockIssuance {
    /// Calculates the capped subsidy and miner reward for a candidate block.
    ///
    /// The requested subsidy is reduced to the remaining supply. Transaction
    /// fees are added to the miner reward but never to newly issued supply.
    pub fn calculate(
        issued_total_before: u64,
        requested_subsidy: u64,
        fees: u64,
    ) -> Result<Self, IssuanceError> {
        if issued_total_before > MAX_SUPPLY_ATOMIC {
            return Err(IssuanceError::IssuedSupplyExceedsMaximum);
        }

        let remaining = MAX_SUPPLY_ATOMIC - issued_total_before;
        let subsidy = requested_subsidy.min(remaining);
        let issued_total_after = issued_total_before + subsidy;
        let miner_reward = subsidy
            .checked_add(fees)
            .ok_or(IssuanceError::MinerRewardOverflow)?;

        Ok(Self {
            subsidy,
            fees,
            miner_reward,
            issued_total_after,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_subsidy_increases_supply_by_exact_amount() {
        let result = BlockIssuance::calculate(100, 50, 7).unwrap();
        assert_eq!(result.subsidy, 50);
        assert_eq!(result.fees, 7);
        assert_eq!(result.miner_reward, 57);
        assert_eq!(result.issued_total_after, 150);
    }

    #[test]
    fn final_subsidy_is_clamped_to_remaining_supply() {
        let before = MAX_SUPPLY_ATOMIC - 3;
        let result = BlockIssuance::calculate(before, 50, 9).unwrap();
        assert_eq!(result.subsidy, 3);
        assert_eq!(result.miner_reward, 12);
        assert_eq!(result.issued_total_after, MAX_SUPPLY_ATOMIC);
    }

    #[test]
    fn no_new_coins_are_created_after_cap() {
        let result = BlockIssuance::calculate(MAX_SUPPLY_ATOMIC, 50, 11).unwrap();
        assert_eq!(result.subsidy, 0);
        assert_eq!(result.miner_reward, 11);
        assert_eq!(result.issued_total_after, MAX_SUPPLY_ATOMIC);
    }

    #[test]
    fn fees_do_not_increase_total_issued_supply() {
        let result = BlockIssuance::calculate(1_000, 0, 500).unwrap();
        assert_eq!(result.issued_total_after, 1_000);
        assert_eq!(result.miner_reward, 500);
    }

    #[test]
    fn rejects_chain_state_already_over_supply_cap() {
        assert_eq!(
            BlockIssuance::calculate(MAX_SUPPLY_ATOMIC + 1, 1, 0),
            Err(IssuanceError::IssuedSupplyExceedsMaximum)
        );
    }

    #[test]
    fn rejects_miner_reward_integer_overflow() {
        assert_eq!(
            BlockIssuance::calculate(0, 1, u64::MAX),
            Err(IssuanceError::MinerRewardOverflow)
        );
    }

    #[test]
    fn exact_cap_is_representable_in_atomic_units() {
        assert_eq!(MAX_SUPPLY_ATOMIC / ATOMIC_UNITS_PER_ANA, 21_000_000);
    }
}
