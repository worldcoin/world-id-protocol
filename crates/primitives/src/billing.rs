//! Types and helpers for WIP-107 per-period World ID fees.
//!
//! A [billing context](crate::billing::BillingContext) identifies one RP's period.
//! Its [billing action](crate::billing::BillingContext::billing_action) scopes the OPRF query.
//! [Finalizing the query](crate::billing::billing_nullifier) produces the `billingNullifier`
//! registered on chain.
//!
//! Read the RP's [current period](crate::billing::BillingPeriod) from
//! `getBillingPeriods(rpId)` on the billing contract (WIP-107 §4.3).
//! Only the current period accepts registrations, even when the next is prepaid.
//!
//! A TEE verifier can check the billing state without the `protocol` feature. Registration
//! types and `BILLED_ACTION_PREFIX` require that feature.

use alloy_primitives::{Address, U256, keccak256};
use alloy_sol_types::SolValue;
use serde::{Deserialize, Serialize};

#[cfg(feature = "protocol")]
use crate::OprfPrefix;
use crate::{
    FieldElement, Nullifier,
    authenticator::oprf_query_digest,
    poseidon::{self, ds},
    rp::RpId,
};

#[cfg(feature = "protocol")]
mod registration;
#[cfg(feature = "protocol")]
pub use registration::{BillingRegistration, BillingWitness, RegistrationAuthorization};

/// The most significant byte an RP-signed action MUST carry to authorize a billing registration
/// (WIP-107 §4.1). Reserved for Proofs of Embedding Similarity.
#[cfg(feature = "protocol")]
pub const BILLED_ACTION_PREFIX: OprfPrefix = OprfPrefix::EmbeddingSimilarity;

/// Domain of the billing action, `BILLING_ACTION_DOMAIN` in the Billing Contract (WIP-107 §4.3).
pub const BILLING_ACTION_DOMAIN: &str = "world-id-billing-v1";

/// Bounds of one billing period. Both timestamps are UTC seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct BillingPeriod {
    /// First covered second.
    pub start: u64,
    /// First second of the following period.
    pub end: u64,
}

impl BillingPeriod {
    /// Longest interval between consecutive monthly occurrences.
    pub const MAX_DURATION: u64 = 31 * 86_400;

    /// Rejects unset, reversed and out-of-range intervals.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.start != 0 && self.start < self.end && self.end - self.start <= Self::MAX_DURATION
    }

    /// Whether this is a well-formed period covering the given UTC second.
    #[must_use]
    pub fn contains(self, now: u64) -> bool {
        self.is_valid() && (self.start..self.end).contains(&now)
    }
}

/// One RP's billing period on one Billing Contract, `BillingContext` in WIP-107 §4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BillingContext {
    /// The chain hosting the Billing Contract.
    pub chain_id: U256,
    /// The Billing Contract's address.
    pub billing_contract: Address,
    /// The billed RP.
    pub rp_id: RpId,
    /// The period's start, in UTC seconds.
    pub period_start: u64,
}

impl BillingContext {
    /// The billing action: `keccak256(abi.encode(BILLING_ACTION_DOMAIN, chainId, billingContract,
    /// rpId, periodStart)) >> 8`, as `getBillingAction` computes it (WIP-107 §4.3).
    ///
    /// The shift leaves the most significant byte `0x00`, so the action is always in the field.
    #[must_use]
    pub fn billing_action(&self) -> FieldElement {
        let encoded = (
            BILLING_ACTION_DOMAIN,
            self.chain_id,
            self.billing_contract,
            self.rp_id.into_inner(),
            self.period_start,
        )
            .abi_encode_params();
        let action: U256 = U256::from_be_bytes(keccak256(encoded).0) >> 8_usize;
        FieldElement::from_be_bytes(&action.to_be_bytes::<32>())
            .expect("a 248-bit value is always below the field modulus")
    }
}

/// The billing OPRF query digest `H_4(DS_QUERY; leaf_index, rp_id, billing_action)`
/// (WIP-107 §4.4.1).
#[must_use]
pub fn billing_query(leaf_index: u64, rp_id: RpId, billing_action: FieldElement) -> FieldElement {
    oprf_query_digest(leaf_index, billing_action, rp_id.into())
}

/// The billing nullifier `H_4(DS_NULLIFIER; billing_query, R.x, R.y)`.
///
/// `R` is the unblinded OPRF output of the billing query. The result is the `UniquenessNullifier`
/// of WIP-107 §4.3, and what WIP-202 constraint 7 recomputes.
#[must_use]
pub fn billing_nullifier(
    billing_query: FieldElement,
    oprf_output: ark_babyjubjub::EdwardsAffine,
) -> Nullifier {
    Nullifier::new(poseidon::hash(
        ds::OPRF_PROOF,
        [billing_query, oprf_output.x.into(), oprf_output.y.into()],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;
    use ark_ec::AffineRepr;

    const NOV_2026: u64 = 1_793_534_400;
    const DEC_2026: u64 = 1_796_126_400;

    fn context(
        chain_id: u64,
        billing_contract: Address,
        rp_id: u64,
        period_start: u64,
    ) -> BillingContext {
        BillingContext {
            chain_id: U256::from(chain_id),
            billing_contract,
            rp_id: RpId::new(rp_id),
            period_start,
        }
    }

    /// Vectors from `cast keccak $(cast abi-encode "f(string,uint256,address,uint64,uint64)" …)`,
    /// i.e. Solidity's `abi.encode`, shifted right by 8 bits.
    #[test]
    fn billing_action_matches_solidity() {
        let action = context(
            480,
            address!("1111111111111111111111111111111111111111"),
            42,
            NOV_2026,
        )
        .billing_action();
        assert_eq!(
            action.to_be_bytes(),
            hex::decode("00c8255a8ab7bc95e92fe237395215679b590a53e2af9f913806cd494fe2c86a")
                .unwrap()
                .as_slice()
        );

        let action = context(
            4801,
            address!("2222222222222222222222222222222222222222"),
            u64::MAX,
            DEC_2026,
        )
        .billing_action();
        assert_eq!(
            action.to_be_bytes(),
            hex::decode("0087e7048876112b44442ce5f227690d1e24de2674ca8135b3c6af1d34dde1a7")
                .unwrap()
                .as_slice()
        );
    }

    #[test]
    fn billing_action_is_a_uniqueness_domain_input() {
        let action = context(480, Address::ZERO, 1, NOV_2026).billing_action();
        assert_eq!(action.to_be_bytes()[0], 0x00);
    }

    #[test]
    fn billing_action_changes_with_every_field() {
        let base = context(480, Address::ZERO, 1, NOV_2026);
        let variants = [
            BillingContext {
                chain_id: U256::from(4801),
                ..base
            },
            BillingContext {
                billing_contract: Address::repeat_byte(1),
                ..base
            },
            BillingContext {
                rp_id: RpId::new(2),
                ..base
            },
            BillingContext {
                period_start: DEC_2026,
                ..base
            },
        ];
        for variant in variants {
            assert_ne!(variant.billing_action(), base.billing_action());
        }
    }

    #[test]
    fn periods_are_half_open_and_bounded() {
        let period = BillingPeriod { start: 17, end: 18 };
        assert!(period.contains(17));
        assert!(!period.contains(18));
        assert!(!period.contains(16));
        let end = 1 + BillingPeriod::MAX_DURATION;
        assert!(BillingPeriod { start: 1, end }.is_valid());
        for (start, end) in [(1, end + 1), (0, 1), (3, 3), (6, 2), (1, u64::MAX)] {
            assert!(!BillingPeriod { start, end }.is_valid());
        }
    }

    #[test]
    fn billing_nullifier_finalizes_the_billing_query() {
        let action = context(480, Address::ZERO, 42, NOV_2026).billing_action();
        let query = billing_query(7, RpId::new(42), action);
        assert_eq!(query, oprf_query_digest(7, action, RpId::new(42).into()));

        let output = ark_babyjubjub::EdwardsAffine::generator();
        let nullifier = billing_nullifier(query, output);
        assert_eq!(
            nullifier.inner,
            poseidon::hash(ds::OPRF_PROOF, [query, output.x.into(), output.y.into()])
        );
        assert_ne!(
            billing_nullifier(billing_query(8, RpId::new(42), action), output),
            nullifier
        );
    }
}
