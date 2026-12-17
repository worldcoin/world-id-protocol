// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IWorldIDRegistryV2} from "./IWorldIDRegistryV2.sol";

/// @notice Account creation requires approval from every management key.
interface IWorldIDRegistryV3 is IWorldIDRegistryV2 {
    /// @dev Signatures follow the order of the management addresses. The signers choose a fresh
    /// nonce together so that a released key can authorize the same enrollment again.
    struct Enrollment {
        address recoveryAddress;
        address[] authenticatorAddresses;
        uint256[] authenticatorPubkeys;
        uint256 offchainSignerCommitment;
        uint256 nonce;
        bytes[] signatures;
    }

    error EnrollmentAlreadyUsed();

    /// @notice Register one or more accounts atomically. Each enrollment is signed independently
    /// so the submitting gateway can batch requests without asking the signers to sign again.
    function createAccounts(Enrollment[] calldata enrollments) external;
}
