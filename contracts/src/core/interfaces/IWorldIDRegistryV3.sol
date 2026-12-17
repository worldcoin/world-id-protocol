// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IWorldIDRegistryV2} from "./IWorldIDRegistryV2.sol";

/// @notice Account creation requires approval from every management key.
interface IWorldIDRegistryV3 is IWorldIDRegistryV2 {
    /// @dev Signatures follow the order of the management addresses. The deadline is a Unix timestamp in seconds.
    struct Enrollment {
        address recoveryAddress;
        address[] authenticatorAddresses;
        uint256[] authenticatorPubkeys;
        uint256 offchainSignerCommitment;
        uint64 validUntil;
        bytes[] signatures;
    }

    error EnrollmentAlreadyUsed();
    error EnrollmentExpired();

    /// @notice Register one or more accounts atomically. Each enrollment is signed independently
    /// so the submitting gateway can batch requests without asking the signers to sign again.
    function createAccounts(Enrollment[] calldata enrollments) external;
}
