// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {IWorldIDRegistryV2} from "./IWorldIDRegistryV2.sol";

/// @notice Recovery authorizations independent of authenticator management.
interface IWorldIDRegistryV3 is IWorldIDRegistryV2 {
    error InvalidRecoveryDeadline(uint256 deadline);
    error InvalidRecoverySequence(uint192 expected, uint192 supplied);

    /// @notice Returns a nonce for a RecoverAccount signature, usable for 30 minutes.
    /// @dev The upper 64 bits are the exclusive Unix deadline. The lower 192 bits are the
    /// recovery sequence. Sign the returned value verbatim, and never a nonce whose deadline is more
    /// than 30 minutes ahead: the contract accepts it once that deadline is near.
    function getRecoveryNonce(uint64 leafIndex) external view returns (uint256);
}
