// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title StatementHash
/// @author World Contributors
/// @notice Computes the hash that identifies a proven statement in enclave attestations.
library StatementHash {
    bytes32 internal constant DOMAIN_TAG = keccak256("WORLD-ID/WIP-115/STATEMENT");

    /// @notice Hashes a statement: a circuit and the public inputs of one proof of it.
    /// @param vkId The circuit, as the `sha256` of its ProveKit verification key file.
    /// @param publicInputs The public inputs, in the order the circuit declares them.
    function compute(bytes32 vkId, uint256[] memory publicInputs) internal pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TAG, vkId, publicInputs.length, keccak256(abi.encodePacked(publicInputs))));
    }
}
