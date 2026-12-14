// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IProveKitTeeVerifier
/// @author World Contributors
/// @notice Records, for the duration of one transaction, which statements an enclave has attested.
interface IProveKitTeeVerifier {
    /// @notice Emitted when `attest` accepts evidence.
    /// @param statementHash The attested statement.
    /// @param proofHash The `sha256` of the ProveKit proof the enclave verified.
    /// @param signer The enclave key that signed the evidence.
    event Attested(bytes32 indexed statementHash, bytes32 proofHash, address indexed signer);

    /// @notice The registry of enclave signing keys this verifier checks signers against.
    function REGISTRY() external view returns (address);

    /// @notice Marks the statement in `evidence` as attested until the end of the transaction.
    /// @dev Returns false for invalid evidence and never reverts.
    /// @param evidence 129 bytes: the statement hash, the proof hash and a 65-byte signature over both.
    /// @return Whether the statement was recorded.
    function attest(bytes calldata evidence) external returns (bool);

    /// @notice Whether `statementHash` was attested earlier in the current transaction.
    function isAttested(bytes32 statementHash) external view returns (bool);
}
