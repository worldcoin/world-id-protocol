// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IProveKitTeeVerifier
/// @author World Contributors
/// @notice Records, for the duration of one transaction, which statements an enclave has attested.
/// @dev A statement is a circuit and a list of public inputs, identified by the hash that `StatementHash` computes.
///  The enclave signs a statement only after it has verified a ProveKit proof of it. Evidence is submitted with
///  `attest` earlier in the same transaction as the call that relies on it, because the entry lives in transient
///  storage and is gone when the transaction ends.
interface IProveKitTeeVerifier {
    /// @notice Emitted when `attest` accepts evidence.
    /// @param statementHash The attested statement.
    /// @param proofHash The `sha256` of the ProveKit proof the enclave verified.
    /// @param signer The enclave key that signed the evidence.
    event Attested(bytes32 indexed statementHash, bytes32 proofHash, address indexed signer);

    /// @notice The registry of enclave signing keys this verifier checks signers against.
    function REGISTRY() external view returns (address);

    /// @notice Marks the statement in `evidence` as attested until the end of the transaction.
    /// @dev Never reverts. Evidence of the wrong length, with an invalid signature or from a signer the registry
    ///  does not consider valid is ignored: nothing is recorded and no event is emitted.
    /// @param evidence 129 bytes: the statement hash, the proof hash and a 65-byte signature over both.
    /// @return Whether the statement was recorded.
    function attest(bytes calldata evidence) external returns (bool);

    /// @notice Whether `statementHash` was attested earlier in the current transaction.
    function isAttested(bytes32 statementHash) external view returns (bool);
}
