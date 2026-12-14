// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Which checks `IWorldIDTeeVerifierAdapter` requires of a proof.
enum Mode {
    /// The Groth16 proof is required. The attestation verifier is not called.
    Groth16Only,
    /// The Groth16 proof is required. The attestation verifier is asked, but its answer does not matter.
    AttestationOptional,
    /// Both the Groth16 proof and an attestation are required.
    AttestationRequired,
    /// An attestation is required. The Groth16 verifier is not called.
    AttestationOnly
}

/// @title IWorldIDTeeVerifierAdapter
/// @author World Contributors
/// @notice Groth16 verifier of `WorldIDVerifier` that can also require an enclave attestation of the statement.
/// @dev The attestation is submitted to the attestation verifier with `attest` earlier in the same transaction.
interface IWorldIDTeeVerifierAdapter {
    /// @notice The mode requires an attestation and the statement was not attested in this transaction.
    error AttestationMissing();

    /// @notice A public input is not below the BN254 scalar field order.
    /// @dev The same error the Groth16 verifier reverts with.
    error PublicInputNotInField();

    /// @notice The proof is for a tree depth other than the one the ProveKit circuit is built for.
    error UnsupportedTreeDepth();

    /// @notice Thrown when a constructor address is the zero address.
    error ZeroAddress();

    /// @notice Emitted when the owner changes the mode.
    event ModeUpdated(Mode oldMode, Mode newMode);

    /// @notice The mode applied to every proof.
    function mode() external view returns (Mode);

    /// @notice Changes the mode. Takes effect on the next call.
    /// @dev Restricted to the owner.
    function setMode(Mode newMode) external;

    /// @notice Verifies a compressed Groth16 proof and, depending on the mode, requires an attestation of the
    ///  statement it proves. Reverts if the proof is not accepted.
    /// @param compressedProof The compressed Groth16 proof. Ignored in `Mode.AttestationOnly`.
    /// @param input The public inputs of the proof.
    function verifyCompressedProof(uint256[4] calldata compressedProof, uint256[15] calldata input) external view;
}
