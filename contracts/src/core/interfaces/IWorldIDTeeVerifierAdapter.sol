// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Which checks `IWorldIDTeeVerifierAdapter` requires of a proof.
enum Mode {
    /// The Groth16 proof is required. The attestation verifier is not called.
    Groth16Only,
    /// The Groth16 proof is required. The attestation verifier is asked, but its answer does not matter.
    /// A call to it that reverts still fails the verification.
    AttestationOptional,
    /// Both the Groth16 proof and an attestation are required.
    AttestationRequired,
    /// An attestation is required. The Groth16 verifier is not called.
    AttestationOnly
}

/// @title IWorldIDTeeVerifierAdapter
/// @author World Contributors
/// @notice Stands in for the Groth16 verifier of `WorldIDVerifier` and adds a second, independent check next to
///  the Groth16 proof: an enclave attestation of the same statement.
/// @dev The attestation is not part of the call. Whoever verifies a proof first submits the enclave's evidence to
///  the attestation verifier with `attest`, then calls `WorldIDVerifier` as before, in the same transaction.
///  Of the Groth16 verifier's functions only `verifyCompressedProof`, the one `WorldIDVerifier` calls, is provided.
interface IWorldIDTeeVerifierAdapter {
    /// @notice The mode requires an attestation and the statement was not attested in this transaction.
    error AttestationMissing();

    /// @notice A public input is not below the BN254 scalar field order.
    /// @dev The same error the Groth16 verifier reverts with.
    error PublicInputNotInField();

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
    ///  statement it proves.
    /// @dev Has the signature of the Groth16 verifier's function and, like it, returns nothing: the proof is
    ///  accepted if the call does not revert. Groth16 failures revert with the Groth16 verifier's own errors.
    /// @param compressedProof The compressed Groth16 proof. Ignored in `Mode.AttestationOnly`.
    /// @param input The public inputs of the proof.
    function verifyCompressedProof(uint256[4] calldata compressedProof, uint256[15] calldata input) external view;
}
