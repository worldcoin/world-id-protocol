// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {Verifier} from "./Verifier.sol";
import {IProveKitTeeVerifier} from "./interfaces/IProveKitTeeVerifier.sol";
import {IWorldIDTeeVerifierAdapter, Mode} from "./interfaces/IWorldIDTeeVerifierAdapter.sol";
import {StatementHash} from "./libraries/StatementHash.sol";

/// @title WorldIDTeeVerifierAdapter
/// @author World Contributors
/// @notice Groth16 verifier of `WorldIDVerifier` that, depending on its mode, also requires an enclave attestation
///  of the same statement.
/// @dev Not upgradeable. Replaced through `WorldIDVerifier.updateVerifier`.
/// @custom:security-contact security@toolsforhumanity.com
contract WorldIDTeeVerifierAdapter is Ownable2Step, IWorldIDTeeVerifierAdapter {
    /// @dev The BN254 scalar field order.
    uint256 internal constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

    /// @dev The Merkle tree depth the ProveKit circuit is built for.
    uint256 internal constant CIRCUIT_TREE_DEPTH = 30;

    /// @notice The Groth16 verifier this adapter forwards to.
    Verifier public immutable GROTH16_VERIFIER;

    /// @notice The contract asked whether a statement was attested.
    IProveKitTeeVerifier public immutable TEE_VERIFIER;

    /// @notice The `sha256` of the ProveKit circuit's verification key file.
    bytes32 public immutable VK_ID;

    /// @inheritdoc IWorldIDTeeVerifierAdapter
    Mode public mode;

    constructor(address initialOwner, address groth16Verifier, address teeVerifier, bytes32 vkId)
        Ownable(initialOwner)
    {
        if (groth16Verifier == address(0)) revert ZeroAddress();
        if (teeVerifier == address(0)) revert ZeroAddress();

        GROTH16_VERIFIER = Verifier(groth16Verifier);
        TEE_VERIFIER = IProveKitTeeVerifier(teeVerifier);
        VK_ID = vkId;
    }

    /// @inheritdoc IWorldIDTeeVerifierAdapter
    function verifyCompressedProof(uint256[4] calldata compressedProof, uint256[15] calldata input) external view {
        Mode currentMode = mode;

        if (currentMode == Mode.AttestationOnly) {
            _requireInField(input);
        } else {
            GROTH16_VERIFIER.verifyCompressedProof(compressedProof, input);
        }

        if (currentMode == Mode.Groth16Only) return;

        if (!_isAttested(input) && currentMode != Mode.AttestationOptional) revert AttestationMissing();
    }

    /// @inheritdoc IWorldIDTeeVerifierAdapter
    function setMode(Mode newMode) external onlyOwner {
        Mode oldMode = mode;
        mode = newMode;
        emit ModeUpdated(oldMode, newMode);
    }

    /// @dev Without this, `x` and `x + R` would be one statement to the circuit and two values to a caller.
    function _requireInField(uint256[15] calldata input) internal pure {
        for (uint256 i = 0; i < input.length; i++) {
            if (input[i] >= R) revert PublicInputNotInField();
        }
    }

    function _isAttested(uint256[15] calldata input) internal view returns (bool) {
        if (input[7] != CIRCUIT_TREE_DEPTH) return false;
        return TEE_VERIFIER.isAttested(StatementHash.compute(VK_ID, _circuitPublicInputs(input)));
    }

    /// @dev The ProveKit circuit has no tree depth input and outputs the nullifier, which follows its inputs.
    function _circuitPublicInputs(uint256[15] calldata input) internal pure returns (uint256[] memory publicInputs) {
        publicInputs = new uint256[](14);
        for (uint256 i = 1; i < 7; i++) {
            publicInputs[i - 1] = input[i];
        }
        for (uint256 i = 8; i < 15; i++) {
            publicInputs[i - 2] = input[i];
        }
        publicInputs[13] = input[0];
    }
}
