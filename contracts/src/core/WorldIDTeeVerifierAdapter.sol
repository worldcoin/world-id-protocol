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
/// @notice Sits at the address `WorldIDVerifier` uses as its Groth16 verifier. It forwards to the Groth16 verifier
///  and, depending on its mode, also requires that an enclave attested the same statement in this transaction.
/// @dev Not upgradeable: it holds only the mode, so it is replaced through `WorldIDVerifier.updateVerifier`.
///  The mode starts as `Mode.Groth16Only`, in which `verifyCompressedProof` behaves exactly like the Groth16
///  verifier's.
/// @custom:security-contact security@toolsforhumanity.com
contract WorldIDTeeVerifierAdapter is Ownable2Step, IWorldIDTeeVerifierAdapter {
    /// @dev The BN254 scalar field order.
    uint256 internal constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;

    /// @notice The Groth16 verifier this adapter forwards to.
    Verifier public immutable GROTH16_VERIFIER;

    /// @notice The contract asked whether a statement was attested.
    IProveKitTeeVerifier public immutable TEE_VERIFIER;

    /// @notice The ProveKit circuit that proves the same statement as `GROTH16_VERIFIER`, as the `sha256` of its
    ///  verification key file.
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

        bool attested = TEE_VERIFIER.isAttested(_statementHash(input));
        if (!attested && currentMode != Mode.AttestationOptional) revert AttestationMissing();
    }

    /// @inheritdoc IWorldIDTeeVerifierAdapter
    function setMode(Mode newMode) external onlyOwner {
        Mode oldMode = mode;
        mode = newMode;
        emit ModeUpdated(oldMode, newMode);
    }

    /// @dev The Groth16 verifier rejects inputs outside the field. Without it, `x` and `x + R` would be the same
    ///  statement to the circuit but two different values to a contract that stores the raw input.
    function _requireInField(uint256[15] calldata input) internal pure {
        for (uint256 i = 0; i < input.length; i++) {
            if (input[i] >= R) revert PublicInputNotInField();
        }
    }

    function _statementHash(uint256[15] calldata input) internal view returns (bytes32) {
        uint256[] memory publicInputs = new uint256[](input.length);
        for (uint256 i = 0; i < input.length; i++) {
            publicInputs[i] = input[i];
        }
        return StatementHash.compute(VK_ID, publicInputs);
    }
}
