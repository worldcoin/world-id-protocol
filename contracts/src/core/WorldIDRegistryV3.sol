// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {WorldIDRegistryV2} from "./WorldIDRegistryV2.sol";
import {IWorldIDRegistry} from "./interfaces/IWorldIDRegistry.sol";
import {IWorldIDRegistryV2} from "./interfaces/IWorldIDRegistryV2.sol";
import {IWorldIDRegistryV3} from "./interfaces/IWorldIDRegistryV3.sol";
import {FullStorageBinaryIMT} from "./libraries/FullStorageBinaryIMT.sol";
import {PackedAccountData} from "./libraries/PackedAccountData.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

/**
 * @title WorldIDRegistryV3
 * @author World Contributors
 * @notice Separates recovery authorizations from authenticator management, so a compromised
 *   authenticator cannot invalidate a signed recovery by spending the shared nonce or changing the leaf.
 * @dev Recovery signatures carry a short-lived nonce from `getRecoveryNonce`: an exclusive deadline in
 *   the upper 64 bits and a per-account recovery sequence in the lower 192 bits. The sequence advances
 *   on every successful recovery. The deadline, at most `RECOVERY_NONCE_LIFETIME` ahead, bounds how long
 *   an unused signature stays valid. Signatures are checked against the effective Recovery Agent at
 *   execution, so an agent that is no longer effective cannot recover the account.
 * @custom:repo https://github.com/world-id/world-id-protocol
 */
contract WorldIDRegistryV3 is IWorldIDRegistryV3, WorldIDRegistryV2 {
    /// @dev leafIndex -> recovery sequence, advanced by every successful recovery.
    mapping(uint64 => uint192) internal _recoverySequences;

    uint256 internal constant RECOVERY_NONCE_LIFETIME = 30 minutes;

    /// @inheritdoc IWorldIDRegistryV3
    function getRecoveryNonce(uint64 leafIndex) external view virtual onlyProxy onlyInitialized returns (uint256) {
        if (leafIndex == 0 || leafIndex >= _nextLeafIndex) revert AccountDoesNotExist(leafIndex);
        return ((block.timestamp + RECOVERY_NONCE_LIFETIME) << 192) | _recoverySequences[leafIndex];
    }

    /// @inheritdoc IWorldIDRegistry
    /// @custom:override Overrides V2 to take a nonce from `getRecoveryNonce` instead of the management nonce.
    ///   `oldOffchainSignerCommitment` is ignored and kept only for ABI compatibility: recovery replaces the
    ///   whole key set, so the current leaf is read at execution and emitted in `AccountRecovered`.
    function recoverAccount(
        uint64 leafIndex,
        address newAuthenticatorAddress,
        uint256 newAuthenticatorPubkey,
        uint256 oldOffchainSignerCommitment,
        uint256 newOffchainSignerCommitment,
        bytes memory signature,
        uint256 nonce
    ) external virtual override(IWorldIDRegistry, WorldIDRegistryV2) onlyProxy onlyInitialized {
        _consumeRecoveryNonce(leafIndex, nonce);
        _leafIndexToSignatureNonce[leafIndex]++;
        oldOffchainSignerCommitment = FullStorageBinaryIMT.getLeaf(_tree, leafIndex);

        bytes32 messageHash = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    RECOVER_ACCOUNT_TYPEHASH,
                    leafIndex,
                    newAuthenticatorAddress,
                    newAuthenticatorPubkey,
                    newOffchainSignerCommitment,
                    nonce
                )
            )
        );

        // Effective signer applies WIP-102 window semantics: previous agent during an active window,
        // newly-set agent once `invalidAfter` has elapsed.
        address recoverySigner = _getEffectiveRecoveryAgent(leafIndex);
        if (recoverySigner == address(0)) {
            revert RecoveryNotEnabled();
        }
        if (!SignatureChecker.isValidSignatureNow(recoverySigner, messageHash, signature)) {
            revert InvalidSignature();
        }

        // A manager can insert the signed address into this account first. Recovery revokes every
        // key of the account anyway, so that entry must not block it.
        // TODO: Any caller can still squat the address on another account, because registering an
        // authenticator needs no consent from its key. Fixing that needs a proof of key ownership.
        uint256 existing = _authenticatorAddressToPackedAccountData[newAuthenticatorAddress];
        if (existing != 0 && PackedAccountData.leafIndex(existing) == leafIndex) {
            delete _authenticatorAddressToPackedAccountData[newAuthenticatorAddress];
        }
        _validateNewAuthenticatorAddress(newAuthenticatorAddress);

        _leafIndexToRecoveryCounter[leafIndex]++;
        if (_leafIndexToRecoveryCounter[leafIndex] > type(uint32).max) {
            revert RecoveryCounterOverflow();
        }
        _authenticatorAddressToPackedAccountData[newAuthenticatorAddress] =
            PackedAccountData.pack(leafIndex, uint32(_leafIndexToRecoveryCounter[leafIndex]), uint32(0));
        _setPubkeyBitmap(leafIndex, 1); // Reset to only pubkeyId 0

        // Recovery during an active revert window restores the previous agent, so a manager's
        // `newRecoveryAgent` cannot become effective once the window would have elapsed.
        PreviousRecoveryAgentUpdate memory prev = _prevRecoveryAgentUpdates[leafIndex];
        if (prev.invalidAfter != 0 && block.timestamp < prev.invalidAfter) {
            address revertedAgent = _getRecoveryAgent(leafIndex);
            _setRecoveryAddressAndBitmap(leafIndex, prev.prevRecoveryAgent, _getPubkeyBitmap(leafIndex));
            emit RecoveryAgentUpdateReverted(leafIndex, prev.prevRecoveryAgent, revertedAgent);
        }
        delete _prevRecoveryAgentUpdates[leafIndex];
        delete _pendingRecoveryAgentUpdates[leafIndex];

        emit AccountRecovered(
            leafIndex,
            newAuthenticatorAddress,
            newAuthenticatorPubkey,
            oldOffchainSignerCommitment,
            newOffchainSignerCommitment
        );

        // A leaf that already matches must not block recovery: a manager can copy the signed commitment
        // into the leaf first. Recovery still revokes the management keys and restores the agent.
        // The root is recorded either way: the indexer commits `AccountRecovered` only on `RootRecorded`.
        if (oldOffchainSignerCommitment == newOffchainSignerCommitment) {
            _recordCurrentRoot();
        } else {
            _updateLeafAndRecord(leafIndex, oldOffchainSignerCommitment, newOffchainSignerCommitment);
        }
    }

    /// @dev Reverts unless `nonce` carries a live deadline and the current sequence, then advances the sequence.
    function _consumeRecoveryNonce(uint64 leafIndex, uint256 nonce) internal virtual {
        if (leafIndex == 0 || leafIndex >= _nextLeafIndex) revert AccountDoesNotExist(leafIndex);
        uint256 deadline = nonce >> 192;
        if (deadline <= block.timestamp || deadline > block.timestamp + RECOVERY_NONCE_LIFETIME) {
            revert InvalidRecoveryDeadline(deadline);
        }
        uint192 expected = _recoverySequences[leafIndex];
        if (uint192(nonce) != expected) revert InvalidRecoverySequence(expected, uint192(nonce));
        _recoverySequences[leafIndex] = expected + 1;
    }
}
