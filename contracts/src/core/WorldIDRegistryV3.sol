// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {WorldIDRegistry} from "./WorldIDRegistry.sol";
import {WorldIDRegistryV2} from "./WorldIDRegistryV2.sol";
import {IWorldIDRegistry} from "./interfaces/IWorldIDRegistry.sol";
import {IWorldIDRegistryV3} from "./interfaces/IWorldIDRegistryV3.sol";
import {FullStorageBinaryIMT, FullBinaryIMTData} from "./libraries/FullStorageBinaryIMT.sol";

/// @notice World ID registry with management-key authorization for account creation.
contract WorldIDRegistryV3 is IWorldIDRegistryV3, WorldIDRegistryV2 {
    using FullStorageBinaryIMT for FullBinaryIMTData;

    bytes32 internal constant CREATE_ACCOUNT_TYPEHASH = keccak256(
        "CreateAccount(address recoveryAddress,address[] authenticatorAddresses,uint256[] authenticatorPubkeys,uint256 offchainSignerCommitment,uint64 validUntil)"
    );

    // A management address can become available again after removal or account recovery.
    mapping(bytes32 digest => bool) internal _usedEnrollments;

    /// @inheritdoc IWorldIDRegistryV3
    function createAccounts(Enrollment[] calldata enrollments) external virtual onlyProxy onlyInitialized {
        if (enrollments.length == 0) revert EmptyAddressArray();
        if (_registrationFee > 0 && _feeToken.balanceOf(msg.sender) < enrollments.length * _registrationFee) {
            revert InsufficientFunds();
        }

        uint256[] memory leaves = new uint256[](enrollments.length);
        for (uint256 i; i < enrollments.length; ++i) {
            Enrollment calldata enrollment = enrollments[i];
            _authorizeEnrollment(enrollment);
            _registerAccount(
                enrollment.recoveryAddress,
                enrollment.authenticatorAddresses,
                enrollment.authenticatorPubkeys,
                enrollment.offchainSignerCommitment
            );
            leaves[i] = enrollment.offchainSignerCommitment;
        }
        _tree.insertMany(leaves);
        _recordCurrentRoot();
    }

    function _authorizeEnrollment(Enrollment calldata enrollment) internal virtual {
        if (block.timestamp > enrollment.validUntil) revert EnrollmentExpired();
        address[] calldata addresses = enrollment.authenticatorAddresses;
        if (addresses.length > _maxAuthenticators) revert PubkeyIdOutOfBounds();
        if (
            addresses.length != enrollment.signatures.length
                || addresses.length != enrollment.authenticatorPubkeys.length
        ) {
            revert MismatchingArrayLengths();
        }
        // EIP-712 hashes arrays as the concatenation of their 32-byte encoded elements.
        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    CREATE_ACCOUNT_TYPEHASH,
                    enrollment.recoveryAddress,
                    keccak256(abi.encodePacked(addresses)),
                    keccak256(abi.encodePacked(enrollment.authenticatorPubkeys)),
                    enrollment.offchainSignerCommitment,
                    enrollment.validUntil
                )
            )
        );
        if (_usedEnrollments[digest]) revert EnrollmentAlreadyUsed();
        for (uint256 i; i < addresses.length; ++i) {
            if (ECDSA.recover(digest, enrollment.signatures[i]) != addresses[i]) revert InvalidSignature();
        }
        _usedEnrollments[digest] = true;
    }

    /// @inheritdoc IWorldIDRegistry
    function createAccount(address, address[] calldata, uint256[] calldata, uint256)
        external
        virtual
        override(IWorldIDRegistry, WorldIDRegistry)
        onlyProxy
        onlyInitialized
    {
        revert MethodUnsupported();
    }

    /// @inheritdoc IWorldIDRegistry
    function createManyAccounts(address[] calldata, address[][] calldata, uint256[][] calldata, uint256[] calldata)
        external
        virtual
        override(IWorldIDRegistry, WorldIDRegistry)
        onlyProxy
        onlyInitialized
    {
        revert MethodUnsupported();
    }
}
