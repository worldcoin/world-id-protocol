// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {WorldIDRegistryV2TestBase} from "./WorldIDRegistryV2.t.sol";
import {WorldIDRegistryV3} from "../../src/core/WorldIDRegistryV3.sol";
import {IWorldIDRegistry} from "../../src/core/interfaces/IWorldIDRegistry.sol";
import {IWorldIDRegistryV2} from "../../src/core/interfaces/IWorldIDRegistryV2.sol";
import {IWorldIDRegistryV3} from "../../src/core/interfaces/IWorldIDRegistryV3.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";

contract WorldIDRegistryV3Test is WorldIDRegistryV2TestBase {
    WorldIDRegistryV3 internal v3;

    function setUp() public override {
        super.setUp();
        _createAccount(vm.addr(99), vm.addr(98));
        uint256 root = registry.currentRoot();
        registry.upgradeToAndCall(address(new WorldIDRegistryV3()), "");
        v3 = WorldIDRegistryV3(address(registry));
        assertEq(v3.currentRoot(), root);
        assertEq(v3.getRecoveryAgent(1), vm.addr(98));
        assertEq(v3.getNextLeafIndex(), 2);
    }

    function test_RetiresUnsignedSelectors() public {
        vm.expectRevert(IWorldIDRegistryV2.MethodUnsupported.selector);
        v3.createAccount(address(0), new address[](0), new uint256[](0), 0);
        vm.expectRevert(IWorldIDRegistryV2.MethodUnsupported.selector);
        v3.createManyAccounts(new address[](0), new address[][](0), new uint256[][](0), new uint256[](0));
    }

    function test_IndependentRelayerCanSubmitUnchangedEnrollment() public {
        IWorldIDRegistryV3.Enrollment[] memory batch = _batch(1);
        uint256 previousRoot = v3.currentRoot();
        vm.prank(address(0xBEEF));
        v3.createAccounts(batch);
        assertEq(v3.getRecoveryAgent(2), vm.addr(30));
        assertEq(v3.getNextLeafIndex(), 3);
        assertNotEq(v3.currentRoot(), previousRoot);
        assertTrue(v3.isValidRoot(previousRoot));
        assertEq(uint64(v3.getPackedAccountData(vm.addr(1))), 2);
        assertEq(uint64(v3.getPackedAccountData(vm.addr(2))), 2);
    }

    function test_MultiAccountBatchChargesTheRelayerOncePerAccount() public {
        ERC20Mock token = ERC20Mock(v3.getFeeToken());
        address relayer = address(0xBEEF);
        v3.setRegistrationFee(10);
        token.mint(relayer, 20);
        IWorldIDRegistryV3.Enrollment[] memory batch = _batch(2);
        vm.startPrank(relayer);
        token.approve(address(v3), 20);
        v3.createAccounts(batch);
        vm.stopPrank();
        assertEq(token.balanceOf(address(this)), 20);
        assertEq(v3.getNextLeafIndex(), 4);
        assertEq(v3.getRecoveryAgent(3), vm.addr(31));
    }

    function test_RejectsMissingOrMisorderedSignatures() public {
        IWorldIDRegistryV3.Enrollment[] memory batch = _batch(1);
        batch[0].signatures[1] = batch[0].signatures[0];
        vm.expectRevert(IWorldIDRegistry.InvalidSignature.selector);
        v3.createAccounts(batch);
        batch[0].signatures = new bytes[](1);
        vm.expectRevert(IWorldIDRegistry.MismatchingArrayLengths.selector);
        v3.createAccounts(batch);
    }

    function test_RejectsChangedEnrollmentAndRollsBackEntireBatch() public {
        IWorldIDRegistryV3.Enrollment[] memory batch = _batch(2);
        batch[1].recoveryAddress = address(0);
        vm.expectRevert(IWorldIDRegistry.InvalidSignature.selector);
        v3.createAccounts(batch);
        assertEq(v3.getPackedAccountData(vm.addr(1)), 0);
        assertEq(v3.getNextLeafIndex(), 2);
        batch[1].recoveryAddress = vm.addr(31);
        v3.createAccounts(batch);
    }

    function test_BindsOrderedAddressesPubkeysCommitmentAndDeadline() public {
        IWorldIDRegistryV3.Enrollment[] memory batch = _batch(1);
        IWorldIDRegistryV3.Enrollment memory e = batch[0];
        (e.authenticatorAddresses[0], e.authenticatorAddresses[1]) =
        (e.authenticatorAddresses[1], e.authenticatorAddresses[0]);
        (e.signatures[0], e.signatures[1]) = (e.signatures[1], e.signatures[0]);
        vm.expectRevert(IWorldIDRegistry.InvalidSignature.selector);
        v3.createAccounts(batch);
        batch = _batch(1);
        batch[0].authenticatorPubkeys[1]++;
        vm.expectRevert(IWorldIDRegistry.InvalidSignature.selector);
        v3.createAccounts(batch);
        batch = _batch(1);
        batch[0].offchainSignerCommitment++;
        vm.expectRevert(IWorldIDRegistry.InvalidSignature.selector);
        v3.createAccounts(batch);
        batch = _batch(1);
        batch[0].validUntil++;
        vm.expectRevert(IWorldIDRegistry.InvalidSignature.selector);
        v3.createAccounts(batch);
    }

    function test_RejectsExpiredAuthorization() public {
        IWorldIDRegistryV3.Enrollment[] memory batch = _batch(1);
        vm.warp(batch[0].validUntil + 1);
        vm.expectRevert(IWorldIDRegistryV3.EnrollmentExpired.selector);
        v3.createAccounts(batch);
    }

    function test_BindsChain() public {
        IWorldIDRegistryV3.Enrollment[] memory batch = _batch(1);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(IWorldIDRegistry.InvalidSignature.selector);
        v3.createAccounts(batch);
    }

    function test_RecoveryDoesNotReactivateUsedSignatures() public {
        IWorldIDRegistryV3.Enrollment[] memory batch = _batch(1);
        v3.createAccounts(batch);
        address replacement = vm.addr(50);
        bytes memory signature = _eip712Sign(
            v3.RECOVER_ACCOUNT_TYPEHASH(), abi.encode(uint64(2), replacement, uint256(33), uint256(44), uint256(0)), 30
        );
        v3.recoverAccount(2, replacement, 33, batch[0].offchainSignerCommitment, 44, signature, 0);
        vm.expectRevert(IWorldIDRegistryV3.EnrollmentAlreadyUsed.selector);
        v3.createAccounts(batch);
        batch[0].validUntil++;
        _sign(batch[0], 1);
        v3.createAccounts(batch);
        assertEq(uint64(v3.getPackedAccountData(vm.addr(1))), 3);
    }

    function _batch(uint256 count) internal view returns (IWorldIDRegistryV3.Enrollment[] memory batch) {
        batch = new IWorldIDRegistryV3.Enrollment[](count);
        for (uint256 i; i < count; ++i) {
            uint256 first = 2 * i + 1;
            IWorldIDRegistryV3.Enrollment memory e = batch[i];
            e.recoveryAddress = vm.addr(30 + i);
            e.authenticatorAddresses = new address[](2);
            e.authenticatorPubkeys = new uint256[](2);
            e.signatures = new bytes[](2);
            e.offchainSignerCommitment = 100 + i;
            e.validUntil = uint64(block.timestamp + 1 hours);
            for (uint256 j; j < 2; ++j) {
                e.authenticatorAddresses[j] = vm.addr(first + j);
                e.authenticatorPubkeys[j] = 10 + first + j;
            }
            _sign(e, first);
        }
    }

    function _sign(IWorldIDRegistryV3.Enrollment memory e, uint256 first) internal view {
        bytes32 typeHash = keccak256(
            "CreateAccount(address recoveryAddress,address[] authenticatorAddresses,uint256[] authenticatorPubkeys,uint256 offchainSignerCommitment,uint64 validUntil)"
        );
        bytes memory data = abi.encode(
            e.recoveryAddress,
            keccak256(abi.encode(e.authenticatorAddresses[0], e.authenticatorAddresses[1])),
            keccak256(abi.encode(e.authenticatorPubkeys[0], e.authenticatorPubkeys[1])),
            e.offchainSignerCommitment,
            e.validUntil
        );
        for (uint256 j; j < 2; ++j) {
            e.signatures[j] = _eip712Sign(typeHash, data, first + j);
        }
    }
}
