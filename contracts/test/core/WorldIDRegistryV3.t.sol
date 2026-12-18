// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {WorldIDRegistry} from "../../src/core/WorldIDRegistry.sol";
import {WorldIDRegistryV2} from "../../src/core/WorldIDRegistryV2.sol";
import {WorldIDRegistryV3} from "../../src/core/WorldIDRegistryV3.sol";
import {IWorldIDRegistry} from "../../src/core/interfaces/IWorldIDRegistry.sol";
import {IWorldIDRegistryV3} from "../../src/core/interfaces/IWorldIDRegistryV3.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC20Mock} from "@openzeppelin/contracts/mocks/token/ERC20Mock.sol";
import {MockERC1271Wallet} from "./Mock1271Wallet.t.sol";

/// @dev Exercises the V3 recovery nonce on a proxy upgraded V1 -> V2 -> V3.
contract WorldIDRegistryV3Test is Test {
    WorldIDRegistryV3 internal registry;
    WorldIDRegistry internal proxyAsV1;

    uint256 internal constant MANAGER_KEY = 0xA11CE;
    uint256 internal constant AGENT_KEY = 0xA6E;
    uint256 internal constant OTHER_AGENT_KEY = 0xB0B;
    uint256 internal constant INITIAL_COMMITMENT = 0x1234567890;
    uint256 internal constant RECOVERED_COMMITMENT = 0xC0FFEE;
    uint256 internal constant COOLDOWN = 1 minutes;
    uint256 internal constant RECOVERY_NONCE_LIFETIME = 30 minutes;

    address internal manager;
    address internal agent;
    address internal otherAgent;
    address internal recoveredAuthenticator = address(0xBEEF);
    uint64 internal leafIndex;

    function setUp() public {
        manager = vm.addr(MANAGER_KEY);
        agent = vm.addr(AGENT_KEY);
        otherAgent = vm.addr(OTHER_AGENT_KEY);

        WorldIDRegistry implementationV1 = new WorldIDRegistry();
        bytes memory initData =
            abi.encodeWithSelector(WorldIDRegistry.initialize.selector, 30, address(this), new ERC20Mock(), 0);
        ERC1967Proxy proxy = new ERC1967Proxy(address(implementationV1), initData);
        proxyAsV1 = WorldIDRegistry(address(proxy));
        proxyAsV1.setRecoveryAgentUpdateCooldown(COOLDOWN);

        leafIndex = proxyAsV1.getNextLeafIndex();
        address[] memory addrs = new address[](1);
        addrs[0] = manager;
        uint256[] memory pubkeys = new uint256[](1);
        proxyAsV1.createAccount(agent, addrs, pubkeys, INITIAL_COMMITMENT);

        registry = WorldIDRegistryV3(address(proxy));
    }

    function _upgrade() internal {
        proxyAsV1.upgradeToAndCall(address(new WorldIDRegistryV2()), "");
        proxyAsV1.upgradeToAndCall(address(new WorldIDRegistryV3()), "");
    }

    ////////////////////////////////////////////////////////////
    //                        Helpers                         //
    ////////////////////////////////////////////////////////////

    function _sign(bytes32 typeHash, bytes memory data, uint256 privateKey) internal view returns (bytes memory) {
        bytes32 structHash = keccak256(abi.encodePacked(typeHash, data));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", registry.domainSeparatorV4(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signRecovery(uint256 nonce, uint256 privateKey) internal view returns (bytes memory) {
        return _sign(
            registry.RECOVER_ACCOUNT_TYPEHASH(),
            abi.encode(leafIndex, recoveredAuthenticator, RECOVERED_COMMITMENT, RECOVERED_COMMITMENT, nonce),
            privateKey
        );
    }

    function _recover(uint256 nonce, bytes memory signature) internal {
        // The old commitment argument is deliberately wrong: V3 reads the current leaf instead.
        registry.recoverAccount(
            leafIndex, recoveredAuthenticator, RECOVERED_COMMITMENT, 0, RECOVERED_COMMITMENT, signature, nonce
        );
    }

    function _insertAuthenticator(
        address newAuthenticator,
        uint32 pubkeyId,
        uint256 oldCommitment,
        uint256 newCommitment
    ) internal {
        uint256 nonce = registry.getSignatureNonce(leafIndex);
        bytes memory signature = _sign(
            registry.INSERT_AUTHENTICATOR_TYPEHASH(),
            abi.encode(leafIndex, newAuthenticator, uint256(pubkeyId), uint256(1), newCommitment, nonce),
            MANAGER_KEY
        );
        registry.insertAuthenticator(
            leafIndex, newAuthenticator, pubkeyId, 1, oldCommitment, newCommitment, signature, nonce
        );
    }

    function _updateRecoveryAgent(address newAgent) internal {
        uint256 nonce = registry.getSignatureNonce(leafIndex);
        bytes memory signature = _sign(
            registry.INITIATE_RECOVERY_AGENT_UPDATE_TYPEHASH(), abi.encode(leafIndex, newAgent, nonce), MANAGER_KEY
        );
        registry.updateRecoveryAgent(leafIndex, newAgent, signature, nonce);
    }

    function _initiateLegacyRecoveryAgentUpdate(address newAgent) internal {
        uint256 nonce = proxyAsV1.getSignatureNonce(leafIndex);
        bytes memory signature = _sign(
            proxyAsV1.INITIATE_RECOVERY_AGENT_UPDATE_TYPEHASH(), abi.encode(leafIndex, newAgent, nonce), MANAGER_KEY
        );
        proxyAsV1.initiateRecoveryAgentUpdate(leafIndex, newAgent, signature, nonce);
    }

    function _sequence(uint256 nonce) internal pure returns (uint192) {
        return uint192(nonce);
    }

    ////////////////////////////////////////////////////////////
    //                   N6: management race                  //
    ////////////////////////////////////////////////////////////

    function test_ManagementChangeDoesNotInvalidateSignedRecovery() public {
        _upgrade();
        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        bytes memory signature = _signRecovery(nonce, AGENT_KEY);

        // A compromised manager front-runs the recovery, spending the management nonce and changing the leaf.
        uint256 managerCommitment = INITIAL_COMMITMENT + 1;
        _insertAuthenticator(address(0xDEAD), 1, INITIAL_COMMITMENT, managerCommitment);

        vm.expectEmit(true, true, true, true, address(registry));
        emit IWorldIDRegistry.AccountRecovered(
            leafIndex, recoveredAuthenticator, RECOVERED_COMMITMENT, managerCommitment, RECOVERED_COMMITMENT
        );
        _recover(nonce, signature);

        assertEq(registry.getRecoveryAgent(leafIndex), agent);
        // The manager's key was revoked by the recovery.
        uint256 managementNonce = registry.getSignatureNonce(leafIndex);
        bytes memory managerSignature = _sign(
            registry.INITIATE_RECOVERY_AGENT_UPDATE_TYPEHASH(),
            abi.encode(leafIndex, otherAgent, managementNonce),
            MANAGER_KEY
        );
        vm.expectRevert(abi.encodeWithSelector(IWorldIDRegistry.MismatchedRecoveryCounter.selector, leafIndex, 1, 0));
        registry.updateRecoveryAgent(leafIndex, otherAgent, managerSignature, managementNonce);
    }

    function test_RecoveryRevertsManagerAgentRotationAfterRace() public {
        _upgrade();
        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        bytes memory signature = _signRecovery(nonce, AGENT_KEY);

        // Starting a rotation keeps the still-effective agent's signature valid.
        _updateRecoveryAgent(otherAgent);
        assertEq(registry.getRecoveryNonce(leafIndex), nonce);

        _recover(nonce, signature);
        assertEq(registry.getRecoveryAgent(leafIndex), agent);
        (address prev,) = registry.getPreviousRecoveryAgentUpdate(leafIndex);
        assertEq(prev, address(0));
    }

    function test_RecoveryWhenLeafAlreadyMatches() public {
        _upgrade();
        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        bytes memory signature = _signRecovery(nonce, AGENT_KEY);

        // The manager copies the signed commitment into the leaf, which would make a tree update revert.
        _insertAuthenticator(address(0xDEAD), 1, INITIAL_COMMITMENT, RECOVERED_COMMITMENT);
        uint256 rootBefore = registry.getLatestRoot();

        // The unchanged root is recorded again so the indexer commits the recovery.
        vm.expectEmit(true, true, true, true, address(registry));
        emit IWorldIDRegistry.RootRecorded(rootBefore, block.timestamp);
        _recover(nonce, signature);
        assertEq(registry.getLatestRoot(), rootBefore);
        assertTrue(registry.isValidRoot(rootBefore));
        assertTrue(registry.getPackedAccountData(recoveredAuthenticator) != 0);
    }

    function test_RevertWhen_ManagerInsertsSignedAddress() public {
        _upgrade();
        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        bytes memory signature = _signRecovery(nonce, AGENT_KEY);

        // The manager front-runs by registering the recovery's new authenticator address on the account.
        _insertAuthenticator(recoveredAuthenticator, 1, INITIAL_COMMITMENT, INITIAL_COMMITMENT + 1);

        vm.expectRevert(
            abi.encodeWithSelector(IWorldIDRegistry.AuthenticatorAddressAlreadyInUse.selector, recoveredAuthenticator)
        );
        _recover(nonce, signature);
    }

    function test_RevertWhen_CompletedRecoveryIsSignedAgain() public {
        _upgrade();
        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        _recover(nonce, _signRecovery(nonce, AGENT_KEY));

        // A signer retrying after a lost response signs the next nonce for the same recovery.
        uint256 retryNonce = registry.getRecoveryNonce(leafIndex);
        bytes memory retrySignature = _signRecovery(retryNonce, AGENT_KEY);
        vm.expectRevert(
            abi.encodeWithSelector(IWorldIDRegistry.AuthenticatorAddressAlreadyInUse.selector, recoveredAuthenticator)
        );
        _recover(retryNonce, retrySignature);
        assertEq(registry.getRecoveryCounter(leafIndex), 1);
    }

    ////////////////////////////////////////////////////////////
    //                 Recovery nonce lifecycle               //
    ////////////////////////////////////////////////////////////

    function test_RecoveryInvalidatesOutstandingSignaturesOfBothKinds() public {
        _upgrade();
        uint256 recoveryNonce = registry.getRecoveryNonce(leafIndex);
        bytes memory recoverySignature = _signRecovery(recoveryNonce, AGENT_KEY);
        uint256 managementNonce = registry.getSignatureNonce(leafIndex);
        bytes memory managementSignature = _sign(
            registry.INITIATE_RECOVERY_AGENT_UPDATE_TYPEHASH(),
            abi.encode(leafIndex, otherAgent, managementNonce),
            MANAGER_KEY
        );

        _recover(recoveryNonce, recoverySignature);

        vm.expectRevert(
            abi.encodeWithSelector(
                IWorldIDRegistryV3.InvalidRecoverySequence.selector,
                _sequence(recoveryNonce) + 1,
                _sequence(recoveryNonce)
            )
        );
        _recover(recoveryNonce, recoverySignature);

        assertEq(registry.getSignatureNonce(leafIndex), managementNonce + 1);
        vm.expectRevert(abi.encodeWithSelector(IWorldIDRegistry.MismatchedRecoveryCounter.selector, leafIndex, 1, 0));
        registry.updateRecoveryAgent(leafIndex, otherAgent, managementSignature, managementNonce);
    }

    function test_RevertWhen_DeadlinePassed() public {
        _upgrade();
        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        bytes memory signature = _signRecovery(nonce, AGENT_KEY);
        uint256 deadline = nonce >> 192;

        vm.warp(deadline);
        vm.expectRevert(abi.encodeWithSelector(IWorldIDRegistryV3.InvalidRecoveryDeadline.selector, deadline));
        _recover(nonce, signature);
    }

    function test_RevertWhen_DeadlineBeyondLifetime() public {
        _upgrade();
        uint256 deadline = block.timestamp + RECOVERY_NONCE_LIFETIME + 1;
        uint256 nonce = (deadline << 192) | _sequence(registry.getRecoveryNonce(leafIndex));
        bytes memory signature = _signRecovery(nonce, AGENT_KEY);

        vm.expectRevert(abi.encodeWithSelector(IWorldIDRegistryV3.InvalidRecoveryDeadline.selector, deadline));
        _recover(nonce, signature);
    }

    function test_RevertWhen_ManagementNonceUsedForRecovery() public {
        _upgrade();
        uint256 nonce = registry.getSignatureNonce(leafIndex);
        bytes memory signature = _signRecovery(nonce, AGENT_KEY);

        vm.expectRevert(abi.encodeWithSelector(IWorldIDRegistryV3.InvalidRecoveryDeadline.selector, 0));
        _recover(nonce, signature);
    }

    function test_RevertWhen_GetRecoveryNonceForMissingAccount() public {
        _upgrade();
        vm.expectRevert(abi.encodeWithSelector(IWorldIDRegistry.AccountDoesNotExist.selector, uint64(0)));
        registry.getRecoveryNonce(0);
        uint64 missing = leafIndex + 1;
        vm.expectRevert(abi.encodeWithSelector(IWorldIDRegistry.AccountDoesNotExist.selector, missing));
        registry.getRecoveryNonce(missing);
    }

    ////////////////////////////////////////////////////////////
    //                Recovery Agent rotation                 //
    ////////////////////////////////////////////////////////////

    function test_RevertWhen_FormerAgentRecoversAfterRotation() public {
        _upgrade();
        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        bytes memory signature = _signRecovery(nonce, AGENT_KEY);

        _updateRecoveryAgent(otherAgent);
        vm.warp(block.timestamp + COOLDOWN);

        vm.expectRevert(IWorldIDRegistry.InvalidSignature.selector);
        _recover(nonce, signature);
    }

    function test_RecoveryAfterCompletedRotationAdvancesSequence() public {
        _upgrade();
        _updateRecoveryAgent(otherAgent);
        vm.warp(block.timestamp + COOLDOWN);

        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        bytes memory signature = _signRecovery(nonce, OTHER_AGENT_KEY);
        _recover(nonce, signature);

        assertEq(_sequence(registry.getRecoveryNonce(leafIndex)), _sequence(nonce) + 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                IWorldIDRegistryV3.InvalidRecoverySequence.selector, _sequence(nonce) + 1, _sequence(nonce)
            )
        );
        _recover(nonce, signature);
    }

    function test_Erc1271AgentRecovers() public {
        _upgrade();
        address wallet = address(new MockERC1271Wallet(otherAgent));
        _updateRecoveryAgent(wallet);
        vm.warp(block.timestamp + COOLDOWN);

        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        _recover(nonce, _signRecovery(nonce, OTHER_AGENT_KEY));
        assertTrue(registry.getPackedAccountData(recoveredAuthenticator) != 0);
    }

    function test_RevertedRotationKeepsSignatureValid() public {
        _upgrade();
        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        bytes memory signature = _signRecovery(nonce, AGENT_KEY);

        _updateRecoveryAgent(otherAgent);
        uint256 managementNonce = registry.getSignatureNonce(leafIndex);
        bytes memory revertSignature = _sign(
            registry.CANCEL_RECOVERY_AGENT_UPDATE_TYPEHASH(), abi.encode(leafIndex, managementNonce), MANAGER_KEY
        );
        registry.revertRecoveryAgentUpdate(leafIndex, revertSignature, managementNonce);
        vm.warp(block.timestamp + COOLDOWN);

        _recover(nonce, signature);
        assertTrue(registry.getPackedAccountData(recoveredAuthenticator) != 0);
    }

    function test_LegacyMigrationInsideWindowKeepsSignatureValid() public {
        _initiateLegacyRecoveryAgentUpdate(otherAgent);
        _upgrade();

        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        bytes memory signature = _signRecovery(nonce, AGENT_KEY);
        registry.migrateLegacyRecoveryAgentUpdate(leafIndex);

        assertEq(registry.getRecoveryNonce(leafIndex), nonce);
        _recover(nonce, signature);
        assertEq(registry.getRecoveryAgent(leafIndex), agent);
    }

    function test_RevertWhen_FormerAgentRecoversAfterLegacyMigration() public {
        _initiateLegacyRecoveryAgentUpdate(otherAgent);
        _upgrade();
        vm.warp(block.timestamp + COOLDOWN);

        uint256 nonce = registry.getRecoveryNonce(leafIndex);
        bytes memory signature = _signRecovery(nonce, AGENT_KEY);
        registry.migrateLegacyRecoveryAgentUpdate(leafIndex);

        assertEq(registry.getRecoveryAgent(leafIndex), otherAgent);
        vm.expectRevert(IWorldIDRegistry.InvalidSignature.selector);
        _recover(nonce, signature);
    }
}
