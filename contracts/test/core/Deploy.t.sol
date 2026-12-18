// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Deploy} from "../../script/core/Deploy.s.sol";
import {WorldIDBase} from "../../src/core/abstract/WorldIDBase.sol";
import {WorldIDRegistry} from "../../src/core/WorldIDRegistry.sol";
import {WorldIDVerifier} from "../../src/core/WorldIDVerifier.sol";

contract CoreDeployHarness is Deploy {
    function deploy(string memory config, address broadcaster) external {
        vm.startBroadcast(broadcaster);
        _run(config);
        vm.stopBroadcast();
    }

    function proxies() external view returns (address[4] memory) {
        return
            [worldIDRegistryAddress, credentialSchemaIssuerRegistryAddress, rpRegistryAddress, worldIDVerifierAddress];
    }
}

contract CoreDeployTest is Test {
    CoreDeployHarness internal deployment;
    string internal config;
    address internal owner;
    address internal broadcaster;

    function setUp() public {
        deployment = new CoreDeployHarness();
        config = vm.readFile("script/core/config/local.json");
        owner = vm.parseJsonAddress(config, ".deployer");
        broadcaster = makeAddr("broadcaster");
        deployment.deploy(config, broadcaster);
    }

    function test_IdenticalDeploymentByAnotherSenderKeepsConfiguredOwner() public {
        address[4] memory original = deployment.proxies();
        deployment.deploy(config, owner);
        address[4] memory reused = deployment.proxies();
        for (uint256 i; i < original.length; ++i) {
            assertEq(reused[i], original[i]);
            WorldIDBase proxy = WorldIDBase(original[i]);
            assertEq(proxy.owner(), owner);
            assertEq(proxy.pendingOwner(), address(0));
            vm.expectRevert(abi.encodeWithSelector(OwnableUpgradeable.OwnableUnauthorizedAccount.selector, broadcaster));
            vm.prank(broadcaster);
            proxy.acceptOwnership();
        }
    }

    function test_ChangingOnlyOwnerChangesEveryProxyAddress() public {
        address[4] memory original = deployment.proxies();
        address implementation = deployment.worldIDRegistryImplAddress();
        deployment.deploy(_configWithOwner(broadcaster), broadcaster);
        address[4] memory changed = deployment.proxies();
        assertEq(deployment.worldIDRegistryImplAddress(), implementation);
        for (uint256 i; i < original.length; ++i) {
            assertNotEq(changed[i], original[i]);
            assertEq(WorldIDBase(original[i]).owner(), owner);
            assertEq(WorldIDBase(changed[i]).owner(), broadcaster);
        }
    }

    function test_RejectsZeroOwner() public {
        string memory invalidConfig = _configWithOwner(address(0));
        vm.expectRevert("Missing initial owner");
        deployment.deploy(invalidConfig, broadcaster);
    }

    function test_InitializersShareOneGuard() public {
        WorldIDRegistry registry = WorldIDRegistry(deployment.worldIDRegistryAddress());
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        registry.initialize(30, address(0), address(0), 0);
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        registry.initializeWithOwner(broadcaster, 30, address(0), address(0), 0);
    }

    function test_RejectsUnexpectedFactory() public {
        vm.etch(CREATE2_FACTORY, hex"00");
        vm.expectRevert("Unexpected CREATE2 factory");
        deployment.deploy(config, owner);
    }

    function test_RejectsUnexpectedProxyCode() public {
        vm.etch(deployment.worldIDRegistryAddress(), hex"00");
        vm.expectRevert("Unexpected proxy code");
        deployment.deploy(config, owner);
    }

    function test_RejectsUnexpectedImplementation() public {
        vm.store(deployment.worldIDRegistryAddress(), ERC1967Utils.IMPLEMENTATION_SLOT, bytes32(0));
        vm.expectRevert("Unexpected implementation");
        deployment.deploy(config, owner);
    }

    function test_RejectsPendingOwner() public {
        WorldIDBase registry = WorldIDBase(deployment.rpRegistryAddress());
        vm.prank(owner);
        registry.transferOwnership(broadcaster);
        vm.expectRevert("Unexpected pending owner");
        deployment.deploy(config, owner);
    }

    function test_RejectsChangedOwner() public {
        WorldIDBase registry = WorldIDBase(deployment.credentialSchemaIssuerRegistryAddress());
        vm.prank(owner);
        registry.transferOwnership(broadcaster);
        vm.prank(broadcaster);
        registry.acceptOwnership();
        vm.expectRevert("Unexpected owner");
        deployment.deploy(config, owner);
    }

    function test_RejectsChangedFees() public {
        WorldIDBase registry = WorldIDBase(deployment.worldIDRegistryAddress());
        vm.prank(owner);
        registry.setRegistrationFee(1);
        vm.expectRevert("Unexpected registration fee");
        deployment.deploy(config, owner);
    }

    function test_RejectsChangedRegistryDefaults() public {
        WorldIDRegistry registry = WorldIDRegistry(deployment.worldIDRegistryAddress());
        vm.prank(owner);
        registry.setRootValidityWindow(2 hours);
        vm.expectRevert("Unexpected root validity window");
        deployment.deploy(config, owner);
    }

    function test_RejectsChangedVerifierConfig() public {
        WorldIDVerifier verifier = WorldIDVerifier(deployment.worldIDVerifierAddress());
        vm.prank(owner);
        verifier.updateMinExpirationThreshold(1);
        vm.expectRevert("Unexpected expiration threshold");
        deployment.deploy(config, owner);
    }

    function _configWithOwner(address newOwner) internal returns (string memory) {
        vm.serializeJson("config", config);
        return vm.serializeAddress("config", "deployer", newOwner);
    }
}
