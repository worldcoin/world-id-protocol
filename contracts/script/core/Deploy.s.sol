// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {Script, console2} from "forge-std/Script.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {WorldIDBase} from "../../src/core/abstract/WorldIDBase.sol";
import {WorldIDRegistryV3} from "../../src/core/WorldIDRegistryV3.sol";
import {WorldIDRegistry} from "../../src/core/WorldIDRegistry.sol";
import {CredentialSchemaIssuerRegistry} from "../../src/core/CredentialSchemaIssuerRegistry.sol";
import {RpRegistry} from "../../src/core/RpRegistry.sol";
import {WorldIDVerifier} from "../../src/core/WorldIDVerifier.sol";
import {Verifier} from "../../src/core/Verifier.sol";

/// @title Deploy
/// @notice Bootstraps and deploys all World ID contracts for a given environment.
contract Deploy is Script {
    address public worldIDRegistryAddress;
    address public credentialSchemaIssuerRegistryAddress;
    address public rpRegistryAddress;
    address public worldIDVerifierAddress;
    address public verifierAddress;

    address public worldIDRegistryImplAddress;
    address public credentialSchemaIssuerRegistryImplAddress;
    address public rpRegistryImplAddress;
    address public worldIDVerifierImplAddress;

    // Foundry sends salted deployments through the deterministic deployment proxy at CREATE2_FACTORY.
    bytes32 internal constant FACTORY_CODE_HASH = 0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989;

    /// @notice Deploy core contracts with the configured deployer as the initial owner.
    function run(string calldata env) public {
        string memory config = _loadConfig(env);
        vm.startBroadcast();
        _run(config);
        vm.stopBroadcast();

        if (vm.isContext(VmSafe.ForgeContext.ScriptBroadcast) || vm.isContext(VmSafe.ForgeContext.ScriptResume)) {
            _writeDeployment(env);
        }
    }

    function _run(string memory config) internal virtual {
        require(CREATE2_FACTORY.codehash == FACTORY_CODE_HASH, "Unexpected CREATE2 factory");
        address initialOwner = vm.parseJsonAddress(config, ".deployer");
        require(initialOwner != address(0), "Missing initial owner");
        console2.log("Initial owner:", initialOwner);
        deployWorldIdRegistry(config, initialOwner);
        deployCredentialSchemaIssuerRegistry(config, initialOwner);
        deployRpRegistry(config, initialOwner);
        deployWorldIdVerifier(config, initialOwner);
    }

    /// @notice Returns a salt, preferring the environment variable if set over the JSON config value.
    /// @param config The raw JSON config string.
    /// @param key    The key under `.salts` in the config (e.g. "worldIDRegistry").
    /// @param envVar The env var name to check first (e.g. "SALT_WORLD_ID_REGISTRY").
    function _getSalt(string memory config, string memory key, string memory envVar) internal view returns (bytes32) {
        return vm.envOr(envVar, vm.parseJsonBytes32(config, string.concat(".salts.", key)));
    }

    function deployWorldIdRegistry(string memory config, address initialOwner) internal {
        uint256 treeDepth = vm.parseJsonUint(config, ".worldIDRegistry.treeDepth");
        address feeRecipient = vm.parseJsonAddress(config, ".worldIDRegistry.feeRecipient");
        address feeToken = vm.parseJsonAddress(config, ".worldIDRegistry.feeToken");
        uint256 registrationFee = vm.parseJsonUint(config, ".worldIDRegistry.registrationFee");
        bytes32 salt = _getSalt(config, "worldIDRegistry", "SALT_WORLD_ID_REGISTRY");

        console2.log("--- WorldIDRegistry ---");
        console2.log("  tree depth:       ", treeDepth);
        console2.log("  fee recipient:    ", feeRecipient);
        console2.log("  fee token:        ", feeToken);
        console2.log("  registration fee: ", registrationFee);
        console2.log("  proxy salt:       ");
        console2.logBytes32(salt);

        bytes32 implSalt = bytes32(uint256(3));
        worldIDRegistryImplAddress = vm.computeCreate2Address(implSalt, keccak256(type(WorldIDRegistryV3).creationCode));
        if (worldIDRegistryImplAddress.code.length == 0) {
            require(
                address(new WorldIDRegistryV3{salt: implSalt}()) == worldIDRegistryImplAddress,
                "Unexpected implementation address"
            );
        }
        bytes memory initData = abi.encodeCall(
            WorldIDRegistry.initializeWithOwner, (initialOwner, treeDepth, feeRecipient, feeToken, registrationFee)
        );
        worldIDRegistryAddress = _deployProxy(salt, worldIDRegistryImplAddress, initData, initialOwner);
        _checkFees(worldIDRegistryAddress, feeRecipient, feeToken, registrationFee);
        WorldIDRegistry registry = WorldIDRegistry(worldIDRegistryAddress);
        require(registry.getTreeDepth() == treeDepth, "Unexpected tree depth");
        require(registry.getMaxAuthenticators() == 7, "Unexpected authenticator limit");
        require(registry.getRootValidityWindow() == 1 hours, "Unexpected root validity window");
        require(registry.getRecoveryAgentUpdateCooldown() == 14 days, "Unexpected recovery cooldown");
    }

    function deployCredentialSchemaIssuerRegistry(string memory config, address initialOwner) internal {
        address feeRecipient = vm.parseJsonAddress(config, ".credentialSchemaIssuerRegistry.feeRecipient");
        address feeToken = vm.parseJsonAddress(config, ".credentialSchemaIssuerRegistry.feeToken");
        uint256 registrationFee = vm.parseJsonUint(config, ".credentialSchemaIssuerRegistry.registrationFee");
        address oprfKeyRegistryAddress = vm.parseJsonAddress(config, ".externalDependencies.oprfKeyRegistry");
        bytes32 salt = _getSalt(config, "credentialSchemaIssuerRegistry", "SALT_CREDENTIAL_SCHEMA_ISSUER_REGISTRY");

        console2.log("--- CredentialSchemaIssuerRegistry ---");
        console2.log("  fee recipient:    ", feeRecipient);
        console2.log("  fee token:        ", feeToken);
        console2.log("  registration fee: ", registrationFee);
        console2.log("  oprf key registry:", oprfKeyRegistryAddress);
        console2.log("  proxy salt:       ");
        console2.logBytes32(salt);

        bytes32 implSalt = bytes32(uint256(1));
        credentialSchemaIssuerRegistryImplAddress =
            vm.computeCreate2Address(implSalt, keccak256(type(CredentialSchemaIssuerRegistry).creationCode));
        if (credentialSchemaIssuerRegistryImplAddress.code.length == 0) {
            require(
                address(new CredentialSchemaIssuerRegistry{salt: implSalt}())
                    == credentialSchemaIssuerRegistryImplAddress,
                "Unexpected implementation address"
            );
        }
        bytes memory initData = abi.encodeCall(
            CredentialSchemaIssuerRegistry.initializeWithOwner,
            (initialOwner, feeRecipient, feeToken, registrationFee, oprfKeyRegistryAddress)
        );
        credentialSchemaIssuerRegistryAddress =
            _deployProxy(salt, credentialSchemaIssuerRegistryImplAddress, initData, initialOwner);
        _checkFees(credentialSchemaIssuerRegistryAddress, feeRecipient, feeToken, registrationFee);
        require(
            CredentialSchemaIssuerRegistry(credentialSchemaIssuerRegistryAddress).getOprfKeyRegistry()
                == oprfKeyRegistryAddress,
            "Unexpected issuer OPRF registry"
        );
    }

    function deployRpRegistry(string memory config, address initialOwner) internal {
        address feeRecipient = vm.parseJsonAddress(config, ".rpRegistry.feeRecipient");
        address feeToken = vm.parseJsonAddress(config, ".rpRegistry.feeToken");
        uint256 registrationFee = vm.parseJsonUint(config, ".rpRegistry.registrationFee");
        address oprfKeyRegistryAddress = vm.parseJsonAddress(config, ".externalDependencies.oprfKeyRegistry");
        bytes32 salt = _getSalt(config, "rpRegistry", "SALT_RP_REGISTRY");

        console2.log("--- RpRegistry ---");
        console2.log("  fee recipient:    ", feeRecipient);
        console2.log("  fee token:        ", feeToken);
        console2.log("  registration fee: ", registrationFee);
        console2.log("  oprf key registry:", oprfKeyRegistryAddress);
        console2.log("  proxy salt:       ");
        console2.logBytes32(salt);

        bytes32 implSalt = bytes32(uint256(1));
        rpRegistryImplAddress = vm.computeCreate2Address(implSalt, keccak256(type(RpRegistry).creationCode));
        if (rpRegistryImplAddress.code.length == 0) {
            require(
                address(new RpRegistry{salt: implSalt}()) == rpRegistryImplAddress, "Unexpected implementation address"
            );
        }
        bytes memory initData = abi.encodeCall(
            RpRegistry.initializeWithOwner,
            (initialOwner, feeRecipient, feeToken, registrationFee, oprfKeyRegistryAddress)
        );
        rpRegistryAddress = _deployProxy(salt, rpRegistryImplAddress, initData, initialOwner);
        _checkFees(rpRegistryAddress, feeRecipient, feeToken, registrationFee);
        require(
            RpRegistry(rpRegistryAddress).getOprfKeyRegistry() == oprfKeyRegistryAddress, "Unexpected RP OPRF registry"
        );
    }

    function deployWorldIdVerifier(string memory config, address initialOwner) internal {
        address oprfKeyRegistryAddress = vm.parseJsonAddress(config, ".externalDependencies.oprfKeyRegistry");
        uint64 minExpirationThreshold =
            SafeCast.toUint64(vm.parseJsonUint(config, ".worldIDVerifier.minExpirationThreshold"));
        bytes32 verifierSalt = _getSalt(config, "verifier", "SALT_VERIFIER");
        bytes32 salt = _getSalt(config, "worldIDVerifier", "SALT_WORLD_ID_VERIFIER");

        console2.log("--- Verifier ---");
        console2.log("  salt:             ");
        console2.logBytes32(verifierSalt);
        verifierAddress = vm.computeCreate2Address(verifierSalt, keccak256(type(Verifier).creationCode));
        if (verifierAddress.code.length == 0) {
            require(address(new Verifier{salt: verifierSalt}()) == verifierAddress, "Unexpected verifier address");
        }
        console2.log("  address:          ", verifierAddress);

        console2.log("--- WorldIDVerifier ---");
        console2.log("  credential schema issuer registry:", credentialSchemaIssuerRegistryAddress);
        console2.log("  world id registry:", worldIDRegistryAddress);
        console2.log("  oprf key registry:", oprfKeyRegistryAddress);
        console2.log("  verifier:         ", verifierAddress);
        console2.log("  min expiration threshold:", minExpirationThreshold);
        console2.log("  proxy salt:       ");
        console2.logBytes32(salt);

        bytes32 implSalt = bytes32(uint256(1));
        worldIDVerifierImplAddress = vm.computeCreate2Address(implSalt, keccak256(type(WorldIDVerifier).creationCode));
        if (worldIDVerifierImplAddress.code.length == 0) {
            require(
                address(new WorldIDVerifier{salt: implSalt}()) == worldIDVerifierImplAddress,
                "Unexpected implementation address"
            );
        }
        bytes memory initData = abi.encodeCall(
            WorldIDVerifier.initializeWithOwner,
            (
                initialOwner,
                credentialSchemaIssuerRegistryAddress,
                worldIDRegistryAddress,
                oprfKeyRegistryAddress,
                verifierAddress,
                minExpirationThreshold
            )
        );
        worldIDVerifierAddress = _deployProxy(salt, worldIDVerifierImplAddress, initData, initialOwner);
        _checkFees(worldIDVerifierAddress, address(0), address(0), 0);
        WorldIDVerifier verifier = WorldIDVerifier(worldIDVerifierAddress);
        require(
            verifier.getCredentialSchemaIssuerRegistry() == credentialSchemaIssuerRegistryAddress,
            "Unexpected issuer registry"
        );
        require(verifier.getWorldIDRegistry() == worldIDRegistryAddress, "Unexpected World ID registry");
        require(
            verifier.getTreeDepth() == WorldIDRegistry(worldIDRegistryAddress).getTreeDepth(),
            "Unexpected verifier tree depth"
        );
        require(verifier.getOprfKeyRegistry() == oprfKeyRegistryAddress, "Unexpected verifier OPRF registry");
        require(verifier.getVerifier() == verifierAddress, "Unexpected verifier");
        require(verifier.getMinExpirationThreshold() == minExpirationThreshold, "Unexpected expiration threshold");
    }

    function _deployProxy(bytes32 salt, address implementation, bytes memory initData, address initialOwner)
        internal
        returns (address proxy)
    {
        bytes32 initCodeHash =
            keccak256(abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(implementation, initData)));
        proxy = vm.computeCreate2Address(salt, initCodeHash);
        console2.log("  implementation:   ", implementation);
        console2.log("  proxy init code hash:");
        console2.logBytes32(initCodeHash);
        console2.log("  proxy:            ", proxy);

        if (proxy.code.length == 0) {
            require(
                address(new ERC1967Proxy{salt: salt}(implementation, initData)) == proxy, "Unexpected proxy address"
            );
        }

        require(proxy.codehash == keccak256(type(ERC1967Proxy).runtimeCode), "Unexpected proxy code");
        require(
            vm.load(proxy, ERC1967Utils.IMPLEMENTATION_SLOT) == bytes32(uint256(uint160(implementation))),
            "Unexpected implementation"
        );
        require(WorldIDBase(proxy).owner() == initialOwner, "Unexpected owner");
        require(WorldIDBase(proxy).pendingOwner() == address(0), "Unexpected pending owner");
    }

    function _checkFees(address proxy, address recipient, address token, uint256 fee) internal view {
        WorldIDBase registry = WorldIDBase(proxy);
        require(registry.getFeeRecipient() == recipient, "Unexpected fee recipient");
        require(registry.getFeeToken() == token, "Unexpected fee token");
        require(registry.getRegistrationFee() == fee, "Unexpected registration fee");
    }

    /// @notice Loads a JSON config file for the given environment.
    /// @param env The environment name (e.g. "local", "staging", "production").
    /// @return json The raw JSON string contents of the config file.
    function _loadConfig(string memory env) internal view returns (string memory json) {
        string memory path = string.concat("script/core/config/", env, ".json");
        json = vm.readFile(path);
    }

    function _writeDeployment(string memory env) internal {
        // WorldIDRegistry
        string memory worldIdReg = "worldIDRegistry";
        vm.serializeAddress(worldIdReg, "implementation", worldIDRegistryImplAddress);
        string memory worldIdRegJson = vm.serializeAddress(worldIdReg, "proxy", worldIDRegistryAddress);

        // CredentialSchemaIssuerRegistry
        string memory csir = "credentialSchemaIssuerRegistry";
        vm.serializeAddress(csir, "implementation", credentialSchemaIssuerRegistryImplAddress);
        string memory csirJson = vm.serializeAddress(csir, "proxy", credentialSchemaIssuerRegistryAddress);

        // RpRegistry
        string memory rp = "rpRegistry";
        vm.serializeAddress(rp, "implementation", rpRegistryImplAddress);
        string memory rpJson = vm.serializeAddress(rp, "proxy", rpRegistryAddress);

        // WorldIDVerifier
        string memory wiv = "worldIDVerifier";
        vm.serializeAddress(wiv, "implementation", worldIDVerifierImplAddress);
        string memory wivJson = vm.serializeAddress(wiv, "proxy", worldIDVerifierAddress);

        // Root object
        string memory root = "root";
        vm.serializeUint(root, "chainId", block.chainid);
        vm.serializeAddress(root, "deployer", msg.sender);
        vm.serializeAddress(root, "initialOwner", WorldIDBase(worldIDRegistryAddress).owner());
        vm.serializeUint(root, "timestamp", block.timestamp);
        vm.serializeString(root, "commitSha", vm.envOr("GIT_COMMIT", string("")));
        vm.serializeAddress(root, "verifier", verifierAddress);
        vm.serializeString(root, "worldIDRegistry", worldIdRegJson);
        vm.serializeString(root, "credentialSchemaIssuerRegistry", csirJson);
        vm.serializeString(root, "rpRegistry", rpJson);
        string memory json = vm.serializeString(root, "worldIDVerifier", wivJson);

        string memory path = string.concat("deployments/core/", env, ".json");
        vm.writeJson(json, path);
        console2.log("Deployment written to", path);
    }

    /// @notice Updates the WorldIDRegistry address on a deployed WorldIDVerifier proxy.
    /// @dev Usage: forge script script/core/Deploy.s.sol:Deploy --sig "updateWorldIDRegistry(address,address)" \
    ///     <VERIFIER_PROXY> <NEW_REGISTRY> --broadcast --private-key $PK --chain 480
    function updateWorldIDRegistry(address verifierProxy, address newWorldIDRegistry) public {
        console2.log("WorldIDVerifier proxy:", verifierProxy);
        console2.log("Current WorldIDRegistry:", WorldIDVerifier(verifierProxy).getWorldIDRegistry());
        console2.log("New WorldIDRegistry:", newWorldIDRegistry);

        vm.startBroadcast();
        WorldIDVerifier(verifierProxy).updateWorldIDRegistry(newWorldIDRegistry);
        vm.stopBroadcast();

        console2.log("Updated WorldIDRegistry to:", WorldIDVerifier(verifierProxy).getWorldIDRegistry());
    }
}
