// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";
import {IWorldIDRegistryV3} from "../../src/core/interfaces/IWorldIDRegistryV3.sol";

/// @notice Relay signed enrollments to the configured registry.
contract CreateAccountScript is Script {
    function run(IWorldIDRegistryV3.Enrollment[] calldata enrollments) public {
        IWorldIDRegistryV3 registry = IWorldIDRegistryV3(vm.envAddress("WORLD_ID_REGISTRY"));
        vm.startBroadcast();
        registry.createAccounts(enrollments);
        vm.stopBroadcast();
    }
}
