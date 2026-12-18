# World ID Protocol Contracts

All World ID Protocol Contracts are designed explicitly to operate from behind a proxy contract to allow upgrades. There are a few important implementation considerations:

- Updates to any contract are made by creating a new contract with a `V{number}` suffix which inherits from the previous version (e.g. `WorldIDRegistryV2.sol`). This keeps explicit versioning for contract upgrades and makes it easy to understand what each version changed. It also helps prevent accidental storage clases.
  - [An example](https://github.com/worldcoin/world-id-contracts/blob/main/src/WorldIDIdentityManagerImplV2.sol) of this can be found in the previous version of the World ID Protocol (3.0).
- All functions that are less access-restricted than `private` should be marked `virtual` in order to enable the fixing of bugs in the existing interface. This allows overriding the functions in future updates.
- Generally all variables/members should be marked `internal` and variables that should be public expose instead a getter method annotated with the `onlyProxy` and `onlyInitialized`. This ensures that variables are only read from the proxy, avoiding potential pitfalls.
- All variables/members functions that are less access-restricted than `private` should be marked `internal` so they can be accessed in new versions of the contracts.
- Any function that reads from or modifies state (i.e. is not marked `pure`) must be annotated with the `onlyProxy` modifier. This ensures that it can only be called when it has access to the data in the proxy, otherwise results are likely to be nonsensical.
- Ensure that all newly-added functionality is carefully access controlled using `onlyOwner`, or a more granular access mechanism as appropriate.
- Do not assign any contract-level variables at the definition site unless they are `constant`.
- Initialization and ownership management are not protected behind `onlyProxy` intentionally. This ensures that the contract can safely be disposed of after it is no longer used.

### Reproducing original V1 artifacts

The original V1 registry artifacts can be reproduced from commit `f387e0100f1f17414c13438059015c80cebe3977`, which is the latest main-branch commit before the current contract changes affected the exact V1 bytecode:

```bash
git checkout f387e0100f1f17414c13438059015c80cebe3977
cd contracts && forge build --contracts src/core/WorldIDRegistry.sol
```

### Deploying core proxies on a new chain

Set `deployer` in `script/core/config/<env>.json` to the intended initial owner of all four proxies. The broadcaster pays for deployment and can be a different account. Confirm that the chain has Foundry's standard CREATE2 factory at `0x4e59b44847b379578588920cA78FbF26c0B4956C`.

Run `just core-deploy-dry-run <env>` and review the owner and predicted addresses before broadcasting. The script calls `initializeWithOwner` in each proxy constructor. Changing the owner changes the CREATE2 address even with the same salt. Recompute any preselected addresses before deploying. The original `initialize` functions still assign ownership to their caller and are intended for direct deployments.

If a deployment is interrupted, rerun with the same build, configuration and salts. The script checks the proxy bytecode, implementation, owner, pending owner and initial settings before reuse. Investigate any mismatch before proceeding. A dry run leaves deployment files untouched. A broadcast records both the broadcaster (`deployer`) and `initialOwner` in the deployment file.

This script bootstraps new chains. Existing deployments need no migration or ownership transfer.
