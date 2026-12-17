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

### Signed account creation in WorldIDRegistryV3

Use `createAccounts` for one or more enrollments. Both unsigned selectors revert. Each management key signs the same EIP-712 message under the existing WorldIDRegistry 1.0 domain for the target chain and proxy.

```solidity
CreateAccount(address recoveryAddress,address[] authenticatorAddresses,uint256[] authenticatorPubkeys,uint256 offchainSignerCommitment,uint64 validUntil)
```

Use the zero address for no recovery agent. The ordered arrays specify the slots. Provide one ECDSA signature per management address in that order. Sign a short deadline in Unix seconds. The SDK uses one hour. The gateway requires enough remaining time for queueing and transaction inclusion. A new deadline requires new signatures. The registry consumes the digest once, even if recovery later releases the address. Reuse an identical request for retries. Each enrollment is independent of its relayer and position in a batch.

#### Rollout

1. Deploy the indexer with `POST /enrollment` and confirm creation events are available from the beginning of registry history. Ensure both the direct and OHTTP paths can reach the endpoint. Recovered accounts require an archive RPC that supports canonical block hash queries for the effective agent at recovery. Missing history prevents onboarding.
2. Roll out the gateway version that supports V3 in the currently deployed registry mode. Release signing clients and WalletKit before switching the registry. Older clients cannot register after the switch. Existing V1 and V2 contracts still accept unsigned calls until upgraded.
3. Drain pending creations. For existing V2 proxies, upgrade to V3 with empty initialization data, retaining the proxy address and storage. For new chains the deployment script installs V3 directly. Set `REGISTRY_VERSION=v3` on all gateways before resuming creation. There is no unsigned fallback in V3 mode.
4. Verify a signed enrollment, rejection of unsigned requests, and enrollment lookup before reopening onboarding. An unexpected historical recovery address or key set needs investigation. Do not retry a verification failure as a missing account.

The HTTP request to `POST /create-account` includes `authorization` with a hex `valid_until` and an ordered array of hex `signatures`. A successful registration preserves the existing `AccountCreated` event format. The indexer returns the original event fields and current slots in one snapshot so later recovery-agent updates or added authenticators do not change the original enrollment. Clients that support replacement seeds can also verify the latest recovery against a separately pinned recovery agent.

TODO: Coordinate incoming key approval for device insertion and recovery with the pairing and recovery clients. V3 changes account creation only. These operations still use their existing authorizations.
