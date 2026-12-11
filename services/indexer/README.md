# World ID Indexer

The World ID Indexer indexes Account Registry events from the World ID Protocol into a PostgreSQL database and maintains an in-memory Merkle tree used to serve inclusion proofs.

## Architecture

### Run Modes

The indexer supports three run modes, selected via the `RUN_MODE` environment variable:

- **`both`** (default) — runs the indexer and HTTP server in the same process, sharing the same DB and tree
- **`indexer`** / **`indexer-only`** — only streams and indexes chain events, no HTTP server
- **`http`** / **`http-only`** — only serves the HTTP API; relies on a separate indexer process writing to DB and polls DB periodically to sync the tree

### Event Processing

The indexer connects to the chain via HTTP RPC. On startup it backfills from the last indexed block (or `START_BLOCK` if the DB is empty), then continues with periodic HTTP polling for new events.

Events are processed through `EventsCommitter`, which:

1. Buffers incoming `AccountCreated`, `AccountUpdated`, `AuthenticatorInserted`, `AuthenticatorRemoved`, and `AccountRecovered` events in memory.
2. On each `RootRecorded` event, simulates the resulting Merkle root and verifies it matches the on-chain value, then commits the buffered batch atomically to PostgreSQL, and finally applies the leaf changes to the in-memory Merkle tree.
3. The tree is only mutated after a successful DB commit; a root mismatch aborts without touching the tree.

### In-Memory Merkle Tree

The Merkle tree is a `CascadingMerkleTree` using the Poseidon2 hash function backed by a memory-mapped file (`TREE_CACHE_FILE`). The mmap backing means the tree persists across restarts without a full DB replay.

On startup:

- If the mmap file exists, the tree is restored from it and its root is matched to the latest corresponding `RootRecorded` event. Only subsequent events are replayed, through the latest recorded root in a repeatable-read DB snapshot. Unchanged leaves are skipped, and the final tree root must match that boundary before serving. A restore or validation failure deletes the cache and exits; the next startup rebuilds.
- If no mmap file exists, the tree and its sync cursor are built from a consistent snapshot of the accounts and events tables.

During normal indexing, the tree is wrapped in a `VersionedTreeState` that records a per-leaf change history bounded by `TREE_MAX_BLOCK_AGE` blocks. This history is used for in-memory rollbacks on reorg.

In `HttpOnly` mode the tree is not versioned; instead a background loop polls the DB at `DB_POLL_INTERVAL_SECS` and incrementally syncs new events into the tree.

### HTTP API

The HTTP server serves inclusion proofs for public keys. It is backed by the shared DB and in-memory tree.

`POST /verify` verifies a Groth16 proof by calling `WorldIDVerifier`. `POST /verify/provekit` verifies a Noir OPRF Nullifier Proof off-chain with ProveKit, after the same checks `WorldIDVerifier` makes: a valid root, the registered Issuer key and RP OPRF key, and the expiration threshold, read with one Multicall3 call at the latest block from the registries `VERIFIER_ADDRESS` uses, against the block timestamp. It needs Multicall3 at its canonical address, which World Chain predeploys; startup fails without it. Either route can be turned off; a disabled route answers `404`. An optional periodic sanity check (`SANITY_CHECK_INTERVAL_SECS`) calls `isValidRoot` on the registry contract to verify the in-memory root is still valid on-chain.

### Billing Contract

With `BILLING_ADDRESS` set, the indexer modes also sync the WIP-107 Billing Contract's `BilledRpUpdated` events from `BILLING_START_BLOCK`, and the HTTP modes serve the billed RPs at `GET /billing/billed-rps`:

```json
{ "chain_id": 480, "billing_contract": "0x…", "block_number": 23001234, "synced_at": 1794412358, "billed_rp_ids": ["rp_000000000000002a"] }
```

`block_number` is the last block synced and `synced_at` its timestamp, so a stuck RPC or chain shows up as an aging `synced_at`. The endpoint answers `503 billing_not_synced` until the sync has caught up, during the initial backfill and while resyncing after a reorganization, and `503 billing_sync_stale` once `synced_at` is older than `BILLING_MAX_SYNC_AGE_SECS`; this is an explicit degraded mode of this endpoint only, so `/health` and the rest of the API are unaffected. Without `BILLING_ADDRESS` it answers `404`.

The sync runs on its own checkpoint (`billing_sync_checkpoints`), independent of the registry pipeline: billing events carry no Merkle root to commit against. Events are stored append-only in `billed_rp_events`, and an RP's status is its latest event.

- Logs are read only `BILLING_CONFIRMATIONS` blocks below the head, so an RPC node behind the provider's fallback that lags slightly still has them. The fallback may answer the log and block calls from different nodes, so every log's block hash is checked against the canonical one; a node on another fork that leaves a log out goes unnoticed, which the confirmations make unlikely.
- Each step first re-reads the checkpoint block's hash. If it changed, the events of the last 256 blocks below the lower of the checkpoint and the head (all of them, if the start block is that recent) are deleted and synced again, in process, and the endpoint answers `503` until the resync has caught up. A checkpoint block the RPC does not have is retried rather than rewound: the node may lag, and a chain that really got shorter shows a different hash once it grows past it.
- A changed `BILLING_START_BLOCK`, or an RPC on another chain, restarts the sync from scratch.
- RPC and database failures are retried with exponential backoff and jitter, and counted in `billing.sync_errors`; `billing.synced_block` and `billing.reorgs` track progress.

The HTTP modes also serve an RP's capacity in one billing period at `GET /billing/capacity?rp_id=rp_000000000000002a&period_start=1796126400`, read live from `getPeriodCapacity` at the latest block, so it does not depend on the sync:

```json
{ "chain_id": 480, "billing_contract": "0x…", "block_number": 23001234, "rp_id": "rp_000000000000002a", "period_start": 1796126400, "capacity": 3, "registered_count": 1 }
```

Authenticators read it to choose the period they register in, since one RP request authorizes only one billing query (WIP-107 §4.6). A `period_start` that is not 00:00:00 AoE on a month's first day answers `400 invalid_billing_period`; without `BILLING_ADDRESS` the endpoint answers `404`, and an RPC failure `500`.

### Reorg Handling

Reorgs are detected during batch commit in two ways:

1. **Block hash conflict** — an event with the same `(block_number, log_index)` already exists in the DB but with a different `block_hash` or `tx_hash`.
2. **Root mismatch** — the simulated root for the batch does not match the `RootRecorded` value in that batch (checked before commit; the tree is not modified).

When either condition is detected, `rollback_to_last_valid_root` is called. It walks backwards through `RootRecorded` events in the DB (newest first) and for each one queries the chain to verify that a log at the same block and log index still exists with the same root value. The first event that passes this check becomes the rollback target. The rollback then:

1. Deletes all DB events after the target event.
2. Re-applies the remaining events for any affected leaves to restore the `accounts` table to a consistent state.
3. Rolls back the in-memory `VersionedTreeState` by replaying per-leaf history in reverse.

After a successful rollback, `process_registry_events` returns a `ReorgDetected` error, which propagates up and terminates the process. **A restart is required.** On restart the indexer follows the normal startup procedure:

1. The tree is re-initialized from the mmap cache and events after its recorded root are replayed. The mmap is updated in place, so interruption during leaf updates can leave an intermediate state; if its root is absent from the rolled-back DB, the cache is rejected and the next startup rebuilds.
2. The indexer backfills from the last DB block forward, re-fetching the blocks that were removed by the rollback.

This restart-on-reorg pattern — detect, rollback state, exit cleanly, re-initialize on restart — has been used across multiple World ID Protocol services in the past. The alternative of recovering in-process adds significant complexity and is error-prone when in-flight state (buffered events, stream cursors, tree snapshots) is partially corrupted by the reorg. Also reorgs on World Chain are quite rare.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | required | PostgreSQL connection string |
| `RPC_URL` | required | HTTP RPC endpoint |
| `REGISTRY_ADDRESS` | required | `AccountRegistry` contract address |
| `VERIFIER_ADDRESS` | required in HTTP modes | Initialized `WorldIDVerifier` proxy address; must reference `REGISTRY_ADDRESS` |
| `TREE_CACHE_FILE` | required | Path to mmap-backed tree cache file |
| `RUN_MODE` | `both` | `both`, `indexer`, or `http` |
| `START_BLOCK` | `0` | Block to start indexing from if DB is empty |
| `BATCH_SIZE` | `64` | Blocks per RPC batch during sync |
| `BLOCKCHAIN_POLL_INTERVAL_MS` | `1000` | Milliseconds between HTTP polls for new events |
| `TREE_DEPTH` | `30` | Merkle tree depth |
| `TREE_MAX_BLOCK_AGE` | `1000` | Blocks of per-leaf history kept for rollback |
| `HTTP_ADDR` | `0.0.0.0:8080` | Address for the HTTP server |
| `DB_POLL_INTERVAL_SECS` | `1` | DB poll interval in `HttpOnly` mode |
| `REQUEST_TIMEOUT_SECS` | `10` | HTTP request timeout |
| `SANITY_CHECK_INTERVAL_SECS` | unset | Interval for root sanity check; disabled if unset or `0` |
| `GROTH16_VERIFY_ENABLED` | `true` | Serve `/verify`, which verifies Groth16 proofs through `VERIFIER_ADDRESS` |
| `PROVEKIT_VERIFY_ENABLED` | `true` | Serve `/verify/provekit`, which verifies Noir OPRF Nullifier Proofs (UNAUDITED) with ProveKit |
| `MAX_CONCURRENT_PROVEKIT_VERIFICATIONS` | CPU count | ProveKit verifications in flight at once, from the chain read until the CPU-bound check ends; further requests get `503` with `Retry-After: 1` |
| `ENVIRONMENT` | `development` | `production`, `staging`, or `development` |
| `BILLING_ADDRESS` | unset | WIP-107 Billing Contract proxy to sync and serve at `/billing/billed-rps`; billing is not indexed if unset |
| `BILLING_START_BLOCK` | required with `BILLING_ADDRESS` | Block to start syncing the Billing Contract from, e.g. its deployment block |
| `BILLING_CONFIRMATIONS` | `5` | Blocks below the head the billing sync stays |
| `BILLING_POLL_INTERVAL_SECS` | `10` | Seconds between billing syncs once current |
| `BILLING_MAX_SYNC_AGE_SECS` | `300` | Age of the synced block after which `/billing/billed-rps` answers `503`; must exceed the poll interval |

## Developing Locally

1. Set up your environment variables:

```
cp .env.example .env
```

2. Run Postgres (e.g. through Docker):

```
docker compose -f services/docker-compose.yml up
```
