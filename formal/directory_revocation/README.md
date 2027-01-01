# Directory Revocation Model

A TLA+ model of what one replica still shows of a device whose access was removed: the peer directory with its reads in flight, the host's eviction, and the signaling region with its revocation sweep. TLC checks it, and Go tests hold it to the code.

## Property and Harm

A replica that keeps showing a removed device leaves it in the host's peers and lets it go on signaling, so removing access does not remove it. A key that moves to another device and stays under the old one gives the new holder the old device's rights. A late close that takes another stream with it cuts off a device that reconnected.

| Property | Kind | Meaning |
|---|---|---|
| `InvLocalRevocationAfterDrop` | invariant | Once a local withdrawal and its eviction have ended, the directory shows none of the device's keys until the store holds the device under that key again. |
| `InvKeyMoveEvictsOld` | invariant | Once a local enrollment and its eviction have ended, the directory shows neither the device's old key for it nor another device under its new key. |
| `InvRefreshDropsRemoved` | invariant | Once a refresh pass that started after a removal has applied its answer, and no read of the key is in flight, the directory does not show the removed device, unless a read failed or ran late and was not tried again. |
| `InvDisconnectClosesPendingAndAdmitted` | invariant | `Region.Disconnect` leaves no stream of the key open, whether it passed admission or not. |
| `InvLateCloseOnlySelf` | invariant | Closing a stream or removing a forwarder, the first time or again, changes no other stream and no other forwarder. |
| `InvSweepDisconnectsRevoked` | invariant | A sweep pass that starts after store reads stop failing closes every stream whose key has no lease and has left the directory, unless the lease comes back. |

Four witness configurations must be violated, which shows that the model reaches an invalidation of a read that already has a device to return, a refresh pass that owes a removal, a disconnect of a stream that is not yet admitted, and a late close of a stream whose key another stream holds.

## Tool and Commands

TLC v1.7.4, pinned in `scripts/verify-formal.sh`. From the repository root:

```sh
bash scripts/verify-formal.sh --model directory_revocation
go test -trimpath -count=1 -run '^TestDirectoryRevocation.*Table$' ./coordination/server ./coordination/signaling ./host
```

The script compares the fingerprint of the covered files, runs `LocalChange.cfg`, `DirectoryRevocation.cfg`, `RefreshRemoval.cfg` and `SignalingRegion.cfg` with their coverage and witness checks, prints the edges of `EdgeEnum.cfg` (`EdgeSpec` of `DirectoryRevocationEdges.tla`) and runs `TestDirectoryRevocationReplay` on them. TLC needs Java 11 or newer. The exit statuses are the script's.

The script does not run the three table tests. They hold the code to the committed tables, and the model composes its steps from those tables, so both must pass. Without `SHUNPIKE_FORMAL_GRAPH`, which the script sets, the replay test skips.

## Bounds

| Configuration | Steps | Devices | Keys | Streams | Forwarders |
|---|---|---|---|---|---|
| `LocalChange.cfg`, `EdgeEnum.cfg` | writes of other replicas, lookups, reads, invalidations, one local withdrawal or enrollment at a time | 2 | 2 | none | none |
| `DirectoryRevocation.cfg` | the same writes, and the directory's reloads, misses, failed and late reads, refresh passes, a recheck that removes nothing and a store delete with its eviction | 2 | 2 | none | none |
| `RefreshRemoval.cfg` | the steps of `DirectoryRevocation.cfg`, with the history of what refresh passes owe | 2 | 1 | none | none |
| `SignalingRegion.cfg` | streams, leases, sweep passes and forwarders | none | 2 | 2 | 2 |

The tables cover every local state of one key with two devices, every state of two streams on two keys, and every set of two forwarders. A third device, stream or forwarder, and a third key in `SignalingRegion.cfg`, would need new table rows and is not checked. Two keys are not shown to be enough in the other searches either, and nothing checks three. Lab searches of `LocalChange.cfg` and `DirectoryRevocation.cfg` with three keys did not end in 8 minutes: `LocalChange.cfg` had reached 19,007,410 distinct states with 11,285,522 still to explore, and `DirectoryRevocation.cfg` 7,965,355 with 4,764,510.

In the lab (Linux amd64, 4 CPUs, one TLC worker, 4 for `DirectoryRevocation.cfg`); the time is TLC's, and for `EdgeEnum.cfg` that of the replay:

| Configuration | States Generated | Distinct States | Depth | Time |
|---|---|---|---|---|
| `LocalChange.cfg` | 26,461,483 | 2,225,468 | 37 | 3 min 56 s |
| `DirectoryRevocation.cfg` | 89,793,703 | 4,282,718 | 28 | 6 min 35 s |
| `RefreshRemoval.cfg` | 59,447 | 4,346 | 17 | 2 s |
| `SignalingRegion.cfg` | 4,900,273 | 285,592 | 25 | 28 s |
| `EdgeEnum.cfg` | 1,716,793 | 78,036 | - | 19 s |

`InvRefreshDropsRemoved` is checked with one key, and `DirectoryRevocation.cfg` does not record what passes owe (`Owing = FALSE`), because the history of both keys together makes the search too long. Each directory rule reads and writes the state of one key, and the invariant names one key. What two keys do, seen from one of them, is therefore also a behavior of the one-key model: a step on the other key changes nothing, a write that moves a device away is a removal, and an eviction waiting for the other key only holds steps back. One search with both keys and that history, before it moved to `RefreshRemoval.cfg`, ended without a violation (6,963,628 distinct states, 27 min in the lab); its states and edges were not compared with those of one key.

## Trusted Assumptions

- A step is one critical section of `Directory.mu` or `Region.mu`, or one store call. A refresh pass's note of its entries and reads in flight and its store reads are one step, and the pass's own store reads succeed. A failed one keeps the entries it was read for.
- A refresh pass ends only after the reads it needs. The model does not state this; `TestDirectoryRefreshWaitsForEarlierReads` in `coordination/server` does.
- An enrolled device is registered: the replay writes the registration with the enrollment. An enrolled device that the directory cannot show is not modeled.
- A replica runs one enrollment change at a time. The code serializes them per device; changes of two devices at once are not modeled.
- One replica's directory is modeled. Other replicas act only through the store, and a directory never writes it.
- In the local configuration time stands still: no entry, miss or lease expires.
- A stream closed between its admission check and its registration still registers, and replaces the stream that holds its key. The model has this, and no property here forbids it.
- The stream `DialLocal` returns is not modeled.
- The forwarder registry is the fork's `derpserver`; its file is not covered, and `TestDirectoryRevocationRegionTable` fails if its rules change.

## Code Map

| Steps | Code |
|---|---|
| `Write`, `Remove` | `coordination/server/memory.go`: `PutDeviceReplacing`, `DeleteDeviceIf` |
| `Lookup`, `Reload`, `Land`, `Invalidate`, `Lapse` | `coordination/server/directory.go`: `Lookup`, `Reload`, `land`, `Invalidate` |
| `RefreshRead`, `RefreshCommit` | `coordination/server/directory.go`: `refresh`, `readAgain` |
| `Recheck` | `coordination/server/directory.go`: `Recheck`; `host/evict.go`: `WithdrawIf` |
| `WithdrawCall`, `WithdrawRead`, `WithdrawDelete` | `coordination/server/server.go`: `Withdraw`; `host/evict.go`: `Withdraw` |
| `EnrollCall`, `EnrollPut` | `coordination/server/server.go`: `Enroll`; `host/evict.go`: `Enroll`, `dropDevice` |
| `Evict`, `Drop` | `host/evict.go`: `evict`, `dropDevice`; `coordination/server/directory.go`: `Recheck` |
| `SOpen`, `SCheck`, `SRegister`, `SClose`, `SDisconnect` | `coordination/signaling/region.go`: `serve`, `admit`, `Close`, `Disconnect`; `coordination/signaling/websocket.go`: `ServeWebSocket` |
| `SAddForwarder`, `SRemoveForwarder` | `coordination/signaling/region.go`: `AddForwarder`, `RemoveForwarder` |
| `SweepStart`, `SweepRead`, `SweepDisconnect`, `SweepEnd` | `host/sweep.go`: `sweepRevoked` |

## How the Code Is Tied

**Step tables.** The model states no local rule of its own. It composes its steps from the rows of three generated tables and asserts that each table is total over its domain.

| Table | Test | Rows |
|---|---|---|
| `coordination/server/testdata/directory_revocation_table.tla` | `TestDirectoryRevocationTable` | `Lookup`, `Reload`, `Invalidate` and `Recheck` on every local state of one key, `land` on those with a read in flight, and what a refresh pass does to the key when it starts and when it applies its answers |
| `coordination/server/testdata/directory_revocation_region_table.tla` | `TestDirectoryRevocationRegionTable` | register, close and disconnect on every state of two streams; add and remove on every set of two forwarders |
| `coordination/server/testdata/directory_revocation_sweep_table.tla` | `TestDirectoryRevocationSweepTable` | one sweep pass on one key |

Each test compares what the code does with the committed file. To write the files again, add `-update-directory_revocation-table`.

**Edge replay.** `TestDirectoryRevocationReplay` reads every step TLC generates under `EdgeEnum.cfg` and makes each one on a real `Coordination` with no signaling and no `Host`, over the memory store inside `testing/synctest`. It reaches each source state from a new coordinator by the model's shortest path. It fails when a state lacks an edge for a call the test knows, and when the outcome or the next state differs.

| Model State | Read From |
|---|---|
| `store` | the memory store |
| `cache` | `Directory.entries` |
| `pend` | `Directory.pending`, and the answer of the store read the test holds |
| `op` | the store call the test holds, or the eviction waiting for the mutation lock |

The test holds each directory read after the store answers it, and each store call of a withdrawal or enrollment before it applies. It holds the mutation lock except while the model evicts. The keys and the reason of a waiting eviction are not read; what the eviction leaves is compared. The test refuses a field of `Directory`, its entries, its reads or `Coordination` that it does not list.

## Covered Code

- `coordination/server/directory.go`
- `coordination/server/memory.go`
- `coordination/server/server.go`
- `coordination/server/testdata/directory_revocation_region_table.tla`
- `coordination/server/testdata/directory_revocation_sweep_table.tla`
- `coordination/server/testdata/directory_revocation_table.tla`
- `coordination/signaling/region.go`
- `coordination/signaling/websocket.go`
- `host/evict.go`
- `host/sweep.go`

Fingerprint: 6427c42c52c062fac50035cda880c4e796ea3a0e7e7e79ddd4a0a73379c4159f
