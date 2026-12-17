# Direct-Path Publication Model

A TLA+ model of how the fork's magicsock publishes a peer's direct path to the engine, and what the engine shows from it. TLC checks it. The module is `PathPublication.tla`; `Pushed.cfg` is its one configuration.

## Property and Harm

The host application's HTTP/3 wrapper sets a request's remote address from the engine's `Path` answer and marks the request direct. A wrong answer means one of two harms:

- A request carries an address its peer never validated, or a direct class after the peer's lease, disco key or packet permit ended.
- A request is refused (HTTP 421) because the engine said "none" while magicsock held a valid path.

The model checks these properties:

| Property | Kind | Meaning |
|---|---|---|
| `AuthorizationNeverBypassed` | invariant | A live record implies a lease, an open engine and permit, and the record's disco key equal to the peer's. A stored record never names another key than the lease's. |
| `NoStaleRepublishAcrossPeerOrRebind` | invariant | `NoStaleAcrossRebind`: once `Engine.Rebind` returns, no record is from before its `magic.Rebind()` call, whenever the publication that stored it arrived. `NoStaleAcrossLease`: no record is from an earlier lease of the peer. `NoStaleOverwrite`: a live record is for the address of magicsock's latest trusted pong. |
| `NoFalseNone` | invariant | While one locked magicsock mutator takes the peer from one valid direct path to another (or the same), no read of that peer returns none. |
| `HoldNeverRevives` | action property | A hold push changes no record unless the record is live with the hold's address and key, and then only lowers `ValidUntil` to the exact minimum. It creates no record and advances neither `pushedAt` (and `lastPong`) nor `TimeToDirect`. |
| `StaleEndpointCannotClear` | action property | A publication from a removed endpoint instance never changes the replacement's record. |
| `EventualDirectVisibility` | action property and leads-to | An accepted trusted direct push is live at once, at its address and key. Every queued publication is delivered (fairness on each endpoint instance's `MsPublish`), and every trusted pong of an eligible peer queues one. |

## Tool and Command

TLC v1.7.4 from `https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar`, 2274532 bytes. `scripts/verify-formal.sh` downloads it, checks its size and sha256, and runs it with one worker, so a counterexample is the same every run. The pinned sha256 is `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88` (`TLC_SHA256` in the script); a mismatch is a FAULT. TLC prints `TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)` for it.

```sh
bash scripts/verify-formal.sh
```

Run it from any directory. TLC needs Java 11 or newer. Before it downloads anything, the script computes the fingerprint of the covered files (see Sync Commit and Fingerprint) and compares it with the one below. Exit status:

| Exit | Meaning |
|---|---|
| 0 | The fingerprint matches and TLC found no error (`Model checking completed. No error has been found.`). |
| 12 | TLC found an invariant violation; it names the invariant. |
| 13 | TLC found a property violation (an action property or a leads-to property); it names the property. |
| 2 | A FAULT of the script: no Java, a missing covered file, a jar that fails its pin. |
| 3 | The fingerprint differs from the recorded one. The message is `formal staleness: covered files changed since sync commit <sha> (expected <hash>, got <hash>); review diff, update model, run red-check, and update README.md`. TLC does not run. |

`bash scripts/verify-formal.sh --fingerprint` prints each covered file's sha256 and the `Fingerprint:` line to paste below. `bash scripts/verify-formal.sh --print-jar` downloads the jar and prints its size, sha256 and manifest, to re-pin it. A CI run takes about 2 minutes (the repository's CI runs it as its own job, `formal`; the fork's CI runs it as its own job, `shunpike-model`).

## Bounds

- 1 peer (`Peers = {p1}`), 2 addresses, 2 disco keys, two endpoint instances per peer (the removed one and its replacement), ticks 0 to 3.
- `TrustTicks = 2` stands for `trustUDPAddrDuration` (6.5 s); `LifeTicks = 1` stands for `confirmationLifetime` (1.5 s, `engine/confirm.go:30`). Only their order matters: the engine's bound is shorter.
- At most 3 environment events per run: SetPeers, Rebind (one per run), permit close, engine close.
- One tick is one clock for magicsock's monotonic time and the engine's wall time.

`Pushed.cfg` explores about 0.4 million distinct states (411,832) and takes about 2 minutes on one worker.

Modeled as the code does it:

- **Lock lifetimes.** A mutator that holds the Conn lock keeps it until its publication reaches the engine. While it waits, no second Conn-locked mutator starts and `ReSTUN` waits (`tailscale.com/wgengine/magicsock/magicsock.go:4008`). Endpoint-lock-only mutators block only their own endpoint. A queued publication can still reach the engine after any engine step that takes only `e.mu`, including `Engine.Rebind`'s second drop and `SetPeers`' first half.
- **A failed bind.** With `DirectPathRecovery` on, the fork's `Conn.Rebind` resets the endpoint states under the Conn lock whether or not the IPv4 bind succeeded (`ResetsOnRebind`; `magicsock.go:4230-4242`). Every earlier publication is delivered first, each endpoint publishes its clear, and each endpoint's freshness boundary moves to the new rebind count.
- **Ping epoch and freshness.** A pong carries the rebind count when its ping was sent (`sent`), and a publication carries it as its epoch. The endpoint keeps the rebind count at its last reset (`fe`, `freshAfter`), and the code drops a pong whose `sent` is below it (`endpoint.go:2262-2264`). A pong to a ping from before the reset therefore never reaches the engine, however late the old socket's reader delivers it.
- **Publication epoch.** A queued publication keeps the rebind count and the lease generation it began in, and the engine's record keeps them too.
- **Endpoint lifecycle.** An instance is unborn, alive or removed. A send error or CallMeMaybe reaches a removed instance (a caller kept its pointer) and never an unborn one.
- **Close.** `Engine.Close` takes `applyMu` (`engine/engine.go:311`), so it cannot run inside `SetPeers` or `Rebind`.

Out of scope, and why:

- Lock order itself. The model tags each mutator with the locks its code holds (`Locks`) and enforces what its holders exclude; the order `e.applyMu -> c.mu -> de.mu -> e.mu` is checked by the code comment (`engine/magicsock_options.go:63-69`) and review.
- The lease clock. A lease that ends is a SetPeers removal; readers check the lease time, so the instant between `Expires` and the expiry loop's removal shows nothing.
- `ProbeNow` and the `Changed` flag (`TestRefreshHoldAndClearRunNoProbeNow`), registration wake-ups (`TestRegistrationWakesAtTheEffectiveDeadlineWithNoReader`), `MinRTT` and `rttGen`, the 64-entry `Registration` cap, `usableEndpoint` (`TestAnUnusablePushIsNotDirect`), relay takeover and the liveness deadline cap in `revalidateNewEndpointLocked`.
- The relayed fallback. `TestPermitClosedOrPeerRemovedInsideTheStatusReadYieldsNone` covers the recheck after its unlocked `UpdateStatus`; all three direct readers share one live-record test, so the model has one reader.
- A second rebind per run and a second replacement endpoint per peer.
- `Tick` invalidates every open window and read, which is exact at `LifeTicks = 1`; a larger `LifeTicks` would make it over-broad.

State that no property reads is not kept: the last publication step (properties read the queue head the step removes), a closed window's contents, and reads that change nothing an open window can see. Each cut leaves every property's observations as they were.

## Covered Code

Each action cites the code it stands for. `scripts/verify-formal.sh` reads this section: every backticked `engine/<file>.go` and `tailscale.com/wgengine/magicsock/<file>.go` below is a covered file. The fork files come from the module that `go list -m -f '{{.Dir}}' tailscale.com` names, so the check follows this repository's pin of the fork (or a replace in `go.mod`, as the fork's CI sets).

| Model step | Code | Locks |
|---|---|---|
| `MsPong` | `tailscale.com/wgengine/magicsock/endpoint.go:2201-2319` (`handlePongConnLocked`: best address and trust `:2280-2299`, publication `:2307-2315`) | Conn and endpoint |
| `MsPong` freshness guard (`sent >= fe`) | `tailscale.com/wgengine/magicsock/endpoint.go:2262-2264` (`sp.at.Before(de.freshAfter)`), `:96,189-190` (`freshAfter`, set once per recovery episode), `:2152` (a rebind sets it again) | endpoint |
| `MsLiveness` | `tailscale.com/wgengine/magicsock/endpoint.go:238-249` (timer body, publication `:247`), `revalidateLocked :186-201` | endpoint |
| `MsPingTimeout` | `tailscale.com/wgengine/magicsock/endpoint.go:1461-1472` (clear `:1469-1471`) | endpoint |
| `MsSendError` | `tailscale.com/wgengine/magicsock/endpoint.go:2118-2130` (`noteBadEndpoint`), `clearBestAddrLocked :2108-2113` | endpoint |
| `MsNewEndpoint` (netmap) | `tailscale.com/wgengine/magicsock/endpoint.go:1947-2054` (`updateFromNode`, call `:2043`, deferred publication `:1953`), `revalidateNewEndpointLocked :212-222` | Conn and endpoint |
| `MsNewEndpoint` (ping from a new address) | `tailscale.com/wgengine/magicsock/endpoint.go:2063-2102` (`addCandidateEndpoint`, call `:2087`, publication `:2100`), `tailscale.com/wgengine/magicsock/magicsock.go:2860` | Conn and endpoint |
| `MsNewEndpoint` (CallMeMaybe) | `tailscale.com/wgengine/magicsock/endpoint.go:2447-2534` (`handleCallMeMaybe`, call `:2478`, deferred publication `:2454`), `tailscale.com/wgengine/magicsock/magicsock.go:2658` | endpoint |
| `MsSwapDisco` | `tailscale.com/wgengine/magicsock/endpoint.go:1938-1942` (`changedActiveDiscoLocked`), caller `:1972` in `updateFromNode`. The other callers (`endpoint.go:1922`, `magicsock.go:3554`, `:4985`) are a TSMP key change and a new endpoint, neither a swap that `SetPeers` makes on a live endpoint | Conn and endpoint |
| `MsRemovePeer` | `tailscale.com/wgengine/magicsock/magicsock.go:3622-3638` (`RemovePeer` deletes the endpoint, which calls `stopAndReset`), `tailscale.com/wgengine/magicsock/endpoint.go:2565-2588` (`stopAndReset`, its clear `:2583`) | Conn and endpoint |
| `MsAddPeer` | `engine/peers.go:144` (`SetNetworkMap` creates the endpoint), `tailscale.com/wgengine/magicsock/magicsock.go:3282-3294,3552-3563`; no publication | Conn |
| `RebindDrop1` | `engine/port.go:65-75` (`applyMu :66`, drop `:73`, unlock `:74`) | engine `e.mu` |
| `RebindMagic(ok)` | `engine/port.go:76` (`e.magic.Rebind()`), `tailscale.com/wgengine/magicsock/magicsock.go:4227-4256` (`Conn.Rebind`; a failed bind resets too, `:4230-4242`), `:4261-4267` (`resetEndpointStates`), `tailscale.com/wgengine/magicsock/endpoint.go:2135-2157` (`noteConnectivityChange`) | Conn and endpoint (reset) |
| `RebindDrop2` | `engine/port.go:82-89` (second drop `:84`, `resetRTTLocked :85`) | engine `e.mu` |
| `RebindEnd` | `engine/port.go:90-91` (`checkPort`, `ReSTUN`), `tailscale.com/wgengine/magicsock/magicsock.go:4007-4009` (`ReSTUN` takes the Conn lock) | Conn |
| `SetPeersStart`, `SetPeersEnd` | `engine/peers.go:47-76` (`SetPeers`, `applyMu :73`), `:78-132` (`applyPeersLocked`: permit `:79-82`, key-change drop `:103-111`, removal drop `:121-129`, unlock `:132`), `:133-155` (the magicsock calls), `:179-184` (`Expire`), `:194-206` (`expiryLoop`) | engine (`applyMu`, `e.mu`) |
| `PermitClose` | `engine/permit.go:18-33` | none |
| `EngClose` | `engine/engine.go:304-335` (`applyMu :311`, `closed = true :313`) | engine (`applyMu`, `e.mu`) |
| `OnPublish` | `engine/magicsock_options.go:19-28` (`DirectPathFunc`), `:70-95` (`directPathPublished`; `ProbeNow` runs only after a store, `:79-82`), `:97-105` (clear), `:107-117` (hold), `:119-146` (store); the record `engine/engine.go:142-148` | engine `e.mu` |
| `EngReadAtomic` | `engine/path.go:79-81,96-105` (`timely`, `liveDirectLocked`), `:133-177` (`Path`, `pathLocked`), `engine/registration.go:73-92`, `engine/observed.go:55-68`; the bound `LifeTicks` stands for `engine/confirm.go:17-30` (`confirmationLifetime`, which `timely` and `deadline` read at `engine/path.go:80,85`) | engine `e.mu` |

## Red Runs

Each red run breaks one step of a scratch copy and runs the property it names through `scripts/verify-formal.sh` with a configuration that checks only that property. It must fail TLC on that property.

| Red run | Change | Property |
|---|---|---|
| `earlyreturn` | `ResetsOnRebind(ok) == ok`: a failed bind returns before the reset. TLC's trace is the failed-bind window below | `NoStaleRepublishAcrossPeerOrRebind` |
| `nofreshness` | `MsPong` accepts a pong to a ping sent before the endpoint's last reset | `NoStaleRepublishAcrossPeerOrRebind` |
| `skipdisco` | `DirectOK` stops comparing the push's disco key | `AuthorizationNeverBypassed` |
| `holdinsert` | `HoldPush` inserts a live record | `HoldNeverRevives` |
| `newepclear` | `PubsNewEndpoint` publishes a clear before the hold | `NoFalseNone` |
| `noguard` | `Guard(s) == TRUE`: a removed endpoint publishes a clear without the published-state guard; the trace removes the first instance, adds its replacement and clears the replacement's record through the first | `StaleEndpointCannotClear` |
| `nopush` | A refresh pong publishes nothing | `EventualDirectVisibility` |

The model also fails on the code. Work on a scratch copy of this repository and a scratch copy of the fork:

1. In the fork copy, restore the early return: change the guard `if c.directPathRecovery {` before `c.resetEndpointStates()` in `Conn.Rebind` (`tailscale.com/wgengine/magicsock/magicsock.go:4232`) to `if false {`.
2. In the repository copy, point the module at the fork copy: `go mod edit -replace tailscale.com=<fork copy>`. Without it the script hashes the pinned module and never sees the change, so the check passes on the unchanged code.
3. In the model copy, set `ResetsOnRebind(ok) == ok`.
4. Run `bash scripts/verify-formal.sh --fingerprint` and paste its `Fingerprint:` line into the README copy.
5. Run `bash scripts/verify-formal.sh`. It exits 12 on `NoStaleRepublishAcrossPeerOrRebind`, with the seven-state trace that the `earlyreturn` row names. Without step 4 it exits 3 on the fingerprint, which is the staleness check and not this red run.

Removing `Engine.Rebind`'s second drop (`engine/port.go:82-89`) is not a red run: with the fork's reset, each endpoint's clear reaches the engine before the second drop and deletes the record, so the model cannot tell the drop from a no-op. The drop stays in the code for a clear that is not published (an endpoint already removed, or one whose last publication was zero).

## The Failed-Bind Window

Without the fork's reset after a failed bind, the model stops on `NoStaleRepublishAcrossPeerOrRebind` (the `earlyreturn` red run reproduces it). TLC prints this trace, one state per step; the steps against the code:

1. `RebindDrop1`: `Engine.Rebind` takes `applyMu`, drops every record under `e.mu` and unlocks (`engine/port.go:66-74`).
2. `RebindMagic`: `Conn.Rebind` runs `c.rebind`, the IPv4 bind fails, and an early return skips `resetEndpointStates`. Nothing moves any endpoint's `freshAfter`, and no clear is published.
3. `RebindDrop2`: the second drop takes `e.mu` and clears the records.
4. `RebindEnd`: `checkPort` and `ReSTUN`. `Engine.Rebind` returns.
5. `MsPong`: a direct pong from A runs `handlePongConnLocked` under the Conn and endpoint locks. It answers a ping sent before the rebind, and the old socket's reader delivers it late. The freshness guard passes it, because `freshAfter` never moved.
6. `MsPublish`: the pong's push takes `e.mu` and stores A, a record from before the rebind that is live until its bound, at most `confirmationLifetime` (1.5 s) after the store, and that outlives `Engine.Rebind`.

The pong may run just as well before the failed bind or between the drops; the trace is one legal order. A `ReSTUN` before the second drop does not close it: it takes the Conn lock and returns at once when no pong handler holds it. A barrier after the second drop only narrows the window, since a pong one step later still stores a path the old socket carried, with up to 6.5 s of trust.

The fix is in the fork, at the layer that holds the cause: with `DirectPathRecovery` on, `Conn.Rebind` resets the endpoint states when its bind fails too (`magicsock.go:4230-4242`). The reset starts each endpoint's freshness boundary (`endpoint.go:2152`; `:2262-2264` drops a pong to an earlier ping) and publishes each endpoint's clear before `Rebind` returns. The model checks it as `ResetsOnRebind(ok) == TRUE` and the `sent >= fe` guard on `MsPong`. `Engine.Rebind` adds no call for it.

A pong whose ping was sent after the reset arrives on the new socket and is fresh, as it should be. After a failed IPv4 bind that can only be an IPv6 reply or a reply on a later bind.

## Sync Commit and Fingerprint

The fingerprint is the sha256 of a manifest with one line per covered file, `<sha256>  <name>`, sorted by name with `LC_ALL=C`. The names are the ones in Covered Code: `engine/<file>.go` relative to the repository root, and `tailscale.com/wgengine/magicsock/<file>.go` for the pinned fork. A listed file that does not exist is a FAULT. `bash scripts/verify-formal.sh --fingerprint` prints the manifest and the line to record.

The sync commit is the commit the model was last reconciled with, so `git diff <sync commit> HEAD -- engine` shows what changed since. A commit cannot name itself: the commit that makes a resync keeps the earlier value, and the next commit changes only the sync commit line to name it. This README is not a covered file, so that edit leaves the fingerprint valid.

Sync commit: fa924cae216b0f1d1f356d00c81e28708c009ec5
Fork tag: v1.106.1-shunpike.9 (fork commit 4d2f19685)
Fingerprint: c07feb6088c3d22c34a0c1542b9a19f53044cda78a98628fa6fdc174c4e34cd0

## Resync

A fingerprint mismatch means covered code changed after the model was last checked against it. Resync before the next verification, and edit only the model and this file:

1. Read every change to the covered files since the sync commit and say whether the model still describes it; confirm "no effect" against the model, not the commit message.
2. Update the model and the Covered Code table from the code, then rerun `bash scripts/verify-formal.sh --fingerprint`.
3. Show it can still fail: rerun the red runs above. Replay a counterexample against the code step by step; a step the code cannot take means the model is wrong.
4. Record the new sync commit and fingerprint here.
