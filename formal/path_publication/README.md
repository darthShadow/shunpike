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
| `NoRecordWithoutWindow` | invariant | With no publication queued and no silence window open for a peer, the engine holds no record of it: magicsock pushes the clear when a window ends, whether or not the peer has recent data. |
| `NoStaleAcrossRecovery` | invariant | A live record never comes from a pong to a ping sent before its silence window ended: the pong's freshness guard (`freshAfter`, with an elapsed window folded in) keeps it out. The check is on what readers show, not on the stored record. |
| `NoReviveAfterExpiry` | invariant | A live record never comes from an acknowledgment taken after the path stopped being trusted: acknowledged data extends an open silence window and never opens one. |
| `StaleEndpointCannotClear` | action property | A publication from a removed endpoint instance never changes the replacement's record. |
| `EventualDirectVisibility` | action property and leads-to | An accepted trusted direct push is live at once, at its address and key. Every queued publication is delivered (fairness on each endpoint instance's `MsPublish`), and every trusted pong of an eligible peer queues one. |

The engine's `holdDirectPath` has no step: the engine always sets `DirectPathRecovery`, under which magicsock never sets `DirectPath.Hold`. That defensive branch stays covered by `TestAHoldNeverWidensWhatTheEngineShows` (`engine/validated_test.go`).

## Tool and Command

TLC v1.7.4 from `https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar`, 2274532 bytes. `scripts/verify-formal.sh` downloads it, checks its size and sha256, and runs it with one worker, so a counterexample is the same every run. The pinned sha256 is `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88` (`TLC_SHA256` in the script); a mismatch is a FAULT. TLC prints `TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)` for it.

```sh
bash scripts/verify-formal.sh
```

Run it from any directory. TLC needs Java 11 or newer. Before it downloads anything, the script computes the fingerprint of the covered files (see Fingerprint) and compares it with the one below. Exit status:

| Exit | Meaning |
|---|---|
| 0 | The fingerprint matches and TLC found no error (`Model checking completed. No error has been found.`). |
| 12 | TLC found an invariant violation; it names the invariant. |
| 13 | TLC found a property violation (an action property or a leads-to property); it names the property. |
| 2 | A FAULT of the script: no Java, a missing covered file, a jar that fails its pin. |
| 3 | The fingerprint differs from the recorded one. The message starts `formal staleness: the covered files changed since the fingerprint recorded in`, prints the expected and actual fingerprints, and gives the `git log` command that finds the commit that recorded the expected one (see Fingerprint). TLC does not run. |

`bash scripts/verify-formal.sh --fingerprint` prints each covered file's sha256 and the `Fingerprint:` line to paste below. `bash scripts/verify-formal.sh --print-jar` downloads the jar and prints its size, sha256 and manifest, to re-pin it. A CI run takes about 3 minutes (the repository's CI runs it as its own job, `formal`).

## Bounds

- 1 peer (`Peers = {p1}`), 2 addresses, 2 disco keys, two endpoint instances per peer (the removed one and its replacement), ticks 0 to 3.
- `PubTicks = 1` stands for `directPathSilenceWindow` (2.5 s, `endpoint.go:184`), the span magicsock publishes as `ValidUntil`; `TrustTicks = 2` stands for `trustUDPAddrDuration` (6.5 s). Only their order matters: the silence window ends first (`ASSUME TrustTicks > PubTicks /\ PubTicks >= 1`). The engine adds no bound of its own. A pong's ping may have been sent at any tick up to now, so the model accepts a late reply of any age, which includes the 15 s horizon after which magicsock ignores one (`directPathLateReplyHorizon`). An acknowledged packet may likewise have been sent at any tick, and its acknowledgment may have arrived at any tick from then to now.
- At most 3 environment events per run: SetPeers, Rebind (one per run), permit close, engine close.
- One tick is one clock for magicsock's monotonic time and the engine's wall time.

Modeled as the code does it:

- **Lock lifetimes.** A mutator that holds the Conn lock keeps it until its publication reaches the engine. While it waits, no second Conn-locked mutator starts and `ReSTUN` waits (`tailscale.com/wgengine/magicsock/magicsock.go:4121-4123`). Endpoint-lock-only mutators block only their own endpoint. A queued publication can still reach the engine after any engine step that takes only `e.mu`, including `Engine.Rebind`'s second drop and `SetPeers`' first half.
- **A failed bind.** With `DirectPathRecovery` on, the fork's `Conn.Rebind` resets the endpoint states under the Conn lock whether or not the IPv4 bind succeeded (`ResetsOnRebind`; `magicsock.go:4341-4376`). Every earlier publication is delivered first, each endpoint publishes its clear, and each endpoint's freshness boundary moves to the new rebind count.
- **Ping epoch and freshness.** A pong carries the rebind count when its ping was sent (`sent`) and the tick it was sent (`at`), and a publication carries the count as its epoch. The endpoint keeps the rebind count at its last reset (`fe`) and `freshAfter` in ticks (`fresh`). The code drops a pong whose ping was sent before `freshAfter` (`endpoint.go:2913-2915`), and an elapsed silence window counts into `freshAfter` before `onSilenceExpiry` has run (`effectiveFreshAfterLocked`). A pong to a ping from before a reset or before the end of the window therefore never renews the path, however late it arrives. A rebind's `freshAfter = now` is modeled by `fe`, which is exact, so the tick `fresh` takes only the folded window there.
- **Disco key change.** At every change of a peer's key, the code forgets each ping it has sent and not yet had answered (`invalidateDiscoPathLocked`, `endpoint.go:3304-3321`), so no pong to an earlier ping is accepted. For a peer that has a best address, `changedActiveDiscoLocked` also moves `freshAfter` to now (`endpoint.go:2536-2547`), so an acknowledgment of data sent before the change does not count either. A peer with no best address keeps its `freshAfter`, and so does a new peer that receives its first key: moving it would start a recovery for a peer with no path to recover. The model differs in one place: `MsSwapDisco` moves `fresh` to now for every live endpoint, with a best address or without one. That refuses nothing the code accepts: the pongs it turns away answer pings the code has forgotten, and an acknowledgment counts only for data sent since the address became best. A new peer's endpoint comes from `MsAddPeer`, which leaves `fresh` at 0, as the code does.
- **Silence window.** A pong opens a window of `PubTicks` (`liveUntil`) and the path is trusted strictly before the end of it, never past `trustBestAddrUntil`. An accepted acknowledgment (`MsQuicProgress`) moves the end of an open window, and the trust bound, on from the tick the acknowledgment arrived. It never opens a window, and it moves neither the best address nor `lastPong`. `onSilenceExpiry` ends the window (`MsLiveness`): trust ends with it, and the clear is published at once, for an idle peer too (`NoRecordWithoutWindow`). No other mutator changes the window or trust except a clear, a disco change, a rebind, a pong and an accepted acknowledgment.
- **A mutator that brings no evidence publishes nothing while the path is trusted.** `publishDirectPathLocked` returns early then (`endpoint.go:234-237`), so a trusted path stays as its last pong or accepted acknowledgment published it; once the path is untrusted the next mutator publishes the clear. A new peer endpoint at most sends pings (`pingCandidatesLocked`, or `sendDiscoPingsLocked` for CallMeMaybe, which under `DirectPathRecovery` cannot delete the best address) and arms the probe timer, and writes no path state, so `MsNewEndpoint` changes none. The same step stands for `runHeartbeat` (`endpoint.go:1545`), which also runs each probe tick, and for the send path (`:1859`): both publish with no path-state change.
- **Late replies.** A reply that arrives after the ping timeout renews only a trusted path (`refreshFromLatePongLocked`, `endpoint.go:3004-3027`). It is a pong for the current best address here, which the model allows whenever a pong may renew.
- **Publication epoch.** A queued publication keeps the rebind count and the lease generation it began in, and the engine's record keeps them too.
- **Endpoint lifecycle.** An instance is unborn, alive or removed. A send error or CallMeMaybe reaches a removed instance (a caller kept its pointer) and never an unborn one.
- **Close.** `Engine.Close` takes `applyMu` (`engine/engine.go:455`) and sets `closed` under it (`:457`), so it cannot run inside `SetPeers` or `Rebind`. It releases `applyMu` (`:464`) before it waits for the protocol handlers (`:466`) and takes it again for the endpoint, adapter and socket closes (`:470-483`); neither span publishes or drops a record, and a `SetPeers` or `Rebind` between them returns at once on `closed`.

Out of scope, and why:

- Lock order itself. The model tags each mutator with the locks its code holds (`Locks`) and enforces what its holders exclude; the order `e.applyMu -> c.mu -> de.mu -> e.mu` is checked by the code comment (`engine/magicsock_options.go:82-86`) and review.
- The lease clock. A lease that ends is a SetPeers removal; readers check the lease time, so the instant between `Expires` and the expiry loop's removal shows nothing.
- `ProbeNow` and the `Changed` flag (`TestRefreshHoldAndClearRunNoProbeNow`), registration wake-ups (`TestRegistrationWakesAtValidUntilWithNoReader`), `MinRTT` (the engine takes it from `DirectPath.Latency`), the 64-entry `Registration` cap, `usableEndpoint` (`TestAnUnusablePushIsNotDirect`), relay takeover (`setBestAddrLocked` for a relay address, `endpoint.go:473-504`) and magicsock's probe timer (cadence, jitter and backoff): it only sends pings, and `MsPong` already models the pongs they bring.
- The engine's own prune of a lapsed record (`pruneLapsedLocked`). Without it, `NoRecordWithoutWindow` can hold only through magicsock's push.
- The relayed fallback. `TestPermitClosedOrPeerRemovedInsideTheStatusReadYieldsNone` covers the recheck after its unlocked `UpdateStatus`; the direct readers (`Path`, `Link`, registration and `LiveConfirmations`) share one live-record test, so the model has one reader.
- What an acknowledgment proves. `MsQuicProgress` takes the pair as given. It does not model the route the packet and its acknowledgment took, the conversion of the pair's wall times to magicsock's clock, the 15 s limit on a pair's age (`directPathLateReplyHorizon`), the gates on an expired, closing or UDP-less endpoint (`progressRefusalLocked`), which of the peer's connections the engine answers from (`TestDirectPathProgressReadsLiveConnections`), or quic-go's record of the pair. The fork's tests cover the route and the clocks.
- A second rebind per run and a second replacement endpoint per peer.
- `Tick` invalidates every open window and read, which is exact at `PubTicks = 1`; a larger `PubTicks` would make it over-broad.

State that no property reads is not kept: the last publication step (properties read the queue head the step removes), a closed window's contents, and reads that change nothing an open window can see. Each cut leaves every property's observations as they were.

## Covered Code

Each action cites the code it stands for. `scripts/verify-formal.sh` reads this section: every backticked `engine/<file>.go` and `tailscale.com/wgengine/magicsock/<file>.go` below is a covered file. The fork files come from the module that `go list -m -f '{{.Dir}}' tailscale.com` names, so the check follows this repository's pin of the fork (or a replace in `go.mod`, as a check of a fork candidate sets).

| Model step | Code | Locks |
|---|---|---|
| `MsPong` | `tailscale.com/wgengine/magicsock/endpoint.go:2833-2984` (`handlePongConnLocked`: late-reply split `:2852-2877`, best address and trust `:2919-2951`, silence window `:2962-2971`, publication `:2980`), `refreshFromLatePongLocked :3004-3027` | Conn and endpoint |
| `MsPong` freshness guard (`sent >= fe`, `at >= EffFresh`) | `tailscale.com/wgengine/magicsock/endpoint.go:2913-2915` (`sp.at.Before(de.effectiveFreshAfterLocked(now))`), `effectiveFreshAfterLocked :324-329`, `freshAfter :97`, `:2783` (a rebind sets it again) | endpoint |
| `MsQuicProgress` | `tailscale.com/wgengine/magicsock/endpoint.go:1391-1406` (`probeDirectPathLocked`, the probe tick that asks), `progressFloorLocked :1413-1426`, `pollDirectPathProgress :1434-1456` (lock, gates, window, publication `:1455`), `progressRefusalLocked :1463-1485`, `runHeartbeat :1545-1636` (polls with no lock held, `:1557`); `engine/magicsock_options.go:122-138` (`directPathProgress`, the answer) | endpoint |
| `MsLiveness` | `tailscale.com/wgengine/magicsock/endpoint.go:410-441` (`onSilenceExpiry`: window end `:412-424`, publication `:426`), `consumeElapsedSilenceLocked :337-341`, `stopLivenessLocked :375-382`, `armSilenceTimerLocked :390-395`, `directValidUntilLocked :277-285` | endpoint |
| `MsPingTimeout` | `tailscale.com/wgengine/magicsock/endpoint.go:2005-2035` (`discoPingTimeout`, `expiryPending` guard `:2017-2018`, clear `:2018-2027`), `keepForLateReplyLocked :2048` | endpoint |
| `MsSendError` | `tailscale.com/wgengine/magicsock/endpoint.go:2747-2759` (`noteBadEndpoint`), `clearBestAddrLocked :2733-2742` | endpoint |
| `MsNewEndpoint` (netmap) | `tailscale.com/wgengine/magicsock/endpoint.go:2552-2620` (`updateFromNode`, deferred publication `:2558`), `setEndpointsLocked :2624-2672` (pings `:2655-2661`), `pingCandidatesLocked :361-368`; `tailscale.com/wgengine/magicsock/magicsock.go:3570-3679` (`upsertPeerLocked`: `updateFromNode :3608`, new endpoint `:3644,3677`), `SetNetworkMap :3396` | Conn and endpoint |
| `MsNewEndpoint` (ping from a new address) | `tailscale.com/wgengine/magicsock/endpoint.go:2681-2727` (`addCandidateEndpoint`, pings `:2709-2713`, publication `:2725`), `tailscale.com/wgengine/magicsock/magicsock.go:2965` | Conn and endpoint |
| `MsNewEndpoint` (CallMeMaybe) | `tailscale.com/wgengine/magicsock/endpoint.go:3155-3241` (`handleCallMeMaybe`, deferred publication `:3162`), `sendDiscoPingsLocked :2242-2278`, `deleteEndpointLocked :901-904`, `tailscale.com/wgengine/magicsock/magicsock.go:2763` | endpoint |
| `MsSwapDisco` | `tailscale.com/wgengine/magicsock/endpoint.go:2536-2547` (`changedActiveDiscoLocked`: with a best address, `freshAfter` moves to now `:2538-2543`), caller `:2578` in `updateFromNode`; `invalidateDiscoPathLocked :3304-3321` forgets the outstanding pings. The other callers (`endpoint.go:2520`, `tailscale.com/wgengine/magicsock/magicsock.go:5106`) make the same swap on a key change that does not come from `SetPeers`, and `upsertPeerLocked` calls it on a new endpoint, which has no path yet (`tailscale.com/wgengine/magicsock/magicsock.go:3668`) | Conn and endpoint |
| `MsRemovePeer` | `tailscale.com/wgengine/magicsock/magicsock.go:3736-3770` (`RemovePeer` deletes the endpoint, which calls `stopAndReset`), `tailscale.com/wgengine/magicsock/endpoint.go:3271-3291` (`stopAndReset`, its clear `:3289`) | Conn and endpoint |
| `MsAddPeer` | `engine/peers.go:139` (`SetNetworkMap` creates the endpoint), `tailscale.com/wgengine/magicsock/magicsock.go:3396,3644`; no publication | Conn |
| `RebindDrop1` | `engine/port.go:68-83` (`applyMu :69`, drop `:76`, unlock `:82`; the two contexts it ends and replaces before the unlock change no modeled state); the drop removes each record through `writePathLocked` (`engine/port.go:111-119`, `engine/link.go:231-257`) | engine `e.mu` |
| `RebindMagic(ok)` | `engine/port.go:84` (`e.magic.Rebind()`), `tailscale.com/wgengine/magicsock/magicsock.go:4341-4376` (`Conn.Rebind`; a failed bind resets too, `resetAfterFailedBind`'s guard `:4372`), `:4380-4386` (`resetEndpointStates`), `tailscale.com/wgengine/magicsock/endpoint.go:2764-2789` (`noteConnectivityChange`: window end `:2781`, `freshAfter :2783`, revalidate `:2785`, publication `:2788`) | Conn and endpoint (reset) |
| `RebindDrop2` | `engine/port.go:89-96` (second drop `:91`, `resetRTTLocked :92`) | engine `e.mu` |
| `RebindEnd` | `engine/port.go:97-98` (`checkPort`, `ReSTUN`), `tailscale.com/wgengine/magicsock/magicsock.go:4121-4123` (`ReSTUN` takes the Conn lock) | Conn |
| `SetPeersStart`, `SetPeersEnd` | `engine/peers.go:47-76` (`SetPeers`, `applyMu :73`), `:78-127` (`applyPeersLocked`: permit `:80-82`, key-change drop `:108-114`, removal drop `:116-124`, unlock `:127`), `:128-150` (the magicsock calls), `:172-176` (`Expire`), `:190-267` (`expiryLoop`: an ended permit calls `Expire` `:195-202`, an ended lease is a removal `:248-265`) | engine (`applyMu`, `e.mu`) |
| `PermitClose` | `engine/permit.go:18-33` (`packetPermit`: the first read that finds the deadline passed latches it and wakes the expiry loop, whichever caller reads first: a reader, the expiry loop or the per-datagram check in packetconn.go, which reads it through `engine/engine.go:335` and touches no record) | none |
| `EngClose` | `engine/engine.go:437-492` (`applyMu :455`, `closed = true :457`, `applyMu` released `:464`, handler wait `:466`, endpoint, adapter and socket closes `:470-483`) | engine (`applyMu`, `e.mu`) |
| `OnPublish` | `engine/magicsock_options.go:39-44` (`DirectPathFunc`), `:89-110` (`directPathPublished`; `ProbeNow` runs only after a store, `:99-110`), `:140-146` (clear), `:148-158` (hold, defensive: not reachable under `DirectPathRecovery`), `:163-208` (store; a `FromProgress` push keeps `lastPong`); the record `engine/engine.go:181-186`; every store, hold and removal of the record goes through `engine/link.go:231-257` (`writePathLocked`, the only writer of the record map: its record write is the one the model's step makes, and the epoch, registration wake and watcher mark it adds under the same `e.mu` change no modeled state) | engine `e.mu` |
| `EngReadAtomic` | `engine/path.go:81-83,94-103` (`timely`, `liveDirectLocked`), `:132-176` (`Path`, `pathLocked`), `engine/link.go:327-358` (`linkLocked`, `readLink`: `Link`'s read takes `pathLocked`'s live-record test, with the same unlocked status read and recheck as `Path`), `engine/registration.go:73-92`, `engine/observed.go:57-70`; the one bound `PubTicks` stands for `ValidUntil` (`timely` reads it at `engine/path.go:81-83`, `deadline` at `:86-88`) | engine `e.mu` |

The send path and the heartbeat publish with no path-state change (`tailscale.com/wgengine/magicsock/endpoint.go:1564,1859`), and a netmap mutation of a peer's endpoint list publishes after `setEndpointsLocked` (`tailscale.com/wgengine/magicsock/magicsock.go:4494`). The model covers them with `MsSendError` and `MsNewEndpoint`, which over-approximate: each publishes the clear once the path is untrusted, or nothing while it is trusted.

## Red Runs

Each red run breaks one step of a scratch copy and runs the property it names through `scripts/verify-formal.sh` with a configuration that checks only that property. It must fail TLC on that property.

| Red run | Change | Property |
|---|---|---|
| `earlyreturn` | `ResetsOnRebind(ok) == ok`: a failed bind returns before the reset. TLC's trace is the failed-bind window below | `NoStaleRepublishAcrossPeerOrRebind` |
| `nofreshness` | `MsPong` accepts a pong to a ping sent before the endpoint's last reset | `NoStaleRepublishAcrossPeerOrRebind` |
| `skipdisco` | `DirectOK` stops comparing the push's disco key | `AuthorizationNeverBypassed` |
| `preexpirypong` | `FreshOK(s, at) == TRUE`: `MsPong` accepts a pong to a ping sent before the silence window ended. TLC's trace: a pong at tick 0, tick 1 ends the window, a pong with `at = 0` stores a stale live record | `NoStaleAcrossRecovery` |
| `noguard` | `Guard(s) == TRUE`: a removed endpoint publishes a clear without the published-state guard; the trace removes the first instance, adds its replacement and clears the replacement's record through the first | `StaleEndpointCannotClear` |
| `nopush` | A refresh pong publishes nothing | `EventualDirectVisibility` |
| `noexpiryclear` | `MsLiveness` publishes nothing: the window ends without a clear, so the engine keeps the record | `NoRecordWithoutWindow` |
| `quicrevive` | `QuicTrustedOK(s) == TRUE`: `MsQuicProgress` accepts an acknowledgment on a path that is no longer trusted | `NoReviveAfterExpiry` |

The model also fails on the code. Work on a scratch copy of this repository and a scratch copy of the fork:

1. In the fork copy, restore the early return: change the guard `if c.directPathRecovery {` before `c.resetEndpointStates()` in `Conn.resetAfterFailedBind` (`tailscale.com/wgengine/magicsock/magicsock.go:4372`) to `if false {`.
2. In the repository copy, point the module at the fork copy: `go mod edit -replace tailscale.com=<fork copy>`. Without it the script hashes the pinned module and never sees the change, so the check passes on the unchanged code.
3. In the model copy, set `ResetsOnRebind(ok) == ok`.
4. Run `bash scripts/verify-formal.sh --fingerprint` and paste its `Fingerprint:` line into the README copy.
5. Run `bash scripts/verify-formal.sh`. It exits 12 on `NoStaleRepublishAcrossPeerOrRebind`, with the seven-state trace that the `earlyreturn` row names. Without step 4 it exits 3 on the fingerprint, which is the staleness check and not this red run.

Removing `Engine.Rebind`'s second drop (`engine/port.go:89-96`) is not a red run: with the fork's reset, each endpoint's clear reaches the engine before the second drop and deletes the record, so the model cannot tell the drop from a no-op. The drop stays in the code for a clear that is not published (an endpoint already removed, or one whose last publication was zero).

## The Failed-Bind Window

Without the fork's reset after a failed bind, the model stops on `NoStaleRepublishAcrossPeerOrRebind` (the `earlyreturn` red run reproduces it). TLC prints this trace, one state per step; the steps against the code:

1. `RebindDrop1`: `Engine.Rebind` takes `applyMu`, drops every record under `e.mu` and unlocks (`engine/port.go:69-82`).
2. `RebindMagic`: `Conn.Rebind` runs `c.rebind`, the IPv4 bind fails, and an early return skips `resetEndpointStates`. Nothing moves any endpoint's `freshAfter`, and no clear is published.
3. `RebindDrop2`: the second drop takes `e.mu` and clears the records.
4. `RebindEnd`: `checkPort` and `ReSTUN`. `Engine.Rebind` returns.
5. `MsPong`: a direct pong from A runs `handlePongConnLocked` under the Conn and endpoint locks. It answers a ping sent before the rebind, and the old socket's reader delivers it late. The freshness guard passes it, because `freshAfter` never moved.
6. `MsPublish`: the pong's push takes `e.mu` and stores A, a record from before the rebind that is live until its `ValidUntil`, at most the 2.5 s silence window after the pong, and that outlives `Engine.Rebind`.

The pong may run just as well before the failed bind or between the drops; the trace is one legal order. A `ReSTUN` before the second drop does not close it: it takes the Conn lock and returns at once when no pong handler holds it. A barrier after the second drop only narrows the window, since a pong one step later still stores a path the old socket carried, live for up to the 2.5 s silence window.

The fix is in the fork, at the layer that holds the cause: with `DirectPathRecovery` on, `Conn.Rebind` resets the endpoint states when its bind fails too (`magicsock.go:4341-4376`). The reset starts each endpoint's freshness boundary (`endpoint.go:2783`; `:2913-2915` drops a pong to an earlier ping) and publishes each endpoint's clear before `Rebind` returns. The model checks it as `ResetsOnRebind(ok) == TRUE` and the `sent >= fe` guard on `MsPong`. `Engine.Rebind` adds no call for it.

A pong whose ping was sent after the reset arrives on the new socket and is fresh, as it should be. After a failed IPv4 bind that can only be an IPv6 reply or a reply on a later bind.

## Fingerprint

The fingerprint is the sha256 of a manifest with one line per covered file, `<sha256>  <name>`, sorted by name with `LC_ALL=C`. The names are the ones in Covered Code: `engine/<file>.go` relative to the repository root, and `tailscale.com/wgengine/magicsock/<file>.go` for the pinned fork. A listed file that does not exist is a FAULT. `bash scripts/verify-formal.sh --fingerprint` prints the manifest and the line to record.

The commit that last recorded the fingerprint is the last resync, so this command finds it (the script prints it with the expected fingerprint when the check fails), and `git diff <that commit> HEAD -- ':(top)engine'` shows what changed in the engine files since (the `:(top)` pathspecs make both commands work from any directory):

```sh
git log -1 -S'Fingerprint: <recorded fingerprint>' -- ':(top)formal/path_publication/README.md'
```

A resync records only the new fingerprint, in the one commit that changes the covered code and the model.

Fork pin: v0.0.0-20261225181851-5dc38f57e8ad (fork commit 5dc38f57e)
Fingerprint: 919c548abb28a3ed8eaa1b86e43201438e021a12b664256e8a5cf42fc8c6ecde

## Resync

A fingerprint mismatch means covered code changed after the model was last checked against it. Resync before the next verification, and edit only the model and this file:

1. Find the last resync with the `git log` command above, read every change to the covered files since it, and say whether the model still describes it; confirm "no effect" against the model, not the commit message.
2. Update the model and the Covered Code table from the code, then rerun `bash scripts/verify-formal.sh --fingerprint`.
3. Show it can still fail: rerun the red runs above. Replay a counterexample against the code step by step; a step the code cannot take means the model is wrong.
4. Record the new fingerprint here, in the same commit as the code and model changes.
