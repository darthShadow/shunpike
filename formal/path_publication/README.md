# Direct-Path Publication Model

A TLA+ model of how the fork's magicsock publishes a peer's direct path to the engine, what the engine shows from it, when magicsock switches to a second address and when `Engine.Ready` returns. TLC checks it. The module is `PathPublication.tla`. `Pushed.cfg`, `Waits.cfg` and `Interior.cfg` are its configurations, twelve `Wide*.cfg`, the release searches, run larger bounds before a release, four `Witness*.cfg` show that `Interior.cfg`'s bounds reach the cases they are named for, and `EdgeEnum.cfg` prints the steps that the fork's endpoint is driven through.

## Property and Harm

A caller of `Path`, `Link` or `Ready` acts on a direct address. A wrong answer means one of two harms:

- Traffic is treated as direct on an address the peer never validated, or after the peer's lease, disco key or packet permit ended.
- Work that needs a direct path is refused because the engine said "none" while magicsock held a valid path.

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
| `InvPublishDrains` | invariant | A queued publication can be delivered, and delivering it shortens its queue. |
| `InvDueIsQueued` | invariant | A trusted pong of an eligible peer that has not published yet is queued. |
| `QueueOnlyDrains` | action property | A queue that holds a publication changes only by losing its head, and losing a pong clears what was due. |
| `InvReadNotExpired` | invariant | No read returns a direct path at or after its `ValidUntil`. A stored record may outlive it. |
| `InvHeldPongSound` | invariant | A kept reply takes the path only while its address is still a candidate and not the one in use, its ping is not older than `freshAfter`, `DirectPathProgress` has answered, the path in use was silent when the ping left, and the reply came under the peer's current disco key. |
| `InvEpochAdvanceExact` | action property | The path epoch advances exactly when a record is removed, or a push is stored that finds no live record or brings another address or disco key. Checked in `Waits.cfg`. |
| `InvReadySound` | action property | `Ready` returns only with a live direct path, a pong time the engine stored since the call began, and the peer's confirmation of this engine. Checked in `Waits.cfg`. |

The engine's `holdDirectPath` has no step: the engine always sets `DirectPathRecovery`, under which magicsock never sets `DirectPath.Hold`. That defensive branch stays covered by `TestAHoldNeverWidensWhatTheEngineShows` (`engine/validated_test.go`).

## Tool and Command

TLC v1.7.4 from `https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar`, 2274532 bytes. `scripts/verify-formal.sh` downloads it, checks its size and sha256, and runs it with one worker, except the release searches, which `workers` in `model.conf` gives 4. A counterexample can still differ from one run to the next. The pinned sha256 is `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88` (`TLC_SHA256` in the script); a mismatch is a FAULT. TLC prints `TLC2 Version 2.19 of 08 August 2024 (rev: 5a47802)` for it.

```sh
bash scripts/verify-formal.sh --model path_publication
```

That command leaves out the release searches, which `model.conf` names in `wide_configs`. A push or a pull request does not run them. A release run of CI (one started by hand, the weekly one or a pushed tag; `.github/workflows/ci.yml`) runs each as a job of its own, with a 10 GB heap and Java's parallel collector, and ends a job after 60 minutes. That run has to pass before the tag. The same searches run one after the other with:

```sh
bash scripts/verify-formal.sh --model path_publication --wide
```

The commands here are written for the repository root. TLC needs Java 11 or newer, and the replay needs Go. The script computes the fingerprint of the covered files (see Fingerprint) and compares it with the one below before it downloads TLC's jar; to find the covered files of a fork, `go` may download that module first. Exit status:

| Exit | Meaning |
|---|---|
| 0 | The fingerprint matches, TLC found no error in any configuration, every witness was violated and the replay passed. |
| 1 | The replay test failed. |
| 10 | An `ASSUME` is false: a table written from the code differs from the model's rule, or a take would publish a switch without a silent path. |
| 12 | TLC found an invariant violation; it names the invariant. |
| 13 | TLC found a property violation (an action property or a leads-to property); it names the property. |
| 2 | A FAULT of the script: no Java, a missing covered file, a jar that fails its pin, a skipped test. |
| 3 | The fingerprint differs from the recorded one. The message starts `formal staleness: the covered files changed since the fingerprint recorded in`, prints the expected and actual fingerprints, and gives the `git log` command that finds the commit that recorded the expected one (see Fingerprint). TLC does not run. |

`bash scripts/verify-formal.sh --model path_publication --fingerprint` prints each covered file's sha256 and the `Fingerprint:` line to paste below. `bash scripts/verify-formal.sh --print-jar` downloads the jar and prints its size, sha256 and manifest, to re-pin it. CI runs each configuration as its own job.

## Bounds

- Every configuration has 1 peer (`Peers = {p1}`) and two endpoint instances per peer (the removed one and its replacement), and 2 addresses and 2 disco keys but where the table says 3.

| Configuration | Ticks | `PubTicks` | `TrustTicks` | Events | Holds | Leaves Out |
|---|---|---|---|---|---|---|
| `Pushed.cfg` | 0 to 3 | 1 | 2 | 3 | the engine | kept replies (the window is too short to keep one), `Ready` |
| `Waits.cfg` | 0 to 2 | 1 | 2 | 2 | the engine, `Ready`, the path epoch | kept replies |
| `Interior.cfg` | 0 to 3 | 2 | 3 | 1 | the engine, kept replies | `Ready`, a replacement endpoint (it takes a removal and an addition) |
| six `Wide*.cfg`, one for each pair of event kinds | 0 to 5 | 3 | 4 | 2 | the engine, kept replies, a replacement endpoint (where `SetPeers` is in the pair) | `Ready`, two of the four event kinds |
| `WideTicks.cfg` | 0 to 6 | 3 | 4 | 1 | the engine, kept replies | `Ready`, a replacement endpoint |
| `WideAddrs.cfg`, `WideDiscos.cfg` | 0 to 3 | 1 | 2 | 3 | the engine; 3 addresses in the first, 3 disco keys in the second | as `Pushed.cfg` |
| `WideEvents.cfg` | 0 to 3 | 1 | 2 | 4 | the engine | as `Pushed.cfg` |
| `WideSuspect.cfg` | 0 to 2 | 1 | 2 | 2 | as `Waits.cfg`, `SuspectTicks = 2` | kept replies |
| `WideSuspectHeld.cfg` | 0 to 4 | 3 | 4 | 1 | the engine, kept replies, `SuspectTicks = 2` | `Ready`, a replacement endpoint |
| `EdgeEnum.cfg` | 0 to 2 | 2 | 6 | 2 | magicsock alone | everything only the engine does |

The six pairs and `WideTicks.cfg` check the invariants of `Interior.cfg`, `StaleEndpointCannotClear`, `QueueOnlyDrains` and `DirectPushVisible`. The other five release searches each check the properties of the configuration they widen. No release search has coverage or witnesses.

- **Six for one.** The six share their bounds, and their event kinds are `SetPeers`, `Rebind`, permit close and engine close. Each takes two of the four and replaces the steps of the other two with `NoStep`. A run has at most two events (`MaxEvents = 2`), so every run at these bounds lies in at least one of the six.
- **The leads-to properties.** In place of the two leads-to properties in `EventualDirectVisibility` the six pairs and `WideTicks.cfg` check `InvPublishDrains`, `InvDueIsQueued` and `QueueOnlyDrains`, which need no graph of the behaviors. Under `Spec`'s fairness these imply both. A queue that holds a publication changes only by losing its head, and `MsPublish` stays enabled on it and always changes it, so it empties: every queued publication is delivered. A pong that is due is queued, and the step that takes it off the queue clears it: every trusted pong of an eligible peer publishes. `Pushed.cfg` and `Waits.cfg` check the leads-to properties alone, and `Interior.cfg` checks them beside the safety forms.

The CI jobs with TLC v1.7.4, measured on the lab host, Linux amd64 with 4 CPUs, Java 21.0.12.1 and a 4 GB heap, the size Java picks by itself on a machine with 16 GB, not on GitHub's runner. Each configuration runs one TLC worker. The time is that of the whole `--config` call: the search with its coverage and witness checks, or the edges with the replay.

| Configuration | States Generated | Distinct States | Time |
|---|---|---|---|
| `Pushed.cfg` | 1,160,283 | 250,102 | 1 min 51 s |
| `Waits.cfg` | 1,859,174 | 391,293 | 3 min 25 s |
| `Interior.cfg` | 1,097,897 | 225,146 | 2 min 22 s |
| `EdgeEnum.cfg` | 391,912 | 49,676 | 2 min 53 s |

On the lab host, with 4 TLC workers, five release searches have ended, and the six pairs and `WideTicks.cfg` have not been timed to their end.

| Configuration | States Generated | Distinct States | TLC Time |
|---|---|---|---|
| `WideAddrs.cfg` | 2,114,634 | 433,569 | 1 min 19 s |
| `WideDiscos.cfg` | 2,173,077 | 472,928 | 1 min 18 s |
| `WideEvents.cfg` | 2,533,257 | 496,596 | 1 min 57 s |
| `WideSuspect.cfg` | 1,859,174 | 391,293 | 1 min 35 s |
| `WideSuspectHeld.cfg` | 1,613,949 | 299,630 | 1 min 21 s |

What the bounds rest on:

- **Peers.** One is not shown to be wide enough: a search of `Pushed.cfg` with a second peer did not end in 3 minutes, and no search holds two.
- **Addresses, disco keys, events and the suspect window.** No comparison was made between either value and the next. The release run holds one more of each, and the rules held there. `WideSuspect.cfg` has the counts of `Waits.cfg`, so at those bounds the longer suspect window changes no count; `WideSuspectHeld.cfg` is the one with wider windows around it.
- **Trust and silence windows.** Those of `Interior.cfg` are not wide enough: one tick more on each changes states and steps. The six pairs and `WideTicks.cfg` hold the wider windows.
- **Ticks.** No run shows that the ticks of `Interior.cfg` are enough: a search with one tick more on the run alone did not end in 370 s. With one tick more on the run and on each of the two windows together, every state and step stays and more appear. The release searches run up to 6.

- `PubTicks` stands for `directPathSilenceWindow` (2.5 s, `endpoint.go:196`), the span magicsock publishes as `ValidUntil`; `TrustTicks` stands for `trustUDPAddrDuration` (6.5 s). Only their order matters to the safety configurations: the silence window ends first (`ASSUME TrustTicks > PubTicks /\ PubTicks >= 1`). `EdgeEnum.cfg` also keeps their ratio, because the replay runs on a clock: a tick is half the window and 1 ms, so a window is two ticks and trust ends inside the sixth. The engine adds no bound of its own.
- The replay's bounds are smaller than `Pushed.cfg`'s. `EdgeEnum.cfg` has `MaxTick = 2` and `MaxEvents = 2`: 49,676 distinct states, 391,911 edges and a listing of 383,668,025 bytes. `Pushed.cfg` has `MaxTick = 3` and `MaxEvents = 3`. The listing with those two, and the replay's own `PubTicks` and `TrustTicks`, did not finish: TLC v1.7.4 with one worker stopped with exit 255 after 437 s, with 988,082 distinct states found, 77,945 still queued and 8,526,712,963 bytes printed, on a temporary disk of 8 GiB. Nothing was replayed there.
- `SuspectTicks = 1` stands for the silence after which another address may take over (500 ms or 750 ms). `WideSuspect.cfg` and `WideSuspectHeld.cfg` set 2.
- A pong's ping may have been sent at any tick up to now, so the model accepts a late reply of any age, which includes the 15 s horizon after which magicsock ignores one (`directPathLateReplyHorizon`). An acknowledged packet may likewise have been sent at any tick, and its acknowledgment may have arrived at any tick from then to now.
- Events are SetPeers, Rebind (one per run), permit close and engine close.
- One tick is one clock for magicsock's monotonic time and the engine's wall time.

Modeled as the code does it:

- **Lock lifetimes.** A mutator that holds the Conn lock keeps it until its publication reaches the engine. While it waits, no second Conn-locked mutator starts and `ReSTUN` waits (`tailscale.com/wgengine/magicsock/magicsock.go:4166-4168`). Endpoint-lock-only mutators block only their own endpoint. A queued publication can still reach the engine after any engine step that takes only `e.mu`, including `Engine.Rebind`'s second drop and `SetPeers`' first half.
- **A failed bind.** With `DirectPathRecovery` on, the fork's `Conn.Rebind` resets the endpoint states under the Conn lock whether or not the IPv4 bind succeeded (`ResetsOnRebind`; `magicsock.go:4386-4431`). Every earlier publication is delivered first, each endpoint publishes its clear, and each endpoint's freshness boundary moves to the new rebind count.
- **Ping epoch and freshness.** A pong carries the rebind count when its ping was sent (`sent`) and the tick it was sent (`at`), and a publication carries the count as its epoch. The endpoint keeps the rebind count at its last reset (`fe`) and `freshAfter` in ticks (`fresh`). The code drops a pong whose ping was sent before `freshAfter` (`endpoint.go:3072`), and an elapsed silence window counts into `freshAfter` before `onSilenceExpiry` has run (`effectiveFreshAfterLocked`). A pong to a ping from before a reset or before the end of the window therefore never renews the path, however late it arrives. A rebind's `freshAfter = now` is modeled by `fe`, which is exact, so the tick `fresh` takes only the folded window there.
- **Disco key change.** At every change of a peer's key, the code forgets each ping it has sent and not yet had answered (`invalidateDiscoPathLocked`, `endpoint.go:3479-3496`), so no pong to an earlier ping is accepted. For a peer that has a best address, `changedActiveDiscoLocked` also moves `freshAfter` to now (`endpoint.go:2681-2692`), so an acknowledgment of data sent before the change does not count either. A peer with no best address keeps its `freshAfter`, and so does a new peer that receives its first key: moving it would start a recovery for a peer with no path to recover. The model differs in one place: `MsSwapDisco` moves `fresh` to now for every live endpoint, with a best address or without one. That refuses nothing the code accepts: the pongs it turns away answer pings the code has forgotten, and an acknowledgment counts only for data sent since the address became best. A new peer's endpoint comes from `MsAddPeer`, which leaves `fresh` at 0, as the code does.
- **Silence window.** A pong opens a window of `PubTicks` (`liveUntil`) and the path is trusted strictly before the end of it, never past `trustBestAddrUntil`. An accepted acknowledgment (`MsQuicProgress`) moves the end of an open window, and the trust bound, on from the tick the acknowledgment arrived. It never opens a window, and it moves neither the best address nor `lastPong`. `onSilenceExpiry` ends the window (`MsLiveness`): trust ends with it, and the clear is published at once, for an idle peer too (`NoRecordWithoutWindow`). No other mutator changes the window or trust except a clear, a disco change, a rebind, a pong, a kept reply that takes over and an accepted acknowledgment.
- **A mutator that brings no evidence publishes nothing while the path is trusted.** `publishDirectPathLocked` returns early then (`endpoint.go:244-247`), so a trusted path stays as its last pong or accepted acknowledgment published it; once the path is untrusted the next mutator publishes the clear. A new peer endpoint at most sends pings (`pingCandidatesLocked`, or `sendDiscoPingsLocked` for CallMeMaybe, which under `DirectPathRecovery` cannot delete the best address) and arms the probe timer, and writes no path state, so `MsNewEndpoint` changes none. The same step stands for `runHeartbeat` (`endpoint.go:1688`), which also runs each probe tick, and for the send path (`:2002`): both publish with no path-state change.
- **Late replies.** A reply that arrives after the ping timeout renews only a trusted path (`refreshFromLatePongLocked`, `endpoint.go:3179-3202`). It is a pong for the current best address here, which the model allows whenever a pong may renew.
- **Publication epoch.** A queued publication keeps the rebind count and the lease generation it began in, and the engine's record keeps them too.
- **Endpoint lifecycle.** An instance is unborn, alive or removed. A send error or CallMeMaybe reaches a removed instance (a caller kept its pointer) and never an unborn one.
- **A kept reply.** A pong from another address that answers a ping sent once the path in use had gone silent is kept while `DirectPathProgress` has not answered since (`MsHoldPong`, or `MsPong` when `betterAddr` prefers it and the path switches at once). `MsPoll` is a call of `DirectPathProgress` that brings nothing that extends the path, and `MsTakeHeldPong` is `takeHeldPong`. The code keeps a kept reply across a clear, a disco change and a removal, and the take's guards refuse it there. Where the engine is part of the model (`Engine = TRUE`), a removal drops the kept reply and `asked` (`RemovedEp`): a take publishes a switch only from a silent path, which an `ASSUME` states, and a removed endpoint has none. `MsPoll` then happens only on a live endpoint, since on a removed one it writes only `asked`. The replay (`Engine = FALSE`) keeps both, because it compares them on the code. `asked` holds the tick of the newest returned call plus one, because without a path the code counts any call that has returned, one of tick zero included.
- **`Ready` and the path epoch** (`Waits.cfg`). `EngReadyStart`, `EngConfirm` and `EngReadyResolve` are one call of `Engine.Ready` for the peer. `engEpoch` is the parity of the engine's path epoch, which is exact for a property that looks at one step.
- **Close.** `Engine.Close` takes `applyMu` (`engine/engine.go:517`) and sets `closed` under it (`:519`), so it cannot run inside `SetPeers` or `Rebind`. It releases `applyMu` (`:526`) before it waits for the protocol handlers (`:528`) and takes it again for the endpoint, adapter and socket closes (`:532-545`); neither span publishes or drops a record, and a `SetPeers` or `Rebind` between them returns at once on `closed`.

Out of scope, and why:

- Lock order itself. The model tags each mutator with the locks its code holds (`Locks`) and enforces what its holders exclude; the order `e.applyMu -> c.mu -> de.mu -> e.mu` is checked by the code comment (`engine/magicsock_options.go:82-86`) and review.
- The lease clock. A lease that ends is a SetPeers removal; readers check the lease time, so the instant between `Expires` and the expiry loop's removal shows nothing.
- `ProbeNow` and the `Changed` flag (`TestRefreshHoldAndClearRunNoProbeNow`), registration wake-ups (`TestRegistrationWakesAtValidUntilWithNoReader`), `MinRTT` (the engine takes it from `DirectPath.Latency`), the 64-entry `Registration` cap, `usableEndpoint` (`TestAnUnusablePushIsNotDirect`), relay takeover (`setBestAddrLocked` for a relay address and `udpRelayEndpointReady`, `endpoint.go:462-520`) and magicsock's probe timer (cadence, jitter and backoff): it only sends pings, and `MsPong` already models the pongs they bring.
- The engine's own prune of a lapsed record (`pruneLapsedLocked`). Without it, `NoRecordWithoutWindow` can hold only through magicsock's push.
- Why `Engine.Rebind`'s second drop (`engine/port.go:89-96`) is needed. With the fork's reset, each endpoint's clear reaches the engine before the second drop and deletes the record, so the model cannot tell the drop from a no-op. The drop stays in the code for a clear that is not published (an endpoint already removed, or one whose last publication was zero).
- The relayed fallback. `TestPermitClosedOrPeerRemovedInsideTheStatusReadYieldsNone` covers the recheck after its unlocked `UpdateStatus`; the direct readers (`Path`, `Link`, registration and `LiveConfirmations`) share one live-record test, so the model has one reader.
- What an acknowledgment proves. `MsQuicProgress` takes the pair as given. It does not model the route the packet and its acknowledgment took, the conversion of the pair's wall times to magicsock's clock, the 15 s limit on a pair's age (`directPathLateReplyHorizon`), the gates on an expired, closing or UDP-less endpoint (`progressRefusalLocked`), which of the peer's connections the engine answers from (`TestDirectPathProgressReadsLiveConnections`), or quic-go's record of the pair. The fork's tests cover the route and the clocks.
- A second rebind per run and a second replacement endpoint per peer.
- `Tick` invalidates every open window and read, which is exact at `PubTicks = 1`. Above 1 it is over-broad: in `Interior.cfg` and the release searches with `PubTicks` above 1, `NoFalseNone` says nothing about a window that a tick falls in.
- The pings `Ready` sends, their spacing and the call's cancellation.
- A kept reply together with `Ready` or the path epoch. No configuration has both: the window of `Waits.cfg` is too short to keep a reply, and `Interior.cfg` and every release search but `WideSuspect.cfg` set `Observers = FALSE`. The two parts are enough apart, because they meet only in the engine's record: a reply that takes over publishes the same kind of value as a pong (`MsTakeHeldPong`, then `MsPublish`), so the engine stores it, stamps its pong time and advances the path epoch by the rules that `Waits.cfg` checks for a pong and `TestPathPublicationTable` reads from the code.

State that no property reads is not kept: the last publication step (properties read the queue head the step removes), a closed window's contents, `asked` and the kept reply of a removed endpoint where the engine is part of the model, and reads that change nothing an open window can see. Each cut leaves every property's observations as they were.

## Covered Code

Each action cites the code it stands for. `scripts/verify-formal.sh` reads this section: every backticked `.go` or `.tla` path below is a covered file, and it gives TLC each covered `.tla` file, a table written from the code. The fork files come from the module that `go list -m -f '{{.Dir}}' tailscale.com` names, so the check follows this repository's pin of the fork (or a replace in `go.mod`, as a check of a fork candidate sets).

| Model step | Code | Locks |
|---|---|---|
| `MsPong` | `tailscale.com/wgengine/magicsock/endpoint.go:2992-3159` (`handlePongConnLocked`: late-reply split `:3011-3036`, best address and trust `:3106-3125`, silence window `:3138-3151`, publication `:3155`), `refreshFromLatePongLocked :3179-3202` | Conn and endpoint |
| `MsPong` freshness guard (`sent >= fe`, `at >= EffFresh`) | `tailscale.com/wgengine/magicsock/endpoint.go:3072` (`sp.at.Before(de.effectiveFreshAfterLocked(now))`), `effectiveFreshAfterLocked :336-341`, `freshAfter :97`, `:2942` (a rebind sets it again) | endpoint |
| `MsQuicProgress` | `tailscale.com/wgengine/magicsock/endpoint.go:1516-1531` (`probeDirectPathLocked`, the probe tick that asks), `progressFloorLocked :1538-1551`, `pollDirectPathProgress :1578-1599` (lock, gates, window, publication `:1597`), `progressRefusalLocked :1606-1628`, `runHeartbeat :1688-1779` (polls with no lock held, `:1700`); `engine/magicsock_options.go:122-138` (`directPathProgress`, the answer) | endpoint |
| `MsLiveness` | `tailscale.com/wgengine/magicsock/endpoint.go:426-457` (`onSilenceExpiry`: window end `:432-440`, publication `:442`), `consumeElapsedSilenceLocked :349-353`, `stopLivenessLocked :391-398`, `armSilenceTimerLocked :406-411`, `directValidUntilLocked :289-297` | endpoint |
| `MsPingTimeout` | `tailscale.com/wgengine/magicsock/endpoint.go:2148-2178` (`discoPingTimeout`, `expiryPending` guard `:2160`, clear `:2161-2169`), `keepForLateReplyLocked :2191-2208` | endpoint |
| `MsSendError` | `tailscale.com/wgengine/magicsock/endpoint.go:2906-2918` (`noteBadEndpoint`), `clearBestAddrLocked :2892-2901` | endpoint |
| `MsNewEndpoint` (netmap) | `tailscale.com/wgengine/magicsock/endpoint.go:2697-2765` (`updateFromNode`, deferred publication `:2703`), `setEndpointsLocked :2769-2817` (pings `:2805`), `pingCandidatesLocked :377-384`; `tailscale.com/wgengine/magicsock/magicsock.go:3615-3724` (`upsertPeerLocked`: `updateFromNode :3653`, new endpoint `:3689,3722`), `SetNetworkMap :3441` | Conn and endpoint |
| `MsNewEndpoint` (ping from a new address) | `tailscale.com/wgengine/magicsock/endpoint.go:2826-2886` (`addCandidateEndpoint`, pings `:2870`, publication `:2884`), `tailscale.com/wgengine/magicsock/magicsock.go:3010` | Conn and endpoint |
| `MsNewEndpoint` (CallMeMaybe) | `tailscale.com/wgengine/magicsock/endpoint.go:3330-3416` (`handleCallMeMaybe`, deferred publication `:3337`), `sendDiscoPingsLocked :2387-2423`, `deleteEndpointLocked :938-958`, `tailscale.com/wgengine/magicsock/magicsock.go:2808` | endpoint |
| `MsSwapDisco` | `tailscale.com/wgengine/magicsock/endpoint.go:2681-2692` (`changedActiveDiscoLocked`: with a best address, `freshAfter` moves to now `:2683-2689`), caller `:2723` in `updateFromNode`; `invalidateDiscoPathLocked :3479-3496` forgets the outstanding pings. The other callers (`endpoint.go:2665`, `tailscale.com/wgengine/magicsock/magicsock.go:5151`) make the same swap on a key change that does not come from `SetPeers`, and `upsertPeerLocked` calls it on a new endpoint, which has no path yet (`tailscale.com/wgengine/magicsock/magicsock.go:3713`) | Conn and endpoint |
| `MsRemovePeer` | `tailscale.com/wgengine/magicsock/magicsock.go:3781-3815` (`RemovePeer` deletes the endpoint, which calls `stopAndReset`), `tailscale.com/wgengine/magicsock/endpoint.go:3446-3466` (`stopAndReset`, its clear `:3464`) | Conn and endpoint |
| `MsAddPeer` | `engine/peers.go:140` (`SetNetworkMap` creates the endpoint), `tailscale.com/wgengine/magicsock/magicsock.go:3441,3689`; no publication | Conn |
| `RebindDrop1` | `engine/port.go:68-83` (`applyMu :69`, drop `:76`, unlock `:82`; the two contexts it ends and replaces before the unlock change no modeled state); the drop removes each record through `writePathLocked` (`engine/port.go:115-123`, `engine/link.go:262-292`) | engine `e.mu` |
| `RebindMagic(ok)` | `engine/port.go:84` (`e.magic.Rebind()`), `tailscale.com/wgengine/magicsock/magicsock.go:4386-4407` (`Conn.Rebind`; a failed bind resets too, `resetAfterFailedBind`'s guard `:4417`), `:4425-4431` (`resetEndpointStates`), `tailscale.com/wgengine/magicsock/endpoint.go:2923-2948` (`noteConnectivityChange`: window end `:2940`, `freshAfter :2942`, revalidate `:2944`, publication `:2947`) | Conn and endpoint (reset) |
| `RebindDrop2` | `engine/port.go:89-96` (second drop `:91`, `resetRTTLocked :92`) | engine `e.mu` |
| `RebindEnd` | `engine/port.go:97-98` (`checkPort`, `ReSTUN`), `tailscale.com/wgengine/magicsock/magicsock.go:4166-4168` (`ReSTUN` takes the Conn lock) | Conn |
| `SetPeersStart`, `SetPeersEnd` | `engine/peers.go:47-76` (`SetPeers`, `applyMu :73`), `:79-128` (`applyPeersLocked`: permit `:81-83`, key-change drop `:109-115`, removal drop `:117-125`, unlock `:128`), `:129-151` (the magicsock calls), `:173-177` (`Expire`), `:191-268` (`expiryLoop`: an ended permit calls `Expire` `:196-203`, an ended lease is a removal `:249-266`) | engine (`applyMu`, `e.mu`) |
| `PermitClose` | `engine/permit.go:18-33` (`packetPermit`: the first read that finds the deadline passed latches it and wakes the expiry loop, whichever caller reads first: a reader, the expiry loop or the per-datagram check in packetconn.go, which reads it through `engine/engine.go:379` and touches no record) | none |
| `EngClose` | `engine/engine.go:499-554` (`applyMu :517`, `closed = true :519`, `applyMu` released `:526`, handler wait `:528`, endpoint, adapter and socket closes `:532-545`) | engine (`applyMu`, `e.mu`) |
| `MsHoldPong` | `tailscale.com/wgengine/magicsock/endpoint.go:3095-3105` (the reply is kept), `directPathSilentLocked :1373-1376`, `progressAnsweredLocked :1383-1386`, `heldPong :827` | Conn and endpoint |
| `MsTakeHeldPong` | `tailscale.com/wgengine/magicsock/endpoint.go:1393-1422` (`takeHeldPong`: guards `:1402-1405`, publication `:1421`) | endpoint |
| `MsPoll` | `tailscale.com/wgengine/magicsock/endpoint.go:1578-1599` (`pollDirectPathProgress`: the answer's time `:1591`, the take that follows `:1585`), `wakeDirectPathProbeLocked :1483-1507`, `askDirectPathProgress :1558-1569` | endpoint |
| `EngReadyStart`, `EngConfirm`, `EngReadyResolve` | `engine/path.go:242-285` (`Ready`), `readyLocked :187-194`; `engine/confirm.go:21-35` (`sendPing`, the pings `Ready` sends; they change no modeled state); `engine/peers.go:65-67` (the confirmation comes with a peer update); the epoch `engine/link.go:262-292` | engine `e.mu` |
| `MsPublish` | `engine/magicsock_options.go:39-44` (`DirectPathFunc`), `:89-110` (`directPathPublished`; `ProbeNow` runs only after a store, `:99-110`), `:140-146` (clear), `:148-158` (hold, defensive: not reachable under `DirectPathRecovery`), `:163-212` (store; a `FromProgress` push keeps the `lastPong` of a record of the same address and disco key `:180-183`, and with no such record, as after `Rebind` or a prune removed it, stamps the time of the push; a push that stamps it wakes a waiting `Ready` `:185-188`, which changes no modeled state); the record `engine/engine.go:189-194`; every store, hold and removal of the record goes through `engine/link.go:262-292` (`writePathLocked`, the only writer of the record map: its record write is the one the model's step makes, and the epoch, registration wake, watcher mark and signal to a pending dial it adds under the same `e.mu` change no modeled state) | engine `e.mu` |
| `EngReadAtomic` | `engine/path.go:79-81,94-103` (`timely`, `liveDirectLocked`), `:134-180` (`Path`, `pathLocked`), `:187-194` (`readyLocked`: `Ready`'s read takes the live-record test, the record's pong time and the peer's confirmation under one `e.mu` read lock), `engine/link.go:370-401` (`linkLocked`, `readLink`: `Link`'s read takes `pathLocked`'s live-record test, with the same unlocked status read and recheck as `Path`), `engine/registration.go:73-92`, `engine/observed.go:57-70`; the one bound `PubTicks` stands for `ValidUntil` (`timely` reads it at `engine/path.go:79-81`, `deadline` at `:84-86`) | engine `e.mu` |

The send path and the heartbeat publish with no path-state change (`tailscale.com/wgengine/magicsock/endpoint.go:1707,2002`), and a netmap mutation of a peer's endpoint list publishes after `setEndpointsLocked` (`tailscale.com/wgengine/magicsock/magicsock.go:4539`). The model covers them with `MsSendError` and `MsNewEndpoint`, which over-approximate: each publishes the clear once the path is untrusted, or nothing while it is trusted.

The tables written from the code:

- `engine/testdata/path_publication_table.tla`
- `tailscale.com/wgengine/magicsock/testdata/path_publication_heldpong_table.tla`

## Trusted Assumptions

- One clock: magicsock's monotonic time and the engine's wall time advance together, and neither steps.
- A mutator's critical section is atomic, and its publication reaches the engine before its locks are released.
- A disco ping is answered at most once, and a pong names its ping.
- `DirectPathProgress` returns only packets the peer acknowledged. The model takes the pair as given.
- Sends and receives on a route other than the best address, data activity and UDP lifetime probing do not happen. The replay never produces them.

## How the Code Is Tied

The model states its own step rules and checks them, by `ASSUME`, against two tables that Go tests write from the code over every input:

| Table | Written by | Code It Runs | Rows |
|---|---|---|---|
| `engine/testdata/path_publication_table.tla` | `TestPathPublicationTable`, `engine/path_formal_test.go` | `directPathPublished` with each kind of value over each state of a record and a lease; `readyLocked` | `WriteRows`, `ReadyRows` |
| `testdata/path_publication_heldpong_table.tla` beside magicsock | `TestHeldPongTable`, `wgengine/magicsock/heldpong_formal_test.go` in the fork | `bestAddrTrustedLocked`, `takeHeldPong` | `TrustRows`, `TakeRows` |

Each test fails when the code and its committed table differ. To write a table again, run the test with `-update-path_publication-table`.

The fork's `TestPathPublicationReplay` drives a real `Conn` and endpoint through every step `EdgeEnum.cfg` prints, from every state it reaches. At each state it makes every call it can, and says from what it reads on the endpoint whether magicsock takes the call. A call magicsock takes has exactly one printed step, also when it changes nothing, and must end in that step's state. A call it refuses has no printed step and must leave the endpoint where it was. A refused call and one that changes nothing look the same on the endpoint, so only the test's own account (`takes`) tells a step missing from the model from a refusal. That account states the guards of the model's steps a second time: a change of a guard changes both. It audits every field of `endpoint`, so a new field fails it until it is placed. `scripts/verify-formal.sh` runs it on a copy of the fork module that `go.mod` names.

What the replay does not reach: a reply older than the ping timeout (its pings are at most two ticks old), a second rebind, more than one replacement endpoint, and any step of the engine.

Where the model accepts more than the code can do, or less:

- `MsSwapDisco` moves `fresh` to now for a peer without a best address too. The code has forgotten those pings.
- A replacement endpoint accepts a reply to a ping of a tick before it existed. The code would take such a ping too, but has none.
- `MsPingTimeout` times out a ping sent now. A timeout of a ping sent before the last proof changes nothing in the code.
- A kept reply that passes the silence test also passes the freshness test in every state the model reaches, because each event that moves `freshAfter` also ends trust. The take's freshness guard is therefore checked by the fork's table, not by a property.

## The Failed-Bind Window

Without the fork's reset after a failed bind, the model stops on `NoStaleRepublishAcrossPeerOrRebind`. TLC prints this trace, one state per step; the steps against the code:

1. `RebindDrop1`: `Engine.Rebind` takes `applyMu`, drops every record under `e.mu` and unlocks (`engine/port.go:69-82`).
2. `RebindMagic`: `Conn.Rebind` runs `c.rebind`, the IPv4 bind fails, and an early return skips `resetEndpointStates`. Nothing moves any endpoint's `freshAfter`, and no clear is published.
3. `RebindDrop2`: the second drop takes `e.mu` and clears the records.
4. `RebindEnd`: `checkPort` and `ReSTUN`. `Engine.Rebind` returns.
5. `MsPong`: a direct pong from A runs `handlePongConnLocked` under the Conn and endpoint locks. It answers a ping sent before the rebind, and the old socket's reader delivers it late. The freshness guard passes it, because `freshAfter` never moved.
6. `MsPublish`: the pong's push takes `e.mu` and stores A, a record from before the rebind that is live until its `ValidUntil`, at most the 2.5 s silence window after the pong, and that outlives `Engine.Rebind`.

The pong may run just as well before the failed bind or between the drops; the trace is one legal order. A `ReSTUN` before the second drop does not close it: it takes the Conn lock and returns at once when no pong handler holds it. A barrier after the second drop only narrows the window, since a pong one step later still stores a path the old socket carried, live for up to the 2.5 s silence window.

The fix is in the fork, at the layer that holds the cause: with `DirectPathRecovery` on, `Conn.Rebind` resets the endpoint states when its bind fails too (`magicsock.go:4386-4431`). The reset starts each endpoint's freshness boundary (`endpoint.go:2942`; `:3072` drops a pong to an earlier ping) and publishes each endpoint's clear before `Rebind` returns. The model checks it as `ResetsOnRebind(ok) == TRUE` and the `sent >= fe` guard on `MsPong`. `Engine.Rebind` adds no call for it.

A pong whose ping was sent after the reset arrives on the new socket and is fresh, as it should be. After a failed IPv4 bind that can only be an IPv6 reply or a reply on a later bind.

## Fingerprint

The fingerprint is the sha256 of a manifest with one line per covered file, `<sha256>  <name>`, sorted by name with `LC_ALL=C`. The names are the ones in Covered Code: `engine/...` relative to the repository root, and `tailscale.com/wgengine/magicsock/...` for the pinned fork. A listed file that does not exist is a FAULT. `bash scripts/verify-formal.sh --model path_publication --fingerprint` prints the manifest and the line to record.

The commit that last recorded the fingerprint is the last resync, so this command finds it (the script prints it with the expected fingerprint when the check fails), and `git diff <that commit> HEAD -- ':(top)engine'` shows what changed in the engine files since (the `:(top)` pathspecs make both commands work from any directory):

```sh
git log -1 -S'Fingerprint: <recorded fingerprint>' -- ':(top)formal/path_publication/README.md'
```

A resync records only the new fingerprint, in the one commit that changes the covered code and the model.

Fingerprint: baa1fb656ad664abf7c9d9628031f6c1d1fac991cc50f566270151d39b255dd3

## Resync

A fingerprint mismatch means covered code changed after the model was last checked against it. Resync before the next verification, and edit only the model and this file:

1. Find the last resync with the `git log` command above, read every change to the covered files since it, and say whether the model still describes it; confirm "no effect" against the model, not the commit message.
2. Update the model and the Covered Code table from the code, then rerun `bash scripts/verify-formal.sh --model path_publication --fingerprint`.
3. Replay a counterexample against the code step by step; a step the code cannot take means the model is wrong.
4. Record the new fingerprint here, in the same commit as the code and model changes.
