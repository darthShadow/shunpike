# Apple Glue

Plain Swift source files for an iOS, tvOS, or macOS application or binding module that embeds Shunpike's `device` core. The repository root's [`Package.swift`](../../Package.swift) exposes this directory as the `ShunpikeDevice` SwiftPM library product; depend on this repository at the same Shunpike version as your Go module instead of copying the Swift files.

The glue calls no generated binding directly. Your embedding layer connects two hooks:

- `PlatformObserver` -> `device.SetPlatformJSON`
- `NodeKeyStore` -> `device.Config.NodeKey`

Speed tests over regular HTTPS need no extra glue: leave `device.Config.RegularTransport` nil and set `device.Config.RegularAuth` to add your request auth headers. A regular-route speed test that requires an unmetered network binds its sockets to the observer's `default_route_interface`.

## Files

### `PlatformObserver.swift`

Watches `NWPathMonitor`, Low Power Mode, and app visibility, and pushes platform state as JSON to your callback:

- **Lifecycle and power:** On iOS and tvOS, visibility reads `UIApplication.shared` at `start` (unavailable in app extensions) and tracks transitions thereafter; `foreground` is `false` while in the background (including scene-based app launch), and nothing is pushed until visibility is read. macOS stays `foreground: true`. Apps that stay active in the background tell each `device.Client` with `SetBackgroundActive`. Low Power Mode maps to `low_power` on iOS and iPadOS; tvOS and macOS report `low_power: false`.
- **Network cost and interface:** `network_cost` is `metered` when the path is expensive or constrained (cellular, personal hotspot, or Low Data Mode), `unmetered` on any other satisfied path, and `unknown` when `status != .satisfied` or after `stop()`. `default_route_interface` is the preferred interface (first in `availableInterfaces`, including a preferred VPN) or empty without a satisfied path or after `stop()`, pushed together with `network_cost`.
- **Route changes:** `route_epoch` increments on every path update. Call `reportNetworkChange()` to bump `route_epoch` for changes the OS does not announce, such as a granted Local Network permission.

### `NodeKeyStore.swift`

Stores the device's 32-byte node private key as a data-protection keychain item, readable after first unlock and never restored to another device. `load` returns `nil` only when no item exists; any other error throws and leaves the item untouched. On macOS, the process must be signed and provisioned or the keychain returns `-34018`.

## Requirements and Key Storage

- **Declared SwiftPM platforms (`Package.swift`):** iOS 18, tvOS 26, macOS 26 (Swift 5 language mode).
- **Key naming:** A key store takes an opaque UTF-8 storage key (1 to 1,024 bytes) and uses only its lowercase hex SHA-256 as the keychain account under service `shunpike.node-key`.

## Testing Limits

CI cross-compiles Shunpike's Go library packages for iOS without cgo, builds `ShunpikeDevice` unsigned for iOS and tvOS, and runs `swift build --product ShunpikeDevice` and `swift test` on macOS (unit tests in `device/appletest` against in-memory fakes). Neither CI nor this release runs tests on simulators or real iPhones, iPads, or Apple TVs.
