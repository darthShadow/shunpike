# Android Glue

Plain Kotlin source files for an Android application or binding module that embeds Shunpike's `device` core. Build these files from the same Shunpike version as your Go binding so the glue and the core stay in sync.

The glue calls no generated binding directly. Your embedding layer connects four hooks:

- `PlatformObserver` -> `device.SetPlatformJSON`
- `PlatformObserver.bindSocket` -> `device.SetSocketBinder`
- `PlatformTrust.verify` -> `device.SetTrustVerifier`
- `NodeKeyStore` -> `device.Config.NodeKey`

For speed tests over regular HTTPS, leave `device.Config.RegularTransport` nil and set `device.Config.RegularAuth` to add your request auth headers. Without `SetSocketBinder` wired, a regular-route speed test that requires an unmetered network is refused.

## Files

### `PlatformObserver.kt`

Watches `ConnectivityManager`, Data Saver (`ACTION_RESTRICT_BACKGROUND_CHANGED`), and battery saver, and pushes platform state as JSON to your callback:

- **Lifecycle and power:** `foreground` stays `true`. Battery saver maps to `low_power` on phones and tablets; TVs report `low_power: false`.
- **Network cost and socket binding:** `network_cost` is `metered` when the default network is metered or Data Saver restricts the app, `unmetered` otherwise, and `unknown` before capabilities arrive or after `stop()`. Cost-only updates push without bumping `route_epoch`. `bindSocket(fd)` binds a socket to the default network without locking and throws `IOException` unless the latest state is `unmetered` with a network present.
- **Route changes:** Because the Go engine cannot read the OS interface list on Android, each snapshot carries all networks with internet access (VPNs included), and `route_epoch` increments whenever that snapshot changes. Call `reportNetworkChange()` to bump `route_epoch` for changes Android does not broadcast, such as a granted local network permission.

### `PlatformTrust.kt`

Verifies server certificate chains with Android's platform trust manager so the app's network security configuration decides trust rather than Go's bundled roots. Pass `verify` to `device.SetTrustVerifier`.

### `NodeKeyStore.kt`

Stores the device's 32-byte node private key in the app's no-backup directory, encrypted with an Android Keystore key. `load` returns `null` when the key is absent (including Android 7--11 Keystore service failures that return `null` from `getKey`) or permanently invalidated (`KeyPermanentlyInvalidatedException`, malformed file, or authentication tag failure); any other error throws and leaves the file untouched.

## Requirements and Key Storage

- **Minimum Android API level:** 24.
- **Manifest permissions:** `ACCESS_NETWORK_STATE` and `INTERNET`.
- **Key naming:** A key store takes an opaque UTF-8 storage key (1 to 1,024 bytes) and uses only its lowercase hex SHA-256: file name `shunpike-node-key-<hex>.bin` and Keystore alias `shunpike-node-key.<hex>`.

## Testing Limits

CI cross-compiles Shunpike's Go library packages for Android without cgo and runs the Kotlin unit tests in `device/androidtest` on Linux under Robolectric (API levels 24 and 36). Neither CI nor this release runs tests on an Android emulator or a real Android phone.
