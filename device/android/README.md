# Android Glue

Plain Kotlin, source only, for an app or a bundle that embeds the device core on Android. It calls no generated binding: the embedding code connects `PlatformObserver` to `SetPlatformJSON`, `PlatformTrust` to `SetTrustVerifier`, `NodeKeyStore` to `Config.NodeKey`, and `PlatformObserver.bindSocket` to `SetSocketBinder`. A speed test over regular HTTPS leaves `Config.RegularTransport` nil, with `Config.RegularAuth` adding the app's auth headers. Without a binder, such a test that may use only an unmetered network is refused. Build it into the module that holds the Go binding, from the same shunpike version, so the glue and the core agree.

| File | What it does |
|---|---|
| `PlatformObserver.kt` | Watches `ConnectivityManager`, Data Saver (`ACTION_RESTRICT_BACKGROUND_CHANGED`) and battery saver (phones and tablets only; TVs report `low_power: false`), and hands the platform state as JSON to a function you give it. The engine cannot read the interface list on Android, so each state carries the full snapshot of the networks with internet access, VPNs included, and `route_epoch` rises exactly when the snapshot changes. `network_cost` is `metered` when the default network is metered or Data Saver restricts the app, `unmetered` otherwise, and `unknown` until the system reports the default network's capabilities and after `stop()`; a cost-only change pushes without raising `route_epoch`. `bindSocket(fd)` binds a socket to the default network, and throws `IOException` unless the latest push reads `unmetered` with a network present; it takes no lock. `foreground` stays `true`. Pass the JSON to `SetPlatformJSON`. `reportNetworkChange()` raises `route_epoch` for a change the OS does not announce, such as a granted local network permission. |
| `PlatformTrust.kt` | Checks a server's chain with the platform's trust manager, so the app's network security configuration decides and Go's own roots never do. Install `verify` as the core's trust verifier. |
| `NodeKeyStore.kt` | Keeps the device's node private key under the app's no-backup folder, encrypted with an Android Keystore key. `load` returns null when the key is absent (`getKey` returns null, which Android 7 to 11 also answer when the Keystore service fails) or permanently lost (a `KeyPermanentlyInvalidatedException`, thrown itself or among another exception's causes, or a file that is not in the stored form or fails its authentication tag); any other error throws and leaves the file alone. |

The manifest needs `ACCESS_NETWORK_STATE` and `INTERNET`. Minimum API level 24.

A key store is named by an opaque storage key of 1 to 1024 bytes of UTF-8. Only its SHA-256 (lowercase hex) is used: the file is `shunpike-node-key-<hex>.bin`, and the Keystore alias is `shunpike-node-key.<hex>`.

CI cross-compiles the Go library packages for Android without cgo and runs the Kotlin unit tests in `device/androidtest` on Linux with Robolectric (API levels 24 and 36), without an Android emulator or device.
