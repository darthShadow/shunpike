# Android Glue

Plain Kotlin, source only, for an app or a bundle that embeds the device core on Android. It calls no generated binding: each piece takes or returns a string or a byte array, and the embedding code connects it to the core's `SetPlatform` and `SetTrustVerifier`. Build it into the module that holds the Go binding, from the same shunpike version, so the glue and the core agree.

| File | What it does |
|---|---|
| `PlatformObserver.kt` | Watches `ConnectivityManager` and battery saver and hands the platform state, as JSON, to a function you give it. The engine cannot read the interface list on Android, so each state carries the full snapshot; `route_epoch` rises exactly when the snapshot changes. Pass the JSON to `SetPlatform`. `reportNetworkChange()` raises `route_epoch` for a change the OS does not announce, such as a granted local network permission. |
| `PlatformTrust.kt` | Checks a server's chain with the platform's trust manager, so the app's network security configuration decides and Go's own roots never do. Install `verify` as the core's trust verifier. |
| `NodeKeyStore.kt` | Keeps the device's node private key under the app's no-backup folder, encrypted with an Android Keystore key. `load` returns null when the key is absent (`getKey` returns null) or permanently lost (a `KeyPermanentlyInvalidatedException`, alone or as the cause of an `UnrecoverableKeyException`, or a file that no longer decrypts); any other error, an `UnrecoverableKeyException` with another cause included, throws and leaves the file alone. |

The manifest needs `ACCESS_NETWORK_STATE` and `INTERNET`. Minimum API level 24.

A key store is named by an opaque storage key of 1 to 1024 bytes of UTF-8. Only its SHA-256 (lowercase hex) is used: the file is `shunpike-node-key-<hex>.bin`, and the Keystore alias is `shunpike-node-key.<hex>`.
