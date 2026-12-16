# Apple Glue

Plain Swift, source only, for an app or a bundle that embeds the device core on iOS, tvOS or macOS. It calls no generated binding: each piece hands a string or a byte buffer to a function you give it or returns one, and the embedding code connects it to the core's `SetPlatform`. A Swift package cannot name a source folder outside its root, so a package that embeds this glue carries a byte-for-byte copy and checks it against the shunpike version in use.

| File | What it does |
|---|---|
| `PlatformObserver.swift` | Watches `NWPathMonitor`, the low power switch (iPhone and iPad) and app visibility (iOS and tvOS), and hands the platform state, as JSON, to a function you give it. `route_epoch` rises on every path update. The background media claim is per core client (`Client.SetBackgroundMedia`), not part of this state. `reportNetworkChange()` raises `route_epoch` for a change the OS does not announce, such as a granted Local Network permission. |
| `NodeKeyStore.swift` | Keeps the device's node private key as a data protection keychain item, readable after the first unlock and never restored to another device. `load` returns nil only when no item exists; any other error throws and leaves the item alone. On macOS the process must be signed and provisioned, or the keychain answers `-34018`. |

A key store is named by an opaque storage key of 1 to 1024 bytes of UTF-8. Only its SHA-256 (lowercase hex) is used: it is the keychain account, under the service `shunpike.node-key`.

Floors: iOS 18, tvOS 26, macOS 26.
