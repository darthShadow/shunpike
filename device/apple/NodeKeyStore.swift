import CryptoKit
import Foundation
import Security

/// A Keychain call failed. The stored key, if any, is untouched.
public struct NodeKeyStoreError: Error, Equatable, CustomStringConvertible {
    /// The Keychain's `OSStatus`. On macOS, `-34018` means the process is not signed and provisioned for the data
    /// protection keychain.
    public let status: OSStatus
    public let operation: String

    public var description: String { "node key store: \(operation) failed with OSStatus \(status)" }
}

/// Keeps a device's node private key for one server and one account, named by the app's opaque `storageKey`.
///
/// The key is a generic password item in the data protection keychain, readable after the first unlock and never
/// restored to another device (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`). `load` returns nil only when no
/// item exists; every other Keychain error throws and leaves the item alone, because the key is still there when
/// the error passes. The caller then lets the core make a new key and saves it.
public final class NodeKeyStore: Sendable {
    private static let service = "shunpike.node-key"
    private let account: String

    /// `storageKey` is any string of 1 to 1024 bytes of UTF-8; the characters do not matter, because only its SHA-256
    /// (lowercase hex) names the Keychain account. Another `storageKey` never reads this one's key; the same one always
    /// does. An invalid `storageKey` returns nil.
    public init?(storageKey: String) {
        let bytes = Data(storageKey.utf8)
        guard (1...1024).contains(bytes.count) else { return nil }
        account = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    /// Returns the stored key, or nil when there is none.
    public func load() throws -> Data? {
        var query = identity()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else { throw NodeKeyStoreError(status: errSecInternalError, operation: "load") }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw NodeKeyStoreError(status: status, operation: "load")
        }
    }

    /// Stores `key`, replacing any earlier one.
    public func save(_ key: Data) throws {
        let update = SecItemUpdate(identity() as CFDictionary, [kSecValueData as String: key] as CFDictionary)
        switch update {
        case errSecSuccess:
            return
        case errSecItemNotFound:
            var item = identity()
            item[kSecValueData as String] = key
            item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let status = SecItemAdd(item as CFDictionary, nil)
            guard status == errSecSuccess else { throw NodeKeyStoreError(status: status, operation: "save") }
        default:
            throw NodeKeyStoreError(status: update, operation: "save")
        }
    }

    // The attributes that find this store's item. kSecUseDataProtectionKeychain is what iOS and tvOS always do; macOS
    // asks for it, and an unsigned process then gets errSecMissingEntitlement (-34018).
    private func identity() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }
}
