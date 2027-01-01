import Foundation
import Security
import XCTest

@testable import ShunpikeDevice

/// A Keychain in memory, with one item for each service and account. It records the calls of one operation and can
/// fail one of them, or apply none from one on, as when the process dies.
final class FakeKeychain: KeychainAccess, @unchecked Sendable {
    struct Call: Equatable {
        let name: String
        let dictionaries: [NSDictionary]
    }

    enum Fault {
        case healthy
        /// The call of this index returns the status and changes nothing.
        case fail(Int, OSStatus)
        /// The process dies before the call of this index: neither it nor a later one reaches the Keychain.
        case die(Int)
    }

    private(set) var calls: [Call] = []
    private var items: [String: Data] = [:]
    private var fault = Fault.healthy

    /// Starts an operation: its calls count from zero.
    func begin(_ fault: Fault) {
        self.fault = fault
        calls = []
    }

    func copyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
        if let status = record("copyMatching", [query]) { return status }
        guard let data = items[item(query)] else { return errSecItemNotFound }
        result?.pointee = data as NSData
        return errSecSuccess
    }

    func update(_ query: CFDictionary, _ attributesToUpdate: CFDictionary) -> OSStatus {
        if let status = record("update", [query, attributesToUpdate]) { return status }
        let name = item(query)
        guard items[name] != nil else { return errSecItemNotFound }
        items[name] = value(attributesToUpdate)
        return errSecSuccess
    }

    func add(_ attributes: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
        if let status = record("add", [attributes]) { return status }
        let name = item(attributes)
        guard items[name] == nil else { return errSecDuplicateItem }
        items[name] = value(attributes)
        return errSecSuccess
    }

    // The store never deletes. A change that makes it delete finds the call here, and the tests see its effect.
    func delete(_ query: CFDictionary) -> OSStatus {
        if let status = record("delete", [query]) { return status }
        return items.removeValue(forKey: item(query)) == nil ? errSecItemNotFound : errSecSuccess
    }

    // Records the call, and returns the status it fails with when the fault reaches it.
    private func record(_ name: String, _ dictionaries: [CFDictionary]) -> OSStatus? {
        let index = calls.count
        calls.append(Call(name: name, dictionaries: dictionaries.map { $0 as NSDictionary }))
        switch fault {
        case .fail(let at, let status) where at == index: return status
        case .die(let at) where index >= at: return errSecNotAvailable
        default: return nil
        }
    }

    private func item(_ dictionary: CFDictionary) -> String {
        let entries = dictionary as NSDictionary
        let service = entries.object(forKey: kSecAttrService as String) as? String ?? ""
        let account = entries.object(forKey: kSecAttrAccount as String) as? String ?? ""
        return "\(service)/\(account)"
    }

    private func value(_ dictionary: CFDictionary) -> Data {
        (dictionary as NSDictionary).object(forKey: kSecValueData as String) as? Data ?? Data()
    }
}

final class NodeKeyStoreTests: XCTestCase {
    private static let storageKeys = ["https://one.example|alex", "https://two.example|alex"]
    // The lowercase hex SHA-256 of each storage key, written out so that the store's own hashing is checked.
    private static let accounts = [
        "eda19702d1c8c008b21343d6ddbfa9326503201a8886ec772eeeb772306b57f2",
        "e2ffbb10de4a1b5bca5f2ed5b79f253a94ed41811683e6a1a23d88aca1d9374c",
    ]
    private static let errors: [OSStatus] = [
        errSecInteractionNotAllowed, errSecNotAvailable, errSecAuthFailed, errSecMissingEntitlement,
        errSecInternalError,
    ]

    func testEveryCallPassesExactlyTheseEntries() throws {
        let keychain = FakeKeychain()
        let store = try XCTUnwrap(NodeKeyStore(storageKey: Self.storageKeys[0], keychain: keychain))
        let first = Data([1, 2, 3])
        let second = Data([4, 5])
        let identity: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "shunpike.node-key",
            kSecAttrAccount as String: Self.accounts[0],
            kSecUseDataProtectionKeychain as String: true,
        ]
        var query = identity
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var newItem = identity
        newItem[kSecValueData as String] = first
        newItem[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let load = FakeKeychain.Call(name: "copyMatching", dictionaries: [query as NSDictionary])
        func update(_ key: Data) -> FakeKeychain.Call {
            let change: [String: Any] = [kSecValueData as String: key]
            return FakeKeychain.Call(name: "update", dictionaries: [identity as NSDictionary, change as NSDictionary])
        }

        keychain.begin(.healthy)
        XCTAssertNil(try store.load())
        XCTAssertEqual(keychain.calls, [load])

        keychain.begin(.healthy)
        try store.save(first)
        let add = FakeKeychain.Call(name: "add", dictionaries: [newItem as NSDictionary])
        XCTAssertEqual(keychain.calls, [update(first), add])

        keychain.begin(.healthy)
        try store.save(second)
        XCTAssertEqual(keychain.calls, [update(second)])

        keychain.begin(.healthy)
        XCTAssertEqual(try store.load(), second)
        XCTAssertEqual(keychain.calls, [load])
    }

    func testLoadThrowsForEveryErrorButNotFound() throws {
        let keychain = FakeKeychain()
        let store = try XCTUnwrap(NodeKeyStore(storageKey: Self.storageKeys[0], keychain: keychain))
        let key = Data([1, 2, 3])
        keychain.begin(.healthy)
        try store.save(key)

        for status in Self.errors {
            keychain.begin(.fail(0, status))
            XCTAssertThrowsError(try store.load(), "status \(status)") { error in
                XCTAssertEqual(error as? NodeKeyStoreError, NodeKeyStoreError(status: status, operation: "load"))
                XCTAssertEqual(String(describing: error), "node key store: load failed with OSStatus \(status)")
            }
        }
        // A success that hands back no data is an error too, never "no key".
        keychain.begin(.fail(0, errSecSuccess))
        XCTAssertThrowsError(try store.load()) { error in
            let noData = NodeKeyStoreError(status: errSecInternalError, operation: "load")
            XCTAssertEqual(error as? NodeKeyStoreError, noData)
        }

        keychain.begin(.healthy)
        XCTAssertEqual(try store.load(), key)
    }

    func testAFailedSaveThrowsAndAddsOnlyAfterNotFound() throws {
        for status in Self.errors {
            let keychain = FakeKeychain()
            let store = try XCTUnwrap(NodeKeyStore(storageKey: Self.storageKeys[0], keychain: keychain))
            let failed = { (error: Error) in
                XCTAssertEqual(error as? NodeKeyStoreError, NodeKeyStoreError(status: status, operation: "save"))
                XCTAssertEqual(String(describing: error), "node key store: save failed with OSStatus \(status)")
            }

            keychain.begin(.fail(0, status))
            XCTAssertThrowsError(try store.save(Data([1])), "update \(status)") { failed($0) }
            XCTAssertEqual(keychain.calls.map(\.name), ["update"], "status \(status)")

            keychain.begin(.fail(1, status))
            XCTAssertThrowsError(try store.save(Data([1])), "add \(status)") { failed($0) }
            XCTAssertEqual(keychain.calls.map(\.name), ["update", "add"], "status \(status)")

            keychain.begin(.healthy)
            XCTAssertNil(try store.load())
        }
    }

    // A call that went around `KeychainAccess` would be one that no other test here sees.
    func testOnlyTheSystemKeychainCallsSecItem() throws {
        let glue = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("apple")
        let files = try XCTUnwrap(FileManager.default.enumerator(at: glue, includingPropertiesForKeys: nil))
        var found = false
        for case let file as URL in files where file.pathExtension == "swift" {
            var code = try String(contentsOf: file, encoding: .utf8)
                .replacingOccurrences(of: "//[^\n]*", with: "", options: .regularExpression)
            if let start = code.range(of: "struct SystemKeychain: KeychainAccess {"),
               let end = code.range(of: "\n}\n", range: start.upperBound..<code.endIndex) {
                XCTAssertNotNil(code[start.upperBound..<end.lowerBound].range(of: "SecItemAdd("))
                code.removeSubrange(start.lowerBound..<end.upperBound)
                found = true
            }
            XCTAssertNil(code.range(of: "\\bSecItem", options: .regularExpression), file.lastPathComponent)
        }
        XCTAssertTrue(found, "no SystemKeychain under \(glue.path)")
    }

    private enum Action {
        case load
        case save(Data)
        case restart
    }

    private struct Step {
        let account: Int
        let action: Action
        let fault: FakeKeychain.Fault
    }

    // Every sequence of four steps, against a reference that holds one key for each account.
    func testEverySequenceMatchesTheReference() {
        var steps = [
            Step(account: 0, action: .load, fault: .healthy),
            Step(account: 0, action: .load, fault: .fail(0, errSecInteractionNotAllowed)),
            Step(account: 0, action: .restart, fault: .healthy),
            Step(account: 1, action: .load, fault: .healthy),
            Step(account: 1, action: .save(Data([3])), fault: .healthy),
        ]
        // Two keys, so that the second save of a sequence can replace the first.
        for key in [Data([1]), Data([2])] {
            for fault: FakeKeychain.Fault in [
                .healthy, .fail(0, errSecInteractionNotAllowed), .fail(1, errSecInteractionNotAllowed), .die(1),
            ] {
                steps.append(Step(account: 0, action: .save(key), fault: fault))
            }
        }
        let n = steps.count
        for number in 0..<(n * n * n * n) {
            let sequence = [number / (n * n * n), number / (n * n) % n, number / n % n, number % n].map { steps[$0] }
            if let failure = run(sequence) {
                XCTFail("\(sequence): \(failure)")
                return
            }
        }
    }

    // Returns what went against the reference, or nil.
    private func run(_ sequence: [Step]) -> String? {
        let keychain = FakeKeychain()
        let makeStores = { Self.storageKeys.map { NodeKeyStore(storageKey: $0, keychain: keychain)! } }
        var stores = makeStores()
        var held: [Data?] = [nil, nil]
        for step in sequence {
            let account = step.account
            keychain.begin(step.fault)
            switch step.action {
            case .restart:
                stores = makeStores()
            case .load:
                let healthy: Bool
                if case .healthy = step.fault { healthy = true } else { healthy = false }
                do {
                    let key = try stores[account].load()
                    if !healthy { return "load returned although the Keychain failed" }
                    if key != held[account] { return "load returned another key" }
                } catch {
                    if healthy { return "load threw \(error)" }
                }
            case .save(let key):
                var threw = false
                do { try stores[account].save(key) } catch { threw = true }
                switch step.fault {
                case .healthy:
                    if threw { return "save threw" }
                    held[account] = key
                case .fail:
                    // A save that returns has stored the key, and one that throws has kept the earlier one.
                    if !threw { held[account] = key }
                case .die:
                    // Nobody learns the outcome: the earlier key or the new one is stored, never neither.
                    stores = makeStores()
                    keychain.begin(.healthy)
                    let now = try? stores[account].load()
                    if now != held[account] && now != key { return "a crash lost the key" }
                    held[account] = now
                }
            }
            for other in stores.indices {
                keychain.begin(.healthy)
                do {
                    if try stores[other].load() != held[other] { return "account \(other) does not load its key" }
                } catch {
                    return "load threw \(error)"
                }
            }
        }
        return nil
    }
}
