import Foundation
import Security

// MARK: - Keychain Wrapper
// From Post 40: Every pitfall an AI agent hits when implementing iOS Keychain Services.
// The wrapper that survived the gap between simulator and production.

/// Keychain access level — determines when stored items are accessible.
public enum KeychainAccessibility: Sendable {
    case whenUnlocked
    case whenUnlockedThisDeviceOnly
    case afterFirstUnlock
    case afterFirstUnlockThisDeviceOnly
    case whenPasscodeSetThisDeviceOnly

    var secAttrValue: CFString {
        switch self {
        case .whenUnlocked:
            return kSecAttrAccessibleWhenUnlocked
        case .whenUnlockedThisDeviceOnly:
            return kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        case .afterFirstUnlock:
            return kSecAttrAccessibleAfterFirstUnlock
        case .afterFirstUnlockThisDeviceOnly:
            return kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        case .whenPasscodeSetThisDeviceOnly:
            return kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        }
    }
}

/// Keychain-specific errors with actionable descriptions.
public enum KeychainError: Error, Sendable {
    case itemNotFound
    case duplicateItem
    case authenticationFailed
    case accessDenied
    case accessGroupMismatch(expected: String?, actual: String?)
    case biometricNotAvailable
    case biometricNotEnrolled
    case deviceLocked
    case encodingFailed
    case decodingFailed
    case unexpectedStatus(OSStatus)

    public var userMessage: String {
        switch self {
        case .itemNotFound:
            return "Credential not found in Keychain."
        case .duplicateItem:
            return "Credential already exists. Use update instead of save."
        case .authenticationFailed:
            return "Biometric or passcode authentication failed."
        case .accessDenied:
            return "Access to Keychain was denied. Check entitlements."
        case .accessGroupMismatch(let expected, let actual):
            return "Access group mismatch: expected \(expected ?? "nil"), got \(actual ?? "nil")."
        case .biometricNotAvailable:
            return "Biometric authentication is not available on this device."
        case .biometricNotEnrolled:
            return "No biometric data enrolled. Set up Face ID or Touch ID in Settings."
        case .deviceLocked:
            return "Device is locked. Unlock to access this credential."
        case .encodingFailed:
            return "Failed to encode data for Keychain storage."
        case .decodingFailed:
            return "Failed to decode data from Keychain."
        case .unexpectedStatus(let status):
            return "Keychain error: OSStatus \(status)"
        }
    }

    static func fromOSStatus(_ status: OSStatus) -> KeychainError {
        switch status {
        case errSecItemNotFound: return .itemNotFound
        case errSecDuplicateItem: return .duplicateItem
        case errSecAuthFailed: return .authenticationFailed
        case errSecInteractionNotAllowed: return .deviceLocked
        default: return .unexpectedStatus(status)
        }
    }
}

/// Thread-safe Keychain wrapper with support for access groups,
/// biometric protection, and atomic update operations.
///
/// Key lesson from Post 40: always specify an explicit service name
/// and access group. The simulator silently ignores access groups,
/// but physical devices enforce them strictly.
public final class KeychainWrapper: Sendable {
    private let service: String
    private let accessGroup: String?

    public init(service: String, accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    // MARK: - CRUD Operations

    /// Saves data to the Keychain. Fails if the item already exists.
    public func save(
        _ data: Data,
        forKey key: String,
        accessibility: KeychainAccessibility = .afterFirstUnlockThisDeviceOnly,
        requireBiometric: Bool = false
    ) throws {
        var query = baseQuery(forKey: key)
        query[kSecValueData as String] = data

        if requireBiometric {
            let access = SecAccessControlCreateWithFlags(
                nil,
                accessibility.secAttrValue,
                .biometryCurrentSet,
                nil
            )
            query[kSecAttrAccessControl as String] = access
        } else {
            query[kSecAttrAccessible as String] = accessibility.secAttrValue
        }

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.fromOSStatus(status)
        }
    }

    /// Reads data from the Keychain.
    public func read(forKey key: String) throws -> Data {
        var query = baseQuery(forKey: key)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess else {
            throw KeychainError.fromOSStatus(status)
        }
        guard let data = result as? Data else {
            throw KeychainError.decodingFailed
        }
        return data
    }

    /// Updates existing Keychain data. Creates the item if it does not exist.
    public func update(_ data: Data, forKey key: String) throws {
        let query = baseQuery(forKey: key)
        let attributes: [String: Any] = [kSecValueData as String: data]

        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)

        if status == errSecItemNotFound {
            try save(data, forKey: key)
        } else if status != errSecSuccess {
            throw KeychainError.fromOSStatus(status)
        }
    }

    /// Deletes a Keychain item.
    public func delete(forKey key: String) throws {
        let query = baseQuery(forKey: key)
        let status = SecItemDelete(query as CFDictionary)

        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.fromOSStatus(status)
        }
    }

    /// Checks whether an item exists without reading its value.
    public func exists(forKey key: String) -> Bool {
        var query = baseQuery(forKey: key)
        query[kSecReturnData as String] = false

        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess
    }

    // MARK: - Convenience Methods

    /// Saves a Codable value as JSON.
    public func saveCodable<T: Encodable>(_ value: T, forKey key: String) throws {
        guard let data = try? JSONEncoder().encode(value) else {
            throw KeychainError.encodingFailed
        }
        try update(data, forKey: key)
    }

    /// Reads a Codable value from JSON.
    public func readCodable<T: Decodable>(_ type: T.Type, forKey key: String) throws -> T {
        let data = try read(forKey: key)
        guard let value = try? JSONDecoder().decode(type, from: data) else {
            throw KeychainError.decodingFailed
        }
        return value
    }

    /// Saves a string credential.
    public func saveString(_ string: String, forKey key: String) throws {
        guard let data = string.data(using: .utf8) else {
            throw KeychainError.encodingFailed
        }
        try update(data, forKey: key)
    }

    /// Reads a string credential.
    public func readString(forKey key: String) throws -> String {
        let data = try read(forKey: key)
        guard let string = String(data: data, encoding: .utf8) else {
            throw KeychainError.decodingFailed
        }
        return string
    }

    /// Deletes all items for this service.
    public func deleteAll() throws {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
        ]
        if let group = accessGroup {
            query[kSecAttrAccessGroup as String] = group
        }
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.fromOSStatus(status)
        }
    }

    // MARK: - Private

    private func baseQuery(forKey key: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: key,
        ]
        if let group = accessGroup {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }
}
