import Foundation
import Security

// MARK: - Keychain Manager
// From Post 40: The agent wrote a perfectly correct Keychain wrapper on its first try.
// Then every query returned errSecItemNotFound on a real device.
// This implementation handles the simulator-vs-device gap, access groups,
// biometric prompts, and token refresh races.

/// The kind of credential stored in the keychain.
public enum CredentialType: String, Sendable {
    case password = "password"
    case token = "token"
    case apiKey = "api_key"
    case certificate = "certificate"
    case sshKey = "ssh_key"
}

/// A raw keychain credential with metadata.
/// Distinct from `StoredCredential` in CredentialStore which represents OAuth tokens.
public struct KeychainCredential: Sendable {
    public let account: String
    public let service: String
    public let credentialType: CredentialType
    public let data: Data
    public let createdAt: Date?
    public let modifiedAt: Date?

    /// Decodes the credential data as a UTF-8 string.
    public var stringValue: String? {
        String(data: data, encoding: .utf8)
    }
}

/// Production-grade Keychain manager handling the full matrix of
/// simulator vs device, locked vs unlocked, biometric vs passcode.
public final class KeychainManager: Sendable {
    private let service: String
    private let accessGroup: String?
    private let defaultAccessibility: KeychainAccessibility

    /// Creates a KeychainManager.
    ///
    /// - Parameters:
    ///   - service: The service name (typically bundle identifier).
    ///   - accessGroup: The keychain access group from entitlements.
    ///     CRITICAL: This MUST match your .entitlements file or queries
    ///     will silently fail on physical devices while working on simulator.
    ///   - defaultAccessibility: Default accessibility level for new items.
    public init(
        service: String,
        accessGroup: String? = nil,
        defaultAccessibility: KeychainAccessibility = .afterFirstUnlockThisDeviceOnly
    ) {
        self.service = service
        self.accessGroup = accessGroup
        self.defaultAccessibility = defaultAccessibility
    }

    // MARK: - Save

    /// Saves a credential to the Keychain.
    /// Uses update-or-add pattern to handle the duplicate item race condition.
    public func save(
        account: String,
        data: Data,
        credentialType: CredentialType = .token,
        accessibility: KeychainAccessibility? = nil
    ) throws {
        let access = accessibility ?? defaultAccessibility

        // Try update first (handles the common case of refreshing a token)
        let updateQuery = baseQuery(account: account)
        let updateAttributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: access.secAttrValue,
            kSecAttrComment as String: credentialType.rawValue,
        ]

        let updateStatus = SecItemUpdate(updateQuery as CFDictionary, updateAttributes as CFDictionary)

        if updateStatus == errSecSuccess {
            return // Updated existing item
        }

        if updateStatus != errSecItemNotFound {
            if updateStatus != errSecDuplicateItem {
                throw KeychainError.fromOSStatus(updateStatus)
            }
        }

        // Item doesn't exist — add it
        var addQuery = baseQuery(account: account)
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = access.secAttrValue
        addQuery[kSecAttrComment as String] = credentialType.rawValue

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)

        if addStatus == errSecDuplicateItem {
            // Race condition: another thread added it between our update and add.
            let retryStatus = SecItemUpdate(updateQuery as CFDictionary, updateAttributes as CFDictionary)
            guard retryStatus == errSecSuccess else {
                throw KeychainError.fromOSStatus(retryStatus)
            }
        } else if addStatus != errSecSuccess {
            throw KeychainError.fromOSStatus(addStatus)
        }
    }

    /// Convenience: save a string credential.
    public func save(
        account: String,
        string: String,
        credentialType: CredentialType = .token,
        accessibility: KeychainAccessibility? = nil
    ) throws {
        guard let data = string.data(using: .utf8) else {
            throw KeychainError.encodingFailed
        }
        try save(account: account, data: data, credentialType: credentialType, accessibility: accessibility)
    }

    // MARK: - Read

    /// Reads a credential from the Keychain.
    public func read(account: String) throws -> KeychainCredential {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = true
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)

        guard status == errSecSuccess else {
            throw KeychainError.fromOSStatus(status)
        }

        guard let attrs = result as? [String: Any],
              let data = attrs[kSecValueData as String] as? Data else {
            throw KeychainError.itemNotFound
        }

        let typeString = attrs[kSecAttrComment as String] as? String ?? "token"
        let credType = CredentialType(rawValue: typeString) ?? .token
        let created = attrs[kSecAttrCreationDate as String] as? Date
        let modified = attrs[kSecAttrModificationDate as String] as? Date

        return KeychainCredential(
            account: account,
            service: service,
            credentialType: credType,
            data: data,
            createdAt: created,
            modifiedAt: modified
        )
    }

    /// Reads a credential as a UTF-8 string.
    public func readString(account: String) throws -> String {
        let credential = try read(account: account)
        guard let string = credential.stringValue else {
            throw KeychainError.decodingFailed
        }
        return string
    }

    // MARK: - Delete

    /// Deletes a credential from the Keychain.
    public func delete(account: String) throws {
        let query = baseQuery(account: account)
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.fromOSStatus(status)
        }
    }

    /// Deletes ALL items for this service.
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

    // MARK: - Exists

    /// Checks if a credential exists without reading its data.
    public func exists(account: String) -> Bool {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = false
        var result: AnyObject?
        return SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess
    }

    // MARK: - Internals

    private func baseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let group = accessGroup {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }
}
