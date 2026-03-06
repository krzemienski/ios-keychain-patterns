import Foundation

// MARK: - Credential Store
// High-level credential management built on KeychainWrapper.
// Handles token refresh races and structured credential storage.

/// A stored credential with expiration tracking.
public struct StoredCredential: Codable, Sendable {
    public let accessToken: String
    public let refreshToken: String?
    public let expiresAt: Date?
    public let tokenType: String
    public let scope: String?

    public init(
        accessToken: String,
        refreshToken: String? = nil,
        expiresAt: Date? = nil,
        tokenType: String = "Bearer",
        scope: String? = nil
    ) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
        self.tokenType = tokenType
        self.scope = scope
    }

    /// Whether the access token has expired (with 60-second buffer).
    public var isExpired: Bool {
        guard let expiresAt else { return false }
        return Date().addingTimeInterval(60) >= expiresAt
    }
}

/// Actor-based credential store that serializes token refresh operations.
/// Solves the token refresh race condition from Post 40: multiple concurrent
/// requests detecting an expired token and all triggering refresh simultaneously.
public actor CredentialStore {
    private let keychain: KeychainWrapper
    private let credentialKey: String
    private var refreshTask: Task<StoredCredential, Error>?

    public init(keychain: KeychainWrapper, credentialKey: String = "auth_credential") {
        self.keychain = keychain
        self.credentialKey = credentialKey
    }

    /// Retrieves the current credential, refreshing if expired.
    /// Multiple concurrent callers share a single refresh operation.
    public func getValidCredential(
        refresh: @escaping @Sendable (String) async throws -> StoredCredential
    ) async throws -> StoredCredential {
        let current = try? keychain.readCodable(StoredCredential.self, forKey: credentialKey)

        if let current, !current.isExpired {
            return current
        }

        if let existingTask = refreshTask {
            return try await existingTask.value
        }

        guard let refreshToken = current?.refreshToken else {
            throw KeychainError.itemNotFound
        }

        let task = Task<StoredCredential, Error> {
            let newCredential = try await refresh(refreshToken)
            try keychain.saveCodable(newCredential, forKey: credentialKey)
            return newCredential
        }

        refreshTask = task
        defer { refreshTask = nil }

        return try await task.value
    }

    /// Stores a new credential.
    public func store(_ credential: StoredCredential) throws {
        try keychain.saveCodable(credential, forKey: credentialKey)
    }

    /// Clears stored credentials (for logout).
    public func clear() throws {
        try keychain.delete(forKey: credentialKey)
    }

    /// Checks if credentials exist.
    public func hasCredentials() -> Bool {
        keychain.exists(forKey: credentialKey)
    }
}
