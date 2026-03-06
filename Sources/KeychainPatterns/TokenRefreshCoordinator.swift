import Foundation

// MARK: - Token Refresh Coordinator
// From Post 40: The token refresh race condition — multiple requests
// trigger simultaneous refresh attempts, and the second one invalidates
// the token the first one just saved.

/// Token with expiration tracking.
public struct AuthToken: Sendable {
    public let accessToken: String
    public let refreshToken: String
    public let expiresAt: Date
    public let tokenType: String

    public init(
        accessToken: String,
        refreshToken: String,
        expiresAt: Date,
        tokenType: String = "Bearer"
    ) {
        self.accessToken = accessToken
        self.refreshToken = refreshToken
        self.expiresAt = expiresAt
        self.tokenType = tokenType
    }

    /// Whether the token is expired or will expire within the buffer window.
    public func isExpired(buffer: TimeInterval = 60) -> Bool {
        Date().addingTimeInterval(buffer) >= expiresAt
    }
}

/// Coordinates token refresh across concurrent requests.
/// Ensures only ONE refresh happens at a time — subsequent callers
/// wait for the in-flight refresh rather than triggering their own.
public actor TokenRefreshCoordinator {
    private let keychain: KeychainManager
    private let accountName: String
    private let refreshHandler: @Sendable (String) async throws -> AuthToken
    private var refreshTask: Task<AuthToken, Error>?

    public init(
        keychain: KeychainManager,
        accountName: String = "auth_token",
        refreshHandler: @escaping @Sendable (String) async throws -> AuthToken
    ) {
        self.keychain = keychain
        self.accountName = accountName
        self.refreshHandler = refreshHandler
    }

    /// Gets a valid access token, refreshing if necessary.
    /// Multiple concurrent callers will coalesce into a single refresh.
    public func validToken() async throws -> String {
        // Try to read current token
        if let tokenData = try? keychain.readString(account: accountName) {
            let token = try decodeToken(tokenData)
            if !token.isExpired() {
                return token.accessToken
            }
            // Token expired — need refresh
            return try await refreshToken(currentRefreshToken: token.refreshToken)
        }
        throw KeychainError.itemNotFound
    }

    /// Performs the actual token refresh, coalescing concurrent requests.
    private func refreshToken(currentRefreshToken: String) async throws -> String {
        // If a refresh is already in-flight, wait for it
        if let existing = refreshTask {
            let result = try await existing.value
            return result.accessToken
        }

        // Start a new refresh
        let task = Task<AuthToken, Error> {
            let newToken = try await refreshHandler(currentRefreshToken)

            // Save the new tokens to Keychain
            let encoded = try encodeToken(newToken)
            try keychain.save(
                account: accountName,
                string: encoded,
                credentialType: .token
            )

            return newToken
        }

        refreshTask = task

        do {
            let result = try await task.value
            refreshTask = nil
            return result.accessToken
        } catch {
            refreshTask = nil
            throw error
        }
    }

    /// Stores a new token in the Keychain.
    public func storeToken(_ token: AuthToken) throws {
        let encoded = try encodeToken(token)
        try keychain.save(
            account: accountName,
            string: encoded,
            credentialType: .token
        )
    }

    /// Clears the stored token (sign-out).
    public func clearToken() throws {
        try keychain.delete(account: accountName)
    }

    // MARK: - Token Encoding

    private func encodeToken(_ token: AuthToken) throws -> String {
        let data: [String: Any] = [
            "access_token": token.accessToken,
            "refresh_token": token.refreshToken,
            "expires_at": token.expiresAt.timeIntervalSince1970,
            "token_type": token.tokenType,
        ]
        let jsonData = try JSONSerialization.data(withJSONObject: data)
        guard let string = String(data: jsonData, encoding: .utf8) else {
            throw KeychainError.encodingFailed
        }
        return string
    }

    private func decodeToken(_ string: String) throws -> AuthToken {
        guard let data = string.data(using: .utf8),
              let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let accessToken = json["access_token"] as? String,
              let refreshToken = json["refresh_token"] as? String,
              let expiresAtInterval = json["expires_at"] as? TimeInterval else {
            throw KeychainError.encodingFailed
        }
        return AuthToken(
            accessToken: accessToken,
            refreshToken: refreshToken,
            expiresAt: Date(timeIntervalSince1970: expiresAtInterval),
            tokenType: json["token_type"] as? String ?? "Bearer"
        )
    }
}
