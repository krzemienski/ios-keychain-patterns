/// Example: Storing and retrieving credentials with the Keychain manager.

import Foundation
import KeychainPatterns

// 1. Create a Keychain manager
// IMPORTANT: Set accessGroup to match your .entitlements file for device builds
let keychain = KeychainManager(
    service: "com.example.ssh-app",
    accessGroup: nil,  // Set to your app group for cross-app sharing
    defaultAccessibility: .afterFirstUnlockThisDeviceOnly
)

// 2. Save credentials
do {
    // Save an SSH password
    try keychain.save(
        account: "server-prod",
        string: "my-secure-password",
        credentialType: .password
    )
    print("Saved password for server-prod")

    // Save an API token
    try keychain.save(
        account: "api-token",
        string: "eyJhbGciOiJIUzI1NiIs...",
        credentialType: .token
    )
    print("Saved API token")

    // Save an SSH key
    let privateKeyData = Data("-----BEGIN OPENSSH PRIVATE KEY-----\n...".utf8)
    try keychain.save(
        account: "ssh-key-main",
        data: privateKeyData,
        credentialType: .sshKey,
        accessibility: .whenUnlockedThisDeviceOnly
    )
    print("Saved SSH key")
} catch {
    print("Save error: \(error)")
}

// 3. Read credentials
do {
    let credential = try keychain.read(account: "server-prod")
    print("\nRead credential:")
    print("  Account: \(credential.account)")
    print("  Type: \(credential.credentialType)")
    print("  Created: \(credential.createdAt?.description ?? "unknown")")

    // Or read directly as a string
    let token = try keychain.readString(account: "api-token")
    print("  Token prefix: \(String(token.prefix(20)))...")
} catch {
    print("Read error: \(error)")
}

// 4. Check existence without reading
let exists = keychain.exists(account: "server-prod")
print("\nserver-prod exists: \(exists)")

// 5. Delete specific credential
do {
    try keychain.delete(account: "server-prod")
    print("Deleted server-prod")
} catch {
    print("Delete error: \(error)")
}

// 6. Token refresh coordinator (prevents race conditions)
let coordinator = TokenRefreshCoordinator(
    keychain: keychain,
    accountName: "oauth_token",
    refreshHandler: { refreshToken in
        // In production, this calls your auth server
        return AuthToken(
            accessToken: "new-access-token",
            refreshToken: "new-refresh-token",
            expiresAt: Date().addingTimeInterval(3600)
        )
    }
)

// Multiple concurrent requests safely coalesce into one refresh
Task {
    async let token1 = coordinator.validToken()
    async let token2 = coordinator.validToken()
    async let token3 = coordinator.validToken()
    // Only ONE refresh request is made, all three callers get the same result
    let tokens = try await [token1, token2, token3]
    print("\nAll three callers got tokens: \(tokens.count)")
}
