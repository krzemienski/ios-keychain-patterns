# iOS Keychain Patterns

Production-grade Keychain credential storage patterns that survive the gap between simulator and device.

## Quick Start

```swift
// Add to Package.swift dependencies:
.package(url: "https://github.com/krzemienski/ios-keychain-patterns", from: "0.1.0")
```

## Architecture

Two components that handle the real-world Keychain pitfalls from Post 40:

1. **KeychainManager** — CRUD operations with update-or-add pattern (handles the duplicate item race condition), access group support (the #1 simulator-vs-device gotcha), and typed credential storage.

2. **TokenRefreshCoordinator** — Actor-based coordinator that coalesces concurrent token refresh requests. Multiple callers get the same result from a single refresh operation, preventing the "second refresh invalidates the first" race condition.

## Usage

```swift
let keychain = KeychainManager(
    service: "com.example.app",
    accessGroup: "TEAM_ID.com.example.shared",  // Must match entitlements!
)

try keychain.save(account: "api-token", string: "eyJhbG...", credentialType: .token)
let token = try keychain.readString(account: "api-token")

let coordinator = TokenRefreshCoordinator(keychain: keychain) { refreshToken in
    return try await authServer.refresh(refreshToken)
}
let validToken = try await coordinator.validToken()  // Auto-refreshes if expired
```

## Key Gotchas from Post 40

- Access groups work on simulator but **silently fail on device** without correct entitlements
- Use `afterFirstUnlockThisDeviceOnly` for tokens that need background access
- Always use update-or-add pattern, never just add (duplicate item errors)
- Token refresh must coalesce concurrent requests or the second refresh invalidates the first

## Files

| File | Description |
|------|-------------|
| `KeychainManager.swift` | CRUD, access groups, credential types |
| `TokenRefreshCoordinator.swift` | Actor-based concurrent refresh coalescing |

Part of the [Agentic Development](https://github.com/krzemienski/agentic-development-guide) blog series — Post 40.
