---
title: Signature Updates
nav_order: 9
---

# Signature Updates

`SignatureUpdateManager` extends DSK's built-in detection lists (jailbreak paths, debugger process names, reverse-engineering libraries, etc.) with additional entries from a remotely-distributed, Ed25519-signed manifest. Detectors append these entries to their static lists, so you can react to newly-discovered jailbreak tools or hooking frameworks without shipping an app update.

Set `signatureUpdates` in `launch` and DSK configures the key and fetches the manifest in the background:

```swift
DSK.shared.launch {
    $0.signatureUpdates = .init(publicKey: yourEd25519PublicKey, manifestURL: manifestURL)
}
```

Or drive it manually:

```swift
SignatureUpdateManager.shared
    .configure(publicKey: yourEd25519PublicKey)

let manifest = try await SignatureUpdateManager.shared.update(
    from: manifestURL
)

print(manifest.version)
print(SignatureUpdateManager.shared.entries(for: .jailbreakPaths))
```

The manifest is a signed envelope (`payload` + `signature`); `update(from:)` verifies the signature against the configured public key before applying or caching it. An invalid signature throws `SignatureUpdateError.invalidSignature`, a non-2xx response throws `.badResponse`, a manifest older than the current one throws `.staleManifest`, and calling `update(from:)` before `configure(publicKey:)` throws `.notConfigured`. The most recently verified manifest is cached on disk and reloaded automatically the next time `configure(publicKey:)` is called.
