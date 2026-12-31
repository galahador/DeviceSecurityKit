---
title: Risk, Confidence & Device Identity
nav_order: 4
---

# Risk, Confidence & Device Identity

## Risk Engine

`riskAssessment(for:)` scores a result dynamically instead of by fixed severity. Each threat contributes by severity and confidence, correlated threats (for example jailbreak + Frida, or repackaged + app-integrity failure) add a bonus, and `RiskContext` scales or filters the outcome.

```swift
let assessment = DSK.shared.riskAssessment(for: result)
assessment.score          // 0...1
assessment.level          // .none … .critical
assessment.contributions  // per-threat weight
assessment.correlations   // matched correlation rules
```

`SecurityResult.riskScore` / `riskLevel` keep their original severity-based behavior.

## False Positive Management

Every detection gets a confidence score derived from its evidence. Several corroborating signals raise it; one weak signal stays *suspicious*.

```swift
for item in DSK.shared.threatConfidences(for: result) {
    print(item.threat, item.score, item.verdict)   // .suspicious or .confirmed
}

result.confirmedThreats()
result.suspiciousThreats(policy: ConfidencePolicy(confirmedThreshold: 0.9))
```

`ConfidencePolicy.confirmedThreshold` (default 0.8) separates the two verdicts; `minimumConfidence` drops weak detections entirely.

## Privacy Mode

`PrivacyPolicy` controls what leaves the detection layer. Set it with `$0.privacy` in `launch` (or `configuration.withPrivacy(_:)`).

```swift
DSK.shared.launch {
    $0.privacy = PrivacyPolicy(
        evidence: .redacted,
        includeDeviceIdentity: false,
        historyRetention: 24 * 60 * 60
    )
}
// or the preset:
$0.privacy = .strict
```

| Option | Values | Effect |
|--------|--------|--------|
| `evidence` | `.full` | Evidence strings are passed through unchanged (use in debug builds only) |
| | `.redacted` (default) | Values (paths, env vars, library names) are replaced by short hashes: `suspiciousPath(<h:3fa9c1d2>)`. The kind of signal is kept and the same value always hashes the same, so a backend can still correlate known indicators |
| | `.omitted` | No evidence at all, only which threats were found |
| `includeDeviceIdentity` | `true` (default) | `signedBoundReport` embeds the install/Secure Enclave binding; `false` omits it |
| `historyRetention` | `nil` (default) or seconds | Threat events older than this are dropped from memory and from the persisted Keychain copy |

The policy applies to everything DSK hands out or stores: threat history, `onThreatEvent`, event sinks (`threatDetected`, `checkCompleted`), `threatEvents`, persisted history, `signedCheck()`, `signedBoundReport()` and `generateReport(privacy:)`. `performCheck()` still returns the raw result so your own decisions are unaffected. Tightening the policy at runtime also re-redacts and re-prunes existing history.

Redacted hashes are short and unsalted, meant for correlation, not for protecting guessable values such as well-known jailbreak paths. Retention uses the device clock.

## Hardware-Backed Device Identity

`DeviceIdentity` ties together the app installation, the App Attest key and the Secure Enclave signing key. App Attest signs a challenge that commits to the install ID and the Secure Enclave public key, so your server can verify all three belong to the same device and install.

```swift
let attestation = try await DSK.shared.attestDevice(serverNonce: nonce)
// send attestation.binding (installID, secureEnclavePublicKey, digest) and
// attestation.attestation (keyId, attestation) to your backend

let report = try DSK.shared.signedBoundReport(nonce: nonceString)
report.isIdentityConsistent()
```

On a reinstall or a restore to another device, the identity rotates automatically: the old App Attest key and signing key are discarded and a new install ID is issued. Your backend must re-register after that. Call `DeviceIdentity.shared.reset()` to force a rotation.

Backend check: recompute `SHA256(serverNonce ‖ binding.digest)` and compare it with the challenge inside the App Attest attestation; verify `binding.digest` from `installID` and the public key; verify the report signature with that same public key.
