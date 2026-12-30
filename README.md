# 🛡️ DeviceSecurityKit

<p align="center">
  <img src="https://raw.githubusercontent.com/galahador/DeviceSecurityKit/develop/DSK%20Image.png" width="550" alt="DeviceSecurityKit" />
</p>

<p align="center">
  <strong>Lightweight iOS &amp; visionOS Security Detection Framework</strong>
</p>

<p align="center">
  Detect jailbreaks, debuggers, emulators, Frida, runtime hooks, SSL pinning bypasses, VPN/proxy usage and more.
</p>

<p align="center">

![Swift](https://img.shields.io/badge/Swift-5.9+-F05138?style=for-the-badge&logo=swift&logoColor=white)
![iOS](https://img.shields.io/badge/iOS-16.0+-000000?style=for-the-badge&logo=apple&logoColor=white)
![visionOS](https://img.shields.io/badge/visionOS-1.0+-000000?style=for-the-badge&logo=apple&logoColor=white)
![SPM](https://img.shields.io/badge/SPM-Compatible-4BC51D?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

</p>

---

## 🚀 Features

| Category | Detection |
|-----------|-----------|
| 🔓 Jailbreak | Files, sandbox escape, fork capability, URL schemes, symlinks, environment variables |
| 🐞 Debugger | sysctl, ptrace, parent process, timing analysis, breakpoint instructions |
| 📱 Emulator | Hardware mismatch, simulator artifacts, DeviceCheck validation |
| 🧬 Reverse Engineering | Frida, Substrate, libhooker, runtime tampering |
| 🔒 App Integrity | Code signature validation, Team ID verification, CodeResources hash validation |
| 🪝 Hook Detection | Runtime function hook detection via ARM64 prologue inspection |
| 🔄 Swizzling Detection | Objective-C IMP redirection validation, including biometric (`LAContext`) method hooking |
| 👾 Frida Detection | Libraries, symbols, process checks, multi-port scanning |
| 📺 Screen Recording | Active recording and mirroring detection |
| 📸 Screenshot Detection | Real-time screenshot notifications |
| 🌐 Pinning Bypass Detection | Detects bypass tools (SSLKillSwitch, ssl-proxy, etc.) and proxy configurations — not a substitute for implementing certificate/public-key pinning in your networking stack |
| 🔌 VPN / Proxy Detection | VPN interfaces and proxy configuration detection |
| 🔐 App Attest | Apple App Attest validation |
| 📦 Anti-Repackaging | Signing certificate verification |
| 🛡️ DSK Integrity | Runtime validation of DSK internals |
| ⏱️ Monitoring | Continuous background security monitoring, BGTaskScheduler integration |
| 🔄 Signature Updates | Ed25519-verified remote updates to detection lists |
| 🏢 MDM Detection | Flags devices running under an enterprise Managed App Configuration |
| 📋 Clipboard Monitoring | Detects unexpected pasteboard changes after the app copies sensitive data |
| 🖥️ External Display Detection | Flags AirPlay screen mirroring or external/wired monitor connections |
| ⌨️ Keyboard Extension Detection | Flags third-party keyboards active while a sensitive field (password, OTP, payment) is being edited |
| 🎯 Concurrent Threat Tracking | `currentThreats` exposes every threat active right now, not just the most severe one |
| 🌍 Localization | All user-facing strings (threat/status/severity descriptions, reports) ship via a String Catalog and adapt to the device's locale |
| 🎚️ Risk Engine | Dynamic risk scoring with threat correlation and context-aware sensitivity (`RiskEngine`, `RiskContext`) |
| 🧪 False Positive Management | Per-threat confidence scores, evidence weighting and suspicious vs. confirmed verdicts (`ConfidencePolicy`) |
| 🔒 Privacy Mode | Control what evidence leaves the device, redact sensitive values and set history retention (`PrivacyPolicy`) |
| 🪪 Hardware-Backed Device Identity | Binds the app installation, App Attest key and Secure Enclave key together (`DeviceIdentity`) |
| 🔏 Signed Reports | Tamper-evident `SignedSecurityReport` with Secure Enclave-backed ECDSA signing — backends can verify reports weren't forged or replayed client-side |

---
<details>
<summary><h2>📦 Installation</h2></summary>


### Swift Package Manager

#### Xcode

1. File → Add Package Dependencies
2. Enter:

```text
https://github.com/galahador/DeviceSecurityKit.git
```

3. Select:

```text
1.0.8
```

4. Add Package

#### Package.swift

```swift
dependencies: [
    .package(
        url: "https://github.com/galahador/DeviceSecurityKit.git",
        1.0.8
    )
]
```
</details>
<details>
<summary><h2>⚡ Quick Start</h2></summary>
## 

Everything is configured in **one place**: `DSK.shared.launch { ... }`, implemented in `DSK+Launch.swift` (the `DSKSetup` struct holds every option). Call it once, as early as possible; after that, use `DSK.shared` for all runtime access.

### 1. Info.plist (only if you use these features)

```xml
<key>BGTaskSchedulerPermittedIdentifiers</key>
<array>
    <string>com.example.app.dsk-refresh</string>
</array>
```

Add the background-task identifier only if you set `backgroundTaskIdentifier`. If it is missing from the list, DSK logs a warning and skips background checks. For App Attest, enable the **App Attest** capability in Xcode (Signing & Capabilities).

### 2. Launch DSK

UIKit — `AppDelegate`:

```swift
import DeviceSecurityKit

func application(_ application: UIApplication,
                 didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {

    DSK.shared.launch {
        $0.configuration = DeviceSecurityConfiguration.production
            .withAppIntegrityCheck(true, expectedTeamID: "ABCDE12345")
            .withAntiRepackagingCheck(true, expectedCertificateHash: "a1b2c3...")
            .withVPNProxyDetection(true, allowedBundleIDs: ["com.example.corporate-vpn"])
            .withThreatHistoryPersistence(true)

        $0.monitoringInterval = 60
        $0.minMonitoringInterval = 10
        $0.maxMonitoringInterval = 600
        $0.threatHistoryMaxSize = 200

        $0.onThreatDetected = { threat in print("Threat: \(threat.description)") }
        $0.onStatusChange = { status in print("Status: \(status)") }

        $0.countermeasure(forMinimumSeverity: .critical) { _ in
            AuthManager.shared.clearTokens()
        }
        $0.eventSinks = [SecurityAuditLogger()]

        $0.privacy = PrivacyPolicy(evidence: .redacted, historyRetention: 7 * 24 * 60 * 60)

        $0.riskContext = RiskContext(sensitivity: .elevated,
                                     ignoredThreats: [.mdmDetected],
                                     confidencePolicy: ConfidencePolicy(minimumConfidence: 0.3))

        $0.signatureUpdates = .init(publicKey: signaturePublicKey, manifestURL: manifestURL)
        $0.backgroundTaskIdentifier = "com.example.app.dsk-refresh"
        $0.prepareDeviceIdentity = true
    }
    return true
}
```

SwiftUI — `App`:

```swift
@main
struct MyApp: App {
    init() {
        DSK.shared.launch {
            $0.configuration = .production
            $0.onThreatDetected = { print($0.description) }
        }
    }

    var body: some Scene {
        WindowGroup { ContentView() }
    }
}
```

Only set what you need — every option is optional and unset options keep their defaults.

### 3. `DSKSetup` options

| Option | Default | Purpose |
|--------|---------|---------|
| `configuration` | `.default` | Which detectors run (`.default`, `.production`, `.minimal`, `.jailbreakOnly`, `.disabled`, or a custom one) |
| `monitoringInterval` / `minMonitoringInterval` / `maxMonitoringInterval` | 60 / 5 / 300 s | Adaptive monitoring cadence |
| `threatCallbackThrottleInterval` | 300 s | Minimum gap between repeated callbacks for the same threat |
| `checkCoalescingWindow` | 0.5 s | Merges rapid `performCheck()` calls into one sweep |
| `threatHistoryMaxSize` | 100 | Size of the threat history ring buffer |
| `screenRecordingProvider` | system provider | Custom screen-recording source |
| `onStatusChange` / `onThreatDetected` / `onThreatEvent` | none | Callbacks (one closure each; use `eventSinks` for several observers) |
| `countermeasure(...)` / `countermeasures` | none | Automatic responses to threats |
| `eventSinks` | none | `SecurityEventSink` observers |
| `privacy` | `.standard` | Evidence disclosure, device-identity inclusion and history retention (overrides `configuration.privacy`) |
| `logger` | `SecurityLoggerConfiguration.default` | Log level, console/system output and custom log handler |
| `screenshotDetectionWindow` / `clipboardDetectionWindow` / `keyboardDetectionWindow` | 10 s | How long a screenshot, clipboard change or third-party keyboard stays flagged |
| `riskContext` | `.standard` | Sensitivity, ignored threats and confidence policy for risk scoring |
| `signatureUpdates` | none | Signed remote updates to detection lists, fetched in the background |
| `backgroundTaskIdentifier` | none | Registers and schedules `BGAppRefreshTask` checks |
| `prepareDeviceIdentity` | `false` | Creates the install/Secure Enclave identity binding at launch |
| `autoStart` | `true` | Start monitoring at the end of `launch` |

`launch` runs once; later calls are ignored and logged. Change detectors at runtime with `DSK.shared.configure(_:)`, and stop or restart with `stop()` / `start()`.

### 4. Use it

```swift
let result = DSK.shared.performCheck()

DSK.shared.status
DSK.shared.currentThreats
DSK.shared.riskAssessment(for: result)
DSK.shared.threatConfidences(for: result)
try DSK.shared.signedBoundReport(nonce: serverNonce)
try await DSK.shared.attestDevice(serverNonce: nonceData)
```

</details>

<details>
<summary><h2>🎚️ Risk, Confidence & Device Identity</h2></summary>

### Risk Engine

`riskAssessment(for:)` scores a result dynamically instead of by fixed severity. Each threat contributes by severity and confidence, correlated threats (for example jailbreak + Frida, or repackaged + app-integrity failure) add a bonus, and `RiskContext` scales or filters the outcome.

```swift
let assessment = DSK.shared.riskAssessment(for: result)
assessment.score          // 0...1
assessment.level          // .none … .critical
assessment.contributions  // per-threat weight
assessment.correlations   // matched correlation rules
```

`SecurityResult.riskScore` / `riskLevel` keep their original severity-based behavior.

### False Positive Management

Every detection gets a confidence score derived from its evidence. Several corroborating signals raise it; one weak signal stays *suspicious*.

```swift
for item in DSK.shared.threatConfidences(for: result) {
    print(item.threat, item.score, item.verdict)   // .suspicious or .confirmed
}

result.confirmedThreats()
result.suspiciousThreats(policy: ConfidencePolicy(confirmedThreshold: 0.9))
```

`ConfidencePolicy.confirmedThreshold` (default 0.8) separates the two verdicts; `minimumConfidence` drops weak detections entirely.

### Privacy Mode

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
| `evidence` | `.full` (default) | Evidence strings are passed through unchanged |
| | `.redacted` | Values (paths, env vars, library names) are replaced by short hashes: `suspiciousPath(<h:3fa9c1d2>)`. The kind of signal is kept and the same value always hashes the same, so a backend can still correlate known indicators |
| | `.omitted` | No evidence at all, only which threats were found |
| `includeDeviceIdentity` | `true` (default) | `signedBoundReport` embeds the install/Secure Enclave binding; `false` omits it |
| `historyRetention` | `nil` (default) or seconds | Threat events older than this are dropped from memory and from the persisted Keychain copy |

The policy applies to everything DSK hands out or stores: threat history, `onThreatEvent`, event sinks (`threatDetected`, `checkCompleted`), `threatEvents`, persisted history, `signedCheck()`, `signedBoundReport()` and `generateReport(privacy:)`. `performCheck()` still returns the raw result so your own decisions are unaffected. Tightening the policy at runtime also re-redacts and re-prunes existing history.

Redacted hashes are short and unsalted, meant for correlation, not for protecting guessable values such as well-known jailbreak paths. Retention uses the device clock.

### Hardware-Backed Device Identity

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

</details>

</details>

<details>
<summary><h2>🎯 Usage</h2></summary>

### Configure

```swift
DSK.shared.launch { $0.configuration = .production }
```

### Threat Monitoring

```swift
DSK.shared.launch {
    $0.onThreatDetected = { threat in print(threat.description) }
}
```

### Security Status Monitoring

```swift
DSK.shared.launch {
    $0.onStatusChange = { status in print(status) }
}
```
### One-Shot Security Check

```swift
let result = DSK.shared.performCheck()

if result.isSecure {
    print("Secure")
} else {
    print(result.threats)
}
```

> `performCheck()` runs all enabled detectors synchronously and may take several seconds. Call it off the main thread, or use the async variant below.

### Async API

```swift
let result = await DSK.shared.performCheckAsync()
let secure = await DSK.shared.isSecureAsync()
```

#### App Attest

```swift
let result = try await DSK.shared.attestKey(challengeHash: serverChallenge)
// Send `result.keyId` and `result.attestation` to your backend for verification

// Later, for each sensitive request:
let proof = try await DSK.shared.generateAssertion(clientDataHash: requestHash)
// Send `proof.keyId` and `proof.assertion` with the request
```

The key ID is stored in the Keychain and reused. A second `attestKey` call on an already attested key throws `AttestationError.alreadyAttested`; use `generateAssertion` from then on. `AttestationDetector.resetKey()` forgets the key.

Offline or "server unavailable" errors from Apple do not mark the device as failed.

#### AsyncStream

Subscribe to a live stream of threat events:

```swift
Task {
    for await event in DSK.shared.threatEvents {
        print("\(event.threat) at \(event.detectedAt)")
        print("Evidence: \(event.evidence)")
    }
}
```

Multiple consumers can subscribe independently. The stream ends when `stop()` is called or the consuming `Task` is cancelled.

There's an equivalent stream for status transitions:

```swift
Task {
    for await status in DSK.shared.statusUpdates {
        print("Status changed to \(status)")
    }
}
```

### Signed Threat Reports

`DSKReportSigner` produces cryptographically signed `SignedSecurityReport` values that your backend can verify were generated by a legitimate, unmodified app — not forged or replayed client-side.

The report carries its own public key, so your backend must first learn which key is genuine, for example by registering the key together with an App Attest attestation, and then reject reports signed by any other key. Use a server-issued `nonce` so it can enforce freshness.
On physical devices the signing key lives in the **Secure Enclave** — the raw private key bytes never leave the chip. On the iOS Simulator a software P256 key is used instead.

#### At install time — register the public key with your backend

```swift
// Call once after first launch and send the key to your server.
let pubKey = try DSKReportSigner.shared.publicKeyData() // 65-byte x963 P256 point
uploadPublicKey(pubKey, forInstallID: installID)
```

#### On each check — produce and send a signed report

```swift
// Convenience — runs performCheck() and signs the result in one call.
let report = try DSK.shared.signedCheck()

// Or sign an existing result:
let result = DSK.shared.performCheck()
let report = try DSKReportSigner.shared.sign(result)
// Or bind the report to a server-issued challenge to prevent replay:
// let report = try DSKReportSigner.shared.sign(result, nonce: serverNonce)

// report contains:
//   .payload    — canonical JSON (SecurityResult + nonce + timestamp)
//   .signature  — DER-encoded ECDSA-SHA256 signature over payload
//   .publicKey  — uncompressed P256 public key (65 bytes)
//   .generatedAt — UTC timestamp

uploadToBackend(report) // send as JSON; all fields are Codable
```

The `payload` embeds a fresh **UUID nonce** on every call — even identical `SecurityResult` values produce a different payload each time. Store seen nonces on the backend and reject any report that reuses one.

#### Client-side integrity check (optional)

```swift
if report.isSignatureValid() {
    // payload hasn't been tampered with after signing
    // note: this does NOT prove the key is trusted — that's the backend's job
}
```

#### Backend verification (pseudocode)

```
1. Assert report.publicKey == pinned key for this installID
2. Verify ECDSA-SHA256(report.signature, report.payload) using report.publicKey
3. Decode report.payload as JSON, extract `nonce`
4. Reject if nonce has been seen before (replay protection)
5. Read `result.threats`, `result.riskScore`, etc.
```

#### Key rotation

Call `deleteKey()` to force a new key pair on the next sign. Remember to re-register the new public key with your backend after rotation.

```swift
try DSKReportSigner.shared.deleteKey()
```

#### Custom signer injection

Inject any `DSKReportSigning` conformer — useful for tests, App Attest-backed signing, or other custom schemes:

```swift
let report = try DSK.shared.signedCheck(using: myCustomSigner)
```

### Threat History

DSK keeps a ring buffer of recent `ThreatEvent`s so you can inspect detections after the fact:

```swift
let history = DSK.shared.threatHistory

for event in history {
    print("\(event.threat) — \(event.detectedAt)")
}
```

Configure the buffer size (default: 100) and clear it:

```swift
DSK.shared.launch { $0.threatHistoryMaxSize = 200 }

// Later:
DSK.shared.clearThreatHistory()
```

### Threat History Persistence

Opt in to persist `threatHistory` to the Keychain so a tampering event survives an app relaunch or kill — useful for forensics:

```swift
let config = DeviceSecurityConfiguration.default
    .withThreatHistoryPersistence(true)

DSK.shared.launch { $0.configuration = config }
```

History is rehydrated from the Keychain on init when enabled, and `clearThreatHistory()` also wipes the persisted copy. Disabled by default.

### SwiftUI

`DSKObservable` wraps `DSK` as an `ObservableObject`, publishing `status` and `threatHistory` for use directly in SwiftUI views:

```swift
struct ContentView: View {
    @StateObject private var dsk = DSKObservable()

    var body: some View {
        VStack {
            Text("Status: \(dsk.status.rawValue)")

            List(dsk.threatHistory) { event in
                Text("\(event.threat) — \(event.detectedAt)")
            }
        }
    }
}
```

</details>

<details>
<summary><h2>🚨 Responding To Threats</h2></summary>

```swift
DSK.shared.launch {
    $0.onThreatDetected = { threat in

        switch threat.severity {

        case .critical:

            AuthManager.shared.clearTokens()
            KeychainManager.shared.wipe()

            Analytics.log(
                "security_threat",
                ["type": threat.rawValue]
            )

            exit(0)

        case .high:

            showSecurityAlert()

        default:
            break
        }
    }
}
```
</details>

<details>
<summary><h2>⚙️ Configuration</h2></summary>

### Presets

```swift
DSK.shared.launch { $0.configuration = .default }
DSK.shared.launch { $0.configuration = .production }
DSK.shared.launch { $0.configuration = .jailbreakOnly }
DSK.shared.launch { $0.configuration = .disabled }
```

(Each line is an alternative — call `launch` once. Use `DSK.shared.configure(_:)` to switch later.)

### Custom Configuration

```swift
let config = DeviceSecurityConfiguration.default
    .withJailbreakCheck(true)
    .withDebuggerCheck(true)
    .withEmulatorCheck(false)
    .withReverseEngineeringCheck(true)
    .withScreenRecordingCheck(true)
    .withScreenshotDetection(true)
    .withHookDetection(true)
    .withPinningBypassDetection(true)
    .withSwizzlingDetection(true)
    .withFridaDetection(true)
    .withAttestationCheck(true)
    .withVPNProxyDetection(
        true,
        allowedBundleIDs: [
            "com.example.corporate-vpn"
        ]
    )
    .withAppIntegrityCheck(
        true,
        expectedTeamID: "ABCDE12345"
    )
    .withAntiRepackagingCheck(
        true,
        expectedCertificateHash: "a1b2c3..."
    )
    .withMDMDetection(true)
    .withClipboardMonitoring(true)
    .withExternalDisplayDetection(true)
    .withKeyboardExtensionDetection(true)

DSK.shared.launch { $0.configuration = config }
```

### Clipboard Monitoring

iOS does not let an app detect when another process *reads* the pasteboard. As a
practical proxy, call `ClipboardMonitor.markSensitiveCopy()` right after copying
sensitive data (passwords, OTPs, tokens) to the clipboard. This baselines
`UIPasteboard.general.changeCount`; if the pasteboard changes again — by this app or
another process — without another `markSensitiveCopy()` call, DSK reports
`SecurityThreat.clipboardExfiltration`.

```swift
UIPasteboard.general.string = oneTimePasscode
ClipboardMonitor.markSensitiveCopy()
```

### External Display Detection

When `withExternalDisplayDetection(true)` is enabled, DSK checks
`UIScreen.screens.count > 1` to detect AirPlay screen mirroring or a connected
external/wired monitor. If a second screen is present, DSK reports
`SecurityThreat.externalDisplayConnected` — useful for hiding sensitive content
(e.g. with `secureScreen(dsk:)`) while the device's screen is being mirrored.
Not applicable on visionOS, which has no discrete external-display concept —
`isExternalDisplayConnected()` always returns `false` there.

### Keyboard Extension Detection

When `withKeyboardExtensionDetection(true)` is enabled, mark sensitive fields as
they become active so DSK can flag a third-party keyboard typing into them:

```swift
textField.becomeFirstResponder()
KeyboardExtensionMonitor.markSensitiveFieldActive(textField)

// When editing ends:
KeyboardExtensionMonitor.markSensitiveFieldInactive()
```

If the active input mode isn't one of Apple's own (`com.apple.*`) while a
sensitive field is marked active, DSK reports
`SecurityThreat.thirdPartyKeyboardActive`. The detection is time-boxed by
`KeyboardExtensionMonitor.detectionWindowSeconds` (default: 10s).

### Concurrent Threats

`status` collapses to the single worst-severity threat, but DSK actually tracks
every threat that's active at once:

```swift
let active = DSK.shared.currentThreats // Set<SecurityThreat>

if active.contains(.jailbreak) && active.contains(.screenRecording) {
    // both conditions are true concurrently, not just the highest-severity one
}
```

In SwiftUI, `DSKObservable.activeThreats` publishes the same set reactively.

</details>

<details>
<summary><h2>🔒 Anti-Repackaging</h2></summary>

### Obtain Your Certificate Hash

```swift
#if DEBUG
print(
    RepackagingDetector.currentCertificateHash()
)
#endif
```

### Configure

```swift
.withAntiRepackagingCheck(
    true,
    expectedCertificateHash:
    "your-hash-here"
)
```
</details>

<details>
<summary><h2>🔄 Signature Updates</h2></summary>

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

</details>

<details>
<summary><h2>🌐 VPN Allowlist</h2></summary>

```swift
.withVPNProxyDetection(
    true,
    allowedBundleIDs: [
        "com.cisco.anyconnect",
        "com.microsoft.intune.tunnel"
    ]
)
```
</details>

<details>
<summary><h2>⏱️ Monitoring Interval</h2></summary>

```swift
DSK.shared.launch { $0.monitoringInterval = 30 }
```

Default: `60 seconds`

### Adaptive Monitoring

DSK uses exponential backoff to balance responsiveness with efficiency:

- **Threat detected** — interval snaps to `minMonitoringInterval` for rapid re-checking.
- **Consecutive clean cycles** — interval doubles each cycle: `base × 2^cleanCycles`, clamped to `[min, max]`.

```swift
DSK.shared.launch {
    $0.monitoringInterval = 60       // base interval
    $0.minMonitoringInterval = 10    // fastest re-check
    $0.maxMonitoringInterval = 600   // slowest backoff
}
```

Query the current adaptive interval at any time:

```swift
let current = DSK.shared.currentMonitoringInterval
```

### Check Coalescing

Rapid or concurrent calls to `performCheck()` / `isSecure` (e.g. from several
call sites within milliseconds of each other) are coalesced into a single
detector sweep instead of each triggering a full ~20-detector pass:

```swift
DSK.shared.launch { $0.checkCoalescingWindow = 0.5 } // default: 0.5s
```

### Background Monitoring (BGTaskScheduler)

DSK can run a security check while the app is suspended, via `BGAppRefreshTask`:

```swift
DSK.shared.launch {
    $0.backgroundTaskIdentifier = "com.example.app.dsk-refresh"
}
```

`launch` must run during app launch (before `application(_:didFinishLaunchingWithOptions:)` returns) so the task can be registered. Each run automatically reschedules the next check and calls `performCheckAsync()`. If the identifier is not listed in `BGTaskSchedulerPermittedIdentifiers`, DSK logs a warning and skips background checks instead of crashing.
Add the identifier to your `Info.plist`:

```xml
<key>BGTaskSchedulerPermittedIdentifiers</key>
<array>
    <string>com.example.app.dsk-refresh</string>
</array>
```

</details>

<details>
<summary><h2>🎯 Countermeasures</h2></summary>

Countermeasures are automatic actions that fire when a threat is detected.

### Any Threat

```swift
DSK.shared.launch {
    $0.countermeasure(throttled: false) { threat in
        Analytics.log("dsk_threat", ["type": threat.rawValue])
    }
}
```

### Specific Threat

```swift
DSK.shared.launch {
    $0.countermeasure(for: .jailbreak, throttled: true) { _ in
        AuthManager.shared.clearTokens()
    }
}
```

### Severity-Based

```swift
DSK.shared.launch {
    $0.countermeasure(forMinimumSeverity: .critical, throttled: true) { threat in
        KeychainManager.shared.wipe()
        exit(0)
    }
}
```

### Custom Countermeasure Object

```swift
let cm = Countermeasure(
    trigger: .threat(.fridaDetected),
    throttled: true
) { _ in
    exit(0)
}

DSK.shared.launch { $0.countermeasures = [cm] }
```

### Remove Countermeasures

```swift
DSK.shared.removeCountermeasure(cm)
DSK.shared.removeAllCountermeasures()
```

> Throttled countermeasures execute once every 300 seconds per threat type. Adjust with `threatCallbackThrottleInterval` in `launch`.

</details>

<details>
<summary><h2>🔔 Event Sinks</h2></summary>

For observers that outlive a single closure (e.g. an analytics or logging object), conform to `SecurityEventSink` instead of using the callback-based handlers:

The callback handlers (`onStatusChange`, `onThreatDetected`, `onThreatEvent`) hold a single closure each: registering a second one replaces the first and logs a warning. When several modules need to observe the same monitor, give each its own `SecurityEventSink`.

```swift
final class SecurityAuditLogger: SecurityEventSink {
    func threatDetected(_ event: ThreatEvent) {
        AuditLog.record(event)
    }

    func statusChanged(to status: SecurityStatus) {
        AuditLog.record(status)
    }

    func checkCompleted(_ result: SecurityResult) {
        AuditLog.record(result.riskScore, result.riskLevel)
    }
}

let sink = SecurityAuditLogger()
DSK.shared.launch { $0.eventSinks = [sink] }

// Later:
DSK.shared.removeEventSink(sink)
DSK.shared.removeAllEventSinks()
```

`statusChanged(to:)`, `checkCompleted(_:)` and `detectorTimedOut(_:)` have default no-op implementations, so a sink only needs to implement `threatDetected(_:)`. A detector that exceeds `detectorTimeout` counts as "no threat" for that cycle, so implement `detectorTimedOut(_:)` if you want to treat repeated timeouts as suspicious.

### Detector Diagnostics

Inspect per-detector timing and timeout information from the most recent check:

```swift
for (name, diagnostic) in DSK.shared.lastDetectorDiagnostics {
    print("\(name): \(diagnostic.duration)s, timedOut: \(diagnostic.timedOut)")
}
```

### Custom Screen Recording Provider

`isScreenBeingRecorded()` is backed by `UIScreen.main.isCaptured` on iOS by default (always `false` on visionOS, which has no `UIScreen`). Inject your own `ScreenRecordingProvider` conformer for testing or custom logic:

```swift
DSK.shared.launch { $0.screenRecordingProvider = myCustomProvider }
```

</details>

## 📊 Threat Severity

| Severity | Meaning |
|-----------|-----------|
| 🟢 Normal | No threat detected |
| 🔵 Low | Informational |
| 🟡 Medium | Potential risk |
| 🟠 High | Dangerous environment |
| 🔴 Critical | Immediate action recommended |

---

## 📚 API Reference

### SecurityMonitor

| Method | Description |
|----------|----------|
| performCheck() | Run all configured checks |
| isSecure() | Quick security status |
| startMonitoring() | Begin monitoring |
| stopMonitoring() | Stop monitoring |
| configure() | Update configuration |
| onStatusChange() | Status callback |
| onThreatDetected() | Threat callback |

`SecurityMonitor` is the standalone engine. App integration goes through `DSK.shared.launch { ... }`, which configures an internal `SecurityMonitor` for you.

---

## 🚩 Supported Threats

| Threat | Severity |
|---------|----------|
| Jailbreak | 🔴 Critical |
| Reverse Engineering | 🔴 Critical |
| App Integrity Failure | 🔴 Critical |
| Hook Detection | 🔴 Critical |
| Method Swizzling | 🔴 Critical |
| Pinning Bypass | 🔴 Critical |
| Frida | 🔴 Critical |
| Attestation Failure | 🔴 Critical |
| DSK Tampering | 🔴 Critical |
| Repackaging | 🔴 Critical |
| Debugger | 🟠 High |
| Screen Recording | 🟠 High |
| Emulator | 🟡 Medium |
| VPN / Proxy | 🟡 Medium |
| Screenshot | 🟡 Medium |
| MDM / Enterprise Management | 🟢 Low |
| Clipboard Exfiltration | 🟡 Medium |
| External Display Connected | 🟡 Medium |
| Third-Party Keyboard Active | 🟡 Medium |
| Untrusted Install Source (opt-in) | 🟢 Low |
| Lockdown Mode (opt-in) | 🟢 Low |
| Clock Rollback (opt-in) | 🟢 Low |
| Missing Secure Enclave (opt-in) | 🟡 Medium |
| Device Changed (opt-in) | 🟢 Low |
| UI Automation (opt-in) | 🟡 Medium |

---

## 🌍 Localization

All user-facing strings — `SecurityThreat.description`, `ThreatSeverity.description`, `SecurityStatus.description`, `RiskLevel.description`, and `SecurityResult.generateReport(...)` — are sourced from a String Catalog (`Localizable.xcstrings`) bundled with DSK. They automatically follow the host app's locale; no extra setup is required. Contribute additional translations by adding languages to the catalog.

---

## 📋 Info.plist

```xml
<key>LSApplicationQueriesSchemes</key>
<array>
    <string>cydia</string>
    <string>sileo</string>
    <string>zbra</string>
    <string>filza</string>
    <string>undecimus</string>
    <string>checkra1n</string>
    <string>taurine</string>
    <string>odyssey</string>
    <string>dopamine</string>
</array>
```

---

## 📱 Requirements

| Requirement | Version |
|-------------|----------|
| iOS | 16.0+ |
| visionOS | 1.0+ |
| Swift | 5.9+ |
| Xcode | 15.0+ |

visionOS support omits detectors tied to concepts that don't exist there: `ExternalDisplayDetector.isExternalDisplayConnected()` and the default `ScreenRecordingProvider` both return `false` (no `UIScreen`/discrete-display concept). Everything else — jailbreak, debugger, Frida, hook, integrity, attestation, clipboard, keyboard-extension, etc. — behaves the same as on iOS.

---

## Limitations

DeviceSecurityKit is a **client-side detection library**. All checks run within the app process on the user's device, which means:

- **Bypassable by a determined attacker.** Anyone with full control of the device (root access, custom kernel, instrumentation frameworks) can intercept, patch, or suppress any check. No client-side security library can prevent this.
- **Best used as a signal, not a gate.** Treat detection results as one input into a broader risk-assessment pipeline. Combine them with server-side validation (App Attest, device posture APIs, backend anomaly detection) for defence in depth.
- **False positives are possible.** Some legitimate developer tools, accessibility software, enterprise MDM profiles, or VPN configurations may trigger detections. Test thoroughly with your user base and use the configuration API to disable checks that don't apply.
- **Simulator environment.** Several detectors are automatically disabled in the iOS Simulator (`#if targetEnvironment(simulator)`) because they would always trigger. Test security-critical flows on a real device.

---

## Integration

### Presets

| Preset | Use for |
|--------|---------|
| `.default` | Balanced defaults |
| `.production` | Release builds |
| `.staging` | Production minus attestation and anti-repackaging, with history persistence |
| `.minimal` | Lowest overhead |
| `.jailbreakOnly` | Jailbreak detection only |
| `.all` | Every check on, including Debug enforcement and the `fork()` jailbreak check |
| `.disabled` | Nothing enabled |
| `.custom { }` | Starts from `.disabled`; enable only what you chain, e.g. `.custom { $0.withJailbreakCheck(true) }` |

### Debug builds

In Debug builds the debugger and emulator checks are skipped, because Xcode always attaches a debugger. A warning is logged once. To test them anyway, use `.withDebugBuildEnforcement(true)`. Even then, the ptrace, timing, breakpoint and exception-port checks stay compiled out in Debug; only sysctl, parent-process and environment checks run.

The `fork()` jailbreak check is off by default. Enable it with `.withJailbreakForkCheck(true)`.

### Info.plist and capabilities

| Feature | Requirement |
|---------|-------------|
| Jailbreak URL-scheme checks | `LSApplicationQueriesSchemes` with the schemes listed in the Info.plist section above. Without it those checks find nothing. |
| Background checks | `BGTaskSchedulerPermittedIdentifiers` containing your `backgroundTaskIdentifier` |
| App Attest | The **App Attest** capability, which adds the `com.apple.developer.devicecheck.appattest-environment` entitlement |
| Minimum OS | iOS 16 / visionOS 1. The app's deployment target must not be higher than your oldest supported device. |

### Decision and integrity anchors

```swift
let decision = DSK.shared.decision(policy: DecisionPolicy(reviewScore: 25, blockScore: 75, blockingThreats: [.fridaDetected]))
switch decision.action {
case .allow: break
case .review: showExtraVerification(decision.reasons)
case .block: showBlockedScreen(decision.reasons)
}
```

`decision.score` is 0-100 from the risk engine. DSK never blocks anything itself; your app decides what each action does.

`print(DSK.shared.integrityAnchors().configSnippet)` prints your team ID and certificate hash. Run it from a TestFlight or App Store build, because a development build is signed with a different certificate.

### Install source, Lockdown Mode and clock changes

`withInstallSourceCheck(true)` reports `untrustedInstall` for anything but App Store and TestFlight. Development builds and TrollStore installs are included, so keep it off in debug configurations. An App Store app that has lost its receipt can also be reported.
`withLockdownModeDetection(true)` reports `lockdownMode`, and `withClockRollbackDetection(true)` reports a wall clock that moved backwards or jumped compared with the device's monotonic clock, with 2 minutes of tolerance. Both are informational and off by default.

### Sensitive methods

```swift
.withSensitiveMethods([
    SensitiveMethod(className: "MyApp.PaymentService", selector: "authorize:"),
    SensitiveMethod(className: "MyApp.Session", selector: "sharedToken", isClassMethod: true),
    SensitiveMethod(className: "MyApp.Analytics", selector: "track:", allowedImages: ["FirebaseAnalytics"])
])
```

Each listed method's implementation must live in a system image, your app binary or an `allowedImages` entry (matched by path substring). Otherwise, or if it sits in memory that belongs to no image, the method counts as hooked and the method-swizzling threat reports `sensitiveMethodHooked("-Class.selector")`. Use `allowedImages` for SDKs that swizzle on purpose. Classes and selectors that do not exist are ignored. Pure-Swift methods that are not `@objc` are not covered. Hooks that place code inside a trusted image are not seen.

### Protecting DSK itself

On devices, DSK checks that its own detection, scoring and decision functions still resolve to its own image, that their first bytes have not changed since launch, that its code sections still match their launch checksums, and that none of them starts with an inline-hook trampoline. A failure reports `dskTampered`. This raises the cost of patching DSK. It does not stop an attacker who patches the integrity check itself or who hooks before DSK starts, so always pair it with server-side checks.

### Stalled detectors

Each detector has `detectorTimeout` seconds (default 5) to finish. By default a detector that times out reports nothing, and a threat that was already flagged stays flagged. With `withFlagDetectorTimeouts(true)`, a timeout is reported as that threat with `detectorTimedOut` evidence, so stalling a check cannot hide it. Expect false positives on very slow or heavily loaded devices; raise `detectorTimeout` or add `"detectorTimedOut"` to `ignoredChecks` if that happens.

### Debugger checks

The debugger threat combines these checks, each reported by name in the evidence: `sysctl` (P_TRACED flag), `parentProcess`, `environment`, `timing`, `breakpoint` (software `brk` instructions in DSK's own check functions), `hardwareBreakpoint` and `hardwareWatchpoint` (enabled ARM debug registers on any thread, arm64 devices only), `exceptionPorts` (a new exception handler appeared) and `ptrace`.

Limits: timing, breakpoint, hardware-register, exception-port and ptrace checks are compiled out of Debug builds. They don't run on the simulator or on non-arm64 hardware. A debugger that uses none of these mechanisms is not seen, and an attacker with full control can patch any check. Use `ignoredChecks` to silence a single one.

`withDebuggerDenyAttach(true)` applies `PT_DENY_ATTACH`, which asks the system to refuse later debugger attaches. It is off by default. If a debugger is already attached when it runs, the system may terminate your app, so enable it only if you accept that, and never test it from Xcode's Run in a Release build. It also turns on the `ptrace` check.

### Secure Enclave and device change

`withSecureEnclaveCheck(true)` reports `missingSecureEnclave` when the Secure Enclave is not available. Every device that runs iOS 16 has one, so this points at an emulated or spoofed environment. It is skipped on the simulator.

`withDeviceChangeDetection(true)` reports `deviceChanged` when the app's data came from another device, for example after restoring a backup onto a new phone. DSK keeps an install marker in `UserDefaults` (which travels in backups) and a matching ID in a this-device-only keychain item (which does not). A marker without its keychain item means the data moved. A first launch, and a reinstall on the same device, are not reported. When it fires, DSK also rotates its install identity, report signing key and App Attest key, so your backend must treat the phone as a new device and re-register it.

### Attested reports

```swift
let attested = try await DSK.shared.attestedReport(serverNonce: challenge)
// send attested.report, attested.keyId and attested.assertion to your backend
```

`challenge` is 16 or more random bytes your server issued once. It becomes the report's `nonce` (Base64). The assertion is an App Attest assertion over `SHA256(report.payload)`. Your server must: check the challenge is unknown-to-expired-or-used, verify the assertion against the attested key for `keyId` (Apple's "Validating apps that connect to your server"), recompute `SHA256(payload)` and compare, check `payload.nonce`, then check the report's own signature. It needs a key that was attested earlier with `attestKey`. Without that, the call throws `AttestationError.noAttestedKey`.

### Scoring and confirmed countermeasures

`RiskContext(confidencePolicy: ConfidencePolicy(threatWeights:, evidenceWeights:), thresholds: RiskThresholds(...))` changes how much each threat or each kind of evidence counts and where the risk levels start. Evidence overrides match by prefix (`"suspiciousPath("`), the longest prefix wins, and values are clamped to 0...1.

`Countermeasure(trigger: .confirmed(minimumSeverity: .critical))` runs only when the threat has at least one strong piece of evidence (a confidence of 0.8 or more with the standard policy). A lone `urlSchemeResponds` is not enough. Termination is still not a security boundary: anyone who can hook your app can remove the call.

### More signals

- `withDecryptedAppCheck(true)`: an App Store or TestFlight binary that is not FairPlay-encrypted (a dumped and re-signed copy).
- `withAllowedInstallSources([.appStore, .testFlight, .adHocOrEnterprise])` and `withExpectedBundleID("com.example.app")`.
- `withAutomationDetection(true)`: WebDriverAgent or XCTest present in the process. It fires under XCTest, so keep it off in test targets.
- `withRWXMemoryCheck(true)`: memory that is readable, writable and executable. Apps that use JIT will trigger it.
- Frida threads (`gum-js-loop`, `pool-frida`) and `DYLD_FORCE_FLAT_NAMESPACE` are checked automatically.

See [docs/MASVS.md](docs/MASVS.md) for how this maps to the OWASP MASVS.

### Validation report

`DSK.shared.validationReport()` shows per detector whether it fired, its evidence and timing, and `cleanDeviceViolations` for threats that must not fire on a stock device. See [docs/VALIDATION.md](docs/VALIDATION.md) for the clean-baseline table and a device test runbook.

### Ignoring a single check

Each threat reports evidence such as `suspiciousPath("/var/jb")`. To silence one kind of evidence without turning the detector off, pass its name: `.withIgnoredChecks(["suspiciousPath"])`. If all evidence for a threat is ignored, the threat is not reported. The evidence names are visible in `threatHistory` and in the threat popup.

### Own instances and testing

`DSK.shared` is the default instance. `DSK(monitor:)` creates another one, and `SecurityMonitor(configuration:detectors:)` accepts your own `Detector` implementations. Loggers, history and attestation stores are still shared by the whole process.

---

## 🤝 Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

---

## 📄 License

MIT License

Created by **@galahador**

---

<p align="center">
<strong>🛡️ Security First • Zero Dependencies • Open Source Forever</strong>
</p>
