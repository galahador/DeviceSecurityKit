---
title: Quick Start
nav_order: 3
---

# Quick Start

Everything is configured in **one place**: `DSK.shared.launch { ... }`, implemented in `DSK+Launch.swift` (the `DSKSetup` struct holds every option). Call it once, as early as possible; after that, use `DSK.shared` for all runtime access.

## 1. Info.plist (only if you use these features)

```xml
<key>BGTaskSchedulerPermittedIdentifiers</key>
<array>
    <string>com.example.app.dsk-refresh</string>
</array>
```

Add the background-task identifier only if you set `backgroundTaskIdentifier`. If it is missing from the list, DSK logs a warning and skips background checks. For App Attest, enable the **App Attest** capability in Xcode (Signing & Capabilities).

## 2. Launch DSK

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

## 3. `DSKSetup` options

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

## 4. Use it

```swift
let result = DSK.shared.performCheck()

DSK.shared.status
DSK.shared.currentThreats
DSK.shared.riskAssessment(for: result)
DSK.shared.threatConfidences(for: result)
try DSK.shared.signedBoundReport(nonce: serverNonce)
try await DSK.shared.attestDevice(serverNonce: nonceData)
```
