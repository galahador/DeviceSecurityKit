---
title: Integration
nav_order: 20
---

# Integration

## Presets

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

## Debug builds

In Debug builds the debugger and emulator checks are skipped, because Xcode always attaches a debugger. A warning is logged once. To test them anyway, use `.withDebugBuildEnforcement(true)`. Even then, the ptrace, timing, breakpoint and exception-port checks stay compiled out in Debug; only sysctl, parent-process and environment checks run.

The `fork()` jailbreak check is off by default. Enable it with `.withJailbreakForkCheck(true)`.

## Info.plist and capabilities

| Feature | Requirement |
|---------|-------------|
| Jailbreak URL-scheme checks | `LSApplicationQueriesSchemes` with the schemes listed in the Info.plist section above. Without it those checks find nothing. |
| Background checks | `BGTaskSchedulerPermittedIdentifiers` containing your `backgroundTaskIdentifier` |
| App Attest | The **App Attest** capability, which adds the `com.apple.developer.devicecheck.appattest-environment` entitlement |
| Minimum OS | iOS 16 / visionOS 1. The app's deployment target must not be higher than your oldest supported device. |

## Decision and integrity anchors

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

## Install source, Lockdown Mode and clock changes

`withInstallSourceCheck(true)` reports `untrustedInstall` for anything but App Store and TestFlight. Development builds and TrollStore installs are included, so keep it off in debug configurations. An App Store app that has lost its receipt can also be reported.
`withLockdownModeDetection(true)` reports `lockdownMode`, and `withClockRollbackDetection(true)` reports a wall clock that moved backwards or jumped compared with the device's monotonic clock, with 2 minutes of tolerance. Both are informational and off by default.

## Sensitive methods

```swift
.withSensitiveMethods([
    SensitiveMethod(className: "MyApp.PaymentService", selector: "authorize:"),
    SensitiveMethod(className: "MyApp.Session", selector: "sharedToken", isClassMethod: true),
    SensitiveMethod(className: "MyApp.Analytics", selector: "track:", allowedImages: ["FirebaseAnalytics"])
])
```

Each listed method's implementation must live in a system image, your app binary or an `allowedImages` entry (matched by path substring). Otherwise, or if it sits in memory that belongs to no image, the method counts as hooked and the method-swizzling threat reports `sensitiveMethodHooked("-Class.selector")`. Use `allowedImages` for SDKs that swizzle on purpose. Classes and selectors that do not exist are ignored. Pure-Swift methods that are not `@objc` are not covered. Hooks that place code inside a trusted image are not seen.

## Protecting DSK itself

On devices, DSK checks that its own detection, scoring and decision functions still resolve to its own image, that their first bytes have not changed since launch, that its code sections still match their launch checksums, and that none of them starts with an inline-hook trampoline. A failure reports `dskTampered`. This raises the cost of patching DSK. It does not stop an attacker who patches the integrity check itself or who hooks before DSK starts, so always pair it with server-side checks.

## Stalled detectors

Each detector has `detectorTimeout` seconds (default 5) to finish. By default a detector that times out reports nothing, and a threat that was already flagged stays flagged. With `withFlagDetectorTimeouts(true)`, a timeout is reported as that threat with `detectorTimedOut` evidence, so stalling a check cannot hide it. Expect false positives on very slow or heavily loaded devices; raise `detectorTimeout` or add `"detectorTimedOut"` to `ignoredChecks` if that happens.

## Debugger checks

The debugger threat combines these checks, each reported by name in the evidence: `sysctl` (P_TRACED flag), `parentProcess`, `environment`, `timing`, `breakpoint` (software `brk` instructions in DSK's own check functions), `hardwareBreakpoint` and `hardwareWatchpoint` (enabled ARM debug registers on any thread, arm64 devices only), `exceptionPorts` (a new exception handler appeared) and `ptrace`.

Limits: timing, breakpoint, hardware-register, exception-port and ptrace checks are compiled out of Debug builds. They don't run on the simulator or on non-arm64 hardware. A debugger that uses none of these mechanisms is not seen, and an attacker with full control can patch any check. Use `ignoredChecks` to silence a single one.

`withDebuggerDenyAttach(true)` applies `PT_DENY_ATTACH`, which asks the system to refuse later debugger attaches. It is off by default. If a debugger is already attached when it runs, the system may terminate your app, so enable it only if you accept that, and never test it from Xcode's Run in a Release build. It also turns on the `ptrace` check.

## Secure Enclave and device change

`withSecureEnclaveCheck(true)` reports `missingSecureEnclave` when the Secure Enclave is not available. Every device that runs iOS 16 has one, so this points at an emulated or spoofed environment. It is skipped on the simulator.

`withDeviceChangeDetection(true)` reports `deviceChanged` when the app's data came from another device, for example after restoring a backup onto a new phone. DSK keeps an install marker in `UserDefaults` (which travels in backups) and a matching ID in a this-device-only keychain item (which does not). A marker without its keychain item means the data moved. A first launch, and a reinstall on the same device, are not reported. When it fires, DSK also rotates its install identity, report signing key and App Attest key, so your backend must treat the phone as a new device and re-register it.

## Attested reports

```swift
let attested = try await DSK.shared.attestedReport(serverNonce: challenge)
// send attested.report, attested.keyId and attested.assertion to your backend
```

`challenge` is 16 or more random bytes your server issued once. It becomes the report's `nonce` (Base64). The assertion is an App Attest assertion over `SHA256(report.payload)`. Your server must: check the challenge is unknown-to-expired-or-used, verify the assertion against the attested key for `keyId` (Apple's "Validating apps that connect to your server"), recompute `SHA256(payload)` and compare, check `payload.nonce`, then check the report's own signature. It needs a key that was attested earlier with `attestKey`. Without that, the call throws `AttestationError.noAttestedKey`.

## Scoring and confirmed countermeasures

`RiskContext(confidencePolicy: ConfidencePolicy(threatWeights:, evidenceWeights:), thresholds: RiskThresholds(...))` changes how much each threat or each kind of evidence counts and where the risk levels start. Evidence overrides match by prefix (`"suspiciousPath("`), the longest prefix wins, and values are clamped to 0...1.

`Countermeasure(trigger: .confirmed(minimumSeverity: .critical))` runs only when the threat has at least one strong piece of evidence (a confidence of 0.8 or more with the standard policy). A lone `urlSchemeResponds` is not enough. Termination is still not a security boundary: anyone who can hook your app can remove the call.

## More signals

- `withDecryptedAppCheck(true)`: an App Store or TestFlight binary that is not FairPlay-encrypted (a dumped and re-signed copy).
- `withAllowedInstallSources([.appStore, .testFlight, .adHocOrEnterprise])` and `withExpectedBundleID("com.example.app")`.
- `withAutomationDetection(true)`: WebDriverAgent or XCTest present in the process. It fires under XCTest, so keep it off in test targets.
- `withRWXMemoryCheck(true)`: memory that is readable, writable and executable. Apps that use JIT will trigger it.
- Frida threads (`gum-js-loop`, `pool-frida`) and `DYLD_FORCE_FLAT_NAMESPACE` are checked automatically.

See [MASVS mapping](MASVS) for how this maps to the OWASP MASVS.

## Validation report

`DSK.shared.validationReport()` shows per detector whether it fired, its evidence and timing, and `cleanDeviceViolations` for threats that must not fire on a stock device. See [Validation](VALIDATION) for the clean-baseline table and a device test runbook.

## Ignoring a single check

Each threat reports evidence such as `suspiciousPath("/var/jb")`. To silence one kind of evidence without turning the detector off, pass its name: `.withIgnoredChecks(["suspiciousPath"])`. If all evidence for a threat is ignored, the threat is not reported. The evidence names are visible in `threatHistory` and in the threat popup.

## Own instances and testing

`DSK.shared` is the default instance. `DSK(monitor:)` creates another one, and `SecurityMonitor(configuration:detectors:)` accepts your own `Detector` implementations. Loggers, history and attestation stores are still shared by the whole process.
