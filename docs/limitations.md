---
title: Limitations
nav_order: 19
---

# Limitations

DeviceSecurityKit is a **client-side detection library**. All checks run within the app process on the user's device, which means:

- **Bypassable by a determined attacker.** Anyone with full control of the device (root access, custom kernel, instrumentation frameworks) can intercept, patch, or suppress any check. No client-side security library can prevent this.
- **Best used as a signal, not a gate.** Treat detection results as one input into a broader risk-assessment pipeline. Combine them with server-side validation (App Attest, device posture APIs, backend anomaly detection) for defence in depth.
- **False positives are possible.** Some legitimate developer tools, accessibility software, enterprise MDM profiles, or VPN configurations may trigger detections. Test thoroughly with your user base and use the configuration API to disable checks that don't apply.
- **Simulator environment.** Several detectors are automatically disabled in the iOS Simulator (`#if targetEnvironment(simulator)`) because they would always trigger. Test security-critical flows on a real device.

## Several instances

`DSK(monitor:)` lets you create more than one instance, but some state belongs to the process or the device and is shared by all of them: the App Attest key and the device identity, the report-signing key, the integrity baseline, the logger configuration, the signature manifest, and the detection windows. Per-instance state is the configuration, handlers, countermeasures, sinks and the history store (use `storageNamespace` to keep persisted history apart).


## Strings visible in the binary

Data literals (jailbreak paths, URL schemes, library and symbol names) go through `StringObfuscator`. Evidence check names such as `forkSucceeded`, `suspiciousPath(` and `urlSchemeResponds` stay in plaintext on purpose: they are part of the public API (`ignoredChecks`, confidence rules, reports, `Evidence.check`) and are matched by name at runtime. Anyone reading the binary can therefore see which checks exist, though not which paths or values they test.

## Build settings that help

Release builds should keep `SWIFT_COMPILATION_MODE = wholemodule` (the Xcode default). It inlines internal helpers such as `isDSKCompromised()` and `allCriticalFunctionPointers()`, so they do not show up as standalone symbols in the binary. Switching Release to incremental compilation would expose them and make the integrity checks easier to find and patch.

## Integrity baseline timing

The integrity baseline (code checksums and function prologues) is captured the first time a `SecurityMonitor` is created, which is when `DSK.shared` is first touched, and the first capture is kept. A hook installed before that point becomes part of the trusted baseline. Touch `DSK.shared` as the first statement of `application(_:didFinishLaunchingWithOptions:)`, before any other code runs, then call `launch` when your configuration is ready.

## Evidence in your own logs

`PrivacyPolicy` defaults to `evidence: .redacted`, so `ThreatEvent.evidence`, `DSK.threatHistory` and signed reports carry hashed values such as `suspiciousPath(<h:3fa9c1d2>)` instead of real paths. DSK itself never writes evidence to its logs, and `currentThreats` holds only threat cases. `PrivacyPolicy(evidence: .full)` restores plaintext evidence; use it in debug builds only, since anything you print, log or attach to crash reports then leaves the process in the clear.
