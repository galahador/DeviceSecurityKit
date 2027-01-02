# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- `PrivacyPolicy` now defaults to `evidence: .redacted`. Pass `PrivacyPolicy(evidence: .full)` to keep plaintext evidence.

### Documented
- The integrity baseline is captured once, on first `SecurityMonitor` creation; touch `DSK.shared` first thing at launch.
- Release builds should keep whole-module optimization; it inlines the integrity helpers.
- Evidence check names stay in plaintext because they are public API; see `docs/limitations.md`.

### Added
- `Evidence` (`check`, `detail`, `raw`, `redacted()`), `SecurityResult.evidenceItems(for:)` and `ThreatEvent.evidenceItems`: one parser for the `name(detail)`, `name: detail` and `name=detail` evidence strings. `ignoredChecks`, confidence rules and privacy redaction all use it; the string format in results and reports is unchanged.
- `SecurityMonitor(configuration:detectors:storageNamespace:)` keeps a monitor's persisted threat history in its own keychain item, so several instances do not overwrite each other.
- `optInChecks`, `isEnabled(_:)` and `withCheck(_:_:)`: opt-in signals are enabled by threat instead of by one config field each. Mark a catalog row `optIn: true` and `.all` enables it.
- `SecurityThreat.custom(_:severity:isPersistent:description:)` registers an app-defined threat for use with injected detectors.
- Documentation site under `docs/` (GitHub Pages, just-the-docs theme); the README now keeps only the feature list and a short quick start.
- Public `DSK.init(monitor:)` so apps and tests can create their own instance; `DSK.shared` remains.
- `Detector` protocol and `SecurityMonitor(configuration:detectors:)` to inject or mock detectors.
- `DeviceSecurityConfiguration` presets `staging`, `all` and `custom { }`.
- `enforceInDebugBuilds` and `jailbreakForkCheckEnabled` options with `withDebugBuildEnforcement(_:)` and `withJailbreakForkCheck(_:)`.
- `ignoredChecks` / `withIgnoredChecks(_:)` to suppress individual evidence checks (the name before the parenthesis, e.g. `suspiciousPath`) without disabling a whole detector.
- Low-severity opt-in signals, all off by default and on in `.all`: `untrustedInstall` (not App Store or TestFlight: development, ad hoc, enterprise, TrollStore, sideloaded), `lockdownMode` and `clockRollback`. Builders: `withCheck(.untrustedInstall)`, `withCheck(.lockdownMode)`, `withCheck(.clockRollback)`.
- `DSK.decision(policy:)`, `SecurityResult.decision(policy:context:)` and `RiskEngine.decide`: an `allow` / `review` / `block` action with a 0-100 score and the reasons, from the existing risk engine and a `DecisionPolicy`.
- `DSK.integrityAnchors()` returns your team ID and signing certificate hash with a ready-to-paste config snippet.
- A warning is logged once at start when `LSApplicationQueriesSchemes` lists no jailbreak URL scheme.
- `debuggerDenyAttachEnabled` / `withDebuggerDenyAttach(_:)`: `PT_DENY_ATTACH` hardening is now an explicit option and **off by default**. Before, it ran whenever the debugger check was on, and the `ptrace` check applied it again on every cycle. The `ptrace` check now runs only when the option is on.
- Hardware breakpoint and watchpoint detection: the debug registers of every thread are read on arm64 devices (Release builds only). New debugger evidence names: `hardwareBreakpoint`, `hardwareWatchpoint`.
- `SensitiveMethod` and `withSensitiveMethods(_:)`: name Objective-C methods that must keep their original implementation (class, selector, instance or class method, optional `allowedImages`). A method whose implementation lives outside system images, the app binary and your allowed images, or in unresolvable memory, is reported as `sensitiveMethodHooked(...)` under the method-swizzling threat.
- DSK's own integrity check covers about 30 entry points (before about 16), including the functions the monitor actually calls, the scoring and decision engines and the new signals, and now looks for an inline-hook trampoline (`ldr x16/x17, <literal>; br x16/x17`) at the start of each one on arm64 devices.
- `flagDetectorTimeouts` / `withFlagDetectorTimeouts(_:)` (off by default): a detector that times out or is still running from the previous cycle is reported as its threat with `detectorTimedOut` evidence, so stalling a check can no longer hide a threat. It can be silenced with `ignoredChecks`.
- Dopamine detection: the loaded dyld's `LC_UUID` starting with `DOPA` marks a Dopamine-patched dynamic linker, which stays visible when Dopamine's hide mode removes `/var/jb`. Reported as `dopamineDyldMarker` under the jailbreak threat.
- `scripts/check-api.sh <ref>` and a CI step that fail a pull request when its public API differs from its base branch (skip with the `api-change` label).
- A `PrivacyInfo.xcprivacy` privacy manifest for the system APIs DSK uses: `UserDefaults`, system boot time and file timestamps.
- Symlink detection no longer reads file timestamps outside the app (it uses `readlink`).
- `missingSecureEnclave` (medium) and `deviceChanged` (low) signals, off by default and on in `.all`. Builders: `withCheck(.missingSecureEnclave)`, `withCheck(.deviceChanged)`. `deviceChanged` reports app data that was restored or migrated from another device (the install marker came along in a backup, but the this-device-only keychain item did not) or an inconsistent install identity. A first launch or a reinstall on the same device is not reported. Detecting it rotates the install identity, signing key and App Attest key, as `DeviceIdentity` already does on the next signed report.
- `SensitiveMethod` baseline: a watched method whose implementation changes after the first check is reported as `sensitiveMethodChanged(...)`, even inside a trusted image or through a block trampoline. Register methods after your SDKs have finished swizzling.
- `allowedInstallSources` / `withAllowedInstallSources(_:)` (default App Store and TestFlight) and `InstallSource` is now public. `expectedBundleID` / `withExpectedBundleID(_:)` reports `bundleIdentifierMismatch` under app integrity; `integrityAnchors()` includes it in the snippet.
- `Countermeasure.Trigger.confirmed(minimumSeverity:)`: fires only for threats whose confidence verdict is confirmed (at least one strong piece of evidence).
- Frida thread-name detection (`fridaThread`) and a `DYLD_FORCE_FLAT_NAMESPACE` environment check.
- `withDecryptedAppCheck(_:)`: reports `executableNotEncrypted` when an App Store or TestFlight build's binary is not FairPlay-encrypted.
- `DSK.validationReport()` and `docs/VALIDATION.md`: per-detector results, a clean-device baseline and a device runbook.
- Configurable scoring: `ConfidencePolicy.threatWeights` and `evidenceWeights`, and `RiskContext.thresholds` (`RiskThresholds`). A test locks the default single-signal scores.
- `DSK.attestedReport(serverNonce:)`: a signed, device-bound report whose nonce is your server challenge, plus an App Attest assertion over the SHA-256 of the report payload.
- Opt-in `automationDetected` threat (`withCheck(.automationDetected)`) and `withRWXMemoryCheck` (reports `rwxRegion` under dylib injection). Expect false positives under XCTest and in apps that use JIT.
- `docs/MASVS.md` and `CODE_OF_CONDUCT.md`.
- The reverse-engineering check no longer re-reads and lowercases every loaded image name once per suspicious library (about 70 ms per cycle on the simulator before).
- `attestedReport(serverNonce:)` runs its check off the cooperative thread pool. The clock check, RWX walk and Frida thread scan tolerate tampered values and odd kernel results without trapping.
- GitHub Actions CI that builds for iOS and runs the test suite on every pull request.

### Changed
- `ValidationReport.cleanDeviceBaseline` is built from the `cleanOnStockDevice` flag on each catalog row; the set of threats is unchanged. `ThreatCatalogTests` also fails if a threat has no string-catalog entry or no row in `docs/VALIDATION.md`.
- Built-in confidence rules match the evidence check name exactly instead of by string prefix. Custom `ConfidencePolicy.evidenceWeights` keys still match by prefix.
- **Breaking:** `SecurityThreat` and `SecurityStatus` are now structs with static constants instead of enums, so new signals no longer break exhaustive `switch` statements. `SecurityThreat(rawValue:)` is non-failable, unknown identifiers decode with severity `.normal`, and `SecurityStatus` exposes an `id` string. Switch over them with a `default` case. The JSON shape of reports and history is unchanged.
- Threat severity, persistence, default confidence, status priority and description now live in one `ThreatCatalog` table; `mapToStatus`, `SecurityThreat` and `ConfidenceEngine` read from it.
- **Breaking:** the detector classes (`DSKU01`, `DSKU03`, `DSKU02`, `DSKU06`, `DSKU07`, `DSKU10`, `DSKU11`, `DSKU08`, `DSKU09`, `DSKU05`, `DSKU04`) and `SecurityLoggerManager` are now `internal` (`AttestationDetector`, `ClipboardMonitor`, `KeyboardExtensionMonitor` and `RepackagingDetector` stay public because they have documented helpers). Use `DSK` and `SecurityMonitor` instead.
- The `fork()`-based jailbreak check is opt-in.
- URL-scheme jailbreak checks use a single main-thread hop with a 1 second timeout instead of one `main.sync` per scheme.
- Debugger and emulator checks are skipped in Debug builds unless `enforceInDebugBuilds` is set; a warning is logged once.
- Removed the macOS platform and the `dsk-scan` executable product.

### Fixed
- `.confirmed(...)` countermeasures now evaluate threats with the `ConfidencePolicy` from the active `RiskContext` instead of always using `.standard`. `SecurityMonitor.confidencePolicy` exposes the policy directly.
- Stopping or deallocating one `SecurityMonitor` no longer switches off the screenshot, clipboard, external-display and keyboard observers another monitor still needs; observers are now reference counted.
- Creating a `SecurityMonitor` with `attestationPersistenceEnabled` off no longer turns attestation persistence off for the whole process.
- False positives on stock iOS from `/Library/LaunchDaemons` and the `apple-magnifier://` scheme.

## [1.0.8]

See the [GitHub releases](https://github.com/galahador/DeviceSecurityKit/releases) for earlier versions.
