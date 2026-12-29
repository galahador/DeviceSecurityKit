# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Public `DSK.init(monitor:)` so apps and tests can create their own instance; `DSK.shared` remains.
- `Detector` protocol and `SecurityMonitor(configuration:detectors:)` to inject or mock detectors.
- `DeviceSecurityConfiguration` presets `staging`, `all` and `custom { }`.
- `enforceInDebugBuilds` and `jailbreakForkCheckEnabled` options with `withDebugBuildEnforcement(_:)` and `withJailbreakForkCheck(_:)`.
- GitHub Actions CI that builds for iOS and runs the test suite on every pull request.

### Changed
- **Breaking:** the detector classes (`JailbreakDetector`, `DebuggerDetector`, `FridaDetector`, `HookDetector`, `EmulatorDetector`, `VPNProxyDetector`, `CertificatePinningDetector`, `ReverseEngineeringDetector`, `AppIntegrityDetector`, `SwizzlingDetector`, `DylibInjectionDetector`) and `SecurityLoggerManager` are now `internal` (`AttestationDetector`, `ClipboardMonitor`, `KeyboardExtensionMonitor` and `RepackagingDetector` stay public because they have documented helpers). Use `DSK` and `SecurityMonitor` instead.
- The `fork()`-based jailbreak check is opt-in.
- URL-scheme jailbreak checks use a single main-thread hop with a 1 second timeout instead of one `main.sync` per scheme.
- Debugger and emulator checks are skipped in Debug builds unless `enforceInDebugBuilds` is set; a warning is logged once.
- Removed the macOS platform and the `dsk-scan` executable product.

### Fixed
- False positives on stock iOS from `/Library/LaunchDaemons` and the `apple-magnifier://` scheme.

## [1.0.8]

See the [GitHub releases](https://github.com/galahador/DeviceSecurityKit/releases) for earlier versions.
