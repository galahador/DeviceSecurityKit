# Contributing

Issues and pull requests are welcome. For larger changes, open an issue first.

## Setup

```bash
git clone https://github.com/galahador/DeviceSecurityKit.git
cd DeviceSecurityKit
```

Requires Xcode 15+ and iOS 16+ / visionOS 1+. The package builds for iOS only, not macOS.

## Build and test

```bash
xcodebuild build -scheme DeviceSecurityKit -destination 'generic/platform=iOS Simulator'
xcodebuild test -scheme DeviceSecurityKit-Package -destination 'platform=iOS Simulator,name=iPhone 16'
```

CI runs the same commands on every pull request, and they must pass. On pull requests CI also runs `scripts/check-api.sh origin/<base branch>`, which builds the base branch and your branch and fails when the public API differs. If the change is intended, describe it in `CHANGELOG.md` and add the `api-change` label to the pull request. You can run it locally with `./scripts/check-api.sh origin/develop`.

## Guidelines

- Branch from `develop` and open the pull request against it.
- Add or update tests for every behaviour change. Detectors can be mocked through the `Detector` protocol.
- Keep new API `internal` unless apps need it, and note public API changes in `CHANGELOG.md` under Unreleased.
- Do not add detection lists in plain text; use `StringObfuscator`.
- Report security issues privately, see [SECURITY.md](SECURITY.md).

## Adding a signal

1. Add a `static let` to `SecurityThreat` and one to `SecurityStatus`.
2. Add one row to `ThreatCatalog.all` in `Models/ThreatCatalog.swift`: status, severity, persistence, default confidence, threat and status descriptions and optional evidence weights. Row order is the status priority.
3. Add the detector and one `DetectorEntry` in `SecurityMonitor+Detectors.swift`. For an opt-in signal set `optIn: true` on the catalog row and use `cfg.isEnabled(.yourThreat)`; no new config field is needed.
4. Add the strings to `Resources/Localizable.xcstrings`.
5. Add a row for the threat to `docs/VALIDATION.md`.

The catalog row also states whether the signal must stay silent on a stock device (`cleanOnStockDevice`); `ValidationReport.cleanDeviceBaseline` is built from it.

`ThreatCatalogTests` fails if a threat has no catalog row or no detector.
