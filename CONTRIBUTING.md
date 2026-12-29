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

CI runs the same commands on every pull request, and they must pass. CI also runs `scripts/check-api.sh`, which fails when the public API differs from `api/DeviceSecurityKit.api.json`. If the change is intended, run `scripts/check-api.sh --update`, commit the new baseline and describe the change in `CHANGELOG.md`.

## Guidelines

- Branch from `develop` and open the pull request against it.
- Add or update tests for every behaviour change. Detectors can be mocked through the `Detector` protocol.
- Keep new API `internal` unless apps need it, and note public API changes in `CHANGELOG.md` under Unreleased.
- Do not add detection lists in plain text; use `StringObfuscator`.
- Report security issues privately, see [SECURITY.md](SECURITY.md).
