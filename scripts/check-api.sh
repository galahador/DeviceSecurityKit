#!/bin/zsh
set -euo pipefail

root="${0:A:h}/.."
baseline="$root/api/DeviceSecurityKit.api.json"
derived="$root/.build/api-dd"
sdk="$(xcrun --sdk iphonesimulator --show-sdk-path)"
target="arm64-apple-ios16.0-simulator"

xcodebuild build -scheme DeviceSecurityKit -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath "$derived" -quiet >/dev/null

products="$derived/Build/Products/Debug-iphonesimulator"
current="$(mktemp -t dsk-api).json"

xcrun swift-api-digester -dump-sdk -module DeviceSecurityKit -target "$target" -sdk "$sdk" \
  -I "$products" -o "$current" -avoid-location

if [[ "${1:-}" == "--update" ]]; then
  mkdir -p "$root/api"
  cp "$current" "$baseline"
  echo "API baseline updated: $baseline"
  exit 0
fi

[[ -f "$baseline" ]] || { echo "Missing $baseline. Run scripts/check-api.sh --update first."; exit 1; }

report="$(mktemp -t dsk-api-report)"
xcrun swift-api-digester -diagnose-sdk -module DeviceSecurityKit -target "$target" -sdk "$sdk" \
  -input-paths "$baseline" -input-paths "$current" -avoid-location -o "$report" 2>&1 || true

if grep -vE '^(/\*.*\*/)?$' "$report" | grep -q .; then
  cat "$report"
  echo "Public API changed. If intended, run scripts/check-api.sh --update and note it in CHANGELOG.md."
  exit 1
fi
echo "Public API unchanged."
