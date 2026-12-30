#!/bin/zsh
set -euo pipefail

root="${0:A:h}/.."
ref="${1:-origin/main}"
sdk="$(xcrun --sdk iphonesimulator --show-sdk-path)"
target="arm64-apple-ios16.0-simulator"
work="$(mktemp -d)"

cleanup() {
  git -C "$root" worktree remove --force "$work/base" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

dump_api() {
  local dir="$1" out="$2"
  (cd "$dir" && xcodebuild build -scheme DeviceSecurityKit -destination 'generic/platform=iOS Simulator' \
    -derivedDataPath "$work/dd-$(basename "$dir")" -quiet >/dev/null 2>&1)
  xcrun swift-api-digester -dump-sdk -module DeviceSecurityKit -target "$target" -sdk "$sdk" \
    -I "$work/dd-$(basename "$dir")/Build/Products/Debug-iphonesimulator" -o "$out" -avoid-location
}

git -C "$root" worktree add --detach "$work/base" "$ref" >/dev/null
dump_api "$work/base" "$work/base.json"
dump_api "$root" "$work/current.json"

report="$work/report.txt"
xcrun swift-api-digester -diagnose-sdk -module DeviceSecurityKit -target "$target" -sdk "$sdk" \
  -input-paths "$work/base.json" -input-paths "$work/current.json" -avoid-location -o "$report" >/dev/null 2>&1 || true

if grep -vE '^(/\*.*\*/)?$' "$report" | grep -q .; then
  cat "$report"
  echo "Public API differs from $ref. If intended, describe it in CHANGELOG.md and add the api-change label to the pull request."
  exit 1
fi
echo "Public API unchanged against $ref."
