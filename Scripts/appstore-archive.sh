#!/usr/bin/env bash
# Archive and export only; uploading is an explicit owner action.
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "✗ $*" >&2; exit 1; }
[[ $# == 1 ]] || fail "Usage: $0 macos|ios"
platform="$1"
case "$platform" in
  macos) project=VaultPass/VaultPass.xcodeproj; scheme=VaultPass; destination='generic/platform=macOS' ;;
  ios) project=VaultPassiOS/VaultPassiOS.xcodeproj; scheme=VaultPass-iOS; destination='generic/platform=iOS' ;;
  *) fail "Expected macos or ios" ;;
esac
. Scripts/team-id.sh
output="$(pwd)/dist/appstore/$platform"
mkdir -p "$output"
archive="$output/VaultPass.xcarchive"
options=$(mktemp -t vaultpass-export)
trap 'rm -f "$options"' EXIT
# Signing identifiers stay in the ignored local export options only.
cat > "$options" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>method</key><string>app-store-connect</string>
<key>destination</key><string>export</string>
<key>signingStyle</key><string>automatic</string>
</dict></plist>
PLIST
args=(-project "$project" -scheme "$scheme" -configuration Release -destination "$destination" -archivePath "$archive" -allowProvisioningUpdates)
if [[ "$platform" == macos ]]; then args+=(-xcconfig VaultPass/AppStore.xcconfig); fi
xcodebuild "${args[@]}" "DEVELOPMENT_TEAM=$TEAM_ID" CODE_SIGN_STYLE=Automatic archive
xcodebuild -exportArchive -archivePath "$archive" -exportPath "$output" -exportOptionsPlist "$options" -allowProvisioningUpdates "DEVELOPMENT_TEAM=$TEAM_ID"
if [[ "$platform" == macos ]]; then
  app="$archive/Products/Applications/VaultPass.app"
  [[ -d "$app" ]] || fail "Archived app missing"
  symbols=$(mktemp -t vaultpass-symbols)
  trap 'rm -f "$options" "$symbols"' EXIT
  xcrun nm "$app/Contents/MacOS/VaultPass" > "$symbols" || fail "Cannot inspect app symbols"
  if grep -q GitHubSoftwareUpdateService "$symbols"; then fail "Direct-download updater present in App Store archive"; fi
  count=0
  while IFS= read -r -d '' bundle; do
    [[ -f "$bundle/Contents/Resources/PrivacyInfo.xcprivacy" || -f "$bundle/PrivacyInfo.xcprivacy" ]] || fail "Privacy manifest missing: $bundle"
    count=$((count + 1))
  done < <(find "$app" -type d \( -name '*.app' -o -name '*.appex' -o -name '*.bundle' -o -name '*.framework' \) -print0)
  [[ "$count" -ge 3 ]] || fail "Expected app, Safari and AutoFill bundles"
fi
printf 'Exported to %s\nNext: upload the exported package with Transporter, or xcrun altool --upload-app using an App Store Connect API key. Nothing has been uploaded.\n' "$output"
