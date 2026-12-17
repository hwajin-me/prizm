#!/usr/bin/env bash
#
# Let Xcode create the three Developer ID provisioning profiles that Scripts/release.sh
# embeds, and store them outside the repository. Run once, and again when a capability
# changes or a profile expires.
#
# Needs an Apple ID of the team signed in under Xcode › Settings › Accounts. Xcode
# registers missing App IDs, the App Group and the capabilities in that account.
set -euo pipefail
cd "$(dirname "$0")/.."
. Scripts/team-id.sh
PROFILE_DIR="${PROFILE_DIR:-$HOME/Library/Application Support/VaultPassRelease}"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "▸ Archiving with automatic signing…"
xcodebuild archive -project VaultPass/VaultPass.xcodeproj -scheme VaultPass -configuration Release \
    -destination 'generic/platform=macOS' -derivedDataPath .build/profiles \
    -archivePath "$WORK/VaultPass.xcarchive" -allowProvisioningUpdates \
    > "$WORK/archive.log" 2>&1 || { grep -E 'error:' "$WORK/archive.log" | sort -u >&2; exit 1; }

cat > "$WORK/options.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
    <key>method</key><string>developer-id</string>
    <key>signingStyle</key><string>automatic</string>
    <key>teamID</key><string>$TEAM_ID</string>
</dict></plist>
PLIST
echo "▸ Exporting with Developer ID…"
xcodebuild -exportArchive -archivePath "$WORK/VaultPass.xcarchive" -exportPath "$WORK/export" \
    -exportOptionsPlist "$WORK/options.plist" -allowProvisioningUpdates \
    > "$WORK/export.log" 2>&1 || { grep -E 'error:' "$WORK/export.log" | sort -u >&2; exit 1; }

APP="$WORK/export/VaultPass.app/Contents"
umask 077
mkdir -p "$PROFILE_DIR"
cp "$APP/embedded.provisionprofile" "$PROFILE_DIR/app.provisionprofile"
cp "$APP/PlugIns/VaultPassCredentialProvider.appex/Contents/embedded.provisionprofile" "$PROFILE_DIR/ext.provisionprofile"
cp "$APP/PlugIns/VaultPassSafariExtension.appex/Contents/embedded.provisionprofile" "$PROFILE_DIR/safari.provisionprofile"
echo "✓ Profiles saved. Scripts/release.sh finds them there."
