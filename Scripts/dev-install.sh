#!/bin/bash
# Stable local signatures preserve login-keychain ACL decisions across builds.
set -euo pipefail
cd "$(dirname "$0")/.."
. Scripts/team-id.sh
BUILD="$PWD/.build/dev"
INSTALL_DIR="${INSTALL_DIR:-/Applications}"
DRY_RUN="${DRY_RUN:-0}"
fail() { echo "Error: $*" >&2; exit 1; }
run() { printf '▸'; printf ' %q' "$@"; printf '\n'; [ "$DRY_RUN" = 1 ] || "$@"; }
select_identity() {
    local kind="$1" hash cert subject
    while read -r hash; do
        cert=$(security find-certificate -a -p | openssl crl2pkcs7 -nocrl -certfile /dev/stdin | openssl pkcs7 -print_certs 2>/dev/null) || continue
        # Extract each certificate and match its SHA-1 to an available private-key identity.
        if printf '%s\n' "$cert" | python3 -c '
import sys, subprocess, re
team, wanted = sys.argv[1:]
for pem in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", sys.stdin.read(), re.S):
    info = subprocess.check_output(["openssl", "x509", "-noout", "-subject", "-nameopt", "sep_multiline", "-fingerprint", "-sha1"], input=pem.encode()).decode()
    ou = re.search(r"^\s*OU\s*=\s*(.+)$", info, re.M)
    fp = re.search(r"Fingerprint=(.*)", info)
    if ou and ou.group(1).strip() == team and fp and fp.group(1).replace(":", "").strip().upper() == wanted.upper():
        sys.exit(0)
sys.exit(1)
' "$TEAM_ID" "$hash"; then printf '%s\n' "$hash"; return; fi
    done < <(security find-identity -v -p codesigning | awk -v kind="$kind" 'index($0, kind) {print $2}')
}

check_capabilities() { # source-entitlements bundle-id decoded-profile
    python3 - "$1" "$2" "$3" "$TEAM_ID" <<'PY_CAP'
import plistlib, sys, fnmatch
source, bundle, profile, team = sys.argv[1:]
text = open(source).read()
for key, value in {'AppIdentifierPrefix': team+'.', 'TeamIdentifierPrefix': team+'.', 'CFBundleIdentifier': bundle, 'PRODUCT_BUNDLE_IDENTIFIER': bundle}.items():
    text = text.replace('$('+key+')', value)
required = plistlib.loads(text.encode())
allowed = plistlib.load(open(profile, 'rb'))['Entitlements']
def permits(want, grant):
    if isinstance(want, list):
        return isinstance(grant, list) and all(any(permits(w, g) for g in grant) for w in want)
    if isinstance(want, str):
        return isinstance(grant, str) and fnmatch.fnmatchcase(want, grant)
    return type(want) is type(grant) and want == grant
for key, value in required.items():
    # Sandbox permissions are self-authorized; app groups require profile authorization.
    if key.startswith('com.apple.security.') and key != 'com.apple.security.application-groups':
        continue
    if key not in allowed or not permits(value, allowed[key]):
        sys.exit('Provisioning profile does not authorize '+bundle+': '+key)
PY_CAP
}

if [ "$DRY_RUN" = 1 ]; then
    IDENTITY="Apple Development (team $TEAM_ID; fallback Developer ID Application)"
else
    IDENTITY=$(select_identity 'Apple Development:')
    [ -n "$IDENTITY" ] || IDENTITY=$(select_identity 'Developer ID Application:')
    [ -n "$IDENTITY" ] || fail "No signing identity for $TEAM_ID"
fi
[ "$IDENTITY" != "-" ] || fail "Ad-hoc signing cannot preserve keychain authorization"
printf 'Signing identity: %s\n' "$IDENTITY"
run xcodebuild -project VaultPass/VaultPass.xcodeproj -scheme VaultPass -configuration Release -destination 'generic/platform=macOS' -derivedDataPath "$BUILD" CODE_SIGN_IDENTITY= CODE_SIGNING_REQUIRED=NO CODE_SIGNING_ALLOWED=NO -disableAutomaticPackageResolution build
APP="$BUILD/Build/Products/Release/VaultPass.app"
if [ "$DRY_RUN" = 1 ]; then
    echo "▸ Sign nested frameworks, extensions, then app with $IDENTITY (hardened runtime, offline timestamp)."
    echo "▸ Profiles: app=${VAULTPASS_APP_PROFILE:-none}, extension=${VAULTPASS_EXT_PROFILE:-none}; omit restricted entitlements without profiles."
    echo "▸ Verify designated requirement: identifier \"us.myong.vaultpass\" and certificate leaf[subject.OU] = \"$TEAM_ID\""
    run osascript -e 'if application "VaultPass" is running then tell application "VaultPass" to quit'
    run mkdir -p "$INSTALL_DIR"
    run ditto "$APP" "$INSTALL_DIR/VaultPass.app"
    exit 0
fi
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
entitlements() {
    python3 - "$1" "$2" "$3" "$TEAM_ID" "$4" <<'PY'
import plistlib, sys
src, bundle, dest, team, profile = sys.argv[1:]
text = open(src).read()
for key,value in {'AppIdentifierPrefix':team+'.','TeamIdentifierPrefix':team+'.','CFBundleIdentifier':bundle,'PRODUCT_BUNDLE_IDENTIFIER':bundle}.items():
    text = text.replace('$('+key+')',value)
data = plistlib.loads(text.encode())
if profile:
    data['com.apple.application-identifier'] = team+'.'+bundle
    data['com.apple.developer.team-identifier'] = team
else:
    allowed = {'com.apple.security.app-sandbox','com.apple.security.network.client','com.apple.security.files.user-selected.read-write'}
    data = {k:v for k,v in data.items() if k in allowed}
with open(dest,'wb') as out: plistlib.dump(data,out)
PY
}
sign_bundle() {
    local bundle="$1" source="$2" profile="$3" id
    id=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$bundle/Contents/Info.plist")
    rm -f "$bundle/Contents/embedded.provisionprofile"
    if [ -n "$profile" ]; then
        security cms -D -i "$profile" > "$WORK/profile.plist"
        [ "$(/usr/libexec/PlistBuddy -c 'Print :TeamIdentifier:0' "$WORK/profile.plist")" = "$TEAM_ID" ] || fail "Profile team mismatch"
        [ "$(/usr/libexec/PlistBuddy -c 'Print :Entitlements:com.apple.application-identifier' "$WORK/profile.plist")" = "$TEAM_ID.$id" ] || fail "Profile bundle mismatch"
        check_capabilities "$source" "$id" "$WORK/profile.plist" || fail "Profile capability mismatch"
        cp "$profile" "$bundle/Contents/embedded.provisionprofile"
    fi
    entitlements "$source" "$id" "$WORK/sign.plist" "$profile"
    run codesign --force --timestamp=none --options runtime --sign "$IDENTITY" --entitlements "$WORK/sign.plist" "$bundle"
}
# Depth-first seals each inner framework before its containing bundle.
while IFS= read -r -d '' fw; do
    run codesign --force --timestamp=none --options runtime --sign "$IDENTITY" "$fw"
done < <(find "$APP/Contents" -depth -type d -name '*.framework' -print0)
while IFS= read -r -d '' ext; do
    case "$ext" in
        */VaultPassSafariExtension.appex)
            # Safari requires its own profile for us.myong.vaultpass.safari.
            sign_bundle "$ext" VaultPass/SafariExtension/SafariExtension.entitlements "${VAULTPASS_SAFARI_PROFILE:-}" ;;
        *) sign_bundle "$ext" VaultPass/CredentialProvider/CredentialProvider.entitlements "${VAULTPASS_EXT_PROFILE:-}" ;;
    esac
done < <(find "$APP/Contents/PlugIns" -maxdepth 1 -name '*.appex' -print0)
sign_bundle "$APP" VaultPass/VaultPass/VaultPass.entitlements "${VAULTPASS_APP_PROFILE:-}"
run codesign --verify --deep --strict "$APP"
requirement="identifier \"us.myong.vaultpass\" and anchor apple generic and certificate leaf[subject.OU] = \"$TEAM_ID\""
codesign --verify -R "=$requirement" "$APP"
designated=$(codesign -d -r- "$APP" 2>&1)
printf '%s\n' "$designated"
[[ "$designated" == *'identifier "us.myong.vaultpass"'* && "$designated" == *'subject.OU'* && "$designated" == *"$TEAM_ID"* ]] || fail "Unstable designated requirement"
run osascript -e 'if application "VaultPass" is running then tell application "VaultPass" to quit'
run mkdir -p "$INSTALL_DIR"
# Remove the old bundle to prevent stale nested code surviving ditto.
run rm -rf "$INSTALL_DIR/VaultPass.app"
run ditto "$APP" "$INSTALL_DIR/VaultPass.app"
