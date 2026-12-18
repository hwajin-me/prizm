#!/bin/sh
set -eu

# The shared project already includes LocalConfig.xcconfig when present.
# Leave signing to Xcode Cloud and preserve the local Developer ID build path.
cd "${CI_PRIMARY_REPOSITORY_PATH:?Missing Xcode Cloud checkout}/VaultPass"
test -d VaultPass.xcodeproj
test -f Signing.xcconfig
test -f ../LocalPackages/Argon2Swift/Package.swift
if [ -e LocalConfig.xcconfig ] || [ -L LocalConfig.xcconfig ]; then
    echo "Refusing to overwrite an existing LocalConfig.xcconfig." >&2
    exit 1
fi
set -C
cat > LocalConfig.xcconfig <<'CONFIG'
// Cloud archives are distributed through App Store Connect.
SWIFT_ACTIVE_COMPILATION_CONDITIONS[config=Release][sdk=macosx*] = $(inherited) APP_STORE
CONFIG
