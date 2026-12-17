#!/bin/sh
# Regenerates VaultPassiOS.xcodeproj from project.yml.
# XcodeGen copies DEVELOPMENT_TEAM from the git-ignored LocalConfig.xcconfig into the project's
# target attributes; the Team ID must not be committed, and builds read it from the xcconfig anyway.
set -eu
cd "$(dirname "$0")"
xcodegen generate
sed -i '' '/DevelopmentTeam = /d' VaultPassiOS.xcodeproj/project.pbxproj
