#!/usr/bin/env bash
# Point Casks/vaultpass.rb at a released version. Usage: Scripts/update-cask.sh <version> <sha256>
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION="${1:-}" SHA="${2:-}" CASK=Casks/vaultpass.rb
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Version must be MAJOR.MINOR.PATCH" >&2; exit 1; }
[[ "$SHA" =~ ^[0-9a-f]{64}$ ]] || { echo "SHA-256 must be 64 lowercase hex digits" >&2; exit 1; }
sed -i '' -E -e "s/^  version \".*\"$/  version \"$VERSION\"/" -e "s/^  sha256 .*$/  sha256 \"$SHA\"/" "$CASK"
grep -qF "version \"$VERSION\"" "$CASK" && grep -qF "sha256 \"$SHA\"" "$CASK" || { echo "Could not update $CASK" >&2; exit 1; }
