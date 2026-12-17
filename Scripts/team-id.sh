# Sourced by the signing scripts. The Team ID is read from the git-ignored
# LocalConfig.xcconfig so that no personal identifier is stored in the repository.
if [ -z "${TEAM_ID:-}" ]; then
    TEAM_ID=$(sed -nE 's/^[[:space:]]*DEVELOPMENT_TEAM[[:space:]]*=[[:space:]]*([A-Z0-9]{10}).*$/\1/p' VaultPass/LocalConfig.xcconfig 2>/dev/null | tail -1)
fi
[[ "${TEAM_ID:-}" =~ ^[A-Z0-9]{10}$ ]] || { echo "Set DEVELOPMENT_TEAM in VaultPass/LocalConfig.xcconfig (or TEAM_ID) first." >&2; exit 1; }
