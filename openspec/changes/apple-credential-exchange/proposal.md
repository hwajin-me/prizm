## Why

Users moving between Apple Passwords and Bitwarden must export unencrypted CSV files today. macOS 26 Credential Exchange (FIDO CXF/CXP) moves credentials app-to-app after the user approves, with no plaintext file.

## What Changes

- Import: `ASCredentialImportManager` receives an `ASImportableAccount` and maps logins, passkeys, TOTP, cards and notes into VaultPass drafts. The user reviews them, then they are created on the server.
- Export: `ASCredentialExportManager` exports the selected items or the whole vault to the receiving app the user picks in macOS.
- Reference implementation: `../password-bridge/Sources/BridgeApp/BridgeAppleExportFlow.swift` and `BridgeAppleImportFlow.swift`, plus `packaging/credential-exchange/`.
- **Out of scope:** any private Apple protocol (password-bridge `NativeAnisette`, `NativeAppleCKKS`).

## Capabilities

### New Capabilities
- `credential-exchange-import`
- `credential-exchange-export`

## Impact

- Requires the AutoFill credential provider target from `autofill-extensions` (the system routes exchange through it).
- Mapper: CXF ↔ Domain drafts in `VaultPass/Data/Mappers` (unit tests with fixtures).
- Passkey import/export needs the lossless `fido2Credentials` support from `fido2-preserve`.

## Depends on
`autofill-extensions`, `fido2-preserve`
