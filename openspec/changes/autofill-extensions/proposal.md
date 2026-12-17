## Why

VaultPass users still need the browser extension or copy/paste to fill passwords, cards and addresses in Safari and native apps. A native AutoFill Credential Provider and a Safari Web Extension make VaultPass a full replacement for the official clients on macOS.

## What Changes

- New target `VaultPassCredentialProvider` (`ASCredentialProviderViewController`): password QuickType suggestions and the manual credential picker, for Safari and native apps.
- New target `VaultPassSafariExtension` (Safari Web Extension): fills credit card and address (Identity) fields, which the system AutoFill provider cannot supply, and suggests logins on pages the system flow misses.
- Shared App Group container plus a Keychain access group, so the extensions read the **encrypted offline cache** from `offline-vault` and unlock with biometrics or the master password. The extensions never call the network.
- `ASCredentialIdentityStore` stays in sync after every vault sync: it holds service identifiers and usernames only, never secrets.

## Capabilities

### New Capabilities
- `autofill-credential-provider`
- `safari-web-extension-fill`

### Modified Capabilities
- `vault-lock`: the extension unlock session is separate from the app session and has its own timeout.

## Impact

- New targets, entitlements (`authentication-services.autofill-credential-provider`, `application-groups`, `keychain-access-groups`) and provisioning profiles.
- `VaultPass/Data`: cache location moves into the App Group container.
- Security: origin matching uses the existing URI match types (`VaultPass/Domain/Entities/VaultItem.swift`). Extension IPC must validate the sender page's origin. Fill only on user gesture, never on page load by default.

## Depends on
`offline-vault` (phase 1)
