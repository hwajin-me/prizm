## Why

Bitwarden stores passkeys in `login.fido2Credentials`. VaultPass cannot create or use them, and before `fido2-preserve` it erased them when an item was edited.

## What Changes

- The AutoFill credential provider handles passkey registration (`prepareInterface(forPasskeyRegistration:)`) and assertion (`ASPasskeyCredentialRequest`).
- ES256 (P-256) key generation and signing with CryptoKit, in the Data layer behind a protocol. Encoding follows Bitwarden's format (PKCS#8 keyValue, base64url credentialId, signature counter) so official clients can use the passkeys VaultPass creates.
- WebAuthn: the rpId must match the requesting origin (`ASCredentialServiceIdentifier`). Build authenticatorData and the attestation object (`none` attestation) as specified in WebAuthn L3 §6.1 and §6.5.
- Read-only passkey summary rows (from `fido2-preserve`) become actionable: copy the username and delete the passkey.

## Capabilities

### New Capabilities
- `passkey-provider`

## Impact

- Security-critical code: needs a WebAuthn spec reference in every crypto function and an independent review.
- Interop test: a passkey created in VaultPass signs in through the official Bitwarden browser extension, and the reverse.

## Depends on
`fido2-preserve`, `offline-vault`, `autofill-extensions`
