- [x] 1 Fido2 crypto service protocol + CryptoKit impl (P-256 keygen, sign, PKCS#8) — test vectors
- [x] 2 authenticatorData / attestationObject (CBOR, none attestation) — WebAuthn L3 vectors
- [x] 3 Encrypt new credential into fido2Credentials EncStrings; server create/update (core payload mapping through existing create/update mapper; provider orchestration remains in 4)
- [x] 4 Registration + assertion in provider extension; counter handling (unsigned build/tests; signed interoperability pending)
- [x] 5 Identity store: register passkey identities (ASPasskeyCredentialIdentity)
- [ ] 6 Interop + security review

- [x] Expose RemovePasskeyUseCase + Data implementation; preserve encrypted siblings, including malformed entries.
- [x] Ciphertext-only pending passkey queue: atomic per-record publication with 0600 permissions, revocation stamps, FIFO ordering, idempotent acknowledgement; sync consumer refetches/reapplies selected credentials, retains network failures and surfaces dropped 4xx as typed errors. Queue added to provider sources.
- [x] Provider registration/assertion producers, native picker, ProvidesPasskeys capability, and source-list integration.
- [ ] Verify signed registration/assertion against AuthenticationServices and Bitwarden; counter enqueue/zero-counter/failure behavior is covered by unit tests.

Verification (extension worker): requested unsigned macOS xcodebuild test passed, 635 tests / 0 failures. Removal sibling-preservation test first failed to compile because removingPasskey did not exist, then passed after implementation. Identity metadata-only test passed. No signed passkey/interop verification.

Package E queue verification: tests first failed to compile without the queue, then all four queue tests passed (plaintext/revocation rejection, ciphertext-only owner permissions and order, conflict reapply/idempotency, 4xx drop/network retention). Clean unsigned macOS test run passed, 639 tests / 0 failures; provider extension compiled and linked with the queue in its explicit sources. Initial incremental runs had stale caller failures in revocation/logout tests; clean rebuild resolved them. Registration/assertion producers, ProvidesPasskeys advertising, and signed interoperability remain pending.

Provider review follow-up: implemented QuickType origin binding (including never exclusions), serialized delayed lock teardown before unlock, corrected retained-key zeroization documentation and AutoFill logging, and added focused/default-action/accessible biometric-aware picker UI using shared design tokens. Added regression coverage for identity origin rejection and delayed lock ordering. Registration/assertion producers, mandatory assertion counter queue persistence, ProvidesPasskeys advertising, new-login queue create support, source integration for passkey producer dependencies, and signed interoperability remain pending.

Follow-up verification: QuickType regression first failed all three rejection assertions; after the fix, requested unsigned macOS test run passed 641 tests / 0 failures, including delayed-lock ordering. Final unsigned build also passed after the generation-guard adjustment. No signed interoperability verification. Cleanup dry-run found only recent outputs; 0 bytes removed.

Passkey provider follow-up: added Domain PasskeyAssertionUseCase (durable nonzero counter writes before returning assertions), queue POST support for explicitly new logins with local/server ID receipts, and typed retained deleted-cipher errors. Provider registration/assertion uses the existing native unlock/picker, validates session/revocation and exact stored RP, supports new-login registration, and completes AuthenticationServices requests only after enqueue. Pending ciphertext restores offline counters after relaunch. WebAuthn Level 3 security references are in code comments.

Previously outstanding (addressed below): lost create responses and cross-process counter contention. Signed AuthenticationServices/Bitwarden interoperability remains pending.

Verification for this follow-up: requested unsigned macOS xcodebuild test passed on final sources, 645 tests / 0 failures (four new regression tests). VaultPassCredentialProvider compiled and linked. git diff --check passed. Signed OS/Bitwarden interoperability was not run. Tests were added during implementation; a complete red-before-green cycle was not established for every change. Cleanup dry-run found only recent outputs; no deletion applied, 0 bytes freed.


- [x] Reconcile uncertain creates by decrypted credential ID (UUID/base64url/b64. forms) before retrying POST; persist attempt state before sending and server-ID receipts before dequeue. Retain definite 4xx rejections and block blind retries.
- [x] Coordinate App Group counter writes with a cross-process file lock and durable encrypted high-water records; merge with max and serialize consumers across processes. Offline replay merges selected credentials monotonically.
- [x] Regression tests first failed for lost-response recovery/retained rejection and interleaved counter writes, then passed after implementation. Existing success-to-receipt coverage retained. Counter regression uses separate store instances and includes stale writes after acknowledgement.

Unsigned verification: requested macOS xcodebuild test passed, 647 tests / 0 failures, including provider extension compilation/linking. git diff --check passed. OS-signed interoperability and a live two-process stress run remain unverified; file-lock coordination is exercised through independent store instances. Cleanup dry-run skipped recent outputs; 0 bytes freed.

## Revision (2026-12-16)
- [x] UV now reflects the unlock inside the current picker (no second LocalAuthentication prompt); no-UI passkey requests return userInteractionRequired
- [x] Incomplete offline vault refuses registration with OfflineCredentialError.incompleteVault, not matchedExcludedCredential
- [x] QuickType-selected passkey completes right after unlock
