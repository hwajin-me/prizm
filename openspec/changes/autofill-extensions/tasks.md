## 1. Foundations
- [x] 1.1 App Group + shared Keychain group in all targets; move offline cache path into the group (tests)
- [x] 1.2 Extract an unlock + decrypt read path usable without AppContainer (Domain use case)
## 2. Credential provider
- [ ] 2.1 Target + entitlements + profile
- [x] 2.2 Identity store sync after vault sync (identifiers only; test asserts no secrets)
- [x] 2.3 provideCredentialWithoutUserInteraction / prepareInterfaceToProvideCredential with biometric unlock
- [ ] 2.4 Credential list UI (search, URI match), XCUITest
## 3. Safari Web Extension
- [x] 3.1 Target scaffold; native messaging handler that validates origin (see design.md)
- [x] 3.2 Card and address field detection (autocomplete attributes first, heuristics second)
- [ ] 3.3 Fill on user gesture only; never send the whole vault to the page
## 4. Verify
- [ ] 4.1 Security review (origin spoofing, iframe, http vs https)
- [ ] 4.2 Manual test matrix: Safari, native app, locked/unlocked/offline

### Phase 2 implementation notes (credential provider only)
- App Group and shared Keychain entitlement are configured on VaultPass and
  VaultPassCredentialProvider; Safari remains out of scope.
- Target, LocalConfig inheritance, dependency and PlugIns embed phase are present.
  Provisioning profile / signed device validation remains pending (unsigned local build).
- The extension compiles these existing/shared sources explicitly, in addition to
  its synchronized CredentialProvider folder:
  - Domain/Entities: VaultItem, CustomField, Attachment, Folder, Organization,
    OrgCollection, KdfParams, TOTPConfiguration, DraftVaultItem, SidebarSelection.
  - Domain/Repositories: SyncRepository (shared cache error types).
  - Domain/UseCases: CredentialVault.
  - Data/Crypto: VaultPassCryptoService, EncString, CryptoKeys, AttachmentCrypto,
    OneTimeCodeHMAC (protocol conformances share these existing crypto dependencies).
  - Data/Mappers: CipherMapper, AttachmentMapper (Draft types are mapper dependencies).
  - Data/Network/Models: RawCipher, RawFolder, SyncResponse, AttachmentDTO
    (wire models only; no API client, network repository or request code).
  - Data/Keychain: KeychainKey, KeychainService, BiometricKeychainService,
    BiometricKeychainServiceImpl.
  - Data/Repositories: EncryptedVaultCache.
  - Data/UseCases: OfflineCredentialVault.
  - App/Config and Presentation/DesignSystem (existing constants/tokens).
- Identity indexing strips query/fragment/path and rejects user-info URLs; only
  origin, username and cipher ID are submitted. Lock/logout invalidate in-flight
  index generations and serialize the final clear.
- Independent 60-second extension session; no background Keychain reads/prompts.
  Re-prompt-protected logins are excluded. Domain matching is conservatively host
  exact until a public suffix list is available; regex URI matching fails closed.
- Pending: signed macOS AutoFill/Touch ID/Safari/native-app manual matrix and
  credential-picker XCUITest. Unsigned embedding does not validate provisioning
  or system activation. No UI-test target outside the assigned scope was edited.

### Verification
- Unsigned `xcodebuild test` using the requested macOS scheme/destination and
  derived-data path: **601 passed, 0 failed, 0 skipped** (including 5 new AutoFill
  tests). Initial red compile/tests were observed before the implementation passed.
- New coverage: migration/fallback, origin spoof rejection, identifiers-only index,
  sync→index / lock+logout→clear, authenticated encrypted-cache password and
  biometric-key unlock, wrong-password rejection, and absence of token reads.
- `VaultPass.app/Contents/PlugIns/VaultPassCredentialProvider.appex` exists in build products.
- Source and built plist metadata checked; source entitlement plists and project
  parse cleanly. Signed profile validation and UI journey tests remain pending.
- Disk hygiene dry-run: all candidates were recent and skipped; 0 bytes removed.

### Safari implementation status
- MV3 target, resources, App Group, LocalConfig inheritance and app embedding added.
- Strict versioned native request validation and fail-closed locked response added.
- Popup gestures, summary-only rendering, selected-ID request, top-frame origin-bound
  injection, HTTP-card confirmation, accessible system UI and EN/KO field matching added.
- XCTest covers protocol, origin policy, redaction, re-prompt and JavaScriptCore matching.
- Authenticated App Group Unix socket bridge now reads only the running app's
  unlocked in-memory vault. Both peers require audit-token signature validation,
  same team and exact identifiers. Unsigned/ad-hoc peers fail closed.
- One-use 20-second item grants bind tab, frame, origins, kind and vault generation;
  lock/sign-out block synchronously and generation changes invalidate pending reads.
- Popup supports Open VaultPass/retry, frame selection and explicit HTTP/cross-origin
  confirmations. Injection validates frame origin and top ancestor origin.
- Limits: 8 KiB requests, 256 KiB responses, 100 summaries, 200 grants,
  60 authenticated requests/minute and two-second socket I/O waits.
- 3.3 remains unchecked until signed Safari integration demonstrates the complete
  user-gesture journey; signed provisioning/sandbox/peer-token validation and
  independent security review remain pending. No app/Safari was manually launched.


### Authenticated Safari bridge verification (2026-12-16)
- Requested unsigned `xcodebuild test` completed: **761 passed, 1 failed,
  0 skipped (762 total)**. All 7 SafariBridgeTests and 4 SafariFillTests passed.
- Remaining failure outside this worker's edit ownership:
  `AuthRepositoryImplBiometricTests.testEnableBiometricUnlock_vaultUnlocked_writesKeychain`
  (`XCTAssertTrue failed`). No AuthRepositoryImpl/Keychain/Presentation edits made.
- New tests cover framed fake-peer round trip, unverifiable peer rejection,
  expiry/replay, coordinate/item binding, redacted summaries, origin mismatch,
  rate limit and lock during an awaited snapshot read.
- JavaScript syntax checks and 4 isolated frame/top-origin injection checks passed;
  project/plist parsing and `git diff --check` passed. New project IDs are unique.
- Signed same-team peer acceptance, sandbox socket access, Safari permissions,
  frame selection and fill remain unproven without a signed manual installation.
- Disk-hygiene dry-run reviewed: recent candidates skipped, no deletions applied,
  0 bytes freed; approximately 26 GiB free.

### Scoped field completion (2026-12-16; no build authorized)

| Kind | Safari | System AutoFill | Tests | Signed proof / remaining work |
| --- | --- | --- | --- | --- |
| Identity / Person / Passport | Native identity projection (both templates use IdentityContent); username added; separate passport/license/SSN selection and per-fill named confirmation | Not supplied by credential provider | New projection XCTest (unrun), DOM checks passed | Signed confirmation and template journeys pending |
| Address | Existing street/line/section matching; address-line1 heuristic and country select name/code matching improved | Not supplied | DOM checks passed; identity XCTest unrun | Localized selects and shipping/billing UI pending |
| Card | Given/family names, type; digit normalization and maxlength refusal; expiry formats and select matching | Not supplied | DOM checks passed; card XCTest unrun | Payment frame permission and formatting journeys pending |
| Password | Existing origin-bound multi-step fill; native setter and visibility safeguards retained | Existing provider | DOM checks passed; new projection/origin XCTest unrun | Signed unlock/session journeys pending |
| Passkey | No page API injection | Existing registration/assertion implementation, not changed in this scope | Existing XCTest unrun | RP validation, conditional/list flow, UV evidence and add/remove identity-store integration remain unverified |
| One-time code | Not implemented; OTP fields continue to fail closed | Not implemented | Existing OTP crypto tests unrun | ProvidesOneTimeCodes, identity registration and provider entry points still required |

Installed SDK headers confirm `prepareOneTimeCodeCredentialListForServiceIdentifiers:`,
`ASOneTimeCodeCredentialIdentity(serviceIdentifier:label:recordIdentifier:)`, and
`completeOneTimeCodeRequestWithSelectedCredential:completionHandler:`. No OTP support
is claimed by this change. No new extension sources or project references were added.
Validation: node DOM suite, Swift frontend parse for changed Swift files, plist/project
lint, popup syntax check and diff whitespace check passed. XCTest intentionally unrun.


### OTP and passkey follow-up (2026-12-16; parse-only verification)
- Implemented system OTP capability, sanitized service identities with usable seeds,
  replacement/clear removal semantics, list and identity-request entry points, and
  completion-time generation through GenerateTOTPCodeUseCaseImpl. Offline metadata
  stores only seed usability; selected credentials decrypt the seed on demand.
- Safari otp requests use login URI/origin rules, top frame, HTTPS or loopback.
  App bridge generates code after consuming the existing bound single-use grant,
  rechecks vault generation and epoch, and returns only one-time-code digits.
  Popup offers explicit OTP selection and an optional action after login fill.
  Matching requires autocomplete or strong evidence, rejects CVC/postal/phone/PIN,
  supports split boxes, and retains visibility/native setter safeguards.
- Fixed offline passkey summaries (previously absent), combined-list state, fresh
  LA authorization per interactive passkey request, UV-required cache rejection,
  in-flight/completion guards, and terminal ASExtensionError mapping including
  matchedExcludedCredential. Registration incrementally indexes its durable item.

Passkey review evidence (paths relative to VaultPass):
| Check | Result / evidence |
| --- | --- |
| RP exact system value | Correct already: Data/Crypto/PasskeyAuthenticatorImpl.swift:91; no normalization |
| Allowed credential ID | Correct already: Data/UseCases/OfflineCredentialVault.swift:314 |
| Empty allow list | Exact RP checked already; fixed missing picker summaries at OfflineCredentialVault.swift:262 |
| Exclusions | Correct already: PasskeyAuthenticatorImpl.swift:62; malformed offline summaries now mark vault partial, registration fails closed |
| UV | Fixed: CredentialProvider/CredentialProviderViewController.swift:168; fresh LAContext authorization, required background requests refuse |
| Encoding | Correct already: Data/Mappers/PasskeyCredentialMapper.swift:23, :26, :59; GUID credential ID and base64url user handle |
| Counter | Correct already: PasskeyAuthenticatorImpl.swift:96; PasskeyAssertionUseCase persists before release |
| ES256 | Correct already: PasskeyCredentialMapper.swift:42 and provider registration supportedAlgorithms guard |
| Combined requests | Fixed: provider combinedRequest uses original nonempty service list, resets for other requests |
| Identity add/remove | Add fixed: OfflineCredentialVault.swift:339. Full sync replaces identities at Data/Repositories/SyncRepositoryImpl.swift:390. Immediate removal after app-side remove remains unimplemented: removal lives in forbidden VaultRepositoryImpl.swift:756; no claim of immediate removal correctness |
| Cancel/errors | Fixed: provider cancelPasskey and passkey catch map to ASExtensionError |
| Completion | Fixed in-flight and completed guards for interactive OTP/passkeys/password completion; signed lifecycle verification pending |

Checks: node Scripts/test-safari-fields.cjs passed including new OTP/split-box cases;
Swift frontend parse and plist/project lint passed; XCTest added but not run.
No build, XCTest, app/Safari launch, network, delegation, commit or push performed.
Both one-line extension source phases checked for TOTP transitive dependencies and
source-file deduplication. Signed Swift 6 typechecking and OS integration remain
unverified. Disk cleanup dry-run reviewed: recent outputs skipped, one unrelated
14G candidate left untouched; 0 bytes freed. Immediate removal index refresh needs
an allowed integration point or parent edit in the forbidden repository file.

## Fill path revision (2026-12-16)
- [x] Explicit autocomplete precedence; CVC/postal/phone/off/email-address regressions fixed in fields.js
- [x] Form choice by visible matching fields, below-fold fields in that form, split card/OTP boxes
- [x] Popup: kind detection, auto list, username/brand rows, keyboard, auto close, retry while locked
- [x] Last used and "Sign in with" ordering in app memory; provider never filled off its own URIs
- [x] Document kinds require named per-fill confirmation natively (`confirmSensitive`)
- [x] Statuses unavailable/untrusted; nonisolated Safari handler
- [x] Provider: single completion, no-UI → userInteractionRequired, auto-complete after unlock, UV from unlock
- [x] `CredentialIdentitySync.vaultItemsChanged` hook (wiring in AppContainer pending its owner)
- [ ] App Debug configuration needs ENABLE_HARDENED_RUNTIME = YES (owner of the app target)
- [ ] Signed install: Safari fill on login, two-step, split OTP, checkout, address and Stripe-style frames
- [ ] Toolbar icon images (manifest has none; Safari shows a generic icon)

## Save Login and generator (2026-12-16)
- [x] Bridge `save`/`generate` actions, limits and statuses (`readOnly`, `unsatisfiable`)
- [x] `SafariSaveCoordinator`, `SafariSaveLoginViewModel`, `SafariSaveLoginView` (app target)
- [x] Popup Save login / Generate password; fields.js form reading and new-password filling
- [x] Tests: SafariSaveTests (unrun), test-safari-fields.cjs save/generate groups
- [ ] Wiring by owners: AppContainer (`safariSaves`), VaultPassApp (`SafariAppBridge.start(..., saves:)`), root `.sheet(item:)`
- [ ] Signed install: save on login and change-password pages, generate on sign-up pages
- [x] Document fills: kr-rrn / jp-my-number / jp-residence-card kinds, companions, split boxes, ambiguity refusal, tests (SafariFillTests unrun; JS run)

## Safari App Extension conversion (2026-12-16; parse-only, unrun)
- [x] Target converted to `com.apple.Safari.extension`; Info.plist (content script, toolbar item, website access All); ToolbarItemIcon.pdf (vector template of the toolbar artwork)
- [x] SwiftUI popover: kinds, search, keyboard, VoiceOver, favorites, saved host, Save Login, Generate Password, sign-in rows, locked/offline/not running/no access/reload states
- [x] Page analysis and fill planning in Swift; one content script for snapshot/apply/read
- [x] Card frames by document token after by-name confirmation; everything else top-frame only
- [x] LoginMatchRanking + LoginOrder + LoginUsage in the popover order; no sibling preselection
- [x] Old JS, manifest.json, web extension handler and node scripts removed
- [ ] Signed install: confirm sub-frame message delivery on real payment pages
