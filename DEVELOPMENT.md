# Development Guide

## Prerequisites

- **Xcode 26** (beta or release) — the project requires the macOS 26 SDK
- **macOS 26** or later on the development machine
- An Apple ID (free) for local builds; a paid Apple Developer account for release signing

No package managers required. Dependencies are vendored under `LocalPackages/`.

## Cloning and Setup

```bash
git clone https://github.com/hwajin-me/vaultpass.git
cd vaultpass
```

### LocalConfig.xcconfig (local signing)

For local signing, create a per-developer signing config file that is not committed to the repository:

```bash
cp VaultPass/LocalConfig.xcconfig.template VaultPass/LocalConfig.xcconfig
```

Open `VaultPass/LocalConfig.xcconfig` and fill in `DEVELOPMENT_TEAM`:

```
DEVELOPMENT_TEAM = AB12CD34EF
```

**Where to find your Team ID:**

- Xcode → Settings → Accounts → select your Apple ID → the Team ID is in parentheses
- Or: [developer.apple.com](https://developer.apple.com) → Account → Membership → Team ID

A free Apple ID ("Personal Team") works for local builds. You do not need a paid account to run the app on your own Mac.

Both projects use the tracked `VaultPass/Signing.xcconfig`, which optionally includes the local file. `LocalConfig.xcconfig` is git-ignored so your Team ID never appears in the repository.

## Xcode Cloud

Push the shared configuration and project changes to the branch you want to build.
In Xcode, open the project and choose Product → Xcode Cloud → Create Workflow.
Configure each scheme separately.

| Project | Shared scheme | First action |
| --- | --- | --- |
| `VaultPass/VaultPass.xcodeproj` | `VaultPass` | Build for macOS |
| `VaultPass/VaultPass.xcodeproj` | `VaultPass-iOS` | Build for iOS Simulator |

Select the Apple Developer team and matching app record, authorize repository
access when prompted, and start a manual build on the pushed branch. Keep
automatic signing enabled. No local signing file needs to be uploaded.
See [Apple’s workflow guide](https://developer.apple.com/documentation/xcode/configuring-your-first-xcode-cloud-workflow).

## Building

One project holds both platforms. Choose the `VaultPass` scheme for macOS
(Apple silicon only) or `VaultPass-iOS` for iOS; the iOS targets end in `-iOS`.

Manage the project directly in Xcode. The checked-in project file is the
source of truth for targets, build settings and file membership. Keep signing
overrides in the local configuration file.

```bash
open VaultPass/VaultPass.xcodeproj
```

Then press `⌘R` to build and run. No additional steps needed.

Or build from the command line:

```bash
xcodebuild -project "VaultPass/VaultPass.xcodeproj" \
           -scheme "VaultPass" \
           -configuration Debug \
           build
```

## iOS app

The iPhone and iPad app lives in `VaultPassiOS/` and is built by the `-iOS` targets of the same project. It compiles the Mac app's
`Domain/`, `Data/`, view models and most detail and editor views from `VaultPass/`; only navigation,
touch components, app lifetime and the dependency container are separate.

```bash
open VaultPass/VaultPass.xcodeproj     # scheme "VaultPass-iOS"

xcodebuild test -project VaultPass/VaultPass.xcodeproj -scheme VaultPass-iOS \
  -destination 'platform=iOS Simulator,name=iPhone 18 Pro'
```

- Edit `VaultPass/VaultPass.xcodeproj` directly. For new shared Swift files,
  add a reference to the original file without copying it. In the File inspector,
  check Target Membership for the iOS app and any extension or test target that
  needs the file. Keep Mac-only services such as the GitHub updater out of iOS.
- Shared views use small `#if os(macOS)` branches. Where a Mac component needs a different touch
  design, `VaultPassiOS/Components` has one with the same name (`FieldRowView`, `RowActionButton`).
- It uses the same `LocalConfig.xcconfig`, App Group and iCloud key-value store as the Mac app.
  AutoFill, iCloud and the App Group need a paid team on a real device.
- `--ui-test-vault` and `--ui-test-locked` start the Debug app with sample data.

## Keychain access and signing

The app bundle identifier is `us.myong.vaultpass`; signing uses `DEVELOPMENT_TEAM`
from the git-ignored `VaultPass/LocalConfig.xcconfig`, with no target-level override.
The keychain access group is `$(AppIdentifierPrefix)us.myong.vaultpass`. Keep the same
Team ID across builds so entitlement-based access remains stable.

Repeated Keychain Access “Always Allow” prompts disappear only for builds signed
with a stable Team ID (Apple Development or Developer ID) and the matching
keychain entitlement. Unsigned/ad-hoc builds use the legacy login keychain:
its ACL trusts the binary's code signature and is cdhash-bound, so a rebuild may
prompt again. “Always Allow” cannot make that identity stable. Release builds
must be Developer ID signed and notarized.

When the data-protection keychain is available, reads migrate legacy items lazily,
one account at a time on a modern-keychain miss. The first migration can still
request access to the old item. VaultPass copies and reads back the new item before
deleting the legacy copy; a failure preserves the legacy item. Biometric items
retain their biometric gate during migration. No bulk keychain scan runs at launch.
Service names remain unchanged so existing stored credentials can be found.

## Running Tests

Press `⌘U` in Xcode, or from the command line:

```bash
xcodebuild test \
  -project "VaultPass/VaultPass.xcodeproj" \
  -scheme "VaultPass" \
  -destination "platform=macOS"
```

All tests must pass before merging to `main`. The CI workflow enforces this on every push and pull request.

## Architecture

Three-layer Clean Architecture with strict dependency direction:

```
App/              @main entry point, DI container, root state machine
Domain/           Protocols, entities, use cases — import Foundation only
Data/             Crypto, network, keychain, mappers, repository implementations
Presentation/     SwiftUI views and view models — import SwiftUI only
```

**Rules:**
- `Domain` has zero dependencies on `Data` or `Presentation`
- `Presentation` never imports `Data`, `CommonCrypto`, `CryptoKit`, or `Argon2Swift`
- `Data` is the only layer that imports crypto frameworks
- All cross-layer communication happens through protocols defined in `Domain`

See `CONSTITUTION.md` for the full set of non-negotiable architectural constraints.

## openspec Workflow

Feature changes are tracked in `openspec/changes/<name>/`. Each change has three artifacts:

- `proposal.md` — what and why
- `design.md` — how (data model, API surface, decision log)
- `tasks.md` — numbered implementation steps

Changes are implemented task-by-task (TDD: write failing test → implement → refactor) and archived to `openspec/changes/archive/` when complete.

To explore or propose a change, use the `/opsx:` skills in Claude Code.

## Contributing

1. Open an issue describing what you want to build or fix
2. For non-trivial changes, create an openspec change with proposal and design before writing code
3. Implement with TDD — failing test first, then implementation
4. All tests must pass; no regressions
5. All icon-only buttons must have an `accessibilityLabel`; see `ACCESSIBILITY.md` for conformance details
6. Open a pull request with a clear description

## Releasing

Releases are built, signed, notarized and published from a Mac. CI only builds and tests; it holds no signing secrets.

Once per Mac:

1. Put your Team ID in `VaultPass/LocalConfig.xcconfig` (git-ignored) and install a *Developer ID Application* certificate.
2. `xcrun notarytool store-credentials vaultpass` — asks for the Apple ID, Team ID and an app-specific password, and keeps them in the keychain.
3. `Scripts/make-profiles.sh` — creates the provisioning profiles and stores them outside the repository.

For each release:

1. Bump `MARKETING_VERSION` (every entry), and commit on `main`.
2. `Scripts/publish-release.sh` — checks that nothing private would be pushed, runs `Scripts/release.sh` (sign, notarize, staple), pushes `main`, creates the GitHub release with `VaultPass-<version>.zip` and updates `Casks/vaultpass.rb`.

This repository is its own Homebrew tap, so `brew upgrade` and the in-app update check both see the release once it is published.

## Local signing notes

### Repeated login-keychain prompts during local development

An ad-hoc/linker-signed app has no stable designated requirement. The legacy
login keychain cannot retain a trusted-application ACL across those builds, so
“Always Allow” can be requested again after every rebuild. Deleting and recreating
items also discards their ACL; legacy writes therefore update existing items.

Use the installed team's signing identity without configuring an Xcode account:

```sh
Scripts/dev-install.sh
# Preview only; no build, signing, quit, or installation:
DRY_RUN=1 INSTALL_DIR=/tmp/vaultpass-preview Scripts/dev-install.sh
```

The script builds unsigned Release under `.build/dev`, signs frameworks,
extensions and the app inside out with Apple Development (Developer ID Application
fallback), enables hardened runtime and verifies a stable bundle-ID/team designated
requirement before replacing `/Applications/VaultPass.app`. `INSTALL_DIR` overrides
that destination. Signing is offline; this local build is not notarized.
Without profiles, only sandbox, outgoing network and user-selected file access
entitlements are retained. App Groups, cloud preferences and credential-provider
integration require profiles and are unavailable in this fallback build.

Set `VAULTPASS_APP_PROFILE` and `VAULTPASS_EXT_PROFILE` to matching provisioning profiles
to embed them and retain full entitlements. The complete distribution fix is a
Developer ID identity **and Developer ID profiles** for both bundle IDs, followed
by the signing/notarization process in `Scripts/release.sh`. This enables the
data-protection keychain, whose entitlement-based access eliminates legacy ACL
password prompts after migration (the first legacy migration may still ask).

Launch audit: AppContainer's timestamp scoping and VaultPassApp's session restoration
each reconstruct the stored account (active user ID, email, optional name, server
environment: four reads per reconstruction, eight before unlock for a stored
account). Later settings/account scoping can request the same metadata again.
The KeychainService session cache coalesces these to four successful metadata
reads; device identifier reads are also coalesced. Sync's account provider runs
when syncing, rather than during dependency construction. Tokens, vault keys,
KDF parameters and encrypted keys are never cached by this metadata cache.
Cache entries are invalidated on writes/deletes. The backend entitlement probe
remains one add/delete pair at service initialization, independent of these reads.

## App Store build

For a future Mac App Store archive, use `VaultPass/AppStore.xcconfig` as the base
configuration (it includes `LocalConfig.xcconfig`) or add `APP_STORE` to the Swift
active compilation conditions. This excludes the self-updater and its UI. No
App Store scheme or configuration is created yet. The owner must configure App
Store signing and capabilities, supply the export compliance answer and privacy
policy URL, and complete the app information and submission in App Store Connect.

## App Store distribution

See [the per-platform App Store checklist](docs/APP_STORE.md) for privacy disclosures, export compliance, review notes, signing and local archive/export commands.

## Public policy and update feed

Owner prerequisites: configure DNS CNAME `vaultpass` → `hwajin-me.github.io`, set the
GitHub Pages custom domain to `vaultpass.myong.us` (main branch, repository root),
and enable **Enforce HTTPS** once the certificate is ready. Confirm
https://vaultpass.myong.us/privacy/ is public before App Store submission.

Stable direct updates try https://vaultpass.myong.us/update.json first, then the
GitHub release manifest; a missing release manifest falls back once to the API.
GitHub backoff does not block the custom feed. Archive hosts remain restricted to GitHub.
The non-draft release follow-up commit publishes the verified manifest beside the cask.
For drafts, publish the release first, then follow the script's manual copy/commit step.
No initial feed is provided: v1.0.6 was Prizm (`us.myong.prizm`), not VaultPass.
