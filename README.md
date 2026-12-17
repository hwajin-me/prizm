<div align="center">

# VaultPass

[![CI](https://github.com/hwajin-me/vaultpass/actions/workflows/ci.yml/badge.svg)](https://github.com/hwajin-me/vaultpass/actions/workflows/ci.yml)
[![Swift 6.2](https://img.shields.io/badge/Swift-6.2-orange.svg)](https://swift.org/)
[![macOS 26+](https://img.shields.io/badge/macOS-26%2B-blue.svg)](https://www.apple.com/macos/)
[![License: MIT + Commons Clause](https://img.shields.io/badge/license-MIT%20%2B%20Commons%20Clause-blue.svg)](LICENSE)

Native macOS, iPhone and iPad client for Vaultwarden and self-hosted Bitwarden, built in Swift.

*Your secrets. Your server. Our user interface.*

</div>

---

<div align="center">
  <img alt="VaultPass: verification codes, organisations and collections, folders and search, and every item type including attachments, in a native macOS app" src="assets/collage.png" width="100%">
</div>

---

## Why VaultPass

The official Bitwarden desktop app is built with Electron — a Chromium-based web wrapper. It works, but it doesn't feel like a Mac app.

VaultPass fills that gap: a fully native macOS client, built in SwiftUI, that connects to the same self-hosted Vaultwarden or Bitwarden server you already run. It looks and behaves like a real Mac app because it is one.

If you self-host your passwords and care about software quality on your own machine, VaultPass is for you.

### Mission & Principles

VaultPass exists to give macOS users a native, auditable, trustworthy interface to their self-hosted password vault.

**Native-first.** SwiftUI only. No Electron, no web views, no compromise on the Mac experience.

**Security-first.** No hand-rolled crypto. Every algorithm is a vetted standard with a public specification. Every security decision is documented so you can verify it.

**Radical transparency.** This is security software. You should be able to read the code, understand the cryptography, and decide whether to trust it. That's why it's open source and why the security documentation is thorough.

**Simple and honest.** Build what's needed. Say what's not supported. No dark patterns, no growth hacks, no telemetry.

## Features

- **Full vault management** — browse, create, edit, delete, and restore all item types (logins, cards, identities, secure notes, SSH keys) with Trash and favourites support
- **More item types** — Person, Passport, Software License, Bank Account, Router (with a Wi-Fi QR code) and API Credential, stored as ordinary Bitwarden items with custom fields so other clients can still read them
- **Linked items** — "Sign in with" links, custom icons (image, URL or SF Symbol) and related items
- **iPhone and iPad** — a SwiftUI app with tabs for Home, Items, Security, Settings and Search, Face ID unlock, and settings sync over iCloud
- **AutoFill and passkeys** — a system AutoFill provider for passwords, one-time codes and passkeys (macOS and iOS), and a Safari extension (macOS only) for logins, one-time codes, cards, addresses and identities
- **Apple Passwords** — import and export through the system Credential Exchange
- **Offline** — the encrypted vault opens read-only without a connection
- **Sharing** — move items to an organisation, and create Sends
- **Settings sync** — app settings and server address through iCloud; never passwords, keys, tokens or vault data
- **Menu bar and background** — quick search in the menu bar, launch at login without a window, hide the Dock or menu bar icon
- **Organisation & collection support** — view and manage items across organisations; collections shown as a collapsible tree in the sidebar with item counts; create, rename, and delete collections (admin/manager role); org items encrypted with RSA-unwrapped organisation keys
- **Folder organization** — create, rename, and delete folders; nested subfolders via `/` naming convention with collapsible tree view; drag-and-drop items onto folders; folder-scoped search
- **Built for power users** — ⌘F global search with match highlighting, ⌘N new item, ⌘L lock, one-keystroke copy for username / password / website, Option to reveal masked fields. [Full shortcut list](#shortcuts)
- **File attachments** — upload, download, open, and delete encrypted file attachments on any vault item; drag-and-drop batch upload; two-layer AES-256-CBC + HMAC-SHA256 encryption with per-attachment keys
- **Verification codes (TOTP)** — see the current one-time code for any login with a TOTP seed, in the item and in a "Codes" list in the sidebar; codes rotate automatically with a countdown, and ⌃⌘C copies the current code (cleared after 30 s). The raw seed is never shown or copied
- **Password & passphrase generator** — configurable length, character sets, and word separators
- **Touch ID / Face ID unlock** — unlock your vault with biometrics; auto-prompts on lock; graceful re-enrollment when fingerprints change
- **Auto-lock** — locks on sleep and screensaver; sync status always visible in the sidebar
- **Accessible** — VoiceOver labels and hints on all controls, keyboard navigable, respects Reduce Motion and Increase Contrast; targets WCAG 2.1 AA. See [ACCESSIBILITY.md](ACCESSIBILITY.md)

## Install

### Requirements

- macOS 26 or later
- A self-hosted [Vaultwarden](https://github.com/dani-garcia/vaultwarden) or [Bitwarden](https://bitwarden.com/) server

Tested against Vaultwarden 1.35.4. Older versions may work but are not validated.

### Homebrew

```bash
brew tap hwajin-me/vaultpass https://github.com/hwajin-me/vaultpass
brew install --cask hwajin-me/vaultpass/vaultpass
```

Update later with:

```bash
brew update && brew upgrade --cask hwajin-me/vaultpass/vaultpass
```

### Direct Download

**[Download VaultPass](https://github.com/hwajin-me/vaultpass/releases/latest)**

Builds made with `Scripts/release.sh` are signed with a Developer ID and notarized. Builds made from source without a provisioning profile keep their session in the login keychain, where macOS may ask once for access.

### Build from source

```bash
git clone https://github.com/hwajin-me/vaultpass.git
cd vaultpass
cp VaultPass/LocalConfig.xcconfig.template VaultPass/LocalConfig.xcconfig
# Fill in your Apple Team ID in LocalConfig.xcconfig, then:
open "VaultPass/VaultPass.xcodeproj"
```

See [DEVELOPMENT.md](DEVELOPMENT.md) for full setup instructions, including how to get a free Team ID.

## Privacy & Security

VaultPass collects nothing. No telemetry, no analytics, no crash reporting, no usage data. There is no VaultPass server — your vault is only ever sent, encrypted, to your Vaultwarden or Bitwarden instance.

The app contacts other servers only for these features:

- **Updates:** GitHub, to look for a new version. You can turn off automatic checks in Settings.
- **Security Check:** the Pwned Passwords service, when you run the breach check. Only the first five characters of a password's SHA-1 hash are sent.
- **Icons:** the address of an icon you set by URL.
- **iCloud:** your app settings, if you turn on settings sync. Never vault items or secrets.

All cryptography runs locally on your device:

- **Argon2id key derivation** (RFC 9106, memory-hard) — makes offline brute-force attacks computationally infeasible
- **AES-256-CBC + HMAC-SHA256** authenticated encryption — vault data is encrypted on disk and in transit, and decrypted in memory only while the vault is unlocked
- **RSA-OAEP-SHA1 organisation key unwrapping** (Security.framework) — organisation symmetric keys are RSA-wrapped per member; VaultPass unwraps them at sync time using your account's private key, following the Bitwarden protocol
- **macOS Keychain** storage (device-only, `WhenUnlockedThisDeviceOnly`) — session keys never touch iCloud. Optional settings sync carries only preferences and the server address and account email

The app is open source. Verify these claims by reading the code. See [SECURITY.md](SECURITY.md) for the full threat model, algorithm specifications, and what the app does not protect against. See [ACCESSIBILITY.md](ACCESSIBILITY.md) for the WCAG 2.1 conformance statement.

## Shortcuts

| Shortcut | Action |
|---|---|
| ⌘F | Global search |
| ⌘N | New item |
| ⌘L | Lock vault |
| ⌘E | Edit selected item |
| ⌘S | Save edits |
| ⇧⌘C | Copy username |
| ⌥⌘C | Copy password |
| ⌥⇧⌘C | Copy website |
| ⌥ (hold) | Reveal masked fields |

Any shortcut can be remapped in **System Settings → Keyboard → Keyboard Shortcuts → App Shortcuts**. Add a rule for VaultPass with the exact menu item name and your preferred key combination.

## Roadmap

| Now | Next | Later |
|---|---|---|
| Release hardening | Bitwarden cloud login | Full support for KDBX 4 (KeePass) |
| Multiple accounts | Offline editing | |

**Now** — actively in development. **Next** — planned for the following 3–6 months. **Later** — on the list with no fixed timeline.

Want to shift something up the list? [Open an issue](https://github.com/hwajin-me/vaultpass/issues) — priorities are driven by user feedback.

## Known Limitations

- **Safari only** — There is no extension for Chrome or Firefox. Passwords, one-time codes and passkeys also work wherever macOS AutoFill is offered.
- **AutoFill needs a signed build** — The AutoFill provider and the Safari extension do not work in unsigned builds.
- **macOS 26 required** — The app uses SwiftUI features only available in macOS 26 (iOS app: iOS 26).
- **iOS app: build it yourself** — The iPhone and iPad app (iOS 26) is not distributed yet; build it from source, see [DEVELOPMENT.md](DEVELOPMENT.md#ios-app). Import/export, Apple Passwords sync and the Safari extension are on the Mac only. Real-device testing of AutoFill, Face ID and iCloud sync is still pending.
- **No offline vault creation** — Creating or editing items requires an active server connection.
- **Attachment size limit** — Files larger than 500 MB are rejected. Bitwarden-hosted servers require a premium subscription for attachments; Vaultwarden is unaffected.

## Contributing

See [DEVELOPMENT.md](DEVELOPMENT.md) for prerequisites, build instructions, and the architecture overview.

Changes follow an **openspec** workflow: each feature lives in `openspec/changes/<name>/` with a proposal, design, and task list before any code is written. See `openspec/` for active and archived changes.

Pull requests welcome. Please open an issue first for anything significant.

## Credits

VaultPass began as a fork of [b0x42's Prizm](https://github.com/b0x42/prizm), © 2026 Benjamin (b0x42). It is now developed independently. The original copyright notice and license (MIT with the Commons Clause) are kept in [LICENSE](LICENSE).

---

*Not affiliated with Bitwarden, Inc., 8bit Solutions LLC, or the Vaultwarden project.*
