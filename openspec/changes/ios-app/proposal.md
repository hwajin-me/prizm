# iOS app

## Why
Vaults are needed on the phone as much as on the Mac. People who use VaultPass on macOS should find the
same items, settings and rules on iPhone and iPad, in a layout that follows 1Password for iOS.

## What changes
- A new iPhone and iPad app in `VaultPassiOS/` with its own generated Xcode project.
- Tabs: Home (favorites, recent, categories, folders, collections, tags), Items, Security Check,
  Settings, Search. Detail and editor views are shared with the Mac.
- An AutoFill credential provider for passwords, passkeys and one-time codes.
- Settings sync through the Mac's iCloud key-value store. Vault data, keys, tokens and passwords
  never go to iCloud.

## Design decisions
- **Shared source, not a framework.** Domain, Data, view models and most views compile into both
  apps. Extracting a package would touch every file's access level for no user benefit.
- **Own Xcode project.** The Mac target's signing and release scripts stay untouched.
- **One keychain.** iOS has no legacy login keychain, so queries for it are answered "not found" at
  the client boundary; otherwise the Mac's migration cleanup would delete the live session.
- **Fresh install clears the keychain.** iOS keeps keychain items after an app is deleted.
- **Auto-lock by wall clock.** iOS suspends the app, so the time away is checked before the privacy
  cover is removed, and device lock locks at once.

## Not included
Import and export, Apple Passwords sync, Quick Access, the Safari extension and App Store delivery.
