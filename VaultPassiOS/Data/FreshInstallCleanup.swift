#if os(iOS)
import Foundation
import Security
import os

/// Removes credentials a deleted copy of the app left in the keychain.
///
/// - Security goal: iOS keeps an app's keychain items when the app is deleted. Someone who
///   deletes VaultPass to remove their account must not find it signed in after reinstalling.
/// - The marker lives in UserDefaults, which iOS deletes with the app, so a missing marker
///   means a fresh install. An update keeps it.
/// - Intentionally NOT done in the AutoFill extension: its own UserDefaults container starts
///   empty while the app is signed in.
/// - Runs on one launch only, even when removal fails: a retry on a later launch would delete
///   the session the user has signed in to since. A failure is retried a few times at once and
///   logged; the leftover items still need the master password or the device owner's Face ID.
enum FreshInstallCleanup {
    static let markerKey = "vaultpass.ios.installed"
    static let attempts = 3

    /// - Returns: false when old credentials could not be removed.
    @discardableResult
    static func run(defaults: UserDefaults = AppDefaults.store,
                    isolated: Bool = FixtureIsolation.isActive,
                    removeAll: () -> Bool = Self.removeStoredCredentials) -> Bool {
        // A fixture run keeps its marker in memory, so it always looks like a fresh install:
        // it must never delete the real saved sessions (see `FixtureIsolation`).
        guard !isolated else { return true }
        guard !defaults.bool(forKey: markerKey) else { return true }
        defer { defaults.set(true, forKey: markerKey) }
        for _ in 0..<attempts where removeAll() { return true }
        Logger(subsystem: "com.vaultpass", category: "FreshInstallCleanup")
            .fault("Credentials of a deleted install could not be removed")
        return false
    }

    nonisolated static func removeStoredCredentials() -> Bool {
        ["com.vaultpass", "com.vaultpass.biometric"].allSatisfy { service in
            let status = SecItemDelete([kSecClass: kSecClassGenericPassword,
                                        kSecAttrService: service] as CFDictionary)
            return status == errSecSuccess || status == errSecItemNotFound
        }
    }
}
#endif
