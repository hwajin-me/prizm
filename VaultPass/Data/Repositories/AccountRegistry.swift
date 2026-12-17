import CryptoKit
import Foundation
import os.log

/// The accounts signed in on this Mac, in the order they were added.
///
/// Every per-account secret already lives under `KeychainKey.user(<userId>, …)`, inside the
/// app's one consolidated keychain item, so several accounts need only this list of user IDs
/// (`KeychainKey.accounts`, in the same item). No new keychain item is created, so no new
/// access prompt appears.
///
/// - Security goal: the list holds only user IDs; tokens, keys and the server stay in the
///   per-account entries. Nothing here is logged except counts and error descriptions.
/// - Migration: a Mac updated from the single-account version has `activeUserId` but no
///   list. The first read adopts that account. If saving the list fails, the existing entry
///   is left untouched, an error is logged, and the account keeps working from
///   `activeUserId` alone; the next read tries again.
nonisolated final class AccountRegistry: @unchecked Sendable {
    private let keychain: any KeychainService
    private let lock = NSRecursiveLock()
    private let logger = Logger(subsystem: "com.vaultpass", category: "AccountRegistry")

    init(keychain: any KeychainService) {
        self.keychain = keychain
    }

    /// The active account, or nil when nobody is signed in.
    ///
    /// - Throws: `AccountError.storageUnavailable` when the keychain refuses the read. That is
    ///   not "signed out": treating it so would let sign-out wipe every account. The error is
    ///   logged here (no IDs), so callers that can only fall back do not fail silently.
    func activeID() throws -> String? {
        do {
            let value = String(decoding: try keychain.read(key: KeychainKey.activeUserId), as: UTF8.self)
            return value.isEmpty ? nil : value
        } catch KeychainError.itemNotFound {
            return nil
        } catch {
            logger.error("Active account unreadable: \(error.localizedDescription, privacy: .public)")
            throw AccountError.storageUnavailable
        }
    }

    // MARK: - Local account identity

    /// The local ID for an account on `origin`, given the user ID the server reports.
    ///
    /// Two servers can report the same user UUID (a server restored from another's backup,
    /// or a clone), so the UUID alone does not identify an account on this Mac: the second
    /// sign-in would overwrite the first's tokens, keys and server. Accounts are identified by
    /// normalized server origin plus user UUID instead:
    /// - the same UUID on the same origin keeps its ID (signing in again updates that account);
    /// - the first account with a UUID keeps the plain UUID, so every existing entry keeps its
    ///   keys and nothing is migrated or re-prompted;
    /// - only a UUID already used on another origin gets `<uuid>@<origin digest>`.
    ///
    /// An entry whose server cannot be read is treated as the same account (the behaviour
    /// before origins were compared): it cannot be unlocked anyway, and a new sign-in repairs it.
    func localID(serverUserID: String, origin: String) -> String {
        lock.withLock {
            let ids = accountIDs()
            let qualified = Self.qualifiedID(serverUserID: serverUserID, origin: origin)
            if ids.contains(qualified) { return qualified }
            guard ids.contains(serverUserID) else { return serverUserID }
            let stored = storedOrigin(of: serverUserID)
            return stored == nil || stored == origin ? serverUserID : qualified
        }
    }

    /// Scheme, host, non-default port and path of a server URL, lowercased where URLs are
    /// case-insensitive, without a trailing slash: `HTTPS://Vault.Example.com:443/` and
    /// `https://vault.example.com` are one server; `/a` and `/b` on one host are two.
    static func origin(of url: URL) -> String {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = components.scheme?.lowercased(), let host = components.host?.lowercased() else {
            return url.absoluteString.lowercased()
        }
        let defaultPort = scheme == "https" ? 443 : (scheme == "http" ? 80 : nil)
        let port = components.port.flatMap { $0 == defaultPort ? nil : ":\($0)" } ?? ""
        var path = components.percentEncodedPath
        while path.hasSuffix("/") { path.removeLast() }
        return "\(scheme)://\(host)\(port)\(path)"
    }

    /// `<uuid>@<first 16 hex digits of SHA-256(origin)>`. A digest, not the origin itself,
    /// keeps keychain key names short and free of the URL's ":" and "/" characters. It is an
    /// identifier only (not a security boundary), so a truncated digest is enough.
    static func qualifiedID(serverUserID: String, origin: String) -> String {
        let digest = SHA256.hash(data: Data(origin.utf8)).prefix(8).map { String(format: "%02x", $0) }.joined()
        return "\(serverUserID)@\(digest)"
    }

    private func storedOrigin(of id: String) -> String? {
        do {
            let environment = try JSONDecoder().decode(ServerEnvironment.self,
                                                        from: keychain.read(key: KeychainKey.user(id, "serverEnvironment")))
            return Self.origin(of: environment.base)
        } catch {
            logger.error("An account's server could not be read: \(error.localizedDescription, privacy: .public)")
            return nil
        }
    }

    /// Signed-in account IDs, adopting the single-account sign-in on first use.
    func accountIDs() -> [String] {
        lock.withLock {
            let stored: [String]
            do {
                stored = try JSONDecoder().decode([String].self, from: keychain.read(key: KeychainKey.accounts))
            } catch KeychainError.itemNotFound {
                return migrate()
            } catch {
                // Never overwrite a list that could not be read: it may only be unavailable.
                logger.error("Account list unreadable: \(error.localizedDescription, privacy: .public)")
                return (try? activeID()).map { [$0] } ?? []
            }
            var ids = Self.unique(stored)
            // The active account is always listed, even if an earlier save was lost.
            // Already logged by activeID(); the stored list stays usable without it.
            if let active = try? activeID(), !ids.contains(active) { ids.append(active) }
            return ids
        }
    }

    /// Adds an account after a successful sign-in.
    func add(_ id: String) throws {
        try lock.withLock {
            // Read the saved list itself: `accountIDs()` also lists the active account, which on
            // sign-in is already this one, so checking it would skip the save and lose the account
            // at the next switch. An unreadable list throws instead of being overwritten.
            var ids: [String]
            do {
                ids = Self.unique(try JSONDecoder().decode([String].self, from: keychain.read(key: KeychainKey.accounts)))
            } catch KeychainError.itemNotFound {
                ids = accountIDs()
            }
            if !ids.contains(id) { ids.append(id) }
            if let active = try activeID(), !ids.contains(active) { ids.append(active) }
            try save(ids)
        }
    }

    /// Removes an account after its sign-out.
    func remove(_ id: String) throws {
        try lock.withLock {
            try save(accountIDs().filter { $0 != id })
        }
    }

    /// Accounts with the details the switcher shows; entries that cannot be read are skipped.
    func summaries() -> [AccountSummary] {
        accountIDs().compactMap(summary(for:))
    }

    func summary(for id: String) -> AccountSummary? {
        do {
            let email = String(decoding: try keychain.read(key: KeychainKey.user(id, "email")), as: UTF8.self)
            let name = (try? keychain.read(key: KeychainKey.user(id, "name"))).map { String(decoding: $0, as: UTF8.self) }
            let environment = try JSONDecoder().decode(ServerEnvironment.self,
                                                        from: keychain.read(key: KeychainKey.user(id, "serverEnvironment")))
            let color = (try? keychain.read(key: KeychainKey.user(id, "avatarColor")))
                .map { String(decoding: $0, as: UTF8.self) }
                .flatMap { Self.isHexColor($0) ? $0 : nil }
            return AccountSummary(id: id, email: email, name: name,
                                  serverHost: environment.base.host ?? environment.base.absoluteString,
                                  avatarColor: color)
        } catch {
            logger.error("An account entry could not be read: \(error.localizedDescription, privacy: .public)")
            return nil
        }
    }

    /// `#rrggbb`, as Bitwarden profiles store `avatarColor`.
    static func isHexColor(_ value: String) -> Bool {
        value.count == 7 && value.first == "#" && value.dropFirst().allSatisfy(\.isHexDigit)
    }

    private func migrate() -> [String] {
        // An unreadable active account (already logged) adopts nothing and saves nothing.
        guard let active = try? activeID() else { return [] }
        do {
            try save([active])
            logger.info("Adopted the signed-in account into the account list")
        } catch {
            logger.error("Account list migration failed; the existing sign-in is kept: \(error.localizedDescription, privacy: .public)")
        }
        return [active]
    }

    private func save(_ ids: [String]) throws {
        try keychain.write(data: JSONEncoder().encode(Self.unique(ids)), key: KeychainKey.accounts)
    }

    private static func unique(_ ids: [String]) -> [String] {
        var seen = Set<String>()
        return ids.filter { !$0.isEmpty && seen.insert($0).inserted }
    }
}
