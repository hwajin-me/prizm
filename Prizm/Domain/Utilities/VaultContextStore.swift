import Foundation

/// Vault contexts and site rules in the App Group, so the app writes them and the Safari and
/// AutoFill extensions read them. Only IDs, names, symbols and site patterns are stored: no
/// secrets and no item data. Local to this Mac: settings sync covers `AppSettings` only, and
/// local account IDs and organization IDs would mean nothing on a Mac with other accounts.
/// Sources of an account that signed out stay (they match nothing) until removed in Settings,
/// which lists them as signed out, so signing back in restores the setup.
nonisolated struct VaultContextStore {
    static let key = "vaultContexts.configuration"
    /// Bounded: another process can write the App Group.
    static let maximumBytes = 64 * 1024

    let defaults: UserDefaults?

    /// `SharedPreferences.store` is nil under XCTest, so tests pass their own defaults.
    init(defaults: UserDefaults? = SharedPreferences.store) {
        self.defaults = defaults
    }

    /// The saved configuration; empty when nothing is saved. Throws for unreadable data so
    /// Settings can say so instead of silently starting over.
    func load() throws -> VaultContextConfiguration {
        guard let data = defaults?.data(forKey: Self.key) else { return VaultContextConfiguration() }
        guard data.count <= Self.maximumBytes else { throw VaultContextError.tooLarge }
        return try JSONDecoder().decode(VaultContextConfiguration.self, from: data).sanitized()
    }

    /// For extensions and ranking: unreadable data means no contexts, which leaves every list in
    /// its normal order. The error is intentionally not surfaced there (no UI to show it);
    /// Settings uses `load()` and reports it.
    func configuration() -> VaultContextConfiguration {
        (try? load()) ?? VaultContextConfiguration()
    }

    func contexts() -> [VaultContext] { configuration().contexts }

    func resolver(suffixes: PublicSuffixList = .shared) -> VaultContextResolver {
        VaultContextResolver(configuration: configuration(), suffixes: suffixes)
    }

    /// App only (Settings). Validates first, so a refused change leaves the saved one intact.
    func save(_ configuration: VaultContextConfiguration, suffixes: PublicSuffixList = .shared) throws {
        guard let defaults else { throw VaultContextError.storeUnavailable }
        try configuration.validate(suffixes: suffixes)
        let data = try JSONEncoder().encode(configuration)
        guard data.count <= Self.maximumBytes else { throw VaultContextError.tooLarge }
        defaults.set(data, forKey: Self.key)
    }
}

/// Each Safari window's context choice, in memory while Safari runs (the extension process).
/// Keyed by an opaque window ID the caller makes up; never written to disk, as window IDs do
/// not survive a relaunch. Bounded, oldest first out.
nonisolated final class VaultContextWindowChoices: @unchecked Sendable {
    static let shared = VaultContextWindowChoices()
    static let capacity = 256

    private let lock = NSLock()
    private var choices: [String: VaultContextChoice] = [:]
    private var order: [String] = []

    func choice(forWindow id: String) -> VaultContextChoice {
        lock.withLock { choices[id] ?? .automatic }
    }

    /// `.automatic` forgets the window.
    func setChoice(_ choice: VaultContextChoice, forWindow id: String) {
        lock.withLock {
            order.removeAll { $0 == id }
            guard choice != .automatic else { choices[id] = nil; return }
            choices[id] = choice
            order.append(id)
            while order.count > Self.capacity { choices[order.removeFirst()] = nil }
        }
    }

    func removeWindow(_ id: String) { setChoice(.automatic, forWindow: id) }

    func removeAll() {
        lock.withLock {
            choices = [:]
            order = []
        }
    }
}
