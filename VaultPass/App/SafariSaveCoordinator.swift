import AppKit
import Foundation
import Observation
import os

/// Receives "Save Login" and "Generate Password" from the Safari bridge and turns them into
/// a save sheet the user must confirm. Nothing is ever saved without that confirmation.
///
/// Security goal: credentials typed into a page, or generated for it, exist only in memory
/// here and in the sheet's model. They are dropped on cancel, lock (`.vaultDidLock`), account
/// switch (vault generation change) and after `SafariSavePolicy.pendingLifetime`, are never
/// logged, and no stored password is sent back to the extension. The site is bound to the
/// origin Safari reported for the tab, never to page content.
@MainActor @Observable
final class SafariSaveCoordinator {
    struct Dependencies {
        var items: @MainActor () async throws -> [VaultItem]
        var currentGeneration: @MainActor () async -> UInt64
        var accessMode: @MainActor () async -> VaultAccessMode
        var create: any CreateVaultItemUseCase
        var edit: any EditVaultItemUseCase
        var verifyPassword: @MainActor (Data) async throws -> Void
        /// For collection edit permissions: a login the user may not edit is never offered
        /// for update.
        var collections: @MainActor () async throws -> [OrgCollection] = { [] }
        var defaults: UserDefaults = AppDefaults.store
        var random: any RandomnessProvider = CryptographicRandomnessProvider()
        var activate: @MainActor () -> Void = { NSApp.activate() }
        var pendingLifetime: Duration = .seconds(SafariSavePolicy.pendingLifetime)
        var fallbackDelay: Duration = .seconds(SafariSavePolicy.generatedFallbackDelay)
        /// The App Group, where "Never for This Site" answers live (`SafariSaveNeverList`).
        var shared: UserDefaults? = SharedPreferences.store
        var now: @MainActor () -> Date = { Date() }
    }

    /// Present with `.sheet(item:)` on the main window.
    var presented: SafariSaveLoginViewModel?
    /// Sheets waiting behind `presented`. A new Save or Generate never replaces an open sheet:
    /// that could silently drop a generated password the site already has.
    var waitingCount: Int { queue.count }
    static let maxWaiting = 3

    private struct Generated {
        let password: String
        let origin: String
        let generation: UInt64
        let created: Date
    }

    private let dependencies: Dependencies
    /// Set by the app scene: the sheet needs the main window, which may be closed while
    /// VaultPass runs in the background.
    @ObservationIgnored var openMainWindow: (() -> Void)?
    @ObservationIgnored private var generated: [String: Generated] = [:]
    @ObservationIgnored private var fallbacks: [String: Task<Void, Never>] = [:]
    @ObservationIgnored private var queue: [SafariSaveLoginViewModel] = []
    @ObservationIgnored private var expiries: [UUID: Task<Void, Never>] = [:]
    /// Tokens whose sheet is being prepared, so a popup save and the fallback cannot both open one.
    @ObservationIgnored private var opening: Set<String> = []
    /// Bumped by every discard; a presentation that awaited across one must not appear.
    @ObservationIgnored private var discards = 0
    @ObservationIgnored private var lockObserver: (any NSObjectProtocol)?
    /// Automatic captures already offered (`SafariCaptureOffer.key`) and when: the same
    /// submission reported twice (by the navigation and by a timer) prompts once.
    @ObservationIgnored private var offeredCaptures: [Int: Date] = [:]
    /// What each automatic prompt (open or waiting) came from: checked again before a waiting
    /// one appears, since "Never for This Site" or a newer submission may have come meanwhile.
    @ObservationIgnored private var captures: [UUID: Capture] = [:]

    private struct Capture: Equatable {
        let host: String
        let origin: String
        let username: String
    }
    private let logger = Logger(subsystem: "com.vaultpass", category: "SafariSave")

    init(_ dependencies: Dependencies) {
        self.dependencies = dependencies
        lockObserver = NotificationCenter.default.addObserver(forName: .vaultDidLock, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.discardAll() }
        }
    }

    /// Lock, sign-out, account switch: every pending credential and the open sheet go.
    func discardAll() {
        discards &+= 1
        presented?.discard()
        presented = nil
        queue.forEach { $0.discard() }
        queue.removeAll()
        expiries.values.forEach { $0.cancel() }
        expiries.removeAll()
        generated.removeAll()
        fallbacks.values.forEach { $0.cancel() }
        fallbacks.removeAll()
        offeredCaptures.removeAll()
        captures.removeAll()
    }

    /// - Returns: the popup's reply. It carries a freshly generated password for "generate"
    ///   and never anything from the vault.
    func receive(_ request: SafariFillRequest, generation: UInt64) async throws -> [String: Any] {
        guard ["save", "generate"].contains(request.action), request.kind == "login",
              request.origin == request.topOrigin else { throw SafariFillError.invalid }
        // An offline snapshot accepts no mutation; keep nothing that could not be saved.
        guard await dependencies.accessMode() == .online else { throw VaultAccessError.readOnly }
        prune()
        if request.action == "generate" {
            let rules = SafariSavePolicy.rules(request.rules, minLength: request.minLength, maxLength: request.maxLength)
            let password = try generatePassword(rules: rules)
            let token = UUID().uuidString
            generated[token] = Generated(password: password, origin: request.origin, generation: generation, created: Date())
            scheduleFallback(token: token)
            return ["version": 1, "status": "ok", "password": password, "saveToken": token]
        }
        if let token = request.saveToken {
            guard try await openGenerated(token: token, username: request.username ?? "", origin: request.origin) else {
                throw SafariFillError.invalid
            }
        } else {
            guard let password = request.password, !password.isEmpty else { throw SafariFillError.invalid }
            if request.capture == true {
                return try await offerCapture(origin: request.origin, username: request.username ?? "", password: password, generation: generation)
            }
            try await present(origin: request.origin, username: request.username ?? "", password: password,
                              generated: false, generation: generation)
        }
        return ["version": 1, "status": "ok"]
    }

    /// Opens the sheet for a generated password, once. `origin` nil: the fallback timer.
    /// The password stays pending until a sheet holds it: the site may already have it, so a
    /// failed attempt (vault busy, sheets queued) is retried until the pending lifetime ends.
    @discardableResult
    private func openGenerated(token: String, username: String, origin: String?) async throws -> Bool {
        guard let entry = generated[token] else { return false }
        guard origin == nil || origin == entry.origin else {
            // A token offered by another site is spent, not retried.
            drop(token)
            return false
        }
        // The fallback is opening this very sheet right now.
        if opening.contains(token) { return true }
        guard await dependencies.currentGeneration() == entry.generation else {
            drop(token)   // Account switch: the password belongs to another vault session.
            return false
        }
        opening.insert(token)
        defer { opening.remove(token) }
        try await present(origin: entry.origin, username: username, password: entry.password, generated: true, generation: entry.generation)
        drop(token)
        return true
    }

    private func drop(_ token: String) {
        generated.removeValue(forKey: token)
        fallbacks.removeValue(forKey: token)?.cancel()
    }

    private func scheduleFallback(token: String) {
        let delay = dependencies.fallbackDelay
        fallbacks[token]?.cancel()
        fallbacks[token] = Task { [weak self] in
            do { try await Task.sleep(for: delay) } catch { return }   // Cancelled: the sheet opened or all was discarded.
            await self?.openGeneratedAfterTimeout(token: token)
        }
    }

    private func openGeneratedAfterTimeout(token: String) async {
        do { try await openGenerated(token: token, username: "", origin: nil) }
        catch {
            logger.error("Generated password sheet unavailable, retrying: \(String(describing: type(of: error)), privacy: .public)")
            if generated[token] != nil { scheduleFallback(token: token) }
        }
    }

    /// A form the user submitted in Safari (`SafariFillRequest.capture`): prompts only for a new
    /// login or a changed password, never for a site on the "never" list, and once per
    /// submission within `SafariCaptureOffer.window`.
    private func offerCapture(origin: String, username: String, password: String, generation: UInt64) async throws -> [String: Any] {
        guard let host = URLComponents(string: origin)?.host, !SafariSaveNeverList.contains(host, in: dependencies.shared) else {
            return ["version": 1, "status": "never"]
        }
        let now = dependencies.now()
        offeredCaptures = offeredCaptures.filter { now.timeIntervalSince($0.value) < SafariCaptureOffer.window }
        let key = SafariCaptureOffer.key(origin: origin, username: username, password: password)
        guard offeredCaptures[key] == nil else { return ["version": 1, "status": "duplicate"] }
        offeredCaptures[key] = now
        let shown = try await present(origin: origin, username: username, password: password, generated: false,
                                      generation: generation, capture: true)
        return ["version": 1, "status": shown ? "ok" : "unchanged"]
    }

    /// `capture`: an automatic prompt. It is skipped (false) when the site's login already has
    /// exactly this user name and password, and it offers "Never for This Site".
    @discardableResult
    private func present(origin: String, username: String, password: String, generated: Bool, generation: UInt64,
                         capture: Bool = false) async throws -> Bool {
        let epoch = discards
        let items = try await dependencies.items()
        guard await dependencies.currentGeneration() == generation else { throw SafariFillError.invalid }
        // Locked or discarded while loading: nothing may appear afterwards.
        guard discards == epoch else { throw SafariFillError.invalid }
        guard presented == nil || queue.count < Self.maxWaiting else { throw SafariSaveError.busy }
        let collections: CollectionIndex
        do {
            collections = CollectionIndex(try await dependencies.collections())
        } catch {
            // Without the collections the server's own edit flag still decides (`canEdit`);
            // a save is never blocked by a failed lookup.
            logger.error("Collections unavailable for the save sheet: \(String(describing: type(of: error)), privacy: .public)")
            collections = CollectionIndex([])
        }
        guard await dependencies.currentGeneration() == generation, discards == epoch else { throw SafariFillError.invalid }
        let dependencies = dependencies
        let candidates = SafariSavePolicy.candidates(items, origin: origin).filter { $0.canEdit(in: collections) }
        if capture, case .unchanged = SafariSavePolicy.decision(candidates, username: username, password: password) { return false }
        var never: (@MainActor () -> Void)?
        if capture, let host = URLComponents(string: origin)?.host {
            let shared = dependencies.shared
            never = { SafariSaveNeverList.add(host, in: shared) }
        }
        let model = SafariSaveLoginViewModel(
            origin: origin, username: username, password: password, generated: generated,
            candidates: candidates,
            create: dependencies.create, edit: dependencies.edit, verifyPassword: dependencies.verifyPassword,
            isWritable: { await dependencies.accessMode() == .online },
            isCurrent: { await dependencies.currentGeneration() == generation },
            neverForThisSite: never)
        model.onFinish = { [weak self, weak model] in
            guard let self, let model else { return }
            self.finished(model)
        }
        let lifetime = dependencies.pendingLifetime
        expiries[model.id] = Task { [weak self, weak model] in
            do { try await Task.sleep(for: lifetime) } catch { return }   // Cancelled: the sheet finished first.
            guard let self, let model else { return }
            model.discard()
            self.finished(model)
        }
        if capture, let host = URLComponents(string: origin)?.host?.lowercased() {
            let made = Capture(host: host, origin: origin, username: username)
            captures[model.id] = made
            // A newer submission of the same login replaces one still waiting: one prompt, the latest.
            for waiting in queue where captures[waiting.id] == made { drop(waiting) }
        }
        if presented == nil { show(model) } else { queue.append(model) }
        return true
    }

    /// A waiting automatic prompt that may no longer appear: gone without a trace.
    private func drop(_ model: SafariSaveLoginViewModel) {
        queue.removeAll { $0 === model }
        expiries.removeValue(forKey: model.id)?.cancel()
        captures[model.id] = nil
        model.discard()
    }

    /// The next waiting sheet, skipping automatic prompts for sites the user has since put on
    /// the "never" list (possibly in the sheet that just closed).
    private func showNext() {
        while !queue.isEmpty {
            let next = queue.removeFirst()
            if let capture = captures[next.id], SafariSaveNeverList.contains(capture.host, in: dependencies.shared) {
                drop(next)
                continue
            }
            show(next)
            return
        }
    }

    private func show(_ model: SafariSaveLoginViewModel) {
        presented = model
        if let openMainWindow { openMainWindow() } else { dependencies.activate() }
    }

    /// Saved, cancelled or expired: the next waiting sheet, if any, takes its place.
    private func finished(_ model: SafariSaveLoginViewModel) {
        expiries.removeValue(forKey: model.id)?.cancel()
        captures[model.id] = nil
        if presented === model {
            presented = nil
            showNext()
        } else {
            queue.removeAll { $0 === model }
        }
    }

    private func prune() {
        let limit = Date().addingTimeInterval(-SafariSavePolicy.pendingLifetime)
        for (token, entry) in generated where entry.created < limit {
            generated.removeValue(forKey: token)
            fallbacks.removeValue(forKey: token)?.cancel()
        }
    }

    /// The user's saved generator settings, narrowed to the page's simple rules. Constrained
    /// pages get a character password: passphrase length and words cannot be fitted reliably.
    func generatePassword(rules: SafariSavePolicy.Rules) throws -> String {
        var config = PasswordGeneratorConfig.load(from: dependencies.defaults)
        let generator = PasswordGenerator()
        if rules.isEmpty, config.mode == .passphrase {
            return try generator.generatePassphrase(config: config, provider: dependencies.random)
        }
        config.mode = .password
        if let allowed = rules.allowed {
            config.includeUppercase = config.includeUppercase && allowed.contains(.upper)
            config.includeLowercase = config.includeLowercase && allowed.contains(.lower)
            config.includeDigits = config.includeDigits && allowed.contains(.digit)
            config.includeSymbols = config.includeSymbols && allowed.contains(.special)
        }
        if rules.limitedSpecial && !rules.required.contains(.special) { config.includeSymbols = false }
        if rules.required.contains(.upper) { config.includeUppercase = true }
        if rules.required.contains(.lower) { config.includeLowercase = true }
        if rules.required.contains(.digit) { config.includeDigits = true }
        if rules.required.contains(.special) { config.includeSymbols = true }
        if !(config.includeUppercase || config.includeLowercase || config.includeDigits || config.includeSymbols) {
            // The settings and the page share no class: use what the page allows.
            let allowed = rules.allowed ?? [.upper, .lower, .digit, .special]
            config.includeUppercase = allowed.contains(.upper)
            config.includeLowercase = allowed.contains(.lower)
            config.includeDigits = allowed.contains(.digit)
            config.includeSymbols = allowed.contains(.special) && !rules.limitedSpecial
        }
        // PasswordGenerator produces 5...128 characters.
        let shortest = max(rules.minLength ?? 0, 5)
        let longest = min(rules.maxLength ?? 128, 128)
        guard shortest <= longest else { throw SafariSaveError.unsatisfiableRules }
        config.length = min(max(config.length, shortest), longest)
        return try generator.generatePassword(config: config, provider: dependencies.random)
    }
}

nonisolated enum SafariSaveError: Error {
    case unsatisfiableRules
    /// Several Save Login sheets already wait; the user finishes those first.
    case busy
}
