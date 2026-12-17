import Foundation
import os

// `SafariSignInProvider` and `SafariSignInStep` live in SafariExtension/SafariSignInRules.swift,
// compiled into both the app and the Safari extension, so policy and driver share one list.

/// Native message for the sign-in flow. Every field is a claim made by extension code; the
/// app re-validates shape, origin, tab binding and the flow capability. Kept apart from
/// `SafariFillRequest`, whose key and action allowlists stay unchanged.
nonisolated struct SafariSignInRequest: Decodable, Sendable {
    let version: Int
    let action: String
    let tabID: Int
    let origin: String?
    let itemID: String?
    let flow: String?
    let step: String?
    let childTabID: Int?
    let outcome: String?

    static let actions: Set<String> = ["signInOptions", "signInStart", "signInBind", "signInStep", "signInCheck", "signInEnd"]
    static let outcomes: Set<String> = ["success", "stopped", "failed", "cancelled"]
    private static let keys: Set<String> = ["version", "action", "tabID", "origin", "itemID", "flow", "step", "childTabID", "outcome"]

    /// Cheap routing test for the bridge and the extension handler; `decode` does the checking.
    static func isSignIn(_ data: Data) -> Bool {
        guard data.count <= 4096,
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let action = object["action"] as? String else { return false }
        return actions.contains(action)
    }

    static func decode(_ data: Data) throws -> Self {
        guard data.count <= 4096,
              let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(object.keys).isSubset(of: keys) else { throw SafariFillError.invalid }
        let r = try JSONDecoder().decode(Self.self, from: data)
        guard r.version == 1, actions.contains(r.action), r.tabID >= 0,
              r.itemID?.utf8.count ?? 0 <= 256, r.flow?.utf8.count ?? 0 <= 64 else { throw SafariFillError.invalid }
        // Each action carries exactly the fields it needs; anything extra is a malformed message.
        var present: Set<String> = []
        if r.origin != nil { present.insert("origin") }
        if r.itemID != nil { present.insert("itemID") }
        if r.flow != nil { present.insert("flow") }
        if r.step != nil { present.insert("step") }
        if r.childTabID != nil { present.insert("childTabID") }
        if r.outcome != nil { present.insert("outcome") }
        let required: Set<String> = switch r.action {
        case "signInOptions": ["origin"]
        case "signInStart": ["origin", "itemID"]
        case "signInBind": ["flow", "childTabID"]
        case "signInStep", "signInCheck": ["flow", "origin", "step"]
        default: ["flow", "outcome"]
        }
        guard present == required else { throw SafariFillError.invalid }
        if let step = r.step, SafariSignInStep(rawValue: step) == nil { throw SafariFillError.invalid }
        if let outcome = r.outcome, !outcomes.contains(outcome) { throw SafariFillError.invalid }
        if let child = r.childTabID, child < 0 || child == r.tabID { throw SafariFillError.invalid }
        if let origin = r.origin, !Self.canonical(origin) { throw SafariFillError.origin }
        return r
    }

    /// Scheme, host and optional port only. Sign-in pages must be HTTPS; plain HTTP is accepted
    /// for the starting site only on literal loopback hosts, matching the login fill rule.
    static func canonical(_ value: String) -> Bool {
        guard value.utf8.count <= 2048, let p = URLComponents(string: value), let host = p.host, !host.isEmpty,
              p.user == nil, p.password == nil, p.path.isEmpty, p.query == nil, p.fragment == nil, p.url != nil else { return false }
        if p.scheme == "https" { return true }
        return p.scheme == "http" && ["localhost", "127.0.0.1", "::1", "[::1]"].contains(host)
    }
}

/// Why a linked login cannot be automated. The popup then keeps today's behaviour: it names
/// the provider button and lets the user fill by hand.
nonisolated enum SafariSignInRefusal: String, Sendable, Error {
    /// The site login or the provider login asks for the master password again.
    case reprompt
    /// An organization hides this password from the user.
    case hidden
    /// None, or more than one, of the allowlisted providers matches the provider login's URIs.
    case uri
    /// The link passes through another linked login; only one hop is automated.
    case chain
    /// The link names a missing, deleted or non-login item.
    case link
}

/// App-side state and policy for "Sign in with" automation.
///
/// Security goal: the extension (trusted code, but driving untrusted pages) can obtain the
/// linked provider login one value at a time, only on the provider's own exact origin, only in
/// the tab the user started from (or the one window that tab opened), for about two minutes.
/// The starting site never receives anything: values go to the provider page only.
/// What is intentionally NOT done: no retries, no consent clicks, no values in logs, no state
/// that survives lock, sign-out, account switch or a vault generation change.
actor SafariSignInFlows {
    nonisolated struct Flow: Sendable {
        let id: String
        let tab: Int
        var child: Int?
        let site: String
        let item: String
        /// Nil: the button is pressed only, and no step ever releases anything.
        let providerItem: String?
        let provider: SafariSignInProvider
        let generation: UInt64
        let expires: Date
        var used: Set<SafariSignInStep> = []
    }

    nonisolated static let lifetime: TimeInterval = 120
    nonisolated static let requestsPerMinute = 40

    private var flows: [String: Flow] = [:]
    private var window = Date.distantPast
    private var count = 0
    private let logger = Logger(subsystem: "com.vaultpass", category: "SafariSignIn")

    /// Lock, sign-out, account switch or a new vault generation: every flow ends.
    func forget() { flows.removeAll() }

    /// Test and diagnostics view; holds no value from the vault.
    var activeFlowCount: Int { flows.count }

    /// `index`: the fill session's index of `items`, so no request walks the whole vault.
    func handle(_ data: Data, generation: UInt64, items: [VaultItem], index: SafariItemIndex? = nil, collections: [OrgCollection], now: Date = Date(),
                oneTimeCode: @Sendable (_ seed: String) async throws -> String) async throws -> Data {
        let r = try SafariSignInRequest.decode(data)
        if now.timeIntervalSince(window) >= 60 { window = now; count = 0 }
        count += 1
        guard count <= Self.requestsPerMinute else { throw SafariFillError.invalid }
        flows = flows.filter { $0.value.expires > now && $0.value.generation == generation }
        let index = index ?? SafariItemIndex(items: items, fingerprint: 0)
        let find: (String) -> VaultItem? = { index.item($0, in: items) }

        switch r.action {
        case "signInOptions":
            return try reply(["items": options(origin: r.origin ?? "", items: items, index: index, collections: collections)])
        case "signInStart":
            return try start(r, find: find, collections: collections, generation: generation, now: now)
        case "signInBind":
            guard let id = r.flow, var flow = flows[id], flow.tab == r.tabID, flow.child == nil, flow.used.isEmpty,
                  let child = r.childTabID else { return refused("rejected", "bind") }
            flow.child = child
            flows[id] = flow
            return try reply([:])
        case "signInCheck":
            return try check(r, find: find, collections: collections, generation: generation, now: now)
        case "signInEnd":
            guard let id = r.flow, let flow = flows[id], r.tabID == flow.child ?? flow.tab else { return try reply([:]) }
            flows[id] = nil
            logger.info("Sign-in flow ended: \(r.outcome ?? "", privacy: .public)")
            return try reply([:])
        default:
            return try await step(r, find: find, collections: collections, generation: generation, now: now, oneTimeCode: oneTimeCode)
        }
    }

    // MARK: - Policy (static so it is unit-testable without the actor)

    nonisolated struct Resolution: Equatable, Sendable {
        /// The login to fill on the provider's page; nil when VaultPass only presses the button.
        let providerItem: String?
        let provider: SafariSignInProvider
        var fills: Bool { providerItem != nil && provider.fillsCredentials }
    }

    /// One hop from a site login to an active, viewable provider login whose own URIs match
    /// exactly one allowlisted provider. Uses `resolveSignInChain`, as the popup label does.
    ///
    /// An item that only names its provider ("Okta", "Google") resolves to pressing the button.
    nonisolated static func resolve(_ site: VaultItem, find: (String) -> VaultItem?,
                                    collections: [OrgCollection]) -> Result<Resolution, SafariSignInRefusal> {
        guard case .login = site.content, !site.isDeleted else { return .failure(.link) }
        guard site.reprompt == 0 else { return .failure(.reprompt) }
        let link = site.itemMetadata
        guard let first = link.signInItemID else {
            guard let provider = link.signInWith.flatMap(SafariSignInProvider.named) else { return .failure(.link) }
            return .success(Resolution(providerItem: nil, provider: provider))
        }
        // Only the items on the chain are read, never the whole vault.
        var metadata = [site.id: link]
        var next: String? = first
        while let id = next, metadata[id] == nil, metadata.count <= 16, let item = find(id) {
            let linked = item.itemMetadata
            metadata[id] = linked
            next = linked.signInItemID
        }
        guard let chain = try? link.resolveSignInChain(itemID: site.id, metadata: metadata), let last = chain.last,
              let provider = find(last), !provider.isDeleted, case .login(let login) = provider.content else { return .failure(.link) }
        guard chain.count == 1 else { return .failure(.chain) }
        guard provider.reprompt == 0 else { return .failure(.reprompt) }
        guard provider.canViewPassword(in: collections) else { return .failure(.hidden) }
        let matching = SafariSignInProvider.allCases.filter { candidate in
            candidate.origins.contains { origin in Self.provider(login.uris, matches: origin) }
        }
        if matching.isEmpty, let named = SafariSignInProvider.named(provider.name), named.origins.isEmpty {
            // A company's Okta, Toss, PASS: no origin VaultPass could fill on, so press only.
            return .success(Resolution(providerItem: nil, provider: named))
        }
        guard matching.count == 1, let key = matching.first else { return .failure(.uri) }
        return .success(Resolution(providerItem: provider.id, provider: key))
    }

    /// The site login must itself belong to the page the flow starts from, and have no password
    /// of its own: a site login with a password is filled directly, as today. Under Bitwarden's
    /// base-domain rule only the same host or a saved parent counts; a sibling subdomain
    /// (`mail.example.com` for `www.example.com`) is only offered for filling, never starts a flow.
    nonisolated static func siteMatches(_ item: VaultItem, origin: String) -> Bool {
        guard case .login(let login) = item.content, login.password?.isEmpty ?? true else { return false }
        return login.uris.contains { uri in (uri.match(service: origin)?.closeness ?? .sibling) >= .parent }
    }

    /// The provider login may be saved for the provider's sign-in host or a parent of it
    /// (`google.com` for `accounts.google.com`): the destination is always the fixed allowlisted
    /// origin, so a parent cannot widen where the value goes. Siblings, plain `http://` URIs and
    /// look-alike hosts never match. Callers still require exactly one provider to match.
    nonisolated static func provider(_ uris: [LoginURI], matches origin: String) -> Bool {
        uris.contains { uri in
            guard !uri.uri.lowercased().hasPrefix("http://"), let match = uri.match(service: origin) else { return false }
            return match.closeness >= .parent
        }
    }

    // MARK: - Actions

    private func options(origin: String, items: [VaultItem], index: SafariItemIndex, collections: [OrgCollection]) -> [[String: Any]] {
        var rows: [[String: Any]] = []
        for item in index.logins(forOrigin: origin, in: items) where index.linked.contains(item.id) && Self.siteMatches(item, origin: origin) {
            switch Self.resolve(item, find: { index.item($0, in: items) }, collections: collections) {
            case .success(let resolution):
                guard !resolution.provider.origins.contains(origin) else { continue }
                rows.append(["id": item.id, "provider": resolution.provider.rawValue, "ready": true, "fills": resolution.fills])
            case .failure(let refusal):
                rows.append(["id": item.id, "ready": false, "reason": refusal.rawValue])
            }
            if rows.count >= 100 { break }
        }
        return rows
    }

    private func start(_ r: SafariSignInRequest, find: (String) -> VaultItem?, collections: [OrgCollection],
                       generation: UInt64, now: Date) throws -> Data {
        guard let origin = r.origin, let itemID = r.itemID, let site = find(itemID),
              Self.siteMatches(site, origin: origin) else { return refused("rejected", "start") }
        let resolution: Resolution
        switch Self.resolve(site, find: find, collections: collections) {
        case .success(let value): resolution = value
        case .failure(let refusal): return refused(refusal.rawValue, "start")
        }
        guard !resolution.provider.origins.contains(origin) else { return refused("rejected", "start") }
        // One explicit click, one flow: a new start replaces any earlier flow in every tab.
        flows.removeAll()
        let flow = Flow(id: UUID().uuidString, tab: r.tabID, child: nil, site: origin, item: site.id,
                        providerItem: resolution.providerItem, provider: resolution.provider, generation: generation,
                        expires: now.addingTimeInterval(Self.lifetime))
        flows[flow.id] = flow
        var otp = false
        if let provider = resolution.providerItem.flatMap(find), case .login(let login) = provider.content { otp = login.hasUsableOneTimeCode }
        logger.info("Sign-in flow started")
        return try reply(["flow": flow.id, "provider": resolution.provider.rawValue, "otp": otp,
                          "fills": resolution.fills, "expiresIn": Int(Self.lifetime)])
    }

    /// Asked by the extension right before it fills a released value: the flow must still be
    /// valid (same vault generation, not expired, not ended by lock, sign-out or account switch),
    /// from its bound tab and exact provider origin, for a step already released, with the
    /// provider login still eligible. Releases nothing; any failure ends the flow, and the
    /// extension then drops the value it holds instead of filling it.
    private func check(_ r: SafariSignInRequest, find: (String) -> VaultItem?, collections: [OrgCollection],
                       generation: UInt64, now: Date) throws -> Data {
        guard let id = r.flow, let flow = flows[id] else { return refused("expired", "check") }
        guard flow.generation == generation, flow.expires > now else { flows[id] = nil; return refused("expired", "check") }
        guard r.tabID == flow.child ?? flow.tab, let origin = r.origin, flow.provider.origins.contains(origin),
              let step = r.step.flatMap(SafariSignInStep.init(rawValue:)), flow.used.contains(step),
              let provider = flow.providerItem.flatMap(find), !provider.isDeleted, provider.reprompt == 0,
              provider.canViewPassword(in: collections), case .login(let login) = provider.content,
              Self.provider(login.uris, matches: origin) else {
            flows[id] = nil
            return refused("rejected", "check")
        }
        return try reply([:])
    }

    private func step(_ r: SafariSignInRequest, find: (String) -> VaultItem?, collections: [OrgCollection], generation: UInt64,
                      now: Date, oneTimeCode: @Sendable (_ seed: String) async throws -> String) async throws -> Data {
        guard let id = r.flow, let flow = flows[id] else { return refused("expired", "step") }
        guard flow.generation == generation, flow.expires > now else { flows[id] = nil; return refused("expired", "step") }
        guard r.tabID == flow.child ?? flow.tab, let origin = r.origin, flow.provider.origins.contains(origin),
              flow.provider.fillsCredentials, let step = r.step.flatMap(SafariSignInStep.init(rawValue:)) else {
            // A request from another tab or origin ends the flow: it is not what the user started.
            flows[id] = nil
            return refused("rejected", "step")
        }
        // Re-read the provider login now: it may have been edited, re-prompted or deleted meanwhile.
        guard let provider = flow.providerItem.flatMap(find), !provider.isDeleted, provider.reprompt == 0,
              provider.canViewPassword(in: collections), case .login(let login) = provider.content,
              Self.provider(login.uris, matches: origin) else { flows[id] = nil; return refused("rejected", "step") }
        guard !flow.used.contains(step) else { flows[id] = nil; return refused("used", "step") }
        // A code is asked only after the password; never before, and never twice.
        guard step != .otp || flow.used.contains(.password) else { flows[id] = nil; return refused("rejected", "step") }
        var updated = flow
        updated.used.insert(step)
        flows[id] = updated
        var fields: [String: String] = [:]
        switch step {
        case .account, .username:
            guard let username = login.username, !username.isEmpty else { flows[id] = nil; return refused("missing", "step") }
            fields["username"] = username
            if username.contains("@") { fields["email"] = username }
        case .password:
            guard let password = login.password, !password.isEmpty else { flows[id] = nil; return refused("missing", "step") }
            fields["current-password"] = password
            // Sent with the password so the page script can refuse a different signed-in account.
            if let username = login.username, !username.isEmpty { fields["username"] = username }
        case .otp:
            guard login.hasUsableOneTimeCode, let seed = login.totp else { flows[id] = nil; return refused("missing", "step") }
            // Only the current code leaves the app, never the seed.
            fields["one-time-code"] = try await oneTimeCode(seed)
            // The actor may have been re-entered while the code was generated (lock, end).
            guard flows[id] != nil else { return refused("expired", "step") }
        }
        return try reply(["fields": fields])
    }

    private func reply(_ values: [String: Any]) throws -> Data {
        var object = values
        object["version"] = 1
        object["status"] = "ok"
        return try JSONSerialization.data(withJSONObject: object)
    }

    /// Refusals are logged with fixed reason words only: no item, origin or value.
    private func refused(_ status: String, _ action: String) -> Data {
        logger.error("Sign-in \(action, privacy: .public) refused: \(status, privacy: .public)")
        return SafariSaveReply.status(status)
    }
}
