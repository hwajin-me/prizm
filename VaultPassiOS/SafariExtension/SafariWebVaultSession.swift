import Foundation
import CoreFoundation

nonisolated struct WebVaultRequest {
    let action: String
    let url: String
    let origin: String
    let tab: Int
    let item: String?
    let session: String?
    let reply: [String: SafariJSON]?
    init?(_ raw: [String: Any]) {
        var budget = SafariJSON.Budget(nodes: 60000, characters: 1000000)
        guard let value = SafariJSON(foundation: raw, depth: 24, budget: &budget)?.object,
              Set(value.keys).isSubset(of: ["action", "url", "tab", "item", "session", "reply"]),
              let action = value["action"]?.string,
              ["unlock", "lock", "list", "fill", "code", "step", "cancel"].contains(action),
              let url = value["url"]?.string, url.utf8.count <= 2048,
              let origin = Self.origin(url), let tab = value["tab"]?.index else { return nil }
        if let item = value["item"], item.string == nil || item.string!.count > 128 { return nil }
        if let id = value["session"], id.string == nil || id.string!.count > 64 { return nil }
        if let reply = value["reply"], reply.object == nil { return nil }
        self.action = action; self.url = url; self.origin = origin; self.tab = tab
        item = value["item"]?.string; session = value["session"]?.string; reply = value["reply"]?.object
    }
    static func origin(_ text: String) -> String? {
        guard let u = URLComponents(string: text), u.scheme?.lowercased() == "https",
              let host = u.host?.lowercased(), !host.isEmpty, u.user == nil, u.password == nil else { return nil }
        return "https://\(host):\(u.port ?? 443)"
    }
}

/// One in-memory session per extension process; no continuations survive a page round trip.
@MainActor final class SafariWebVaultSession {
    static let shared = SafariWebVaultSession()
    private let vault: any CredentialVault
    private let now: @MainActor () -> Date
    init() {
        let vault = OfflineCredentialVault()
        self.vault = vault; now = { Date() }
    }
    init(vault: any CredentialVault, now: @escaping @MainActor () -> Date) {
        self.vault = vault; self.now = now
    }
    private var items: [VaultItem] = []
    private var lastUse = Date.distantPast
    private var idleTask: Task<Void, Never>?
    private var pending: (id: String, item: String, code: Bool, origin: String, tab: Int, deadline: Date)?
    private var busy = false

    private func lock() async {
        idleTask?.cancel(); idleTask = nil; items = []; pending = nil
        await vault.lock()
    }
    private func touch() {
        lastUse = now()
        idleTask?.cancel()
        idleTask = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(60)) } catch { return }
            await self?.lock()
        }
    }
    func respond(_ raw: [String: Any]) async -> [String: Any] {
        guard let r = WebVaultRequest(raw) else { return ["status": "invalid"] }
        guard !busy else { return ["status": "busy"] }
        busy = true; defer { busy = false }
        if r.action == "lock" { await lock(); return ["status": "locked"] }
        if r.action == "cancel" { pending = nil; return ["status": "ok"] }
        do {
            if r.action == "unlock" {
                await lock()
                items = try await vault.unlockWithBiometrics(scope: .all)
                touch()
            }
            guard now().timeIntervalSince(lastUse) < 60, !items.isEmpty else {
                await lock(); return ["status": "locked"]
            }
            // credential() rechecks account, app revocation and absolute expiry before/after decrypt.
            guard let probe = items.first(where: { if case .login = $0.content { true } else { false } }) else {
                return ["status": "empty"]
            }
            _ = try await vault.credential(record: probe.id)
            touch()
            if r.action == "list" || r.action == "unlock" {
                let ranked = LoginMatchRanking.rank(items, services: [r.url], priorityFieldNames: SharedPreferences.fieldIntegrations().readNames(.priority))
                let rows = ranked.compactMap { ranked -> [String: Any]? in
                    let item = ranked.item
                    guard case .login(let login) = item.content else { return nil }
                    let matched = login.uris.contains { $0.matches(service: r.url) }
                    return ["id": item.id, "name": item.name, "username": login.username ?? "", "matched": matched,
                            "refused": item.reprompt != 0 ? "reprompt" : item.hasUnreadableFields ? "unreadable" : ""]
                }
                return ["status": "unlocked", "items": rows]
            }
            if r.action == "fill" || r.action == "code" {
                guard let id = r.item, let item = items.first(where: { $0.id == id }),
                      item.reprompt == 0, !item.hasUnreadableFields,
                      case .login(let login) = item.content, login.uris.contains(where: { $0.matches(service: r.url) }) else {
                    return ["status": "refused"]
                }
                let idToken = UUID().uuidString
                pending = (idToken, id, r.action == "code", r.origin, r.tab, now().addingTimeInterval(10))
                return ["status": "step", "session": idToken, "name": "vaultpass.snapshot", "payload": [:]]
            }
            guard r.action == "step", let p = pending else { return ["status": "expired"] }
            pending = nil // one use, including malformed, expired or navigated replies
            guard p.id == r.session, p.tab == r.tab, p.origin == r.origin, p.deadline > now(),
                  let reply = r.reply, reply["status"]?.string == "ok", let json = reply["snapshot"]?.object,
                  let snapshot = SafariPageSnapshot(json: json), Self.sameOrigin(snapshot.scriptOrigin, p.origin) else {
                return ["status": "expired"]
            }
            let login = try await vault.credential(record: p.item)
            var values: [String: String] = [:]
            if p.code {
                guard let seed = login.totp else { return ["status": "empty"] }
                values["one-time-code"] = try await GenerateTOTPCodeUseCaseImpl(crypto: VaultPassCryptoServiceImpl()).execute(seed: seed, at: Date()).digits
            } else {
                values["username"] = login.username; values["current-password"] = login.password
            }
            guard case .fill(let assignments) = SafariPageAnalysis.plan(values: values, snapshot: snapshot) else {
                return ["status": "empty"]
            }
            let command = SafariFillCommand(document: snapshot.document, sequence: snapshot.sequence, assignments: assignments)
            return ["status": "deliver", "name": "vaultpass.fill", "payload": command.payload.mapValues(\.foundation)]
        } catch {
            await lock(); return ["status": "openApp"]
        }
    }
    private static func sameOrigin(_ url: String, _ origin: String) -> Bool { WebVaultRequest.origin(url) == origin }
}
