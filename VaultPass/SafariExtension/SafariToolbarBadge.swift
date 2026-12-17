import Foundation
import os

/// The number on VaultPass's toolbar button: how many logins are saved for the active tab's site,
/// as the popover would list them.
///
/// Cheap by design: Safari validates the toolbar item on every tab switch and navigation, so
/// a site's count is kept for `lifetime` and one request per site runs at a time. The app
/// answers from its cached listing (`SafariFillSession.matchCount`) with a number only: no
/// name, no grant. Locked, unreachable or plain HTTP shows nothing, and the app's vault
/// signal (lock, unlock, account switch) drops every kept count at once.
@MainActor
final class SafariToolbarBadge {
    nonisolated enum Answer: Equatable, Sendable {
        case count(Int)
        case locked
        case unavailable
    }

    struct Dependencies {
        /// One app request for a top page origin.
        var ask: @MainActor (_ origin: String) async -> Answer
        var now: @MainActor () -> ContinuousClock.Instant = { .now }
        /// Long enough that switching between a few tabs asks nothing, short enough that a
        /// login saved meanwhile shows up soon.
        var lifetime: Duration = .seconds(30)
    }

    /// Sites kept at most; the oldest half goes when the bound is reached.
    static let maxKept = 64

    private let dependencies: Dependencies
    private var kept: [String: (answer: Answer, at: ContinuousClock.Instant)] = [:]
    private var running: [String: Task<Answer, Never>] = [:]
    /// Changed by `clear()`: an answer asked for before a lock is neither kept nor shown.
    private var epoch: UInt64 = 0
    /// Requests sent to the app so far; tests check that kept counts are reused.
    private(set) var asked = 0

    init(_ dependencies: Dependencies) {
        self.dependencies = dependencies
    }

    /// The text for a count: nothing for none, and a short cap so the badge stays one glyph wide.
    nonisolated static func text(_ answer: Answer) -> String? {
        guard case .count(let count) = answer, count > 0 else { return nil }
        return count > 99 ? "99+" : String(count)
    }

    /// Badge text for the active tab's top page origin (`SafariPageInfo.origin`). HTTPS only:
    /// the popover lists no login for a plain HTTP page outside this Mac.
    func text(origin: String?) async -> String? {
        guard let origin, origin.hasPrefix("https://") else { return nil }
        let start = epoch
        if let known = kept[origin], dependencies.now() - known.at < dependencies.lifetime { return Self.text(known.answer) }
        let task: Task<Answer, Never>
        if let current = running[origin] {
            task = current
        } else {
            let ask = dependencies.ask
            task = Task { await ask(origin) }
            running[origin] = task
            asked += 1
        }
        let answer = await task.value
        guard epoch == start else { return nil }
        running[origin] = nil
        if kept.count >= Self.maxKept {
            let oldest = kept.sorted { $0.value.at < $1.value.at }.prefix(Self.maxKept / 2).map(\.key)
            for key in oldest { kept[key] = nil }
        }
        kept[origin] = (answer, dependencies.now())
        return Self.text(answer)
    }

    /// The vault locked, unlocked or switched accounts: every kept count is stale.
    func clear() {
        epoch &+= 1
        kept.removeAll()
        running.removeAll()
    }

    /// The app's answer to `count`, read into an `Answer`. Transport failures (VaultPass not
    /// running, or not trusted) show no badge and are logged by type only.
    static func ask(_ app: SafariAppClient, origin: String, log: Logger) async -> Answer {
        let message: [String: SafariJSON] = [
            "action": .string("count"), "kind": .string("login"), "origin": .string(origin), "topOrigin": .string(origin),
            "confirmHTTP": .bool(false), "confirmFrame": .bool(false),
        ]
        do {
            let reply = try await app.request(message)
            switch reply["status"]?.string {
            case "ok":
                guard let number = reply["count"]?.number, let count = Int(exactly: number), count >= 0 else { return .unavailable }
                return .count(count)
            case "locked":
                return .locked
            default:
                return .unavailable
            }
        } catch {
            log.info("Toolbar badge count unavailable: \(String(describing: type(of: error)), privacy: .public)")
            return .unavailable
        }
    }
}
