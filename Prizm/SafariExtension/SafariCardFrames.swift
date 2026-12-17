import Foundation

/// Reaching the scripts of every frame. Card forms of most shops live in a payment provider's
/// cross-origin frame (Stripe, Adyen, Toss, PortOne…), so card fills need sub-frames.
@MainActor
protocol SafariFrameChannel: SafariPageChannel {
    /// Sends `name` to the scripts of every frame of the tab's top page and gathers the replies
    /// that arrive within `window` (top frame included). The tab must still be at
    /// `expectedOrigin` (Safari's report) when the message is dispatched.
    /// Collects replies from every frame until `expected` have answered or `window` ends,
    /// whichever comes first: a frame that never answers costs at most the window.
    func broadcast(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
                   expectedOrigin: String, window: Duration, expected: Int) async throws -> [[String: SafariJSON]]
    /// Like `send`, but accepts the reply of whichever frame owns the document token named in
    /// `payload`; every other frame stays silent.
    func sendToDocument(_ name: String, _ payload: [String: SafariJSON], to tab: SafariTabID,
                        expectedOrigin: String, timeout: Duration) async throws -> [String: SafariJSON]
}

/// Which sub-frames may receive card fields.
///
/// Trust: Safari reports only the top page's URL to native code. A frame's origin and its
/// ancestors come from `location.origin` / `location.ancestorOrigins` read in the content
/// script's isolated world, which page scripts cannot change. A compromised web content
/// process could lie about them; that residual assumption is documented in design.md, and
/// it is why frames get card fields only, after the user confirmed the frame by name.
nonisolated enum SafariCardFrames {
    struct Candidate: Equatable, Sendable {
        /// The frame's own origin (script-reported, see above).
        let origin: String
        /// The origin of the frame embedded directly in the top page that contains it.
        let embedder: String
        let snapshot: SafariPageSnapshot
    }

    /// Sub-frames that are HTTPS, belong to this top page, are bound to exactly one visible
    /// iframe at every level up to the top page, and show at least one usable card field.
    ///
    /// Binding: scripts cannot name the iframe element they run in, and no message may pass
    /// between frames through the page. So each frame's own report (origin, ancestor origins,
    /// viewport size) must match exactly one iframe measured by its parent's script (source
    /// origin and content-box size). A second matching iframe anywhere at that level, such as
    /// a hidden same-origin, same-size sibling, makes the frame ambiguous and it is not offered.
    static func candidates(top: SafariPageSnapshot, topOrigin: String, frames: [SafariPageSnapshot]) -> [Candidate] {
        boundFrames(top: top, topOrigin: topOrigin, frames: frames).filter { candidate in
            SafariPageAnalysis.entries(candidate.snapshot).contains { $0.key?.hasPrefix("cc-") == true }
        }
    }

    /// Every HTTPS sub-frame of this top page that is bound to exactly one visible iframe at
    /// every level (see `candidates`), whatever it shows. Callers pick by content.
    static func boundFrames(top: SafariPageSnapshot, topOrigin: String, frames: [SafariPageSnapshot]) -> [Candidate] {
        let subframes = frames.filter { !$0.isTop && $0.ancestorOrigins.last == topOrigin }
        return subframes.compactMap { frame in
            guard isHTTPSOrigin(frame.scriptOrigin), bound(frame, top: top, topOrigin: topOrigin, frames: subframes, depth: 0) else { return nil }
            let chain = frame.ancestorOrigins
            let embedder = chain.count >= 2 ? chain[chain.count - 2] : frame.scriptOrigin
            return Candidate(origin: frame.scriptOrigin, embedder: embedder, snapshot: frame)
        }
    }

    /// Nesting deeper than this is not followed (payment widgets use one or two levels).
    static let maxDepth = 4

    private static func bound(_ frame: SafariPageSnapshot, top: SafariPageSnapshot, topOrigin: String,
                              frames: [SafariPageSnapshot], depth: Int) -> Bool {
        guard depth < maxDepth, let parentOrigin = frame.ancestorOrigins.first else { return false }
        let parents: [SafariPageSnapshot]
        if frame.ancestorOrigins.count == 1 {
            guard parentOrigin == topOrigin else { return false }
            parents = [top]
        } else {
            // Possible parents: frames of the parent's origin whose own chain is this one's rest.
            let rest = Array(frame.ancestorOrigins.dropFirst())
            parents = frames.filter { $0.scriptOrigin == parentOrigin && $0.ancestorOrigins == rest }
        }
        var matches: [(parent: SafariPageSnapshot, element: SafariFrameSnapshot)] = []
        for parent in parents {
            for element in parent.frames where element.srcOrigin == frame.scriptOrigin && sameSize(element, frame.viewport) {
                matches.append((parent, element))
            }
        }
        guard matches.count == 1, let match = matches.first,
              SafariPageAnalysis.visible(match.element.rect, match.element.visibility, viewport: match.parent.viewport) else { return false }
        return match.parent.isTop || bound(match.parent, top: top, topOrigin: topOrigin, frames: frames, depth: depth + 1)
    }

    /// Viewports are whole CSS pixels; a measured content box may be fractional.
    static func sameSize(_ element: SafariFrameSnapshot, _ viewport: SafariRect) -> Bool {
        element.contentWidth >= 0 && element.contentHeight >= 0
            && abs(element.contentWidth - viewport.width) <= 1 && abs(element.contentHeight - viewport.height) <= 1
    }

    /// "https://host[:port]" with nothing else.
    static func isHTTPSOrigin(_ value: String) -> Bool {
        guard let parts = URLComponents(string: value), parts.scheme == "https", let host = parts.host, !host.isEmpty,
              parts.path.isEmpty, parts.query == nil, parts.fragment == nil, parts.user == nil else { return false }
        return true
    }
}

/// Sign-in forms inside frames (embedded login widgets, SSO frames).
///
/// A frame of the top page's own origin becomes the fill target by itself when the top page
/// has no login fields: it is the same site. A frame of another origin (an identity
/// provider's sign-in frame) is only ever offered as a choice the user makes by name, and then
/// listed and filled for that frame's own origin: the app matches logins against it with the
/// usual URI rules, so a login saved for the top site never reaches another origin's frame.
nonisolated enum SafariLoginFrames {
    /// What a login fill may put into a frame: no custom fields, which name page-specific boxes.
    static let fieldKeys: Set<String> = ["username", "email", "current-password"]
    /// At most this many other-origin frames are offered.
    static let maxChoices = 3

    struct Found: Equatable, Sendable {
        /// The one same-origin login frame, when exactly one exists.
        var sameOrigin: SafariCardFrames.Candidate?
        /// Other-origin login frames, sorted, offered as "Fill in <host> frame".
        var otherOrigins: [String] = []
    }

    static func hasLoginFields(_ snapshot: SafariPageSnapshot) -> Bool {
        SafariPageAnalysis.entries(snapshot).contains { entry in
            ["username", "current-password"].contains(entry.key ?? "") && SafariPageAnalysis.usable(entry.field, viewport: snapshot.viewport)
        }
    }

    static func candidates(top: SafariPageSnapshot, topOrigin: String, frames: [SafariPageSnapshot]) -> [SafariCardFrames.Candidate] {
        SafariCardFrames.boundFrames(top: top, topOrigin: topOrigin, frames: frames).filter { hasLoginFields($0.snapshot) }
    }

    /// Nothing when the top page itself has login fields: the page's own form comes first.
    static func find(top: SafariPageSnapshot, topOrigin: String, frames: [SafariPageSnapshot]) -> Found {
        guard !hasLoginFields(top) else { return Found() }
        let found = candidates(top: top, topOrigin: topOrigin, frames: frames)
        let same = found.filter { $0.origin == topOrigin }
        let others = Array(Set(found.map(\.origin)).subtracting([topOrigin])).sorted().prefix(maxChoices)
        // Two same-origin login frames: which one the user means is unclear, so neither.
        return Found(sameOrigin: same.count == 1 ? same.first : nil, otherOrigins: Array(others))
    }

    /// "Fill in accounts.example.com frame".
    static func choiceTitle(_ origin: String) -> String {
        "Fill in \(URLComponents(string: origin)?.host ?? origin) frame"
    }

    /// Only the login keys a frame may take.
    static func values(_ values: [String: String]) -> [String: String] {
        values.filter { fieldKeys.contains($0.key) }
    }
}
