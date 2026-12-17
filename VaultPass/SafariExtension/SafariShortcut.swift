import Foundation

/// ⌘\ in a page (1Password's shortcut, vaultpass-page.js "Keyboard shortcut"): fill the login the
/// popover would put on top, or open the popover when that choice is not clear.
///
/// The fill itself is the inline menu's (`SafariPopoverModel.shortcut`): the app's listing
/// grant, Safari's current origin and a plan on a fresh page reading, as from the popover.
/// This type only decides which row, so a keystroke never picks between equals for the user.
nonisolated enum SafariShortcut {
    /// What the decision needs to know about each listed row, in the app's order.
    nonisolated struct Candidate: Equatable, Sendable {
        /// Saved for another subdomain of the site: the popover never preselects it either.
        var sibling = false
        /// The app put it first for a reason: the login last used here, or the account a
        /// "Sign in with" step is waiting for.
        var marked = false
    }

    nonisolated enum Decision: Equatable, Sendable {
        /// Fill the row at this index of the candidates.
        case fill(Int)
        /// Open the popover and let the user choose.
        case choose
    }

    /// `hiddenRows`: rows the inline path cannot fill (a "Sign in with" login presses a button
    /// the popover explains first). They still count as matches, so they make the choice open.
    static func decide(_ candidates: [Candidate], hiddenRows: Int = 0) -> Decision {
        guard hiddenRows == 0, let first = candidates.first, !first.sibling else { return .choose }
        if first.marked { return .fill(0) }
        // Unmarked: only the one login saved for this exact site is clear enough.
        return candidates.count(where: { !$0.sibling }) == 1 ? .fill(0) : .choose
    }
}
