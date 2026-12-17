#if canImport(AppKit)
import AppKit
#endif
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Field values

/// What a detail row hands to a drag into another app.
nonisolated struct FieldDragPayload: Equatable, Sendable {
    let text: String
    /// Passwords and one-time codes: marked concealed, like when copied.
    let concealed: Bool
}

/// Which values may leave the app by drag: exactly those that may be copied, under the same rules.
///
/// - Security goal: drag must not be a way around "hide passwords" or re-prompt. A concealed
///   value the collection hides never drags (nothing reveals it); a re-prompt item's secrets
///   (passwords, codes, notes) drag only after the master password was verified.
/// - Intentionally NOT done: the drag pasteboard is not cleared afterwards. It is overwritten by
///   the next drag; clipboard managers watch the general pasteboard, not it, and the value is
///   marked concealed (nspasteboard.org) in case one does.
nonisolated enum FieldDragPolicy {
    static func payload(value: String?, isMasked: Bool, isSecret: Bool, hiddenByPolicy: Bool,
                        repromptLocked: Bool, canCopy: Bool) -> FieldDragPayload? {
        guard canCopy, let value, !value.isEmpty else { return nil }
        if hiddenByPolicy && isMasked { return nil }
        if repromptLocked && isSecret { return nil }
        return FieldDragPayload(text: value, concealed: isMasked)
    }

    /// Plain text for every app; a concealed value also carries the nspasteboard.org marker.
    static func provider(for payload: FieldDragPayload) -> NSItemProvider {
        let provider = NSItemProvider(object: payload.text as NSString)
        if payload.concealed {
            provider.registerDataRepresentation(forTypeIdentifier: VaultBrowserViewModel.concealedType.rawValue,
                                                visibility: .all) { completion in
                // Only the marker's presence matters to consumers.
                completion(Data(), nil)
                return nil
            }
        }
        return provider
    }
}

private struct FieldDragModifier: ViewModifier {
    let payload: FieldDragPayload?

    @ViewBuilder
    func body(content: Content) -> some View {
        if let payload {
            content.onDrag { FieldDragPolicy.provider(for: payload) }
        } else {
            content
        }
    }
}

extension View {
    /// Lets the value be dragged into other apps; no drag when `payload` is nil.
    func fieldDrag(_ payload: FieldDragPayload?) -> some View {
        modifier(FieldDragModifier(payload: payload))
    }
}

// MARK: - List rows

/// Dragging a list row: to a sidebar folder it carries item IDs, as before; to another app it
/// carries the item's website.
nonisolated enum ItemDragPolicy {
    /// The first website a browser can open: http(s), or a bare host taken as HTTPS (the same
    /// reading AutoFill matching uses). App and other schemes are skipped.
    static func websiteURL(uris: [String]) -> URL? {
        for text in uris {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, !trimmed.contains(" ") else { continue }
            if let url = URL(string: trimmed), let scheme = url.scheme?.lowercased() {
                if scheme == "http" || scheme == "https", url.host?.isEmpty == false { return url }
                continue
            }
            if trimmed.contains("."), let url = URL(string: "https://" + trimmed), url.host?.isEmpty == false {
                return url
            }
        }
        return nil
    }

    static func websiteURL(for item: VaultItem) -> URL? {
        guard case .login(let login) = item.content else { return nil }
        return websiteURL(uris: login.uris.map(\.uri))
    }

    /// IDs as text for drops inside VaultPass (sidebar folders read `String`), registered for this
    /// process only; the website as a URL for every app. Without a website, IDs only.
    static func provider(itemIDs: [String], website: URL?) -> NSItemProvider {
        let provider = NSItemProvider()
        let ids = Data(itemIDs.joined(separator: "\n").utf8)
        provider.registerDataRepresentation(forTypeIdentifier: UTType.utf8PlainText.identifier,
                                            visibility: .ownProcess) { completion in
            completion(ids, nil)
            return nil
        }
        if let website {
            // As `public.url` only: an NSURL object would also offer plain text, which in-app
            // drops could read instead of the IDs.
            let bytes = website.dataRepresentation
            provider.registerDataRepresentation(forTypeIdentifier: UTType.url.identifier, visibility: .all) { completion in
                completion(bytes, nil)
                return nil
            }
        }
        return provider
    }
}
