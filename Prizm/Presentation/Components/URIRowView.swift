import SwiftUI
import AppKit

struct URIRowView: View {
    let uri: String
    let itemId: String
    let onCopy: (String) -> Void
    /// Overrides the injected opener (tests, previews).
    private let openerOverride: (any LoginLinkOpening)?
    @Environment(\.loginLinkOpener) private var injectedOpener
    @State private var message: String?

    private let kind: LoginLink
    private let isServer: Bool

    init(uri: String, itemId: String, onCopy: @escaping (String) -> Void,
         opener: (any LoginLinkOpening)? = nil) {
        self.uri = uri
        self.itemId = itemId
        self.onCopy = onCopy
        self.openerOverride = opener
        self.kind = LoginLink.classify(uri)
        self.isServer = LoginLink.isNetworkAddress(uri)
    }

    private var opener: (any LoginLinkOpening)? { openerOverride ?? injectedOpener }

    private var label: String {
        switch kind {
        case .rejected: "Link"
        case .web: "Website"
        case .deepLink: isServer ? "Server" : "App link"
        case .mobileApp: "App link"
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.headerGap) {
            // Open sits on the row next to Copy, as a link button, instead of a small button below.
            HStack(alignment: .lastTextBaseline, spacing: Spacing.headerGap) {
            FieldRowView(label: label, value: uri, itemId: itemId, onCopy: onCopy)
            Button {
                // App and server links ask first, showing the full address (LoginLinkOpener).
                message = opener?.open(uri)
                if let message {
                    NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested,
                        userInfo: [.announcement: message, .priority: NSAccessibilityPriorityLevel.high.rawValue])
                }
            } label: {
                Image(systemName: "arrow.up.right.square").foregroundStyle(AccentStyle.text)
            }
                .buttonStyle(.borderless)
                .help("Open")
                .disabled(kind == .mobileApp || kind == .rejected || opener == nil)
                .accessibilityLabel("Open \(label.lowercased())")
            }
            if isServer {
                Text("Opens in the app registered for this address after you confirm. Never used for AutoFill.")
                    .font(Typography.fieldLabel).foregroundStyle(.secondary)
            }
            if kind == .rejected {
                Text("This link cannot be opened because its format or scheme is not supported.")
                    .font(Typography.fieldLabel).foregroundStyle(.secondary)
            }
            if kind == .mobileApp {
                Text("This iOS or Android app identifier cannot be opened on macOS.")
                    .font(Typography.fieldLabel).foregroundStyle(.secondary)
            }
            if let message {
                InlineNotice(message: message, isError: true)
            }
        }
        .onChange(of: itemId) { _, _ in message = nil }
        .onChange(of: uri) { _, _ in message = nil }
    }
}

// MARK: - Injection

nonisolated private struct LoginLinkOpenerKey: EnvironmentKey {
    // Computed, so no shared stored default has to be Sendable.
    static var defaultValue: (any LoginLinkOpening)? { nil }
}

extension EnvironmentValues {
    /// Opens stored website and app links; injected by the App layer (Data-layer implementation).
    var loginLinkOpener: (any LoginLinkOpening)? {
        get { self[LoginLinkOpenerKey.self] }
        set { self[LoginLinkOpenerKey.self] = newValue }
    }
}
