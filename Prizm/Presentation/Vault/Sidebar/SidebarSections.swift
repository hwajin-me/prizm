import SwiftUI

// MARK: - Hideable categories

/// One sidebar category that Settings > Appearance > Sidebar can hide, in sidebar order.
struct SidebarCategoryOption: Identifiable, Equatable {
    /// `HiddenSidebarCategories` key.
    let key: String
    let title: String
    let symbol: String
    var id: String { key }

    static var all: [SidebarCategoryOption] {
        [SidebarCategoryOption(key: HiddenSidebarCategories.favorites, title: "Favorites", symbol: "star"),
         SidebarCategoryOption(key: HiddenSidebarCategories.verificationCodes, title: "Codes", symbol: "clock"),
         SidebarCategoryOption(key: HiddenSidebarCategories.securityCheck, title: "Security Check", symbol: "checkmark.shield")]
            + ItemType.allCases.compactMap { type in
                HiddenSidebarCategories.key(for: .type(type))
                    .map { SidebarCategoryOption(key: $0, title: type.displayName, symbol: type.sfSymbol) }
            }
            + ItemTemplate.allCases.compactMap { template in
                HiddenSidebarCategories.key(for: .template(template))
                    .map { SidebarCategoryOption(key: $0, title: template.title, symbol: template.symbol) }
            }
            + [SidebarCategoryOption(key: HiddenSidebarCategories.tags, title: "Tags", symbol: "tag")]
    }
}

// MARK: - Row label and count

/// A sidebar label whose symbol sits in a fixed column, so names line up whatever the symbol's
/// natural width ("key", "creditcard", "building.2").
struct SidebarLabel: View {
    let title: String
    let symbol: String

    init(_ title: String, systemImage symbol: String) {
        self.title = title
        self.symbol = symbol
    }

    var body: some View {
        Label {
            Text(title)
        } icon: {
            Image(systemName: symbol)
                .frame(width: ControlMetrics.sidebarSymbolWidth)
        }
    }
}

extension View {
    /// Item count at the trailing edge: secondary, monospaced digits so counts line up, none
    /// for zero (like Mail).
    func sidebarCount(_ count: Int) -> some View {
        badge(count > 0 ? Text(count, format: .number).monospacedDigit().foregroundStyle(.secondary) : nil)
    }
}

/// A quiet line in place of rows ("No Folders"), its text in the label column.
struct SidebarPlaceholder<Accessory: View>: View {
    let text: String
    let accessory: Accessory

    init(_ text: String, @ViewBuilder accessory: () -> Accessory) {
        self.text = text
        self.accessory = accessory()
    }

    var body: some View {
        HStack(spacing: Spacing.headerGap) {
            Label {
                Text(text).foregroundStyle(.secondary)
            } icon: {
                Color.clear.frame(width: ControlMetrics.sidebarSymbolWidth)
            }
            Spacer(minLength: Spacing.headerGap)
            accessory
        }
        .selectionDisabled()
    }
}

extension SidebarPlaceholder where Accessory == EmptyView {
    init(_ text: String) {
        self.text = text
        accessory = EmptyView()
    }
}

/// Sidebar names for templates: the country moves out of the title (into help and VoiceOver),
/// so "My Number Card (Japan)" does not truncate in a narrow sidebar.
enum SidebarTemplateTitle {
    static func short(_ template: ItemTemplate) -> String {
        switch template {
        case .jpMyNumberCard: "My Number Card"
        case .jpResidenceCard: "Residence Card"
        case .jpDriversLicense: "Driver's License JP"
        case .krDriversLicense: "Driver's License KR"
        case .krResidentRegistrationCard: "Resident Card KR"
        default: template.title
        }
    }
}

// MARK: - Section header with an add button

/// A section title with a "+" that shows while the pointer is over the header or the button has
/// keyboard focus, like Finder's sidebar. Invisible, it stays in the accessibility tree and
/// clickable (clear, not removed), so VoiceOver and keyboard users always reach it.
struct SidebarSectionHeader: View {
    let title: String
    let addLabel: String
    var addHelp: String? = nil
    let onAdd: () -> Void

    @State private var isHovered = false
    @FocusState private var addFocused: Bool

    var body: some View {
        HStack {
            Text(title).accessibilityAddTraits(.isHeader)
            Spacer()
            Button(action: onAdd) {
                Label(addLabel, systemImage: "plus")
                    .labelStyle(.iconOnly)
                    .foregroundStyle(isHovered || addFocused ? AnyShapeStyle(HierarchicalShapeStyle.secondary) : AnyShapeStyle(Color.clear))
            }
            .buttonStyle(.borderless)
            .focused($addFocused)
            .accessibilityLabel(addLabel)
            .help(addHelp ?? addLabel)
            .vaultMutationControl()
        }
        .contentShape(Rectangle())
        .onHover { isHovered = $0 }
    }
}

// MARK: - Tags

/// One tag; tags nested with "/" open like folders.
struct SidebarTagRow: View {
    let node: ItemTagNode
    @Binding var expandedIDs: Set<String>

    var body: some View {
        if node.children.isEmpty {
            label
        } else {
            DisclosureGroup(isExpanded: Binding(
                get: { expandedIDs.contains(node.id) },
                set: { if $0 { expandedIDs.insert(node.id) } else { expandedIDs.remove(node.id) } }
            )) {
                ForEach(node.children) { SidebarTagRow(node: $0, expandedIDs: $expandedIDs) }
            } label: {
                label
            }
        }
    }

    private var label: some View {
        SidebarLabel(node.name, systemImage: "tag")
            .sidebarCount(node.count)
            .tag(SidebarSelection.tag(node.path))
            .help(node.path)
            .accessibilityLabel("Tag \(node.path)")
    }
}

// MARK: - Sends

/// The rows of the Sends section. Creating a Send lives in the section header's "+" and context
/// menu, so expanding the section only reveals rows, never a button popping in.
struct SidebarSendRows: View {
    @ObservedObject var list: SendListViewModel
    /// Offline, or never synced (a new or fixture vault): a failed load says nothing, as there
    /// is nothing the user can do about it then.
    var quietErrors = false
    let onCreate: () -> Void
    let onEdit: (TextSend) -> Void
    let onDelete: (TextSend) -> Void

    var body: some View {
        if list.isLoading && list.sends.isEmpty {
            HStack(spacing: Spacing.headerGap) {
                ProgressView().controlSize(.small)
                Text("Loading Sends…").font(Typography.listSubtitle)
            }
            .accessibilityElement(children: .combine)
            .selectionDisabled()
        }
        ForEach(list.sends) { send in
            SidebarSendRow(send: send) { onEdit(send) }
                .contextMenu {
                    Button("Copy Link") { list.copyLink(send) }
                    Button("Edit Send…") { onEdit(send) }
                        .vaultMutationControl()
                    Button("Delete Send", role: .destructive) { onDelete(send) }
                        .vaultMutationControl()
                }
        }
        if !list.isLoading, list.sends.isEmpty, list.unreadableCount == 0, list.errorMessage == nil || quietErrors {
            // A quiet empty row with the way forward, not a header with nothing under it.
            // New Send is the section header's + and the toolbar button; a second button here
            // crowded the row until "No Sends" was cut off.
            SidebarPlaceholder("No Sends") { EmptyView() }
        }
        if list.unreadableCount > 0 {
            Label("\(list.unreadableCount) Send(s) could not be read", systemImage: "exclamationmark.triangle")
                .font(Typography.listSubtitle)
                .foregroundStyle(.secondary)
                .help("These Sends were made with a key this vault cannot open, or their data is damaged. Manage them in the Bitwarden web vault.")
                .selectionDisabled()
        }
        if let message = list.errorMessage, !quietErrors {
            // Secondary text and a small symbol: the sidebar is no place for red error text.
            Label {
                Text("Sends unavailable").foregroundStyle(.secondary)
            } icon: {
                Image(systemName: "exclamationmark.triangle")
                    .imageScale(.small)
                    .foregroundStyle(.secondary)
                    .frame(width: ControlMetrics.sidebarSymbolWidth)
            }
            .help(message)
            .accessibilityValue(message)
            .accessibilityAction(named: "Retry") { Task { await list.refresh() } }
            .contextMenu {
                Button("Retry") { Task { await list.refresh() } }
            }
            .selectionDisabled()
        }
    }
}

private struct SidebarSendRow: View {
    let send: TextSend
    let onOpen: () -> Void

    private var details: [String] {
        var parts: [String] = []
        if send.kind == .file, let size = send.fileSize { parts.append(size) }
        if send.disabled { parts.append("Disabled") }
        if let expiration = send.expirationDate, expiration <= Date() { parts.append("Expired") }
        if let max = send.maxAccessCount, send.accessCount >= max { parts.append("Access limit reached") }
        if send.hasPassword { parts.append("Password") }
        return parts
    }

    var body: some View {
        Button(action: onOpen) {
            HStack(spacing: Spacing.itemRowGap) {
                Label(send.name, systemImage: send.kind == .file ? "doc" : "text.alignleft")
                    .lineLimit(1)
                Spacer(minLength: Spacing.none)
                if send.hasPassword {
                    Image(systemName: "lock").imageScale(.small).foregroundStyle(.secondary).accessibilityHidden(true)
                }
                if send.disabled {
                    Image(systemName: "pause.circle").imageScale(.small).foregroundStyle(.secondary).accessibilityHidden(true)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(details.joined(separator: " · "))
        .accessibilityLabel("\(send.kind == .file ? "File" : "Text") Send \(send.name)")
        .accessibilityValue(details.joined(separator: ", "))
        .accessibilityHint("Opens the Send to edit it")
    }
}
