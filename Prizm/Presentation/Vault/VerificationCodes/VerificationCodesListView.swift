import SwiftUI

// MARK: - VerificationCodesListView

/// Middle-column list for the "Verification Codes" sidebar entry (FR-004 to FR-009).
///
/// `items` arrive already filtered, searched, and sorted alphabetically by the repository.
/// One tracker keeps every visible code current; it is restarted when the items change and
/// stopped when the list goes away or the app is hidden or minimized.
struct VerificationCodesListView: View {

    let items: [VaultItem]
    @Binding var selection: VaultItem?
    let faviconLoader: FaviconLoader
    var searchQuery: String? = nil
    let onCopy: (String) -> Void
    /// Codes empty state: start a new login, whose editor can scan a setup QR code.
    var onCreateLogin: (() -> Void)?
    /// Opens the Google Authenticator import; nil when read-only or not wired.
    var onImport: (() -> Void)?
    /// Collections decide which codes may be shown ("hide passwords" covers codes too).
    var collections: [OrgCollection] = []
    var organizations: [Organization] = []
    /// Shared with the regular list, which has already built the rows of these items.
    var rowCache = ItemListRowCache()

    @StateObject private var codes: TOTPCodesViewModel

    init(
        items: [VaultItem],
        selection: Binding<VaultItem?>,
        faviconLoader: FaviconLoader,
        searchQuery: String? = nil,
        makeViewModel: @escaping () -> TOTPCodesViewModel,
        onCreateLogin: (() -> Void)? = nil,
        onImport: (() -> Void)? = nil,
        collections: [OrgCollection] = [],
        organizations: [Organization] = [],
        rowCache: ItemListRowCache = ItemListRowCache(),
        onCopy: @escaping (String) -> Void
    ) {
        self.onCreateLogin = onCreateLogin
        self.onImport = onImport
        self.collections = collections
        self.organizations = organizations
        self.rowCache = rowCache
        self.items = items
        self._selection = selection
        self.faviconLoader = faviconLoader
        self.searchQuery = searchQuery
        self.onCopy = onCopy
        _codes = StateObject(wrappedValue: makeViewModel())
    }

    /// Alphabetical letter sections, like the regular item list. `items` is already sorted by
    /// name, so grouping keeps the order inside each section.
    @State private var sections: [ItemListSection] = []
    /// Rows currently on screen. Only these get codes, so a large vault does not compute codes
    /// for thousands of rows nobody can see.
    @State private var visibleIDs: Set<String> = []
    /// Items whose collection hides passwords; computed with the sections, not per body.
    @State private var hiddenIDs: Set<String> = []
    @State private var itemsByID: [String: VaultItem] = [:]

    /// Re-prompt items never get a code in the list; the detail pane verifies first. Items in a
    /// collection that hides passwords never get one at all.
    private var trackedItems: [VaultItem] {
        // Looks up the few visible rows; filtering every item on each update was slow.
        visibleIDs.subtracting(hiddenIDs).sorted().compactMap { itemsByID[$0] }.filter { $0.reprompt == 0 }
    }

    var body: some View {
        content
            .onChange(of: items, initial: true) { _, _ in rebuild() }
            .onChange(of: collections) { _, _ in rebuild() }
            .onChange(of: searchQuery) { _, _ in rebuild() }
    }

    private func rebuild() {
        // While searching, `items` arrive ranked by the vault search; keep that order.
        itemsByID = Dictionary(items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        rowCache.prepare(collections: collections, configurationRevision: FieldIntegrations.revision, itemCount: items.count)
        sections = searchQuery == nil
            ? ItemListBuilder.sections(for: items, organizations: organizations, collections: collections, cache: rowCache)
            : ItemListBuilder.resultSections(for: items, organizations: organizations, filter: .all,
                                             collections: collections, matches: [:], cache: rowCache)
        hiddenIDs = Set(sections.flatMap(\.rows).filter { !$0.permissions.viewSecrets }.map(\.id))
    }

    private var content: some View {
        Group {
            if items.isEmpty {
                ContentUnavailableView {
                    Label(searchQuery == nil ? "No Codes" : "No Results",
                          systemImage: searchQuery == nil ? "clock" : "magnifyingglass")
                } description: {
                    Text(searchQuery == nil
                        ? "Logins with a one-time code setup key appear here. Scan a setup QR code in a login's editor."
                        : "No codes match your search.")
                } actions: {
                    if searchQuery == nil, let onCreateLogin {
                        Button("New Login…", action: onCreateLogin)
                    }
                    if searchQuery == nil, let onImport {
                        Button("Import from Google Authenticator…", action: onImport)
                    }
                }
                .accessibilityIdentifier(AccessibilityID.VerificationCodes.emptyState)
            } else {
                // Clicking a row opens the item in the detail pane (countdown included); the hover
                // copy button on the row copies the code.
                List(selection: $selection) {
                    ForEach(sections) { section in
                        Section {
                            ForEach(section.rows) { row in
                                self.row(for: row)
                                    .tag(row.item)
                                    .listRowSeparator(.hidden)
                                    .onAppear { visibleIDs.insert(row.id) }
                                    .onDisappear { visibleIDs.remove(row.id) }
                            }
                        } header: {
                            Text(section.letter).accessibilityAddTraits(.isHeader)
                        }
                        .listSectionSeparator(.hidden)
                    }
                }
                .listStyle(.inset)
                .environment(\.defaultMinListRowHeight, ControlMetrics.listRowMinHeight)
                .scrollEdgeEffectStyle(.soft, for: .top)
                .accessibilityIdentifier(AccessibilityID.VerificationCodes.list)
            }
        }
        .task(id: trackedItems) {
            // Scrolling changes the visible set many times a second; settle first.
            do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
            codes.setVisible(AppVisibility.isAnyWindowVisible, items: trackedItems)
        }
        .toolbar {
            if let onImport {
                ToolbarItem {
                    Button("Import from Google Authenticator…", systemImage: "square.and.arrow.down", action: onImport)
                        .help("Import accounts from a Google Authenticator export")
                }
            }
        }
        .onDisappear { codes.stop() }
        .onAppVisibilityChange { visible in
            if visible { codes.start(items: trackedItems) } else { codes.stop() }
        }
    }

    @ViewBuilder
    private func row(for row: ItemListRow) -> some View {
        HStack(spacing: Spacing.itemRowGap) {
            VaultItemIcon(row: row, faviconLoader: faviconLoader)
            if !row.permissions.viewSecrets {
                nameStack(row)
                Spacer(minLength: Spacing.headerGap)
                Label(ItemPermissions.hiddenSecretsReason, systemImage: "eye.slash")
                    .labelStyle(.iconOnly)
                    .foregroundStyle(.secondary)
                    .help(ItemPermissions.hiddenSecretsReason)
                    .accessibilityLabel("Code hidden: \(ItemPermissions.hiddenSecretsReason.lowercased())")
            } else if row.item.reprompt != 0 {
                nameStack(row)
                Spacer(minLength: Spacing.headerGap)
                Label("Verify to show", systemImage: "lock")
                    .labelStyle(.iconOnly)
                    .foregroundStyle(.secondary)
                    .help("Select the item and verify your master password to see its code")
                    .accessibilityLabel("Code hidden until you verify your master password")
            } else if let state = codes.states[row.id] {
                TOTPCodeRowView(itemId: row.id, name: row.name, state: state, showsName: true,
                                subtitle: row.subtitle, copiesOnTap: false, showsCountdown: true, onCopy: onCopy)
            } else {
                nameStack(row)
                Spacer(minLength: Spacing.headerGap)
                ProgressView().controlSize(.small).accessibilityLabel("Loading code")
            }
        }
        .padding(.vertical, Spacing.small)
    }

    private func nameStack(_ row: ItemListRow) -> some View {
        VStack(alignment: .leading, spacing: Spacing.itemRowTextGap) {
            Text(row.name).font(Typography.listTitle).lineLimit(1)
            if let subtitle = row.subtitle, !subtitle.isEmpty {
                Text(subtitle).font(Typography.listSubtitle).foregroundStyle(.secondary).lineLimit(1)
            }
        }
    }
}
