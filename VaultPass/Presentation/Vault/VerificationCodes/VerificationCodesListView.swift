import SwiftUI

// MARK: - VerificationCodesListView

/// Middle-column list for the "Verification Codes" sidebar entry (FR-004 to FR-009).
///
/// `list` arrives finished from the view model (filtered, searched, sorted, grouped), so this
/// view never builds rows or compares items itself.
/// One tracker keeps every visible code current; it is restarted when the items change and
/// stopped when the list goes away or the app is hidden or minimized.
struct VerificationCodesListView: View {

    let list: ItemListSnapshot
    @Binding var selection: VaultItem?
    let faviconLoader: FaviconLoader
    var searchQuery: String? = nil
    let onCopy: (String) -> Void
    /// Codes empty state: start a new login, whose editor can scan a setup QR code.
    var onCreateLogin: (() -> Void)?
    /// Opens the Google Authenticator import; nil when read-only or not wired.
    var onImport: (() -> Void)?

    @StateObject private var codes: TOTPCodesViewModel

    init(
        list: ItemListSnapshot,
        selection: Binding<VaultItem?>,
        faviconLoader: FaviconLoader,
        searchQuery: String? = nil,
        makeViewModel: @escaping () -> TOTPCodesViewModel,
        onCreateLogin: (() -> Void)? = nil,
        onImport: (() -> Void)? = nil,
        onCopy: @escaping (String) -> Void
    ) {
        self.onCreateLogin = onCreateLogin
        self.onImport = onImport
        self.list = list
        self._selection = selection
        self.faviconLoader = faviconLoader
        self.searchQuery = searchQuery
        self.onCopy = onCopy
        _codes = StateObject(wrappedValue: makeViewModel())
    }

    /// Rows currently on screen. Only these get codes, so a large vault does not compute codes
    /// for thousands of rows nobody can see.
    @State private var visibleIDs: Set<String> = []
    /// Width of the widest code row, measured once from `codeColumnTemplate`.
    @State private var codeColumnWidth: CGFloat?

    /// Re-prompt items never get a code in the list; the detail pane verifies first. Items in a
    /// collection that hides passwords never get one at all.
    private var trackedItems: [VaultItem] {
        // Looks up the few visible rows; filtering every item on each update was slow.
        visibleIDs.sorted().compactMap { list.rowsByID[$0] }
            .filter { $0.permissions.viewSecrets && $0.item.reprompt == 0 }.map(\.item)
    }

    var body: some View {
        Group {
            if list.items.isEmpty {
                ContentUnavailableView {
                    Label(searchQuery == nil ? "No Codes" : "No Results",
                          systemImage: searchQuery == nil ? "clock" : "magnifyingglass")
                } description: {
                    Text(searchQuery == nil
                        ? "Logins with a one-time code setup key appear here. Scan a setup QR code in a login's editor."
                        : "No codes match your search.")
                } actions: {
                    // The Codes pane has no toolbar of its own (the window toolbar is already
                    // glass), so its controls are these: creating is the primary path, importing
                    // the secondary one.
                    if searchQuery == nil, let onCreateLogin {
                        Button("New Login…", action: onCreateLogin)
                            .modifier(FloatingActionStyle(prominent: true))
                    }
                    if searchQuery == nil, let onImport {
                        Button("Import from Google Authenticator…", action: onImport)
                            .modifier(FloatingActionStyle())
                    }
                }
                .accessibilityIdentifier(AccessibilityID.VerificationCodes.emptyState)
            } else {
                // Clicking a row opens the item in the detail pane (countdown included); the hover
                // copy button on the row copies the code.
                List(selection: $selection) {
                    if list.items.count > Self.letterHeadersFrom {
                        ForEach(list.sections) { section in
                            Section {
                                ForEach(section.rows) { listRow($0) }
                            } header: {
                                Text(section.letter).accessibilityAddTraits(.isHeader)
                            }
                            .listSectionSeparator(.hidden)
                        }
                    } else {
                        // A few codes read best as one flat list; letters only help a long one.
                        ForEach(list.sections.flatMap(\.rows)) { listRow($0) }
                    }
                }
                // The code column is measured once for the whole list, not in every row.
                .background {
                    codeColumnTemplate
                        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { codeColumnWidth = $0 }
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
        .onDisappear { codes.stop() }
        .onAppVisibilityChange { visible in
            if visible { codes.start(items: trackedItems) } else { codes.stop() }
        }
    }

    /// Above this many codes the list gets letter headers.
    static let letterHeadersFrom = 20

    private func listRow(_ row: ItemListRow) -> some View {
        self.row(for: row)
            .tag(row.item)
            .listRowSeparator(.hidden)
            .onAppear { visibleIDs.insert(row.id) }
            .onDisappear { visibleIDs.remove(row.id) }
    }

    @ViewBuilder
    private func row(for row: ItemListRow) -> some View {
        // Icon and name lead; the code sits in a fixed trailing column, so digits line up across
        // rows whatever the name length, with clear room between the two.
        HStack(spacing: Spacing.itemRowGap) {
            VaultItemIcon(row: row, faviconLoader: faviconLoader)
            nameStack(row)
            Spacer(minLength: Spacing.codeNameGap)
            Group {
                if !row.permissions.viewSecrets {
                    Label(ItemPermissions.hiddenSecretsReason, systemImage: "eye.slash")
                        .labelStyle(.iconOnly)
                        .foregroundStyle(.secondary)
                        .help(ItemPermissions.hiddenSecretsReason)
                        .accessibilityLabel("Code hidden: \(ItemPermissions.hiddenSecretsReason.lowercased())")
                } else if row.item.reprompt != 0 {
                    Label("Verify to show", systemImage: "lock")
                        .labelStyle(.iconOnly)
                        .foregroundStyle(.secondary)
                        .help("Select the item and verify your master password to see its code")
                        .accessibilityLabel("Code hidden until you verify your master password")
                } else if codes.states[row.id] == .unavailable {
                    Label("Code unavailable", systemImage: "exclamationmark.triangle")
                        .font(Typography.listSubtitle)
                        .foregroundStyle(.tertiary)
                        .help("The one-time code setup key of this login cannot be read. Edit the login to scan or paste it again.")
                        .accessibilityLabel("Verification code for \(row.name): unavailable")
                        .accessibilityHint("The setup key cannot be read; edit the login to enter it again")
                        .accessibilityIdentifier(AccessibilityID.VerificationCodes.code(row.id))
                } else if let state = codes.states[row.id] {
                    TOTPCodeRowView(itemId: row.id, name: row.name, state: state, showsName: false,
                                    copiesOnTap: false, showsCountdown: true,
                                    currentCopyValue: { await codes.currentCopyValue(for: row.id) }, onCopy: onCopy)
                } else {
                    ProgressView().controlSize(.small).accessibilityLabel("Loading code")
                }
            }
            .frame(width: codeColumnWidth, alignment: .trailing)
        }
        .padding(.vertical, Spacing.small)
        .frame(minHeight: ControlMetrics.listRowMinHeight)
    }

    /// Invisible copy of the widest code row (copy button, "0000 0000" in the code font, ring),
    /// laid out like `TOTPCodeRowView`. It sizes the trailing column, so 8-digit codes never wrap
    /// or meet the ring, at every interface size and in bold for the last seconds.
    private var codeColumnTemplate: some View {
        HStack(spacing: Spacing.itemRowGap) {
            Color.clear.frame(width: ControlMetrics.rowAction, height: 1)
            HStack(spacing: Spacing.itemRowGap) {
                Text(verbatim: "0000 0000")
                    // Same font as the codes it measures (TOTPCodeRowView list digits).
                    .font(Typography.fieldValue.monospacedDigit())
                    .fontWeight(.semibold)
                    .lineLimit(1)
                    .fixedSize()
                Color.clear.frame(width: ControlMetrics.countdownRing, height: 1)
            }
        }
        .padding(.leading, Spacing.headerGap + Spacing.itemRowGap)
        .hidden()
        .accessibilityHidden(true)
    }

    private func nameStack(_ row: ItemListRow) -> some View {
        VStack(alignment: .leading, spacing: Spacing.itemRowTextGap) {
            Text(row.name).font(Typography.listTitle).lineLimit(1)
                // UI tests find the row by its name, as before the code moved to its own column.
                .accessibilityIdentifier(AccessibilityID.VerificationCodes.row(row.id))
            if let subtitle = row.subtitle, !subtitle.isEmpty {
                Text(subtitle).font(Typography.listSubtitle).foregroundStyle(.secondary).lineLimit(1)
            }
        }
    }
}
