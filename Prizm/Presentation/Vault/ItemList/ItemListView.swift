import SwiftUI

// MARK: - ItemListView

/// Middle-column list of vault items for the current sidebar category (FR-040).
///
/// Rows arrive precomputed and grouped (`VaultBrowserViewModel.listSections`), so the body
/// only lays them out. Selection is a set of IDs: one selected row drives the detail pane,
/// several enable the bulk actions (favorite, move to folder, Trash).
///
/// Keyboard: arrows move (native), Return or double-click runs the primary action (Edit),
/// Delete asks to move the selection to Trash, Escape clears the search.
struct ItemListView: View {

    let sections: [ItemListSection]
    /// Built once with `sections` (see `VaultBrowserViewModel.listRowsByID`); never per lookup.
    let rowsByID: [String: ItemListRow]
    @Binding var selection: Set<String>
    let faviconLoader: FaviconLoader
    var searchQuery: String? = nil
    var emptyTitle = "No Items"
    var emptyMessage = "No items in this category."
    var folders: [Folder] = []
    var focus: FocusState<Bool>.Binding
    var onMenuAction: ((VaultMenuAction, VaultItem) -> Void)? = nil
    /// Return or double-click on one row.
    var onPrimaryAction: ((VaultItem) -> Void)? = nil
    var onBulkFavorite: (([String], Bool) -> Void)? = nil
    var onBulkTrash: (([String]) -> Void)? = nil
    var onMoveToFolder: (([String], String?) -> Void)? = nil
    var onEscape: (() -> Void)? = nil
    /// Lets search also match concealed values; nil hides the option.
    var includeConcealed: Binding<Bool>? = nil

    @Environment(\.vaultReadOnly) private var readOnly
    @AppStorage(ItemListSort.descendingKey, store: AppDefaults.store) private var sortDescending = false
    @AppStorage(ItemListSort.defaultsKey, store: AppDefaults.store) private var sortField = ItemListSort.name
    @AppStorage(ItemListFilter.defaultsKey, store: AppDefaults.store) private var filter = ItemListFilter.all
    @State private var pendingTrash: [String] = []

    /// Kept for the codes list and existing tests; the list itself uses `ItemListBuilder`.
    static func groupedSections(for items: [VaultItem]) -> [(letter: String, items: [VaultItem])] {
        ItemListBuilder.sections(for: items).map { (letter: $0.letter, items: $0.rows.map(\.item)) }
    }

    var body: some View {
        Group {
            if sections.isEmpty {
                if searchQuery == nil && filter != .all {
                    ContentUnavailableView {
                        Label("No Matching Items", systemImage: "line.3.horizontal.decrease.circle")
                    } description: {
                        Text("Nothing here matches the filter “\(filter.title)”.")
                    } actions: {
                        Button("Show All Items") { filter = .all }
                    }
                    .accessibilityIdentifier(AccessibilityID.ItemList.emptyState)
                } else {
                    ContentUnavailableView(
                        searchQuery == nil ? emptyTitle : "No Results",
                        systemImage: searchQuery == nil ? "tray" : "magnifyingglass",
                        description: Text(searchQuery.map { "No items match “\($0)”. Narrow or widen with operators such as type:login, has:otp or is:favorite." } ?? emptyMessage)
                    )
                    .accessibilityIdentifier(AccessibilityID.ItemList.emptyState)
                }
            } else {
                list
            }
        }
        .safeAreaInset(edge: .top, spacing: Spacing.none) {
            if let includeConcealed, includeConcealed.wrappedValue {
                // Visible while on, so concealed values are never searched without the user knowing.
                HStack(spacing: Spacing.headerGap) {
                    Label("Searching passwords and hidden fields", systemImage: "eye.trianglebadge.exclamationmark")
                        .font(Typography.fieldLabel)
                    Spacer(minLength: Spacing.headerGap)
                    Button("Turn Off") { includeConcealed.wrappedValue = false }
                        .buttonStyle(.borderless)
                        .font(Typography.fieldLabel)
                }
                .padding(.horizontal, Spacing.rowHorizontal)
                .padding(.vertical, Spacing.small)
                .background(.bar)
                .accessibilityElement(children: .combine)
            }
        }
        .toolbar {
            ToolbarItem {
                Menu {
                    Picker("Sort By", selection: $sortField) {
                        ForEach(ItemListSort.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.inline)
                    Picker("Order", selection: $sortDescending) {
                        Text(sortField == .name ? "A to Z" : "Newest First").tag(false)
                        Text(sortField == .name ? "Z to A" : "Oldest First").tag(true)
                    }
                    .pickerStyle(.inline)
                    Divider()
                    Picker("Show", selection: $filter) {
                        ForEach(ItemListFilter.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(.inline)
                    Divider()
                    Section("Search") {
                        if let includeConcealed {
                            Toggle("Include Passwords and Hidden Fields", isOn: includeConcealed)
                            Text("Results only say a hidden field matched. Turns off when Prizm locks.")
                        }
                    }
                    Section("Search Operators") {
                        ForEach(SearchOperators.helpLines, id: \.self) { Text($0) }
                    }
                } label: {
                    Label("Sort and Filter", systemImage: filter == .all ? "arrow.up.arrow.down" : "line.3.horizontal.decrease.circle.fill")
                }
                .help("Sort and Filter")
            }
        }
        .alert(pendingTrash.count == 1 ? "Move to Trash?" : "Move \(pendingTrash.count) Items to Trash?",
               isPresented: Binding(get: { !pendingTrash.isEmpty }, set: { if !$0 { pendingTrash = [] } })) {
            Button("Move to Trash", role: .destructive) {
                let ids = pendingTrash
                pendingTrash = []
                onBulkTrash?(ids)
            }
            Button("Cancel", role: .cancel) { pendingTrash = [] }
        } message: {
            Text("Items in Trash can be restored until they are deleted permanently.")
        }
    }

    private var list: some View {
        List(selection: $selection) {
            // Sorted, filtered and grouped by the view model; this only lays the rows out.
            ForEach(sections) { section in
                Section {
                    ForEach(section.rows) { row in
                        ItemRowView(row: row, faviconLoader: faviconLoader, searchQuery: searchQuery)
                            .tag(row.id)
                            // Dragging a selected row carries the whole selection to a folder.
                            .draggable(selection.contains(row.id) && selection.count > 1
                                       ? selection.sorted().joined(separator: "\n") : row.id)
                            .listRowSeparator(.hidden)
                            .accessibilityIdentifier(AccessibilityID.ItemList.row(row.id))
                    }
                } header: {
                    Text(section.letter)
                        .accessibilityLabel("Section \(section.letter)")
                        .accessibilityAddTraits(.isHeader)
                }
                .listSectionSeparator(.hidden)
            }
        }
        .listStyle(.inset)
        .environment(\.defaultMinListRowHeight, ControlMetrics.listRowMinHeight)
        .scrollEdgeEffectStyle(.soft, for: .top)
        .focused(focus)
        .contextMenu(forSelectionType: String.self) { ids in
            contextMenu(for: ids)
        } primaryAction: { ids in
            if ids.count == 1, let id = ids.first, let row = rowsByID[id] { onPrimaryAction?(row.item) }
        }
        .onDeleteCommand {
            guard !readOnly, !selection.isEmpty else { return }
            pendingTrash = Array(selection)
        }
        .onExitCommand { onEscape?() }
        .accessibilityLabel("Items")
    }

    @ViewBuilder
    private func contextMenu(for ids: Set<String>) -> some View {
        if ids.count == 1, let id = ids.first, let row = rowsByID[id] {
            VaultItemActions(item: row.item, readOnly: readOnly, permissions: row.permissions) { action in
                onMenuAction?(action, row.item)
            }
            if !readOnly, !folders.isEmpty, row.item.organizationId == nil { moveMenu(ids: [id]) }
        } else if ids.count > 1 {
            let items = ids.compactMap { rowsByID[$0]?.item }
            Button("Add to Favorites", systemImage: "star") { onBulkFavorite?(Array(ids), true) }
                .disabled(readOnly || items.allSatisfy(\.isFavorite))
            Button("Remove from Favorites", systemImage: "star.slash") { onBulkFavorite?(Array(ids), false) }
                .disabled(readOnly || !items.contains(where: \.isFavorite))
            if !readOnly, !folders.isEmpty {
                // Organization items live in collections, not folders.
                moveMenu(ids: items.filter { $0.organizationId == nil }.map(\.id))
            }
            Divider()
            let deletable = ids.filter { rowsByID[$0]?.permissions.delete ?? false }
            Button("Move \(ids.count) Items to Trash", systemImage: "trash", role: .destructive) {
                pendingTrash = Array(ids)
            }
            .disabled(readOnly || deletable.isEmpty)
            if deletable.count < ids.count {
                Label("\(ids.count - deletable.count) in a read-only collection", systemImage: "lock").disabled(true)
            }
        }
    }

    @ViewBuilder
    private func moveMenu(ids: [String]) -> some View {
        Menu("Move to Folder", systemImage: "folder") {
            Button("No Folder") { onMoveToFolder?(ids, nil) }
            Divider()
            ForEach(folders) { folder in
                Button(folder.name) { onMoveToFolder?(ids, folder.id) }
            }
        }
        .disabled(ids.isEmpty)
    }
}
