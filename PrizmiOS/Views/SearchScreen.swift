import SwiftUI

/// Global search over the whole vault, with the Mac's operators (type:, tag:, has:…).
struct SearchScreen: View {
    @ObservedObject var vault: VaultBrowserViewModel
    @Environment(VaultCoordinator.self) private var coordinator
    @State private var query = ""

    private var isEmptyQuery: Bool { query.trimmingCharacters(in: .whitespaces).isEmpty }
    private var isLoaded: Bool { vault.isGlobalSearch && vault.searchQuery == query }

    var body: some View {
        List {
            if isEmptyQuery {
                let recents = vault.recentItems
                if !recents.isEmpty { Section("Recently Used") { ForEach(recents) { ItemLink(vault: vault, item: $0) } } }
                Section {
                    ForEach(SearchOperators.helpLines, id: \.self) { Text($0).font(.footnote).foregroundStyle(.secondary) }
                } header: { Text("Search Tips") }
            } else if isLoaded {
                ForEach(vault.list.sections) { section in
                    Section(section.letter) { ForEach(section.rows) { row in
                        NavigationLink(value: VaultRoute.item(row.id)) { ItemRow(row: row, loader: coordinator.container.faviconLoader) }
                            .contextMenu { ItemActionsMenu(vault: vault, item: row.item) }
                    } }
                }
                Toggle("Also search passwords and hidden fields", isOn: $vault.includeConcealedInSearch)
                    .font(.footnote)
            }
        }
        .listStyle(.insetGrouped)
        .overlay { if !isEmptyQuery, isLoaded, vault.list.items.isEmpty { ContentUnavailableView.search(text: query) } }
        .navigationTitle("Search")
        .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search vault")
        .searchSuggestions {
            if !isEmptyQuery {
                ForEach(SearchOperators.suggestions(for: query, folderNames: vault.folders.map(\.name),
                                                    tagNames: vault.tagTree.flatMap(\.allPaths))) { suggestion in
                    Label(suggestion.title, systemImage: suggestion.symbol).searchCompletion(suggestion.completion)
                }
            }
        }
        .textInputAutocapitalization(.never)
        .autocorrectionDisabled()
        .onAppear {
            if vault.itemSelection != nil { vault.itemSelection = nil }
            // Global search keeps a folder as its scope (the Mac's ⌘F in a folder); this tab
            // always searches the whole vault.
            if vault.sidebarSelection != .allItems, !vault.isGlobalSearch { vault.sidebarSelection = .allItems }
            vault.activateGlobalSearch()
            if vault.searchQuery != query { vault.searchQuery = query }
        }
        .onChange(of: query) { _, query in vault.searchQuery = query }
    }
}
