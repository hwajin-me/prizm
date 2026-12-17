import SwiftUI

/// Global search over the whole vault, with the Mac's operators (type:, tag:, has:…).
struct SearchScreen: View {
    @ObservedObject var vault: VaultBrowserViewModel
    @Environment(VaultCoordinator.self) private var coordinator
    @State private var query = ""

    private var isEmptyQuery: Bool { query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    private var isLoaded: Bool {
        vault.isGlobalSearch && vault.searchQuery == query &&
            vault.finishedSearchGeneration == vault.searchGeneration && vault.listTask == nil
    }

    var body: some View {
        List {
            if isEmptyQuery {
                if !vault.searchHistory.isEmpty {
                    Section("Recent Searches") {
                        ForEach(vault.searchHistory, id: \.self) { term in
                            Button { query = term } label: {
                                Label(term, systemImage: "clock.arrow.circlepath").lineLimit(2)
                            }
                            .swipeActions {
                                Button("Delete", role: .destructive) { vault.removeSearch(term) }
                            }
                        }
                    }
                }
                let viewed = vault.recentlyViewed
                if !viewed.isEmpty {
                    Section("Recently Viewed") {
                        ForEach(viewed) { item in
                            ItemLink(vault: vault, item: item)
                                .swipeActions {
                                    Button("Remove", role: .destructive) { vault.removeViewed(item.id) }
                                }
                        }
                    }
                }
                let recents = vault.recentItems.filter { !vault.viewedIDs.contains($0.id) }
                if !recents.isEmpty { Section("Recently Used") { ForEach(recents) { ItemLink(vault: vault, item: $0) } } }
                Section {
                    ForEach(SearchOperators.helpLines, id: \.self) { Text($0).font(.footnote).foregroundStyle(.secondary) }
                } header: { Text("Search Tips") }
            } else if !isLoaded {
                ProgressView("Searching…")
            } else {
                if vault.list.sections.isEmpty {
                    Section {
                        if vault.list.items.isEmpty {
                            Label("No Results", systemImage: "magnifyingglass")
                                .font(.headline)
                            Text("Try a different name, username, or website.")
                                .foregroundStyle(.secondary)
                        } else {
                            Label("No Matching Items", systemImage: "line.3.horizontal.decrease")
                                .font(.headline)
                            Text("The filter “\(vault.listOptions.filter.title)” hides all results.")
                                .foregroundStyle(.secondary)
                            ClearFilterButton()
                        }
                    }
                }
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
        .navigationTitle("Search")
        .searchable(text: $query, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search vault")
        .onSubmit(of: .search) { vault.rememberSearch() }
        .toolbar {
            if isEmptyQuery && (!vault.searchHistory.isEmpty || !vault.recentlyViewed.isEmpty) {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button("Clear Searches and Recently Viewed", role: .destructive) { vault.clearSearchHistory() }
                    } label: { Label("History", systemImage: "ellipsis.circle") }
                }
            }
        }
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
