import SwiftUI

/// Global search over the whole vault, with the Mac's operators (type:, tag:, has:…).
struct SearchScreen: View {
    @ObservedObject var vault: VaultBrowserViewModel
    @Environment(VaultCoordinator.self) private var coordinator
    @State private var query = ""
    @State private var suggestions: [SearchOperators.Suggestion] = []

    private var isEmptyQuery: Bool { query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    private var isLoaded: Bool {
        vault.isGlobalSearch && vault.searchQuery == query &&
            vault.finishedSearchGeneration == vault.searchGeneration &&
            (vault.listTask == nil || vault.list.isPartial)
    }

    var body: some View {
        List {
            if isEmptyQuery {
                if !vault.searchHistory.isEmpty {
                    Section("Recent Searches") {
                        ForEach(vault.searchHistory, id: \.self) { term in
                            Button { query = term } label: {
                                Label {
                                    Text(term).lineLimit(2).foregroundStyle(.primary)
                                } icon: {
                                    Image(systemName: "clock.arrow.circlepath").foregroundStyle(.secondary)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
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
            } else if isLoaded {
                if vault.list.sections.isEmpty && !vault.list.isPartial {
                    Section {
                        if vault.searchFailed {
                            Label("Search Failed", systemImage: "exclamationmark.triangle")
                                .font(.headline)
                            Button("Try Again", systemImage: "arrow.clockwise") { vault.refreshItems() }
                        } else if vault.list.items.isEmpty {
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
                if vault.list.isPartial {
                    Section {
                        ProgressView()
                            .frame(maxWidth: .infinity)
                            .listRowBackground(Color.clear)
                            .accessibilityLabel("Loading remaining results…")
                    }
                }
                Toggle("Also search passwords and hidden fields", isOn: $vault.includeConcealedInSearch)
                    .font(.footnote)
            }
        }
        .listStyle(.insetGrouped)
        .overlay {
            if !isEmptyQuery && !isLoaded && vault.isListLoadingDelayed {
                ProgressView("Searching…")
            }
        }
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
                ForEach(suggestions) { suggestion in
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
        .onChange(of: query) { _, query in
            suggestions = []
            vault.searchQuery = query
        }
        .task(id: query) {
            let text = query
            guard !isEmptyQuery else { return }
            do { try await Task.sleep(for: .milliseconds(120)) } catch { return }
            let word = text.last?.isWhitespace == true ? "" :
                (text.split(whereSeparator: \.isWhitespace).last?.lowercased() ?? "")
            guard word.contains(":") || (word.count >= 2 && SearchOperators.keys.contains(where: { $0.hasPrefix(word) }))
            else { return }
            // Plain names never need to walk folder/tag trees. Only the active operator
            // needs metadata; suggestions are not recomputed on every list publication.
            let folders = ("folder:".hasPrefix(word) || word.hasPrefix("folder:")) ? vault.folders.map(\.name) : []
            let tags = ("tag:".hasPrefix(word) || word.hasPrefix("tag:")) ? vault.tagTree.flatMap(\.allPaths) : []
            guard !Task.isCancelled, query == text else { return }
            suggestions = SearchOperators.suggestions(for: text, folderNames: folders, tagNames: tags)
        }
    }
}
