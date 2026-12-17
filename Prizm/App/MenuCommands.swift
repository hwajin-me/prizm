import AppKit
import SwiftUI

/// Ordered once for the menu bar, rows and detail context menus.
nonisolated enum VaultMenuAction: String, CaseIterable {
    case openWebsite = "Open Website"
    /// Opens the website, then the Safari extension fills this login there (`PendingOpenFill`).
    case openAndFill = "Open & Fill"
    case username = "Copy Username"
    case password = "Copy Password"
    case code = "Copy One-Time Code"
    case website = "Copy Website"
    case showHistory = "Show History"
    case edit = "Edit"
    case duplicate = "Duplicate"
    case favorite = "Favorite"
    case changeIcon = "Change Icon…"
    case removeIcon = "Remove Icon"
    // The case name stays `share` (Bitwarden's API term); the title says what it does: the item
    // leaves the personal vault for an organization and cannot be moved back.
    case share = "Move to Organization…"
    // Archive keeps an item but takes it out of lists, search and AutoFill (Bitwarden
    // `archivedDate`); unlike Trash it is never emptied. Offered only on servers that have it.
    case archive = "Archive"
    case unarchive = "Unarchive"
    case trash = "Move to Trash"
    case restore = "Restore"

    /// Shown only in the menu bar. Repeating them in every row's context menu would register
    /// the same key once per visible row.
    var shortcut: KeyboardShortcut? {
        switch self {
        case .openWebsite: KeyboardShortcut(.return, modifiers: [.command, .shift])
        // ⌥⌘Return: ⌘Return already opens the item in Prizm from Quick Access.
        case .openAndFill: KeyboardShortcut(.return, modifiers: [.command, .option])
        case .username: KeyboardShortcut("c", modifiers: [.command, .shift])
        case .password: KeyboardShortcut("c", modifiers: [.command, .option])
        case .code: KeyboardShortcut("c", modifiers: [.command, .control])
        case .website: KeyboardShortcut("c", modifiers: [.command, .option, .shift])
        case .edit: KeyboardShortcut("e", modifiers: .command)
        case .duplicate: KeyboardShortcut("d", modifiers: .command)
        // ⌘Y: Safari's and Finder's History shortcut, free in Prizm.
        case .showHistory: KeyboardShortcut("y", modifiers: .command)
        // ⌘⌫, as in Finder and Mail. Safe as a menu key: Move to Trash always asks first, and
        // the command is disabled while text is being typed (`VaultMenuContext.isEditingText`),
        // so the key reaches the text field there.
        case .trash: KeyboardShortcut(.delete, modifiers: .command)
        default: nil
        }
    }
    var symbol: String {
        switch self {
        case .openWebsite: "safari"
        case .openAndFill: "arrow.up.forward.square"
        case .username: "person"
        case .password: "key"
        case .code: "clock"
        case .website: "link"
        case .showHistory: "clock.arrow.circlepath"
        case .edit: "pencil"
        case .duplicate: "plus.square.on.square"
        case .favorite: "star"
        case .changeIcon: "photo"
        case .removeIcon: "photo.slash"
        case .share: "person.2"
        case .archive: "archivebox"
        case .unarchive: "arrow.up.bin"
        case .trash: "trash"
        case .restore: "arrow.uturn.backward"
        }
    }

    /// Actions that expose a secret (or open it in the editor) ask for the master password
    /// first on re-prompt items. Usernames, websites, favorites and Trash do not.
    var requiresVerification: Bool {
        switch self {
        case .password, .code, .edit, .duplicate: true
        default: false
        }
    }

    /// The copied field's name for the "Copied …" feedback.
    var copiedLabel: String? {
        switch self {
        case .username: "Username"
        case .password: "Password"
        case .code: "One-Time Code"
        case .website: "Website"
        default: nil
        }
    }

    /// Archive and Trash share the last group; Edit starts the middle one.
    static func startsGroup(_ action: Self, after previous: Self) -> Bool {
        let removal: Set<Self> = [.archive, .unarchive, .trash]
        return action == .edit || (removal.contains(action) && !removal.contains(previous))
    }

    static func available(item: VaultItem, readOnly: Bool) -> [Self] {
        if item.isDeleted { return readOnly ? [] : [.restore] }
        var result: [Self] = []
        if case .login(let login) = item.content {
            if let uri = login.uris.first?.uri, let url = URL(string: uri),
               ["http", "https"].contains(url.scheme?.lowercased() ?? "") { result.append(.openWebsite) }
            if PendingOpenFill.website(of: item) != nil { result.append(.openAndFill) }
            if login.username?.isEmpty == false { result.append(.username) }
            if login.password?.isEmpty == false { result.append(.password) }
            if item.hasTOTPSeed { result.append(.code) }
            if login.uris.first.map({ !$0.uri.isEmpty }) == true { result.append(.website) }
        }
        // Reading history changes nothing, so it is offered offline and in read-only collections.
        result.append(.showHistory)
        if !readOnly {
            result += [.edit, .duplicate, .favorite]
            if FieldIntegrations.current[.icon].isEnabled {
                result.append(.changeIcon)
                if item.itemMetadata.icon != nil { result.append(.removeIcon) }
            }
            if item.organizationId == nil { result.append(.share) }
            result.append(item.isArchived ? .unarchive : .archive)
            result.append(.trash)
        }
        return result
    }
}

/// What the main menu can do for several selected items at once.
nonisolated enum VaultBulkAction: Equatable {
    case favorite(Bool)
    case trash
}

struct VaultMenuContext {
    var item: VaultItem?
    /// Collection permissions of `item`; blocked actions stay visible, disabled, with a reason.
    var permissions: ItemPermissions = .full
    /// Number of selected list rows; above one the Item menu offers bulk actions instead.
    var selectionCount: Int = 0
    var readOnly: Bool
    var canShare: Bool
    /// The server has Archive (see `VaultBrowserViewModel.isArchiveAvailable`).
    var canArchive = false
    var perform: (VaultMenuAction) -> Void
    var performBulk: (VaultBulkAction) -> Void = { _ in }
    var save: () -> Void
    var canSave: Bool
    var find: () -> Void
    var select: (SidebarSelection) -> Void
    var create: (ItemType) -> Void
    var template: (ItemTemplate) -> Void
    var newFolder: () -> Void = {}
    /// The folder or collection selected in the sidebar, for File › Rename… and Delete….
    var sidebarTarget: SidebarEditTarget? = nil
    var renameSidebarTarget: () -> Void = {}
    var deleteSidebarTarget: () -> Void = {}
    /// Folders for Item › Move to Folder, and the selected items that can move (personal items:
    /// organization items live in collections).
    var folders: [Folder] = []
    var movableItemIDs: [String] = []
    var moveToFolder: (_ itemIDs: [String], _ folderID: String?) -> Void = { _, _ in }
    /// The search field or an editor has the keyboard: ⌘⌫ must stay a text-editing key there.
    var isEditingText = false
    /// Nil when the import flow is not wired (previews).
    var importAuthenticator: (() -> Void)? = nil
}
private struct VaultMenuKey: FocusedValueKey { typealias Value = VaultMenuContext }
extension FocusedValues {
    var vaultMenu: VaultMenuContext? {
        get { self[VaultMenuKey.self] }
        set { self[VaultMenuKey.self] = newValue }
    }
}

extension EnvironmentValues {
    @Entry var vaultCanShare = false
    /// False when the server has no Archive (or it is not wired): Archive and Unarchive are hidden.
    @Entry var vaultCanArchive = false
}

struct VaultItemActions: View {
    @Environment(\.vaultCanShare) private var canShare
    @Environment(\.vaultCanArchive) private var canArchive
    let item: VaultItem
    let readOnly: Bool
    var supported: Set<VaultMenuAction> = Set(VaultMenuAction.allCases)
    var showsShortcuts = false
    /// Shortcuts left off even when `showsShortcuts` is on (⌘⌫ while text is being typed).
    var withoutShortcuts: Set<VaultMenuAction> = []
    var permissions: ItemPermissions = .full
    let perform: (VaultMenuAction) -> Void
    var body: some View {
        let actions = VaultMenuAction.available(item: item, readOnly: readOnly)
            .filter { supported.contains($0) && ($0 != .share || canShare)
                      && (![.archive, .unarchive].contains($0) || canArchive) }
        let reasons = Array(Set(actions.compactMap(permissions.blockedReason(for:)))).sorted()
        ForEach(Array(actions.enumerated()), id: \.element) { index, action in
            // Groups: open/copy, then edit/duplicate/favorite/share, then Archive and Trash.
            if index > 0, VaultMenuAction.startsGroup(action, after: actions[index - 1]) { Divider() }
            Button(title(for: action), systemImage: symbol(for: action),
                   role: action == .trash ? .destructive : nil) { perform(action) }
                .keyboardShortcut(showsShortcuts && !withoutShortcuts.contains(action) ? action.shortcut : nil)
                .disabled(permissions.blockedReason(for: action) != nil)
        }
        // Menus show no tooltips, so the reason for disabled items is stated in the menu.
        if !reasons.isEmpty {
            Divider()
            ForEach(reasons, id: \.self) { reason in
                Label(reason, systemImage: "lock").disabled(true)
            }
        }
    }

    private func title(for action: VaultMenuAction) -> String { action.title(for: item) }

    private func symbol(for action: VaultMenuAction) -> String { action.symbol(for: item) }
}

nonisolated extension VaultMenuAction {
    /// Menu title for this item; Favorite names the change it makes.
    func title(for item: VaultItem) -> String {
        if self == .favorite { return item.isFavorite ? "Remove from Favorites" : "Add to Favorites" }
        return rawValue
    }

    func symbol(for item: VaultItem) -> String {
        self == .favorite && item.isFavorite ? "star.slash" : symbol
    }
}

/// View › Increase Size, Decrease Size and Actual Size (Settings › Appearance › Interface
/// size). ⌘0 and ⌘± are free: the sidebar shortcuts use ⌘1–⌘4 and ⌘9.
struct InterfaceSizeCommands: Commands {
    @ObservedObject var settings: SettingsSyncViewModel

    private var size: InterfaceSize { InterfaceSize(rawValue: settings.settings.interfaceSize) ?? .standard }

    var body: some Commands {
        CommandGroup(after: .toolbar) {
            Button("Increase Size") { settings.stepInterfaceSize(larger: true) }
                .keyboardShortcut("+", modifiers: .command)
                .disabled(size.larger == nil)
            Button("Decrease Size") { settings.stepInterfaceSize(larger: false) }
                .keyboardShortcut("-", modifiers: .command)
                .disabled(size.smaller == nil)
            Button("Actual Size") { settings.resetInterfaceSize() }
                .keyboardShortcut("0", modifiers: .command)
                .disabled(size == .standard)
            Divider()
        }
    }
}

struct VaultCommands: Commands {
    @FocusedValue(\.vaultMenu) private var context
    @AppStorage(ItemListSort.descendingKey, store: AppDefaults.store) private var sortDescending = false
    @AppStorage(ItemListSort.defaultsKey, store: AppDefaults.store) private var sortField = ItemListSort.name
    @AppStorage(ItemListFilter.defaultsKey, store: AppDefaults.store) private var listFilter = ItemListFilter.all
    var body: some Commands {
        CommandGroup(after: .newItem) {
            Menu("New Item") {
                ForEach(ItemType.allCases) { type in
                    Button(type.displayName, systemImage: type.sfSymbol) { context?.create(type) }
                        .keyboardShortcut(type == .login ? KeyboardShortcut("n", modifiers: .command) : nil)
                }
                Divider()
                Menu("Identity Documents", systemImage: "person.text.rectangle") {
                    ForEach(DocumentMenu.ordered(region: DocumentMenu.currentRegion), id: \.self) { template in
                        Button(template.title, systemImage: template.symbol) { context?.template(template) }
                    }
                }
                ForEach(DocumentMenu.otherTemplates, id: \.self) { template in
                    Button(template.title, systemImage: template.symbol) { context?.template(template) }
                }
            }.disabled(context == nil || context?.readOnly == true)
            Button("New Folder") { context?.newFolder() }
                .keyboardShortcut("n", modifiers: [.command, .shift])
                .disabled(context == nil || context?.readOnly == true)
            // The sidebar row's Rename and Delete, for people who never open its menus.
            Button("Rename \(context?.sidebarTarget?.noun ?? "Folder")…") { context?.renameSidebarTarget() }
                .disabled(context?.sidebarTarget?.canRename != true)
            Button("Delete \(context?.sidebarTarget?.noun ?? "Folder")…") { context?.deleteSidebarTarget() }
                .disabled(context?.sidebarTarget?.canDelete != true)
            Divider()
            Button("Save") { context?.save() }.keyboardShortcut("s")
                .disabled(context?.canSave != true || context?.readOnly != false)
            Divider()
            Button("Import Google Authenticator Export…") { context?.importAuthenticator?() }
                .disabled(context?.importAuthenticator == nil || context?.readOnly != false)
        }
        CommandGroup(after: .textEditing) {
            Button("Find") { context?.find() }.keyboardShortcut("f").disabled(context == nil)
        }
        // Extends the system View menu; CommandMenu("View") would add a second one beside it.
        CommandGroup(before: .sidebar) {
            Group {
                Button("All Items") { context?.select(.allItems) }.keyboardShortcut("1")
                Button("Favorites") { context?.select(.favorites) }.keyboardShortcut("2")
                Button("Codes") { context?.select(.verificationCodes) }.keyboardShortcut("3")
                Button("Security Check") { context?.select(.securityCheck) }.keyboardShortcut("4")
                Menu("Categories") {
                    ForEach(ItemType.allCases) { type in Button(type.displayName) { context?.select(.type(type)) } }
                    Divider()
                    ForEach(ItemTemplate.allCases, id: \.self) { template in Button(template.title) { context?.select(.template(template)) } }
                }
                Button("Trash") { context?.select(.trash) }.keyboardShortcut("9")
                if context?.canArchive == true {
                    Button("Archive") { context?.select(.archive) }.keyboardShortcut("8")
                }
            }.disabled(context == nil)
            Divider()
            Picker("Sort By", selection: $sortField) {
                ForEach(ItemListSort.allCases) { Text($0.title).tag($0) }
            }
            Picker("Order", selection: $sortDescending) {
                Text(sortField == .name ? "A to Z" : "Newest First").tag(false)
                Text(sortField == .name ? "Z to A" : "Oldest First").tag(true)
            }
            Picker("Show", selection: $listFilter) {
                ForEach(ItemListFilter.allCases) { Text($0.title).tag($0) }
            }
            Divider()
        }
        CommandMenu("Item") {
            if let context, context.selectionCount > 1 {
                Text("\(context.selectionCount) Items Selected")
                Button("Add to Favorites", systemImage: "star") { context.performBulk(.favorite(true)) }
                    .disabled(context.readOnly)
                Button("Remove from Favorites", systemImage: "star.slash") { context.performBulk(.favorite(false)) }
                    .disabled(context.readOnly)
                moveMenu(context)
                Divider()
                Button("Move to Trash", systemImage: "trash") { context.performBulk(.trash) }
                    .keyboardShortcut(context.isEditingText ? nil : VaultMenuAction.trash.shortcut)
                    .disabled(context.readOnly)
            } else if let context, let item = context.item {
                VaultItemActions(item: item, readOnly: context.readOnly, showsShortcuts: true,
                                 withoutShortcuts: context.isEditingText ? [.trash] : [],
                                 permissions: context.permissions, perform: context.perform)
                    .environment(\.vaultCanShare, context.canShare)
                    .environment(\.vaultCanArchive, context.canArchive)
                moveMenu(context)
            } else {
                Button("No Item Selected") {}.disabled(true)
            }
        }
        SidebarCommands()
    }

    /// The list's "Move to Folder" submenu, in the menu bar too.
    @ViewBuilder
    private func moveMenu(_ context: VaultMenuContext) -> some View {
        if !context.readOnly, !context.folders.isEmpty, !context.movableItemIDs.isEmpty {
            Menu("Move to Folder", systemImage: "folder") {
                Button("No Folder") { context.moveToFolder(context.movableItemIDs, nil) }
                Divider()
                ForEach(context.folders) { folder in
                    Button(folder.name) { context.moveToFolder(context.movableItemIDs, folder.id) }
                }
            }
        }
    }
}
