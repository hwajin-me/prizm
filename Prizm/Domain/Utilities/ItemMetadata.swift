import Foundation
import Synchronization

// MARK: - Field integrations

/// Which custom fields drive Prizm features, and under which names. The fields stay
/// ordinary Bitwarden text custom fields, so other Bitwarden apps can read and fill them.
///
/// Renaming never rewrites the vault: readers try the configured name, then the default
/// name, and an item moves to the configured name only when the user saves it.
nonisolated struct FieldIntegrationSettings: Codable, Equatable, Sendable {
    enum Feature: String, CaseIterable, Codable, Sendable, Identifiable {
        case signIn, icon, related, itemType, expiry, priority
        var id: Self { self }

        var defaultName: String {
            switch self {
            case .signIn: "prizm:sign-in-with"
            case .icon: "prizm:icon"
            case .related: "prizm:related"
            case .itemType: "prizm:template"
            case .expiry: "expiry"
            case .priority: "prizm:priority"
            }
        }

        /// Consumed by an item feature and therefore hidden from the custom field list.
        /// Item type fields are hidden by their template; expiry and priority stay visible
        /// and editable as ordinary fields.
        var hidesField: Bool { [.signIn, .icon, .related].contains(self) }
    }

    struct Integration: Codable, Equatable, Sendable {
        var isEnabled: Bool
        var fieldName: String
        /// Names used before, newest first. Still read, so renaming twice loses nothing.
        var previousNames: [String]

        init(isEnabled: Bool = true, fieldName: String, previousNames: [String] = []) {
            self.isEnabled = isEnabled
            self.fieldName = fieldName
            self.previousNames = previousNames
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            isEnabled = try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? true
            fieldName = try c.decodeIfPresent(String.self, forKey: .fieldName) ?? ""
            previousNames = try c.decodeIfPresent([String].self, forKey: .previousNames) ?? []
        }
    }

    static let maximumNameLength = 64
    /// Earlier names kept per feature; the oldest is dropped beyond this.
    static let maximumPreviousNames = 5

    var signIn = Integration(fieldName: Feature.signIn.defaultName)
    var icon = Integration(fieldName: Feature.icon.defaultName)
    var related = Integration(fieldName: Feature.related.defaultName)
    var itemType = Integration(fieldName: Feature.itemType.defaultName)
    var expiry = Integration(fieldName: Feature.expiry.defaultName)
    var priority = Integration(fieldName: Feature.priority.defaultName)

    init() {}

    /// Tolerant: a missing feature, or one stored without a name, keeps its default.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        for feature in Feature.allCases {
            guard let key = CodingKeys(stringValue: feature.rawValue),
                  var value = try c.decodeIfPresent(Integration.self, forKey: key) else { continue }
            if value.fieldName.isEmpty { value.fieldName = feature.defaultName }
            self[feature] = value
        }
    }

    subscript(feature: Feature) -> Integration {
        get {
            switch feature {
            case .signIn: signIn
            case .icon: icon
            case .related: related
            case .itemType: itemType
            case .expiry: expiry
            case .priority: priority
            }
        }
        set {
            switch feature {
            case .signIn: signIn = newValue
            case .icon: icon = newValue
            case .related: related = newValue
            case .itemType: itemType = newValue
            case .expiry: expiry = newValue
            case .priority: priority = newValue
            }
        }
    }

    /// Every name a feature owns, in read order: configured, earlier names (newest first),
    /// then the default. Ownership is exclusive across features (see `validate`).
    func ownedNames(_ feature: Feature) -> [String] {
        var names: [String] = []
        for name in [self[feature].fieldName] + self[feature].previousNames + [feature.defaultName]
        where !names.contains(name) { names.append(name) }
        return names
    }

    /// The names an enabled feature reads; empty when the feature is off.
    func readNames(_ feature: Feature) -> [String] {
        self[feature].isEnabled ? ownedNames(feature) : []
    }

    /// The enabled feature that reads a field of this name.
    func feature(reading name: String) -> Feature? {
        Feature.allCases.first { readNames($0).contains(name) }
    }

    /// The feature owning `name` (any spelling case), enabled or not.
    private func owner(of name: String, excluding feature: Feature) -> Feature? {
        let lowered = name.lowercased()
        return Feature.allCases.first { $0 != feature && ownedNames($0).contains { $0.lowercased() == lowered } }
    }

    /// Gives `feature` a new name. The old name joins its earlier names, and a name taken
    /// from another feature's earlier names leaves that list; `notice` says so.
    func renaming(_ feature: Feature, to rawName: String) -> (settings: FieldIntegrationSettings, notice: String?) {
        let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        var next = self
        var notice: String?
        let lowered = name.lowercased()
        for other in Feature.allCases where other != feature {
            if next[other].previousNames.contains(where: { $0.lowercased() == lowered }) {
                next[other].previousNames.removeAll { $0.lowercased() == lowered }
                notice = "\(other.title) no longer reads fields named \"\(name)\". Items that still use it for \(other.title) now use it for \(feature.title)."
            }
        }
        let old = self[feature].fieldName
        var previous = next[feature].previousNames.filter { $0 != name && $0 != old }
        if old != name && old != feature.defaultName { previous.insert(old, at: 0) }
        next[feature].previousNames = Array(previous.prefix(Self.maximumPreviousNames))
        next[feature].fieldName = name
        return (next, notice)
    }

    /// Why `feature`'s configured name cannot be used, or nil when it is fine.
    func problem(for feature: Feature) -> String? {
        let name = self[feature].fieldName
        if let problem = Self.nameProblem(name) { return problem }
        if let other = owner(of: name, excluding: feature) {
            return other.defaultName.lowercased() == name.lowercased() || self[other].fieldName.lowercased() == name.lowercased()
                ? "\(other.title) already reads fields with this name."
                : "\(other.title) still reads this earlier name; saving moves it to \(feature.title)."
        }
        return nil
    }

    /// A name `feature` may take through `renaming`: earlier names of other features
    /// may be taken over, their configured and default names may not.
    func renameProblem(_ feature: Feature, to rawName: String) -> String? {
        let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
        if let problem = Self.nameProblem(name) { return problem }
        return renaming(feature, to: name).settings.problem(for: feature)
    }

    private static func nameProblem(_ name: String) -> String? {
        if name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return "Enter a field name." }
        if name != name.trimmingCharacters(in: .whitespacesAndNewlines) { return "Remove spaces at the start or end." }
        if name.count > maximumNameLength { return "Use at most \(maximumNameLength) characters." }
        if name.contains(where: \.isNewline) { return "Use a single line." }
        if name.lowercased() == CustomFieldSections.fieldName { return "Prizm keeps custom field sections under this name; choose another name." }
        if ItemTemplate.allCases.contains(where: { name.lowercased().hasPrefix($0.prefix.lowercased()) }) {
            return "Item type fields use names starting with \"prizm:<type>.\"; choose another name."
        }
        return nil
    }

    /// Every owned name is well formed and belongs to exactly one feature, so no field is
    /// ever read by two features (a synced payload that breaks this is refused).
    func validate() throws {
        var seen = Set<String>()
        for feature in Feature.allCases {
            guard self[feature].previousNames.count <= Self.maximumPreviousNames,
                  Self.nameProblem(self[feature].fieldName) == nil,
                  self[feature].previousNames.allSatisfy({ Self.nameProblem($0) == nil }) else {
                throw SettingsValidationError.invalidFieldName
            }
            for name in ownedNames(feature) {
                guard seen.insert(name.lowercased()).inserted else { throw SettingsValidationError.invalidFieldName }
            }
        }
    }

    /// Security Check's document expiry: the configured or an earlier name, matched like
    /// the built-in names (case-insensitive, trailing colon ignored), in addition to them.
    func isExpiryFieldName(_ normalizedName: String) -> Bool {
        readNames(.expiry).contains { $0.lowercased() == normalizedName }
    }
}

nonisolated enum SettingsValidationError: LocalizedError, Equatable {
    case invalidFieldName
    var errorDescription: String? { "A custom field name in Settings is not valid." }
}

nonisolated extension FieldIntegrationSettings.Feature {
    var title: String {
        switch self {
        case .signIn: "Sign in with"
        case .icon: "Icon"
        case .related: "Related Items"
        case .itemType: "Item Type"
        case .expiry: "Expiry Date"
        case .priority: "Login Priority"
        }
    }
}

/// The configuration in force, for parsing code that runs off the main actor and cannot
/// receive it by injection. Changed only by the settings layer (`AppLifetimeController`).
nonisolated enum FieldIntegrations {
    private static let state = Mutex(FieldIntegrationSettings())
    private static let revisionState = Mutex(0)

    /// Posted on the main actor after a change, once; caches keyed by item revision
    /// (search index, list rows, field history) rebuild on it.
    static let didChangeNotification = Notification.Name("PrizmFieldIntegrationsDidChange")

    static var current: FieldIntegrationSettings { state.withLock { $0 } }
    /// Bumped on every change, so a cache can tell whether it was built with the current names.
    static var revision: Int { revisionState.withLock { $0 } }

    /// Returns true when the configuration changed.
    @discardableResult
    static func update(_ settings: FieldIntegrationSettings) -> Bool {
        let changed = state.withLock { value -> Bool in
            guard value != settings else { return false }
            value = settings
            return true
        }
        if changed { revisionState.withLock { $0 &+= 1 } }
        return changed
    }
}

// MARK: - AutoFill order and shared preferences

/// How logins for a site are ordered in AutoFill (Safari, credential provider, Quick Access).
nonisolated enum LoginOrder: String, CaseIterable, Codable, Sendable, Identifiable {
    /// Login Priority, closest subdomain match, favorites, then recently used.
    case bestMatch
    case favoritesFirst
    case recentlyUsed
    case name
    var id: Self { self }

    var title: String {
        switch self {
        case .bestMatch: "Best match"
        case .favoritesFirst: "Favorites first"
        case .recentlyUsed: "Recently used"
        case .name: "Name"
        }
    }

    /// Tolerant of values written by a newer version.
    init(storedValue: String?) {
        self = storedValue.flatMap(Self.init(rawValue:)) ?? .bestMatch
    }
}

/// Non-personal preferences the app hands to its extensions through the App Group the
/// three already share (`group.us.myong.prizm`, also used for the Safari socket and the
/// offline cache). Only option values are stored: no account, item or site data.
nonisolated enum SharedPreferences {
    static let appGroup = "group.us.myong.prizm"
    static let loginOrderKey = "autofill.loginOrder"
    static let fieldIntegrationsKey = "customFields.integrations"
    static let maximumSharedBytes = 16 * 1024

    /// Nil under XCTest, so tests never touch the real shared container.
    static var store: UserDefaults? {
        AppDefaults.isTesting ? nil : UserDefaults(suiteName: appGroup)
    }

    static func loginOrder(in store: UserDefaults? = SharedPreferences.store) -> LoginOrder {
        LoginOrder(storedValue: store?.string(forKey: loginOrderKey))
    }

    /// The app's configuration for an extension process. Missing or unreadable data means
    /// the app has not published yet (or a newer app wrote it); the defaults are the
    /// documented fallback, so the decoding error is intentionally not surfaced.
    static func fieldIntegrations(in store: UserDefaults? = SharedPreferences.store) -> FieldIntegrationSettings {
        // Bounded: another process can write the App Group, and a valid configuration is small.
        guard let data = store?.data(forKey: fieldIntegrationsKey), data.count <= maximumSharedBytes,
              let settings = try? JSONDecoder().decode(FieldIntegrationSettings.self, from: data),
              (try? settings.validate()) != nil else { return FieldIntegrationSettings() }
        return settings
    }

    /// App only: publishes the synced choices for the extensions.
    static func publish(loginOrder: LoginOrder, fieldIntegrations: FieldIntegrationSettings,
                        to store: UserDefaults? = SharedPreferences.store) throws {
        guard let store else { return }
        store.set(loginOrder.rawValue, forKey: loginOrderKey)
        store.set(try JSONEncoder().encode(fieldIntegrations), forKey: fieldIntegrationsKey)
    }
}

// MARK: - Item metadata

/// Interoperable metadata: these remain ordinary Bitwarden text custom fields.
nonisolated struct ItemMetadata: Equatable {
    enum Icon: Equatable {
        case attachment(String)
        case symbol(String)
        case url(URL)
    }

    enum ValidationError: LocalizedError {
        case invalidIcon, invalidRelatedItem
        var errorDescription: String? {
            switch self {
            case .invalidIcon: "Use an uploaded image, HTTPS icon URL or sf:<symbol name>."
            case .invalidRelatedItem: "Related items must exist in this vault and cannot include this item."
            }
        }
    }

    /// Configured names (Settings > Custom Fields). Views read and write these.
    static var signInName: String { FieldIntegrations.current.signIn.fieldName }
    static var iconName: String { FieldIntegrations.current.icon.fieldName }
    static var relatedName: String { FieldIntegrations.current.related.fieldName }
    static var templateName: String { FieldIntegrations.current.itemType.fieldName }

    static func isEnabled(_ feature: FieldIntegrationSettings.Feature) -> Bool {
        FieldIntegrations.current[feature].isEnabled
    }

    let signInWith: String?
    let icon: Icon?
    let relatedIDs: [String]
    private let rawIcon: String?

    /// A field consumed by an enabled Sign in with, Icon or Related Items feature (under
    /// any name it owns). Only text fields are read, so only text fields are reserved;
    /// everything else, including fields of a feature that is off, shows and edits as an
    /// ordinary custom field.
    static func isReserved(_ field: CustomField,
                           configuration: FieldIntegrationSettings = FieldIntegrations.current) -> Bool {
        field.type == .text && isReserved(field.name, configuration: configuration)
    }

    static func isReserved(_ field: DraftCustomField,
                           configuration: FieldIntegrationSettings = FieldIntegrations.current) -> Bool {
        field.type == .text && isReserved(field.name, configuration: configuration)
    }

    /// Name-only check for callers without the field type. Prefer the field overloads:
    /// this one also matches a hidden or Boolean field that happens to share the name.
    static func isReserved(_ name: String,
                           configuration: FieldIntegrationSettings = FieldIntegrations.current) -> Bool {
        name == CustomFieldSections.fieldName || (configuration.feature(reading: name)?.hidesField ?? false)
    }

    /// Index of the text field a feature reads: the first non-empty one in read order
    /// (configured name, earlier names, default name).
    static func readFieldIndex<Field>(_ feature: FieldIntegrationSettings.Feature, in fields: [Field],
                                      name: (Field) -> String, type: (Field) -> CustomFieldType, value: (Field) -> String?,
                                      configuration: FieldIntegrationSettings) -> Int? {
        for candidate in configuration.readNames(feature) {
            if let index = fields.firstIndex(where: {
                name($0) == candidate && type($0) == .text
                    && !(value($0)?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
            }) { return index }
        }
        return nil
    }

    /// Positions of the fields hidden from the custom field list: for each enabled Sign in
    /// with, Icon and Related Items feature, only the one text field it reads
    /// (`readFieldIndex`), and the field holding the custom field sections. Another field under a name the feature owns (an earlier or the
    /// default name, a second copy) is not read, so it shows and edits as an ordinary
    /// custom field: nothing the item stores is hidden without being used.
    static func reservedIndices(in fields: [CustomField],
                                configuration: FieldIntegrationSettings = FieldIntegrations.current) -> Set<Int> {
        Set(FieldIntegrationSettings.Feature.allCases.filter(\.hidesField).compactMap {
            readFieldIndex($0, in: fields, name: \.name, type: \.type, value: \.value, configuration: configuration)
        } + [CustomFieldSections.storageIndex(in: fields)].compactMap { $0 })
    }

    static func reservedIndices(in fields: [DraftCustomField],
                                configuration: FieldIntegrationSettings = FieldIntegrations.current) -> Set<Int> {
        Set(FieldIntegrationSettings.Feature.allCases.filter(\.hidesField).compactMap {
            readFieldIndex($0, in: fields, name: \.name, type: \.type, value: \.value, configuration: configuration)
        } + [CustomFieldSections.storageIndex(in: fields)].compactMap { $0 })
    }

    /// The fields the custom field list shows (see `reservedIndices`).
    static func unreservedFields(_ fields: [CustomField],
                                 configuration: FieldIntegrationSettings = FieldIntegrations.current) -> [CustomField] {
        let reserved = reservedIndices(in: fields, configuration: configuration)
        return fields.indices.filter { !reserved.contains($0) }.map { fields[$0] }
    }

    /// The text value a feature reads (see `readFieldIndex`).
    static func storedValue(_ feature: FieldIntegrationSettings.Feature, in fields: [CustomField],
                            configuration: FieldIntegrationSettings = FieldIntegrations.current) -> String? {
        readFieldIndex(feature, in: fields, name: \.name, type: \.type, value: \.value, configuration: configuration)
            .flatMap { fields[$0].value?.trimmingCharacters(in: .whitespacesAndNewlines) }
    }

    /// Editor variant of `storedValue` (empty when unset), for bindings.
    static func storedValue(_ feature: FieldIntegrationSettings.Feature, in fields: [DraftCustomField],
                            configuration: FieldIntegrationSettings = FieldIntegrations.current) -> String {
        readFieldIndex(feature, in: fields, name: \.name, type: \.type, value: \.value, configuration: configuration)
            .flatMap { fields[$0].value?.trimmingCharacters(in: .whitespacesAndNewlines) } ?? ""
    }

    init(fields: [CustomField], configuration: FieldIntegrationSettings = FieldIntegrations.current) {
        signInWith = Self.storedValue(.signIn, in: fields, configuration: configuration)
        rawIcon = Self.storedValue(.icon, in: fields, configuration: configuration)
        icon = rawIcon.flatMap(Self.parseIcon)
        var seen = Set<String>()
        relatedIDs = (Self.storedValue(.related, in: fields, configuration: configuration) ?? "").split(separator: ",").compactMap {
            let id = $0.trimmingCharacters(in: .whitespacesAndNewlines)
            return !id.isEmpty && seen.insert(id).inserted ? id : nil
        }
    }

    /// Icon values naming an attachment of the item: `attachment:<id>`.
    static let attachmentIconPrefix = "attachment:"

    static func parseIcon(_ value: String) -> Icon? {
        if value.hasPrefix(attachmentIconPrefix) {
            let id = String(value.dropFirst(attachmentIconPrefix.count))
            return !id.isEmpty && id.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") } ? .attachment(id) : nil
        }
        if value.hasPrefix("sf:") {
            let name = String(value.dropFirst(3))
            return name.isEmpty || name.contains(where: \.isWhitespace) ? nil : .symbol(name)
        }
        guard let url = URL(string: value), url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty, url.user == nil, url.password == nil else { return nil }
        return .url(url)
    }

    func validate(itemID: String, knownIDs: Set<String>) throws {
        if rawIcon != nil && icon == nil { throw ValidationError.invalidIcon }
        if let target = signInItemID, target == itemID || !knownIDs.contains(target) { throw ValidationError.invalidRelatedItem }
        if signInWith == "item:" { throw ValidationError.invalidRelatedItem }
        if relatedIDs.contains(where: { $0 == itemID || !knownIDs.contains($0) }) {
            throw ValidationError.invalidRelatedItem
        }
    }

    var signInItemID: String? {
        guard let signInWith, signInWith.hasPrefix("item:") else { return nil }
        let id = String(signInWith.dropFirst(5))
        return id.isEmpty ? nil : id
    }

    /// Resolves metadata only; callers still enforce the target item's reprompt before accessing secrets.
    func resolveSignInChain(itemID: String, metadata: [String: ItemMetadata]) throws -> [String] {
        var seen: Set<String> = [itemID]
        var result: [String] = []
        var current = self
        while let target = current.signInItemID {
            guard seen.insert(target).inserted, let next = metadata[target] else {
                throw ValidationError.invalidRelatedItem
            }
            result.append(target)
            current = next
        }
        return result
    }

    /// Writes a feature's value into its configured-name text field.
    ///
    /// Only the text field that was read (the value the editor showed) changes. Read under
    /// an earlier or default name, it moves to the configured name, whether the value was
    /// kept, changed or cleared, so no stale copy stays behind to come back later. Hidden,
    /// Boolean and linked fields and other fields under owned names are kept; they are not
    /// read, so they stay visible as ordinary custom fields (`reservedIndices`).
    static func set(_ name: String, value: String, in fields: inout [DraftCustomField],
                    configuration: FieldIntegrationSettings = FieldIntegrations.current) {
        let value = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let feature = configuration.feature(reading: name) else {
            writeText(name, value, at: fields.firstIndex { $0.name == name && $0.type == .text }, in: &fields)
            return
        }
        let configured = configuration[feature].fieldName
        let read = readFieldIndex(feature, in: fields, name: \.name, type: \.type, value: \.value,
                                  configuration: configuration)
        if let read, fields[read].name == configured {
            writeText(configured, value, at: read, in: &fields)
            return
        }
        if let read { fields.remove(at: read) }
        writeText(configured, value, at: fields.firstIndex { $0.name == configured && $0.type == .text }, in: &fields)
    }

    private static func writeText(_ name: String, _ value: String, at index: Int?, in fields: inout [DraftCustomField]) {
        if let index {
            if value.isEmpty { fields.remove(at: index) } else { fields[index].value = value }
        } else if !value.isEmpty {
            fields.append(DraftCustomField(CustomField(name: name, value: value, type: .text, linkedId: nil)))
        }
    }
}

nonisolated extension CustomField {
    var isItemMetadata: Bool { ItemMetadata.isReserved(self) }
}

nonisolated extension VaultItem {
    var itemMetadata: ItemMetadata { ItemMetadata(fields: metadataFields) }

    var metadataFields: [CustomField] {
        switch content {
        case .login(let content): content.customFields
        case .card(let content): content.customFields
        case .identity(let content): content.customFields
        case .secureNote(let content): content.customFields
        case .sshKey(let content): content.customFields
        }
    }
}

nonisolated extension DraftLoginContent {
    var itemMetadata: ItemMetadata {
        ItemMetadata(fields: customFields.map {
            CustomField(name: $0.name, value: $0.value, type: $0.type, linkedId: $0.linkedId)
        })
    }
}

nonisolated extension DraftVaultItem {
    var metadataFields: [DraftCustomField] {
        get {
            switch content {
            case .login(let c): c.customFields
            case .card(let c): c.customFields
            case .identity(let c): c.customFields
            case .secureNote(let c): c.customFields
            case .sshKey(let c): c.customFields
            }
        }
        set {
            switch content {
            case .login(var c): c.customFields = newValue; content = .login(c)
            case .card(var c): c.customFields = newValue; content = .card(c)
            case .identity(var c): c.customFields = newValue; content = .identity(c)
            case .secureNote(var c): c.customFields = newValue; content = .secureNote(c)
            case .sshKey(var c): c.customFields = newValue; content = .sshKey(c)
            }
        }
    }
    var itemMetadata: ItemMetadata {
        ItemMetadata(fields: metadataFields.map { CustomField(name: $0.name, value: $0.value, type: $0.type, linkedId: $0.linkedId) })
    }
}
