import Foundation

/// The preferences store for code that cannot receive one by injection.
///
/// Unit tests run inside the app process and share its bundle identifier, so writing to
/// `UserDefaults.standard` there changes the developer's real Prizm preferences (it used to
/// switch Touch ID unlock off) and lets parallel test hosts overwrite each other.
/// Under XCTest, debug builds therefore use a store that never reaches disk.
nonisolated enum AppDefaults {
    nonisolated(unsafe) static let store: UserDefaults = {
        #if DEBUG
        if isTesting { return InMemoryDefaults() }
        #endif
        return .standard
    }()

    /// A store for one test double; the shared `store` would leak state between tests.
    static func ephemeral() -> UserDefaults {
        #if DEBUG
        InMemoryDefaults()
        #else
        .standard
        #endif
    }

    /// Local item field history (Settings > Security). On unless the user turns it off;
    /// turning it off stops recording and keeps what is already stored.
    static let itemHistoryEnabledKey = "itemHistoryEnabled"
    static var itemHistoryEnabled: Bool { (store.object(forKey: itemHistoryEnabledKey) as? Bool) ?? true }

    static var isTesting: Bool {
        ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
    }
}

#if DEBUG
/// `UserDefaults(suiteName:)` leaves a plist in ~/Library/Preferences for every name, even
/// after its domain is removed. Tests create hundreds per run, so they use this instead.
/// Every accessor is overridden: Foundation does not document which ones call each other.
nonisolated final class InMemoryDefaults: UserDefaults, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: Any] = [:]

    init() { super.init(suiteName: nil)! }

    private func store(_ value: Any?, _ key: String) {
        lock.withLock { values[key] = value }
        NotificationCenter.default.post(name: UserDefaults.didChangeNotification, object: self)
    }

    override func object(forKey key: String) -> Any? { lock.withLock { values[key] } }
    override func set(_ value: Any?, forKey key: String) { store(value, key) }
    override func set(_ value: Bool, forKey key: String) { store(NSNumber(value: value), key) }
    override func set(_ value: Int, forKey key: String) { store(NSNumber(value: value), key) }
    override func set(_ value: Double, forKey key: String) { store(NSNumber(value: value), key) }
    override func set(_ value: Float, forKey key: String) { store(NSNumber(value: value), key) }
    override func set(_ url: URL?, forKey key: String) { store(url, key) }
    override func removeObject(forKey key: String) { store(nil, key) }
    override func bool(forKey key: String) -> Bool { (object(forKey: key) as? NSNumber)?.boolValue ?? false }
    override func integer(forKey key: String) -> Int { (object(forKey: key) as? NSNumber)?.intValue ?? 0 }
    override func double(forKey key: String) -> Double { (object(forKey: key) as? NSNumber)?.doubleValue ?? 0 }
    override func float(forKey key: String) -> Float { (object(forKey: key) as? NSNumber)?.floatValue ?? 0 }
    override func string(forKey key: String) -> String? {
        let value = object(forKey: key)
        return value as? String ?? (value as? NSNumber)?.stringValue
    }
    override func data(forKey key: String) -> Data? { object(forKey: key) as? Data }
    override func url(forKey key: String) -> URL? { object(forKey: key) as? URL }
    override func array(forKey key: String) -> [Any]? { object(forKey: key) as? [Any] }
    override func stringArray(forKey key: String) -> [String]? { object(forKey: key) as? [String] }
    override func dictionary(forKey key: String) -> [String: Any]? { object(forKey: key) as? [String: Any] }
    override func dictionaryRepresentation() -> [String: Any] { lock.withLock { values } }
    override func synchronize() -> Bool { true }
}
#endif
