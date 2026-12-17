import XCTest
@testable import VaultPass

private nonisolated struct HistoryTestLocation: EncryptedVaultCacheLocation { let directory: URL }

/// Local item history: field comparison, encrypted storage, limits and lock behaviour.
/// Uses a temporary directory and fixed test keys; never touches the user's real history.
@MainActor
final class ItemHistoryTests: XCTestCase {

    private var directory: URL!

    override func setUp() async throws {
        try await super.setUp()
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("ItemHistoryTests-" + UUID().uuidString)
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: directory)
        try await super.tearDown()
    }

    private static let keys = CryptoKeys(encryptionKey: Data(repeating: 3, count: 32), macKey: Data(repeating: 5, count: 32))

    private static func login(_ id: String = "item", password: String? = "old-secret", username: String? = "me",
                              uris: [String] = ["https://a.test"], fields: [CustomField] = [], notes: String? = nil,
                              revision: TimeInterval = 0, favorite: Bool = false, folder: String? = nil,
                              collections: [String] = [], organization: String? = nil) -> VaultItem {
        VaultItem(id: id, name: "Item", isFavorite: favorite, isDeleted: false, creationDate: Date(timeIntervalSince1970: 0),
                  revisionDate: Date(timeIntervalSince1970: revision),
                  content: .login(LoginContent(username: username, password: password,
                                               uris: uris.map { LoginURI(uri: $0, matchType: nil) },
                                               totp: nil, notes: notes, customFields: fields)),
                  folderId: folder, organizationId: organization, collectionIds: collections)
    }

    private func makeStore(account: String = "account-1", enabled: Bool = true,
                           now: @escaping @Sendable () -> Date = { Date() },
                           indexWriteDelay: Duration = .seconds(1)) async -> (ItemHistoryRepositoryImpl, VaultPassCryptoServiceImpl) {
        let crypto = VaultPassCryptoServiceImpl()
        await crypto.unlockWith(keys: Self.keys)
        let store = ItemHistoryRepositoryImpl(crypto: crypto, location: HistoryTestLocation(directory: directory),
                                              accountID: { account }, recordingEnabled: { enabled }, now: now,
                                              indexWriteDelay: indexWriteDelay)
        return (store, crypto)
    }

    // MARK: - Field comparison

    func testPasswordChangeIsRecordedConcealed() {
        let deltas = ItemFieldDiff.deltas(from: Self.login(), to: Self.login(password: "new-secret", revision: 1))
        XCTAssertEqual(deltas, [ItemFieldDiff.Delta(fieldKey: "login.password", label: "Password", oldValue: "old-secret",
                                                    change: .changed, concealed: true)])
    }

    func testFavoriteFolderAndCollectionMovesAreNotFieldChanges() {
        let moved = Self.login(revision: 1, favorite: true, folder: "f", collections: ["c"])
        XCTAssertTrue(ItemFieldDiff.deltas(from: Self.login(), to: moved).isEmpty)
    }

    func testCustomFieldsURIsAndNotes() {
        let old = Self.login(uris: ["https://a.test", "https://b.test"],
                             fields: [CustomField(name: "PIN", value: "1234", type: .hidden, linkedId: nil)], notes: "n1")
        let new = Self.login(uris: ["https://a.test"],
                             fields: [CustomField(name: "Code", value: "x", type: .text, linkedId: nil)], notes: "n2", revision: 1)
        let byKey = Dictionary(uniqueKeysWithValues: ItemFieldDiff.deltas(from: old, to: new).map { ($0.fieldKey, $0) })
        XCTAssertEqual(byKey["uri.1"]?.change, .removed)
        XCTAssertEqual(byKey["uri.1"]?.oldValue, "https://b.test")
        XCTAssertEqual(byKey["field:PIN#0"]?.concealed, true)
        XCTAssertEqual(byKey["field:PIN#0"]?.change, .removed)
        XCTAssertEqual(byKey["field:Code#0"]?.change, .added)
        XCTAssertNil(byKey["field:Code#0"]?.oldValue)
        XCTAssertEqual(byKey["notes"]?.oldValue, "n1")
        XCTAssertNil(byKey["login.password"])
    }

    func testNationalNumberTemplateFieldIsConcealed() {
        var draft = DraftVaultItem.blank(template: .krResidentRegistrationCard)
        guard case .identity(var identity) = draft.content else { return XCTFail("identity") }
        identity.customFields = ItemTemplate.krResidentRegistrationCard.serialize(["residentNumber": "900101-1234567"])
            .map(DraftCustomField.init)
        draft.content = .identity(identity)
        let old = VaultItem(draft)
        identity.customFields = ItemTemplate.krResidentRegistrationCard.serialize(["residentNumber": "900101-1234568"])
            .map(DraftCustomField.init)
        draft.content = .identity(identity)
        let new = VaultItem(draft)
        let delta = ItemFieldDiff.deltas(from: old, to: new).first
        XCTAssertEqual(delta?.label, "Resident Registration Number")
        XCTAssertEqual(delta?.concealed, true)
    }

    // MARK: - Store

    func testRecordsEncryptedAndReadsBackNewestFirst() async throws {
        let (store, _) = await makeStore()
        await store.record([ItemRevisionPair(old: Self.login(), new: Self.login(password: "second", revision: 1))],
                           source: .thisMac, collections: [])
        await store.record([ItemRevisionPair(old: Self.login(password: "second", revision: 1),
                                             new: Self.login(password: "third", revision: 2))],
                           source: .otherDevice, collections: [])
        let changes = try await store.changes(for: "item")
        XCTAssertEqual(changes.map(\.oldValue), ["second", "old-secret"])
        XCTAssertEqual(changes.map(\.source), [.otherDevice, .thisMac])

        await store.flush()  // writes the debounced index back
        let files = storedFiles()
        XCTAssertEqual(files.map(\.lastPathComponent).filter { $0 != "key.json" && $0 != "index.json" }.count, 1,
                       "one file for the one item")
        XCTAssertTrue(files.contains { $0.lastPathComponent == "index.json" }, "the encrypted index is checked below too")
        for file in files {
            let disk = String(decoding: try Data(contentsOf: file), as: UTF8.self)
            XCTAssertFalse(disk.contains("old-secret"))
            XCTAssertFalse(disk.contains("second"))
            XCTAssertFalse(disk.contains("account-1"))
            let attributes = try FileManager.default.attributesOfItem(atPath: file.path)
            XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        }
    }

    /// Every regular file under the history directory.
    private func storedFiles() -> [URL] {
        (FileManager.default.enumerator(at: directory, includingPropertiesForKeys: [.isRegularFileKey])?
            .compactMap { $0 as? URL } ?? [])
            .filter { (try? $0.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true }
    }

    private func itemFiles() -> [URL] { storedFiles().filter { $0.pathExtension == "history" } }

    func testEachItemIsStoredSeparatelyUnderAKeyedName() async throws {
        let (store, _) = await makeStore()
        await store.record([ItemRevisionPair(old: Self.login("alpha"), new: Self.login("alpha", password: "a2", revision: 1)),
                            ItemRevisionPair(old: Self.login("beta"), new: Self.login("beta", password: "b2", revision: 1))],
                           source: .thisMac, collections: [])
        let files = itemFiles()
        XCTAssertEqual(files.count, 2)
        let hashed = ["alpha", "beta"].map(ItemHistoryRepositoryImpl.directoryName(for:))
        for file in files {
            let name = file.deletingPathExtension().lastPathComponent
            XCTAssertFalse(name.contains("alpha") || name.contains("beta"), "names never reveal item IDs")
            XCTAssertFalse(hashed.contains(name), "an unkeyed hash of the ID would be guessable")
        }

        // One edit rewrites one file: the other item's file is untouched.
        let before = try Dictionary(uniqueKeysWithValues: files.map { ($0.lastPathComponent, try Data(contentsOf: $0)) })
        await store.record([ItemRevisionPair(old: Self.login("alpha", password: "a2", revision: 1),
                                             new: Self.login("alpha", password: "a3", revision: 2))],
                           source: .thisMac, collections: [])
        let after = try Dictionary(uniqueKeysWithValues: itemFiles().map { ($0.lastPathComponent, try Data(contentsOf: $0)) })
        XCTAssertEqual(Set(before.keys), Set(after.keys))
        XCTAssertEqual(after.filter { before[$0.key] != $0.value }.count, 1)

        // Reopening reads every item back.
        await store.lock()
        let alpha = try await store.changes(for: "alpha")
        let beta = try await store.changes(for: "beta")
        XCTAssertEqual(alpha.map(\.oldValue), ["a2", "old-secret"])
        XCTAssertEqual(beta.map(\.oldValue), ["old-secret"])

        try await store.clear(itemID: "beta")
        XCTAssertEqual(itemFiles().count, 1, "clearing an item deletes its file")
    }

    func testDamagedItemFileIsDroppedAndOthersSurvive() async throws {
        let (store, _) = await makeStore()
        await store.record([ItemRevisionPair(old: Self.login("a"), new: Self.login("a", password: "x", revision: 1)),
                            ItemRevisionPair(old: Self.login("b"), new: Self.login("b", password: "y", revision: 1))],
                           source: .thisMac, collections: [])
        await store.lock()
        let damaged = try XCTUnwrap(itemFiles().first)
        try Data("torn write".utf8).write(to: damaged)
        let a = try await store.changes(for: "a")
        let b = try await store.changes(for: "b")
        XCTAssertEqual(a.count + b.count, 1)
        XCTAssertFalse(FileManager.default.fileExists(atPath: damaged.path))
    }

    private nonisolated struct LegacyPayload: Codable {
        let accountID: String
        var changes: [String: [ItemFieldChange]]
    }

    private nonisolated struct LegacyEnvelope: Codable {
        let version: Int
        let wrappedKey: String
        let payload: Data
    }

    func testVersionOneHistoryIsMigratedToPerItemFiles() async throws {
        let (store, crypto) = await makeStore()
        let fileKey = try crypto.generateAttachmentKey()
        let change = ItemFieldChange(id: UUID(), itemID: "legacy", fieldKey: "login.password", label: "Password",
                                     oldValue: "from-v1", change: .changed, concealed: true, date: Date(),
                                     source: .thisMac, truncated: false)
        let plaintext = try JSONEncoder().encode(LegacyPayload(accountID: "account-1", changes: ["legacy": [change]]))
        let envelope = LegacyEnvelope(version: 1, wrappedKey: try crypto.encryptAttachmentKey(fileKey, cipherKey: Self.keys),
                                      payload: try crypto.encryptData(plaintext, attachmentKey: fileKey))
        let accountDirectory = directory.appendingPathComponent(ItemHistoryRepositoryImpl.directoryName(for: "account-1"))
        try FileManager.default.createDirectory(at: accountDirectory, withIntermediateDirectories: true)
        let legacyURL = accountDirectory.appendingPathComponent("history.json")
        try JSONEncoder().encode(envelope).write(to: legacyURL)

        let migrated = try await store.changes(for: "legacy")
        XCTAssertEqual(migrated, [change])
        XCTAssertFalse(FileManager.default.fileExists(atPath: legacyURL.path))
        XCTAssertEqual(itemFiles().count, 1)
        await store.lock()
        let reopened = try await store.changes(for: "legacy")
        XCTAssertEqual(reopened, [change])
    }

    func testTotalSizeLimitStillApplies() async throws {
        let clock = TestClock(Date(timeIntervalSince1970: 1_000_000_000))
        let (store, _) = await makeStore(now: { clock.advance(1); return clock.now })
        let big = String(repeating: "v", count: ItemHistoryRepositoryImpl.Limits.maxValueCharacters)
        let items = ItemHistoryRepositoryImpl.Limits.maxTotalBytes / big.utf8.count + 20
        for index in 0..<items {
            await store.record([ItemRevisionPair(old: Self.login("i\(index)", notes: big),
                                                 new: Self.login("i\(index)", revision: 1))],
                               source: .thisMac, collections: [])
        }
        var kept = 0
        for index in 0..<items { kept += try await store.changes(for: "i\(index)").count }
        XCTAssertLessThan(kept, items, "the oldest changes went")
        XCTAssertGreaterThan(kept, 0)
        let first = try await store.changes(for: "i0")
        XCTAssertTrue(first.isEmpty, "oldest first")
        XCTAssertEqual(itemFiles().count, kept, "dropped items lose their files")
    }

    func testUnchangedRevisionAndReencryptionRecordNothing() async throws {
        let (store, _) = await makeStore()
        await store.record([ItemRevisionPair(old: Self.login(), new: Self.login())], source: .otherDevice, collections: [])
        await store.record([ItemRevisionPair(old: Self.login(), new: Self.login(revision: 5))], source: .otherDevice, collections: [])
        let changes = try await store.changes(for: "item")
        XCTAssertTrue(changes.isEmpty)
    }

    func testLockedStoreRefusesAndReopensAfterUnlock() async throws {
        let (store, crypto) = await makeStore()
        await store.record([ItemRevisionPair(old: Self.login(), new: Self.login(password: "x", revision: 1))],
                           source: .thisMac, collections: [])
        await store.lock()
        await crypto.lockVault()
        do {
            _ = try await store.changes(for: "item")
            XCTFail("Expected locked")
        } catch let error as ItemHistoryError {
            XCTAssertEqual(error, .locked)
        }
        await store.record([ItemRevisionPair(old: Self.login(), new: Self.login(password: "y", revision: 2))],
                           source: .thisMac, collections: [])
        await crypto.unlockWith(keys: Self.keys)
        let changes = try await store.changes(for: "item")
        XCTAssertEqual(changes.count, 1, "Nothing is recorded while locked")
    }

    func testHiddenPasswordItemsAreNotRecorded() async throws {
        let (store, _) = await makeStore()
        let collection = OrgCollection(id: "c", organizationId: "o", name: "Team", readOnly: false, hidePasswords: true)
        let old = Self.login(collections: ["c"], organization: "o")
        let new = Self.login(password: "new", revision: 1, collections: ["c"], organization: "o")
        await store.record([ItemRevisionPair(old: old, new: new)], source: .otherDevice, collections: [collection])
        let changes = try await store.changes(for: "item")
        XCTAssertTrue(changes.isEmpty)
    }

    func testDisabledSettingStopsRecording() async throws {
        let (store, _) = await makeStore(enabled: false)
        await store.record([ItemRevisionPair(old: Self.login(), new: Self.login(password: "x", revision: 1))],
                           source: .thisMac, collections: [])
        let changes = try await store.changes(for: "item")
        XCTAssertTrue(changes.isEmpty)
    }

    func testPerItemCapAgeLimitAndTruncation() async throws {
        let clock = TestClock(Date(timeIntervalSince1970: 1_000_000_000))
        let (store, _) = await makeStore(now: { clock.now })
        for index in 0..<25 {
            await store.record([ItemRevisionPair(old: Self.login(password: "p\(index)", revision: Double(index)),
                                                 new: Self.login(password: "p\(index + 1)", revision: Double(index + 1)))],
                               source: .thisMac, collections: [])
            clock.advance(60)
        }
        var changes = try await store.changes(for: "item")
        XCTAssertEqual(changes.count, ItemHistoryRepositoryImpl.Limits.changesPerItem)
        XCTAssertEqual(changes.first?.oldValue, "p24")

        let long = String(repeating: "n", count: ItemHistoryRepositoryImpl.Limits.maxValueCharacters + 10)
        await store.record([ItemRevisionPair(old: Self.login("other", notes: long), new: Self.login("other", revision: 1))],
                           source: .thisMac, collections: [])
        let other = try await store.changes(for: "other")
        XCTAssertEqual(other.first?.truncated, true)
        XCTAssertEqual(other.first?.oldValue?.count, ItemHistoryRepositoryImpl.Limits.maxValueCharacters)

        clock.advance(ItemHistoryRepositoryImpl.Limits.maxAge + 3600)
        await store.lock()  // reopening applies the age limit
        changes = try await store.changes(for: "item")
        XCTAssertTrue(changes.isEmpty)
    }

    func testClearItemClearAllAndAccountSwitch() async throws {
        let (store, _) = await makeStore()
        await store.record([ItemRevisionPair(old: Self.login("a"), new: Self.login("a", password: "x", revision: 1)),
                            ItemRevisionPair(old: Self.login("b"), new: Self.login("b", password: "x", revision: 1))],
                           source: .thisMac, collections: [])
        try await store.clear(itemID: "a")
        let clearedA = try await store.changes(for: "a")
        let keptB = try await store.changes(for: "b")
        XCTAssertTrue(clearedA.isEmpty)
        XCTAssertEqual(keptB.count, 1)

        // Removed in a sync (deleted elsewhere): forgotten.
        await store.record([], source: .otherDevice, collections: [], removedItemIDs: ["b"])
        let removedB = try await store.changes(for: "b")
        XCTAssertTrue(removedB.isEmpty)

        await store.record([ItemRevisionPair(old: Self.login("c"), new: Self.login("c", password: "x", revision: 1))],
                           source: .thisMac, collections: [])
        let (otherAccount, _) = await makeStore(account: "account-2")
        let foreign = try await otherAccount.changes(for: "c")
        XCTAssertTrue(foreign.isEmpty, "Another account never sees this history")
        // Several accounts can be signed in: opening account 2 keeps account 1's history.
        let remaining = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        XCTAssertTrue(remaining.contains(ItemHistoryRepositoryImpl.directoryName(for: "account-1")))

        try await otherAccount.clearAll()
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))
    }

    func testOpeningAccountBKeepsAccountAHistory() async throws {
        let (accountA, _) = await makeStore(account: "account-a")
        await accountA.record([ItemRevisionPair(old: Self.login("a"), new: Self.login("a", password: "new", revision: 1))],
                              source: .thisMac, collections: [])
        let (accountB, _) = await makeStore(account: "account-b")
        await accountB.record([ItemRevisionPair(old: Self.login("b"), new: Self.login("b", password: "new", revision: 1))],
                              source: .thisMac, collections: [])
        let historyB = try await accountB.changes(for: "b")
        XCTAssertEqual(historyB.count, 1)

        // Back to account A (a fresh store, as after switching): its history is intact.
        let (reopenedA, _) = await makeStore(account: "account-a")
        let historyA = try await reopenedA.changes(for: "a")
        XCTAssertEqual(historyA.count, 1)
        XCTAssertEqual(historyA.first?.oldValue, "old-secret")
    }

    func testClearingOneAccountKeepsTheOthers() async throws {
        let (accountA, _) = await makeStore(account: "account-a")
        await accountA.record([ItemRevisionPair(old: Self.login("a"), new: Self.login("a", password: "new", revision: 1))],
                              source: .thisMac, collections: [])
        let (accountB, _) = await makeStore(account: "account-b")
        await accountB.record([ItemRevisionPair(old: Self.login("b"), new: Self.login("b", password: "new", revision: 1))],
                              source: .thisMac, collections: [])

        // Signing out account A while B is active.
        try await accountB.clear(accountID: "account-a")
        let entries = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        XCTAssertFalse(entries.contains(ItemHistoryRepositoryImpl.directoryName(for: "account-a")))
        let keptB = try await accountB.changes(for: "b")
        XCTAssertEqual(keptB.count, 1)
        let (reopenedA, _) = await makeStore(account: "account-a")
        let clearedA = try await reopenedA.changes(for: "a")
        XCTAssertTrue(clearedA.isEmpty)
    }

    func testSyncRecordsOnlyChangedRevisionsFromOtherDevices() async throws {
        let (store, crypto) = await makeStore()
        let vault = VaultRepositoryImpl(apiClient: MockVaultPassAPIClient(), crypto: crypto, itemHistory: store)
        let unchanged = Self.login("same")
        await vault.populate(items: [Self.login(), unchanged], folders: [], organizations: [], collections: [], syncedAt: Date())
        await vault.populate(items: [Self.login(password: "rotated", revision: 9), unchanged],
                             folders: [], organizations: [], collections: [], syncedAt: Date())
        await store.flush()
        let changes = try await store.changes(for: "item")
        XCTAssertEqual(changes.map(\.source), [.otherDevice])
        XCTAssertEqual(changes.first?.oldValue, "old-secret")
        let none = try await store.changes(for: "same")
        XCTAssertTrue(none.isEmpty)
    }

    func testPairsFromAnEndedSessionAreDropped() async throws {
        let (store, _) = await makeStore()
        let ticket = store.ticket()
        store.invalidate()  // lock or sign-out happened after the pairs were made
        store.enqueue([ItemRevisionPair(old: Self.login(), new: Self.login(password: "x", revision: 1))],
                      source: .thisMac, collections: [], ticket: ticket)
        await store.flush()
        let changes = try await store.changes(for: "item")
        XCTAssertTrue(changes.isEmpty)
    }

    func testTicketBoundToAnotherAccountIsRefused() async throws {
        let (store, _) = await makeStore(account: "account-1")
        _ = try await store.changes(for: "item")  // opens and binds account-1
        let foreign = ItemHistoryTicket(epoch: store.ticket().epoch, account: "account-2")
        await store.record([ItemRevisionPair(old: Self.login(), new: Self.login(password: "x", revision: 1))],
                           source: .thisMac, collections: [], ticket: foreign)
        let changes = try await store.changes(for: "item")
        XCTAssertTrue(changes.isEmpty)
        XCTAssertEqual(store.ticket().account, "account-1")
    }

    func testEnqueuedRecordingsApplyInOrder() async throws {
        // Every read of the clock is one second later, so the stored dates show processing order.
        let clock = TestClock(Date(timeIntervalSince1970: 1_000_000_000))
        let (store, _) = await makeStore(now: { clock.advance(1); return clock.now })
        for index in 0..<10 {
            store.enqueue([ItemRevisionPair(old: Self.login(password: "p\(index)", revision: Double(index)),
                                            new: Self.login(password: "p\(index + 1)", revision: Double(index + 1)))],
                          source: .thisMac, collections: [], ticket: store.ticket())
        }
        await store.flush()
        let changes = try await store.changes(for: "item")
        XCTAssertEqual(changes.map(\.oldValue), (0..<10).reversed().map { "p\($0)" })
    }

    func testWrongKeyStartsFreshInsteadOfFailing() async throws {
        let (store, crypto) = await makeStore()
        await store.record([ItemRevisionPair(old: Self.login(), new: Self.login(password: "x", revision: 1))],
                           source: .thisMac, collections: [])
        await store.lock()
        await crypto.unlockWith(keys: CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32)))
        let changes = try await store.changes(for: "item")
        XCTAssertTrue(changes.isEmpty)
    }

    /// A key file that could not be written must not leave the history open: the next call
    /// retries, so item files are never written under a key that is not on disk.
    func testFailedKeyFileWriteIsRetried() async throws {
        let accountDirectory = directory.appendingPathComponent(ItemHistoryRepositoryImpl.directoryName(for: "account-1"),
                                                                isDirectory: true)
        let keyURL = accountDirectory.appendingPathComponent("key.json")
        try FileManager.default.createDirectory(at: accountDirectory, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: accountDirectory.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: accountDirectory.path) }

        let (store, _) = await makeStore()
        let pair = ItemRevisionPair(old: Self.login(), new: Self.login(password: "x", revision: 1))
        await store.record([pair], source: .thisMac, collections: [])
        await store.flush()
        XCTAssertFalse(FileManager.default.fileExists(atPath: keyURL.path))
        var opened = true
        do { _ = try await store.changes(for: "item") } catch { opened = false }
        XCTAssertFalse(opened, "History opened without its key file")

        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: accountDirectory.path)
        await store.record([pair], source: .thisMac, collections: [])
        await store.flush()
        XCTAssertTrue(FileManager.default.fileExists(atPath: keyURL.path))
        let changes = try await store.changes(for: "item")
        XCTAssertEqual(changes.map(\.oldValue), ["old-secret"])
    }

    // MARK: - Bounded memory

    private func recordOne(_ store: ItemHistoryRepositoryImpl, _ id: String) async {
        await store.record([ItemRevisionPair(old: Self.login(id), new: Self.login(id, password: "new-\(id)", revision: 1))],
                           source: .thisMac, collections: [])
    }

    func testHistoryIsDecryptedOnlyForTheItemAsked() async throws {
        let (store, _) = await makeStore()
        await recordOne(store, "a")
        await recordOne(store, "b")
        await store.lock()
        let a = try await store.changes(for: "a")
        XCTAssertEqual(a.map(\.oldValue), ["old-secret"])
        let loaded = await store.loadedItemIDs
        XCTAssertEqual(loaded, ["a"], "opening the history does not keep other items decrypted")
        await recordOne(store, "c")
        let afterRecord = await store.loadedItemIDs
        XCTAssertEqual(afterRecord, ["a", "c"], "recording loads only the changed item")
    }

    func testDecryptedHistoriesAreLimitedToTheMostRecentlyUsed() async throws {
        let (store, _) = await makeStore()
        let capacity = ItemHistoryRepositoryImpl.Limits.cachedItems
        for index in 0..<(capacity + 8) { await recordOne(store, "i\(index)") }
        await store.lock()
        for index in 0..<(capacity + 8) {
            let changes = try await store.changes(for: "i\(index)")
            XCTAssertEqual(changes.count, 1)
        }
        var loaded = await store.loadedItemIDs
        XCTAssertEqual(loaded.count, capacity)
        XCTAssertEqual(loaded.first, "i8", "the least recently used went first")
        let evicted = try await store.changes(for: "i0")
        XCTAssertEqual(evicted.count, 1, "an evicted item is read again from disk")
        loaded = await store.loadedItemIDs
        XCTAssertEqual(loaded.last, "i0")
        XCTAssertEqual(loaded.count, capacity)
    }

    func testLockAndAccountClearForgetDecryptedHistories() async throws {
        let (store, _) = await makeStore()
        await recordOne(store, "a")
        var loaded = await store.loadedItemIDs
        XCTAssertFalse(loaded.isEmpty)
        await store.lock()
        loaded = await store.loadedItemIDs
        XCTAssertTrue(loaded.isEmpty)
        _ = try await store.changes(for: "a")
        try await store.clear(accountID: "account-1")
        loaded = await store.loadedItemIDs
        XCTAssertTrue(loaded.isEmpty)
    }

    func testConsecutiveJobsForOneItemUnderALargeBacklogKeepEveryTransition() async throws {
        // Every read of the clock is one second later, so the stored dates show processing order.
        let clock = TestClock(Date(timeIntervalSince1970: 1_000_000_000))
        let (store, _) = await makeStore(now: { clock.advance(1); return clock.now })
        // A backlog well past any batching threshold, without waiting in between.
        for index in 0..<100 {
            store.enqueue([ItemRevisionPair(old: Self.login("other\(index)"),
                                            new: Self.login("other\(index)", password: "x", revision: 1))],
                          source: .thisMac, collections: [], ticket: store.ticket())
        }
        // A→B, B→C, C→A: merging would lose B, or (A→A) record nothing at all.
        for (index, step) in [("a", "b"), ("b", "c"), ("c", "a")].enumerated() {
            store.enqueue([ItemRevisionPair(old: Self.login(password: step.0, revision: Double(index)),
                                            new: Self.login(password: step.1, revision: Double(index + 1)))],
                          source: .thisMac, collections: [], ticket: store.ticket())
        }
        await store.flush()
        let changes = try await store.changes(for: "item")
        XCTAssertEqual(changes.map(\.oldValue), ["c", "b", "a"], "every transition is recorded, newest first")
        let other = try await store.changes(for: "other99")
        XCTAssertEqual(other.count, 1, "nothing in the backlog was dropped")
    }

    // MARK: - Lock drops queued plaintext

    private func enqueueMany(_ store: ItemHistoryRepositoryImpl, _ count: Int) {
        for index in 0..<count {
            store.enqueue([ItemRevisionPair(old: Self.login("q\(index)"), new: Self.login("q\(index)", password: "x", revision: 1))],
                          source: .thisMac, collections: [], ticket: store.ticket())
        }
    }

    /// Queued pairs hold old and new items in plaintext; they must not outlive the session.
    func testLockDropsQueuedRecordingsAtOnceAndFlushStillReturns() async throws {
        let (store, _) = await makeStore()
        enqueueMany(store, 200)
        store.invalidate()
        XCTAssertEqual(store.queuedRecordingCount, 0, "invalidate drops queued pairs synchronously")
        await store.flush()  // barriers queued around the purge still resolve

        enqueueMany(store, 200)
        await store.lock()
        XCTAssertEqual(store.queuedRecordingCount, 0, "lock drops queued pairs without waiting for the consumer")
        await store.flush()

        enqueueMany(store, 200)
        try await store.clear(accountID: "account-1")
        XCTAssertEqual(store.queuedRecordingCount, 0, "signing the account out drops them too")
        await store.flush()
    }

    func testPairsFromAnEndedSessionAreNeverQueued() async throws {
        let (store, _) = await makeStore()
        let ticket = store.ticket()
        store.invalidate()
        store.enqueue([ItemRevisionPair(old: Self.login(), new: Self.login(password: "x", revision: 1))],
                      source: .thisMac, collections: [], ticket: ticket)
        XCTAssertEqual(store.queuedRecordingCount, 0)
    }

    // MARK: - Persisted index

    private func indexFile(account: String = "account-1") -> URL {
        directory.appendingPathComponent(ItemHistoryRepositoryImpl.directoryName(for: account), isDirectory: true)
            .appendingPathComponent(ItemHistoryRepositoryImpl.Limits.indexFileName)
    }

    func testOpeningWithAnIndexDecryptsOnlyTheRequestedItem() async throws {
        let (store, _) = await makeStore()
        for id in ["a", "b", "c", "d"] { await recordOne(store, id) }
        await store.lock()
        XCTAssertTrue(FileManager.default.fileExists(atPath: indexFile().path))

        // A fresh repository, as after relaunch and unlock.
        let (reopened, _) = await makeStore()
        let b = try await reopened.changes(for: "b")
        XCTAssertEqual(b.map(\.oldValue), ["old-secret"])
        await reopened.waitForMaintenance()
        var decrypted = await reopened.decryptedItemFileCount
        XCTAssertEqual(decrypted, 1, "opening decrypts the requested item file only")
        let complete = await reopened.indexIsComplete
        XCTAssertTrue(complete)

        let none = try await reopened.changes(for: "never-recorded")
        XCTAssertTrue(none.isEmpty)
        decrypted = await reopened.decryptedItemFileCount
        XCTAssertEqual(decrypted, 1, "the index answers for items without history")
    }

    func testDamagedOrMissingIndexIsRebuiltInTheBackground() async throws {
        let (store, _) = await makeStore()
        for id in ["a", "b", "c"] { await recordOne(store, id) }
        await store.lock()
        try Data("torn write".utf8).write(to: indexFile())

        let (rebuilding, _) = await makeStore()
        let b = try await rebuilding.changes(for: "b")
        XCTAssertEqual(b.map(\.oldValue), ["old-secret"], "readable while the index is being rebuilt")
        await rebuilding.waitForMaintenance()
        let rebuilt = await rebuilding.indexIsComplete
        XCTAssertTrue(rebuilt)
        await rebuilding.lock()

        // The rebuilt index serves the next open: one file per request again.
        let (indexed, _) = await makeStore()
        let c = try await indexed.changes(for: "c")
        XCTAssertEqual(c.map(\.oldValue), ["old-secret"])
        await indexed.waitForMaintenance()
        let decrypted = await indexed.decryptedItemFileCount
        XCTAssertEqual(decrypted, 1)
        await indexed.lock()

        // Missing (e.g. a crash between an item write and the index write): same path.
        try FileManager.default.removeItem(at: indexFile())
        let (missing, _) = await makeStore()
        let a = try await missing.changes(for: "a")
        XCTAssertEqual(a.map(\.oldValue), ["old-secret"])
        await missing.waitForMaintenance()
        XCTAssertTrue(FileManager.default.fileExists(atPath: indexFile().path))
        let complete = await missing.indexIsComplete
        XCTAssertTrue(complete)
        XCTAssertEqual(itemFiles().count, 3, "a rebuild keeps every readable item")
    }

    // MARK: - Coalesced index writes

    /// Long enough that the debounce never fires during a test: only flush, lock and close write.
    private static let neverDuringTest: Duration = .seconds(600)

    func testBurstOfRecordingsWritesTheIndexOnce() async throws {
        let (store, _) = await makeStore(indexWriteDelay: Self.neverDuringTest)
        _ = try await store.changes(for: "open")  // creates the history (and its first index)
        let before = await store.indexWriteCount
        for index in 0..<25 {
            store.enqueue([ItemRevisionPair(old: Self.login("b\(index)"), new: Self.login("b\(index)", password: "x", revision: 1))],
                          source: .thisMac, collections: [], ticket: store.ticket())
        }
        await store.flush()
        let after = await store.indexWriteCount
        XCTAssertEqual(after - before, 1, "25 recordings, one index write")
        XCTAssertTrue(FileManager.default.fileExists(atPath: indexFile().path))
        await store.flush()
        let again = await store.indexWriteCount
        XCTAssertEqual(again, after, "nothing pending, nothing written")
    }

    func testCrashBeforeTheIndexIsWrittenBackMeansARebuild() async throws {
        let (store, _) = await makeStore(indexWriteDelay: Self.neverDuringTest)
        await recordOne(store, "a")
        await recordOne(store, "b")
        XCTAssertFalse(FileManager.default.fileExists(atPath: indexFile().path),
                       "deleted before the item writes, not yet written back")

        // A second repository on the same files, as after a crash: no index, so it rebuilds.
        let (afterCrash, _) = await makeStore()
        let a = try await afterCrash.changes(for: "a")
        XCTAssertEqual(a.map(\.oldValue), ["old-secret"])
        await afterCrash.waitForMaintenance()
        let complete = await afterCrash.indexIsComplete
        XCTAssertTrue(complete)
        let b = try await afterCrash.changes(for: "b")
        XCTAssertEqual(b.map(\.oldValue), ["old-secret"], "the rebuilt index found every item")
        XCTAssertTrue(FileManager.default.fileExists(atPath: indexFile().path))
    }

    func testLockWritesThePendingIndex() async throws {
        let (store, _) = await makeStore(indexWriteDelay: Self.neverDuringTest)
        await recordOne(store, "a")
        XCTAssertFalse(FileManager.default.fileExists(atPath: indexFile().path))
        await store.lock()
        XCTAssertTrue(FileManager.default.fileExists(atPath: indexFile().path), "lock writes the index back")

        let (reopened, _) = await makeStore()
        let a = try await reopened.changes(for: "a")
        XCTAssertEqual(a.map(\.oldValue), ["old-secret"])
        let complete = await reopened.indexIsComplete
        XCTAssertTrue(complete, "the written index is used, no rebuild")
        await reopened.waitForMaintenance()
        let decrypted = await reopened.decryptedItemFileCount
        XCTAssertEqual(decrypted, 1)
    }

    func testDebouncedIndexWriteFiresOnItsOwn() async throws {
        let (store, _) = await makeStore(indexWriteDelay: .milliseconds(50))
        await recordOne(store, "a")
        for _ in 0..<200 where !FileManager.default.fileExists(atPath: indexFile().path) {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: indexFile().path), "written without flush or lock")
    }

    func testExpiredHistoryIsPrunedInTheBackgroundWithoutBeingOpened() async throws {
        let clock = TestClock(Date(timeIntervalSince1970: 1_000_000_000))
        let (store, _) = await makeStore(now: { clock.now })
        for id in ["a", "b", "c"] { await recordOne(store, id) }
        await store.lock()
        clock.advance(ItemHistoryRepositoryImpl.Limits.maxAge + 3600)

        let (reopened, _) = await makeStore(now: { clock.now })
        let a = try await reopened.changes(for: "a")
        XCTAssertTrue(a.isEmpty)
        await reopened.waitForMaintenance()
        XCTAssertTrue(itemFiles().isEmpty, "items never asked for lose expired changes too")
        let decrypted = await reopened.decryptedItemFileCount
        XCTAssertEqual(decrypted, 3, "each expired item is read once, one at a time")
    }
}

// MARK: - Bounded memory helpers

final class RecentlyUsedCacheTests: XCTestCase {
    func testEvictsTheLeastRecentlyUsed() {
        var cache = RecentlyUsedCache<Int>(capacity: 2)
        cache.insert(1, for: "a")
        cache.insert(2, for: "b")
        XCTAssertEqual(cache.value(for: "a"), 1)   // "b" is now least recent
        cache.insert(3, for: "c")
        XCTAssertNil(cache.value(for: "b"))
        XCTAssertEqual(cache.keys, ["a", "c"])
        cache.remove("a")
        XCTAssertEqual(cache.keys, ["c"])
        cache.removeAll()
        XCTAssertTrue(cache.keys.isEmpty)
    }
}

final class HistoryJobQueueTests: XCTestCase {
    private func makeQueue() -> HistoryJobQueue<Int> { HistoryJobQueue<Int>(warnAfter: 2) }

    func testKeepsOrderNeverMergesOrDropsEvenOverTheWarningSize() async {
        let queue = makeQueue()
        for value in 1...5 { XCTAssertTrue(queue.push(value)) }
        XCTAssertEqual(queue.pendingCount, 5)
        queue.finish()
        var drained: [Int] = []
        while let value = await queue.next() { drained.append(value) }
        XCTAssertEqual(drained, [1, 2, 3, 4, 5])
        XCTAssertEqual(queue.pendingCount, 0, "consumed elements are released")
    }

    func testWaitingConsumerReceivesThePushAndFinishEndsIt() async throws {
        let queue = makeQueue()
        async let first = queue.next()
        // Give the consumer time to wait, then hand an element over directly.
        try await Task.sleep(for: .milliseconds(50))
        queue.push(1)
        let received = await first
        XCTAssertEqual(received, 1)
        queue.finish()
        let end = await queue.next()
        XCTAssertNil(end)
        XCTAssertFalse(queue.push(2), "nothing is accepted after finish")
    }

    func testRemoveAllDropsMatchesAndKeepsTheRestInOrder() async {
        let queue = makeQueue()
        for value in 1...6 { queue.push(value) }
        XCTAssertEqual(queue.removeAll { $0.isMultiple(of: 2) }, 3)
        XCTAssertEqual(queue.pendingCount, 3)
        XCTAssertEqual(queue.count { $0 > 1 }, 2)
        queue.finish()
        var drained: [Int] = []
        while let value = await queue.next() { drained.append(value) }
        XCTAssertEqual(drained, [1, 3, 5])
    }

    func testRemovedElementsAreReleasedAtOnce() {
        let queue = HistoryJobQueue<QueueToken>(warnAfter: 8)
        var token: QueueToken? = QueueToken()
        weak var watched = token
        if let token { queue.push(token) }
        token = nil
        XCTAssertNotNil(watched, "held by the queue")
        queue.removeAll { _ in true }
        XCTAssertNil(watched, "nothing keeps a removed element alive")
    }

    func testStalePushIsRefused() {
        let queue = makeQueue()
        XCTAssertFalse(queue.push(1, unless: { true }))
        XCTAssertEqual(queue.pendingCount, 0)
        XCTAssertTrue(queue.push(2, unless: { false }))
        XCTAssertEqual(queue.pendingCount, 1)
    }
}

private nonisolated final class QueueToken: Sendable {}

/// A clock the tests move by hand.
private nonisolated final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date
    init(_ start: Date) { current = start }
    var now: Date { lock.withLock { current } }
    func advance(_ seconds: TimeInterval) { lock.withLock { current += seconds } }
}
