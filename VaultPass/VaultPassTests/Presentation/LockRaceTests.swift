import XCTest
@testable import VaultPass

/// Work that finishes after a cancel or lock must not bring secrets back (review findings 1–3).
@MainActor
final class LockRaceTests: XCTestCase {

    /// Shared mutable state for main-actor callbacks (closures may not capture `var`s).
    @MainActor private final class Box<Value> {
        var value: Value
        init(_ value: Value) { self.value = value }
    }

    /// A one-account Google Authenticator export (secret JBSWY3DPEHPK3PXP, issuer Example).
    private static let exportLink: String = {
        func varint(_ value: UInt64) -> [UInt8] {
            var value = value, out: [UInt8] = []
            repeat { var byte = UInt8(value & 0x7F); value >>= 7; if value != 0 { byte |= 0x80 }; out.append(byte) } while value != 0
            return out
        }
        func bytes(_ field: UInt64, _ data: [UInt8]) -> [UInt8] { varint(field << 3 | 2) + varint(UInt64(data.count)) + data }
        let secret: [UInt8] = [0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21, 0xDE, 0xAD, 0xBE, 0xEF]
        let account = bytes(1, secret) + bytes(2, Array("alice".utf8)) + bytes(3, Array("Example".utf8)) + varint(6 << 3) + [2]
        let payload = bytes(1, account)
        let encoded = Data(payload).base64EncodedString().addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        return "otpauth-migration://offline?data=\(encoded)"
    }()

    /// Runs `during` on the main actor while "detection" is in flight, then returns `payloads`.
    private final class InterruptingDetector: OneTimeCodeQRDetecting, @unchecked Sendable {
        let payloads: [String]
        let during: @MainActor () -> Void
        init(payloads: [String], during: @escaping @MainActor () -> Void) { self.payloads = payloads; self.during = during }
        func qrPayloads(in imageData: Data) async throws -> [String] {
            await MainActor.run { during() }
            return payloads
        }
    }

    private func importModel() -> AuthenticatorImportViewModel {
        let repository = MockVaultRepository()
        return AuthenticatorImportViewModel(create: CreateVaultItemUseCaseImpl(repository: repository),
                                            edit: EditVaultItemUseCaseImpl(repository: repository))
    }

    func testImportDetectionFinishingAfterCancelIsDropped() async {
        let model = importModel()
        let detector = InterruptingDetector(payloads: [Self.exportLink]) { model.clear() }
        await model.scan(Data([1]), detector: detector)
        XCTAssertTrue(model.entries.isEmpty, "secrets parsed after cancel must not reappear")
        XCTAssertNil(model.message)
    }

    func testImportDetectionWithoutInterruptionAddsTheAccount() async {
        let model = importModel()
        await model.scan(Data([1]), detector: InterruptingDetector(payloads: [Self.exportLink]) {})
        XCTAssertEqual(model.entries.count, 1)
        model.clear()
        XCTAssertTrue(model.entries.isEmpty)
    }

    func testRepromptLoginsAreNeverImportTargets() {
        let account = AuthenticatorMigrationAccount(id: 1, issuer: "Example", account: "alice", uri: "otpauth://totp/x")
        let item = VaultItem(id: "r", name: "Example", isFavorite: false, isDeleted: false, creationDate: .now, revisionDate: .now,
                             content: .login(LoginContent(username: "alice", password: nil, uris: [], totp: nil, notes: nil, customFields: [])),
                             reprompt: 1)
        XCTAssertTrue(AuthenticatorImportMatching.candidates(for: account, in: [item], canEdit: { _ in true }).isEmpty)
    }

    func testEditorScanFinishingAfterCancelDoesNotFillTheEditor() async {
        let holder = Box<OneTimeCodeScanModel?>(nil)
        let detector = InterruptingDetector(payloads: ["otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&issuer=A",
                                                       "otpauth://totp/C:d?secret=JBSWY3DPEHPK3PXP&issuer=C"]) { holder.value?.cancel() }
        let model = OneTimeCodeScanModel(detector: detector)
        holder.value = model
        let applied = Box(false)
        model.onSetup = { _ in applied.value = true }
        await model.scan(Data([1]))
        XCTAssertFalse(applied.value)
        XCTAssertTrue(model.choices.isEmpty, "no secret choices after cancel")
        XCTAssertFalse(model.isScanning)
    }

    /// Calls `during` while `changes(for:)` is in flight, like a lock arriving mid-load.
    private final class InterruptingHistory: ItemHistoryRepository, @unchecked Sendable {
        var during: (@MainActor () -> Void)?
        func changes(for itemID: String) async throws -> [ItemFieldChange] {
            if let during { await MainActor.run { during() } }
            return [ItemFieldChange(id: UUID(), itemID: itemID, fieldKey: "login.password", label: "Password",
                                    oldValue: "secret", change: .changed, concealed: true, date: .now,
                                    source: .thisMac, truncated: false)]
        }
        func clear(itemID: String) async throws {}
        func clear(accountID: String) async throws {}
        func clearAll() async throws {}
    }

    func testHistoryLoadFinishingAfterLockIsDropped() async {
        let repository = InterruptingHistory()
        let model = ItemHistoryViewModel(itemID: "i", passwordHistory: [PasswordHistoryEntry(password: "old", lastUsedDate: .now)],
                                         repository: repository)
        repository.during = { model.forget() }
        await model.load()
        XCTAssertTrue(model.groups.isEmpty, "neither the late change nor the synced history comes back")
        repository.during = nil
        await model.load()
        XCTAssertTrue(model.groups.isEmpty, "a forgotten model stays empty")
    }

    func testHistoryLoadsBothSources() async {
        let model = ItemHistoryViewModel(itemID: "i", passwordHistory: [PasswordHistoryEntry(password: "old", lastUsedDate: .distantPast)],
                                         repository: InterruptingHistory())
        await model.load()
        XCTAssertEqual(model.groups.flatMap(\.rows).map(\.value), ["secret", "old"])
    }
}

extension LockRaceTests {
    func testImageAcquiredBeforeACancelIsIgnored() async {
        let detected = Box(false)
        let model = OneTimeCodeScanModel(detector: InterruptingDetector(payloads: []) { detected.value = true })
        let started = model.generation
        model.cancel()   // the editor closed while a drop or screen capture was pending
        await model.scan(Data([1]), acquiredAt: started)
        model.fail("late", acquiredAt: started)
        XCTAssertFalse(detected.value, "detection never starts for a late image")
        XCTAssertNil(model.message)
    }

    func testImportImageAcquiredBeforeLockIsIgnored() async {
        let detected = Box(false)
        let model = importModel()
        let started = model.generation
        model.clear()
        await model.scan(Data([1]), detector: InterruptingDetector(payloads: [Self.exportLink]) { detected.value = true },
                         acquiredAt: started)
        XCTAssertFalse(detected.value)
        XCTAssertTrue(model.entries.isEmpty)
    }
}
