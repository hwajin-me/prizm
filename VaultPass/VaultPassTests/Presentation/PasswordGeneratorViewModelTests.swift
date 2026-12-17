import XCTest
import AppKit
@testable import VaultPass

@MainActor
final class PasswordGeneratorViewModelTests: XCTestCase {

    private var defaults: UserDefaults!
    private var provider: MockRandomnessProvider!

    override func setUp() async throws {
        try await super.setUp()
        defaults = InMemoryDefaults()
        provider = MockRandomnessProvider()
    }

    override func tearDown() async throws {
        try await super.tearDown()
    }

    func testMenuGeneratorReloadsLatestEditorOptions() {
        let menu = PasswordGeneratorViewModel(provider: provider, defaults: defaults, reloadBeforeGenerate: true)
        let editor = PasswordGeneratorViewModel(provider: provider, defaults: defaults)
        editor.length = 42
        menu.generate()
        XCTAssertEqual(menu.generatedValue.count, 42)
        XCTAssertEqual(PasswordGeneratorConfig.load(from: defaults).length, 42)
    }

    func testMenuGeneratorGeneratesNothingUntilAsked() {
        let menu = PasswordGeneratorViewModel(provider: provider, defaults: defaults, reloadBeforeGenerate: true,
                                              generatesOnInit: false)
        XCTAssertEqual(menu.generatedValue, "")
        XCTAssertNil(menu.errorMessage)
        // Nothing generated means nothing saved: the editor's stored options stay untouched.
        XCTAssertNil(defaults.object(forKey: "pwgen.length"), "init wrote generator options")
        menu.generate()
        XCTAssertEqual(menu.generatedValue.count, PasswordGeneratorConfig.load(from: defaults).length)
    }

    func testEditorGeneratorStillShowsAValueAtOnce() {
        let editor = PasswordGeneratorViewModel(provider: provider, defaults: defaults)
        XCTAssertFalse(editor.generatedValue.isEmpty)
    }

    func testClipboardLockClearsOnlyOurChange() {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let owner = SecretClipboard(pasteboard: board)
        owner.copy("secret")
        NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        XCTAssertNil(board.string(forType: .string))
        owner.copy("secret")
        board.clearContents()
        board.setString("secret", forType: .string)
        owner.clear()
        XCTAssertEqual(board.string(forType: .string), "secret")
    }

    func testClipboardTimeoutSurvivesGeneratorDestruction() async throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let owner = SecretClipboard(pasteboard: board)
        owner.copy("secret", timeout: .milliseconds(1))
        try await Task.sleep(for: .milliseconds(30))
        XCTAssertNil(board.string(forType: .string))
    }

    func testInit_generatesValueImmediately() {
        let vm = PasswordGeneratorViewModel(provider: provider, defaults: defaults)
        XCTAssertFalse(vm.generatedValue.isEmpty)
    }

    func testConfigChange_triggersRegeneration() {
        let vm = PasswordGeneratorViewModel(provider: provider, defaults: defaults)
        let first = vm.generatedValue
        vm.length = 32
        // Value should change (different length = different output).
        XCTAssertNotEqual(vm.generatedValue.count, first.count)
    }

    func testModeSwitch_triggersRegeneration() {
        let vm = PasswordGeneratorViewModel(provider: provider, defaults: defaults)
        vm.mode = .passphrase
        XCTAssertTrue(vm.generatedValue.contains("-"))
    }

    func testStrengthEstimateRespondsToLengthAndMode() {
        let vm = PasswordGeneratorViewModel(provider: provider, defaults: defaults)
        vm.mode = .password
        vm.length = 5
        XCTAssertEqual(vm.strengthLabel, "Weak")
        vm.length = 32
        XCTAssertEqual(vm.strengthLabel, "Strong")
        XCTAssertEqual(vm.strengthFraction, 1)
        vm.mode = .passphrase
        vm.wordCount = 6
        XCTAssertGreaterThan(vm.strengthBits, 70)
    }

    func testCopyToClipboard_writesToPasteboard() {
        let vm = PasswordGeneratorViewModel(provider: provider, defaults: defaults)
        vm.copyToClipboard()
        let pasted = AppPasteboard.general.string(forType: .string)
        XCTAssertEqual(pasted, vm.generatedValue)
        XCTAssertNotNil(AppPasteboard.general.string(forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")))
    }

    func testSettingsPersisted_toUserDefaults() {
        let vm = PasswordGeneratorViewModel(provider: provider, defaults: defaults)
        vm.length = 42
        vm.mode = .passphrase

        // Load a new VM from the same defaults — should restore.
        let provider2 = MockRandomnessProvider()
        let vm2 = PasswordGeneratorViewModel(provider: provider2, defaults: defaults)
        XCTAssertEqual(vm2.length, 42)
        XCTAssertEqual(vm2.mode, .passphrase)
    }

    func testDefaultsRestored_onFirstLaunch() {
        let vm = PasswordGeneratorViewModel(provider: provider, defaults: defaults)
        XCTAssertEqual(vm.mode, .password)
        XCTAssertEqual(vm.length, 16)
        XCTAssertEqual(vm.wordCount, 6)
        XCTAssertTrue(vm.includeUppercase)
        XCTAssertTrue(vm.includeLowercase)
        XCTAssertTrue(vm.includeDigits)
        XCTAssertTrue(vm.includeSymbols)
        XCTAssertFalse(vm.avoidAmbiguous)
        XCTAssertEqual(vm.separator, "-")
        XCTAssertFalse(vm.capitalize)
        XCTAssertFalse(vm.includeNumber)
    }
}
