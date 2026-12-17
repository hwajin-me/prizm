import XCTest

/// The main journeys of the iOS app over the seeded in-memory vault (`UITestFixtures`): no
/// server, no account, no keychain. Each step attaches a screenshot.
@MainActor
final class VaultJourneyTests: XCTestCase {
    private var app: XCUIApplication!

    override func setUp() async throws {
        continueAfterFailure = false
        app = XCUIApplication()
    }

    private func launch(_ arguments: String...) {
        app.launchArguments = arguments
        app.launch()
    }

    private func shoot(_ name: String) {
        let attachment = XCTAttachment(screenshot: app.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    private func expect(_ element: XCUIElement, _ what: String) {
        XCTAssertTrue(element.waitForExistence(timeout: 10), "\(what) is missing")
    }

    func testBrowseOpenEditAndCancel() {
        launch("--ui-test-vault")
        let items = app.tabBars.buttons["Items"]
        expect(items, "Items tab")
        items.tap()
        let row = app.staticTexts["Alpha Bank"]
        expect(row, "Alpha Bank row")
        shoot("items")
        row.tap()
        let edit = app.buttons["Edit"].firstMatch
        expect(edit, "Edit button")
        shoot("detail")
        edit.tap()
        let cancel = app.navigationBars.buttons["Cancel"]
        expect(cancel, "Cancel in the editor")
        shoot("editor")
        app.swipeUp()
        shoot("editor-lower")
        cancel.tap()
        expect(edit, "Detail after the editor closed")
        app.swipeUp()
        shoot("detail-lower")
    }

    func testCodesTrashAndFolders() {
        launch("--ui-test-vault")
        let codes = app.staticTexts["Codes"]
        expect(codes, "Codes")
        codes.tap()
        expect(app.staticTexts["Beta Mail"], "Beta Mail code")
        sleep(1)
        shoot("codes")
        app.navigationBars.buttons.firstMatch.tap()
        expect(app.staticTexts["All Items"], "Home")
        app.swipeUp()
        app.swipeUp()
        shoot("home-lower")
        app.staticTexts["Trash"].firstMatch.tap()
        expect(app.staticTexts["Zeta Trashed"], "Trashed item")
        shoot("trash")
    }

    func testSearchFindsAnItem() {
        launch("--ui-test-vault")
        let search = app.tabBars.buttons["Search"]
        expect(search, "Search tab")
        search.tap()
        let field = app.searchFields.firstMatch
        expect(field, "Search field")
        shoot("search-empty")
        field.tap()
        field.typeText("beta")
        expect(app.staticTexts["Beta Mail"], "Search result")
        XCTAssertFalse(app.staticTexts["Alpha Bank"].exists)
        shoot("search")
        app.staticTexts["Beta Mail"].firstMatch.tap()
        expect(app.buttons["Edit"].firstMatch, "Search result detail")
        app.navigationBars.buttons.firstMatch.tap()
        expect(field, "Search field after returning")
        field.tap()
        field.buttons.firstMatch.tap()
        expect(app.buttons["beta"].firstMatch, "Recent search")
        expect(app.staticTexts["Beta Mail"].firstMatch, "Recently viewed item")
        shoot("search-history")
        app.buttons["beta"].firstMatch.tap()
        expect(app.staticTexts["Beta Mail"].firstMatch, "Replayed search")
        XCTAssertEqual(field.value as? String, "beta")
    }

    func testEmptySearchAndHistoryRemoval() {
        launch("--ui-test-vault")
        let search = app.tabBars.buttons["Search"]
        expect(search, "Search tab")
        search.tap()
        let field = app.searchFields.firstMatch
        expect(field, "Search field")
        field.tap()
        field.typeText("nomatchxyz")
        expect(app.staticTexts["No Results"].firstMatch, "Empty result message")
        let toggle = app.switches["Also search passwords and hidden fields"].firstMatch
        expect(toggle, "Hidden fields switch")
        XCTAssertTrue(toggle.isHittable)
        shoot("no-results")
        field.typeText("\n")
        field.tap()
        field.buttons.firstMatch.tap()
        let history = app.buttons["nomatchxyz"].firstMatch
        expect(history, "Submitted query")
        history.swipeLeft()
        app.buttons["Delete"].firstMatch.tap()
        XCTAssertTrue(history.waitForNonExistence(timeout: 5))
    }

    func testFilteredSearchRecovery() {
        launch("--ui-test-vault")
        let items = app.tabBars.buttons["Items"]
        expect(items, "Items tab")
        items.tap()
        let menu = app.buttons["Sort and Filter"].firstMatch
        expect(menu, "List options")
        menu.tap()
        app.buttons["Show"].firstMatch.tap()
        app.buttons["Shared"].firstMatch.tap()
        app.tabBars.buttons["Search"].tap()
        let field = app.searchFields.firstMatch
        expect(field, "Search field")
        field.tap()
        field.typeText("beta")
        let reset = app.buttons["Show All Items"].firstMatch
        expect(reset, "Remove the active filter")
        reset.tap()
        expect(app.staticTexts["Beta Mail"].firstMatch, "Result after resetting filter")
    }

    func testNewItemSettingsGeneratorAndSecurity() {
        launch("--ui-test-vault")
        let home = app.tabBars.buttons["Home"]
        expect(home, "Home tab")
        app.tabBars.buttons["Security"].tap()
        sleep(2)
        shoot("security")
        app.tabBars.buttons["Settings"].tap()
        expect(app.staticTexts["AutoFill"], "AutoFill settings")
        shoot("settings")
        app.staticTexts["Security"].firstMatch.tap()
        expect(app.staticTexts["Auto-Lock"], "Security settings")
        shoot("settings-security")
        home.tap()
        app.swipeUp()
        app.swipeUp()
        app.staticTexts["Password Generator"].tap()
        sleep(1)
        shoot("generator")
    }

    func testHistorySyncIsSeparateAndOptIn() {
        launch("--ui-test-vault")
        let settings = app.tabBars.buttons["Settings"]
        expect(settings, "Settings tab")
        settings.tap()
        app.staticTexts["Sync and iCloud"].firstMatch.tap()
        let history = app.switches["Sync encrypted activity history"].firstMatch
        expect(history, "Activity history option")
        XCTAssertEqual(history.value as? String, "0")
        if !history.isHittable { app.swipeUp() }
        let preferences = app.switches["Sync non-secret settings between devices"].firstMatch
        let original = preferences.value as? String
        // SwiftUI exposes the full row as a switch. Tap the trailing control itself.
        let control = CGVector(dx: 0.92, dy: 0.5)
        history.coordinate(withNormalizedOffset: control).tap()
        shoot("history-sync")
        let clear = app.buttons["Clear Synced Activity History…"].firstMatch
        expect(clear, "Clear history action")
        XCTAssertEqual(history.value as? String, "1")
        XCTAssertEqual(preferences.value as? String, original)
        history.coordinate(withNormalizedOffset: control).tap()
        XCTAssertTrue(clear.waitForNonExistence(timeout: 5))
        XCTAssertEqual(history.value as? String, "0")
    }

    func testLockedScreen() {
        launch("--ui-test-locked")
        expect(app.secureTextFields.firstMatch, "Master password field")
        XCTAssertFalse(app.tabBars.firstMatch.exists)
        shoot("locked")
    }
}
