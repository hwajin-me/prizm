import XCTest
@testable import VaultPass

final class PasswordHistoryRuleTests: XCTestCase {
    private typealias Rule = PasswordHistoryRule

    func testChangedPasswordIsRetired() {
        let retired = Rule.retired(oldPassword: "old", newPassword: "new", isLogin: true, oldFields: [], newFields: [])
        XCTAssertEqual(retired, [Rule.Retired(kind: .password, value: "old")])
    }

    func testClearedPasswordIsRetiredToo() {
        let retired = Rule.retired(oldPassword: "old", newPassword: nil, isLogin: true, oldFields: [], newFields: [])
        XCTAssertEqual(retired.map(\.value), ["old"])
    }

    func testUnchangedPasswordIsNotRetired() {
        XCTAssertTrue(Rule.retired(oldPassword: "same", newPassword: "same", isLogin: true, oldFields: [], newFields: []).isEmpty)
    }

    func testEmptyOrMissingOldPasswordIsNotRetired() {
        XCTAssertTrue(Rule.retired(oldPassword: "", newPassword: "new", isLogin: true, oldFields: [], newFields: []).isEmpty)
        XCTAssertTrue(Rule.retired(oldPassword: nil, newPassword: "new", isLogin: true, oldFields: [], newFields: []).isEmpty)
    }

    func testChangedOrRemovedHiddenFieldIsRetiredWithItsName() {
        let old = [Rule.Field(name: "PIN", value: "1234", isHidden: true),
                   Rule.Field(name: "Recovery", value: "abcd", isHidden: true),
                   Rule.Field(name: "Note", value: "visible", isHidden: false),
                   Rule.Field(name: "Kept", value: "same", isHidden: true)]
        let new = [Rule.Field(name: "Kept", value: "same", isHidden: true),   // moved, unchanged
                   Rule.Field(name: "PIN", value: "9999", isHidden: true)]    // changed; Recovery and Note removed
        let retired = Rule.retired(oldPassword: nil, newPassword: nil, isLogin: false, oldFields: old, newFields: new)
        XCTAssertEqual(retired.map(\.value), ["PIN: 1234", "Recovery: abcd"],
                       "visible fields and unchanged hidden fields are not history")
        XCTAssertEqual(retired.first?.kind, .hiddenField(name: "PIN"))
    }

    func testEmptyHiddenFieldIsNotRetired() {
        let old = [Rule.Field(name: "PIN", value: "", isHidden: true)]
        XCTAssertTrue(Rule.retired(oldPassword: nil, newPassword: nil, isLogin: false, oldFields: old, newFields: []).isEmpty)
    }

    func testNewestFirstAndCappedAtFive() {
        let existing = ["e1", "e2", "e3", "e4"]
        XCTAssertEqual(Rule.prepend(["a", "b"], to: existing), ["b", "a", "e1", "e2", "e3"])
        XCTAssertEqual(Rule.maximumEntries, 5)
        XCTAssertEqual(Rule.prepend(["x"], to: []), ["x"])
    }
}
