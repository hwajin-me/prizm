import XCTest
@testable import VaultPass

final class SyncIssueDiagnosticsTests: XCTestCase {
    func testPartialIssueHasSafeReadableDiagnostics() {
        let issue = CipherDecryptionFailure(cipherID: "abcdef12-3456", cipherType: 3,
            isOrganization: false, reason: "partialDecryption", failedFieldNames: ["card.number"])
        let text = SyncIssueDiagnostics.text(issue)
        XCTAssertTrue(text.contains("Card"))
        XCTAssertTrue(text.contains("abcdef12"))
        XCTAssertTrue(text.contains("read-only"))
        XCTAssertTrue(text.contains("Card Number"))
    }

    func testAttachmentOnlyFailureRemainsEditable() {
        let issue = CipherDecryptionFailure(cipherID: "1", cipherType: 1, isOrganization: false,
            reason: "partialDecryption", failedFieldNames: ["attachment.name"])
        XCTAssertFalse(SyncIssueDiagnostics.blocksEditing(issue))
        for fields in [[], ["login.password"], ["attachment.name", "notes"]] as [[String]] {
            XCTAssertTrue(SyncIssueDiagnostics.blocksEditing(.init(cipherID: "1", cipherType: 1,
                isOrganization: false, reason: "partialDecryption", failedFieldNames: fields)))
        }
        XCTAssertFalse(SyncIssueDiagnostics.text(issue).contains("read-only"))
    }

    func testUnsupportedAndUnknownReasons() {
        XCTAssertTrue(SyncIssueDiagnostics.text(.init(cipherID: "123", cipherType: 99,
            isOrganization: false, reason: "unsupportedCipherType(99)", failedFieldNames: [])).contains("needs a newer version"))
        XCTAssertFalse(SyncIssueDiagnostics.text(.init(cipherID: "123", cipherType: 1,
            isOrganization: false, reason: "PRIVATE", failedFieldNames: ["PRIVATE"])).contains("PRIVATE"))
    }
}
