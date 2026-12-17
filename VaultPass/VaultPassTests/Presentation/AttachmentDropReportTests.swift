import XCTest
@testable import VaultPass

/// Message shown when dropped files could not be read, instead of losing them silently.
final class AttachmentDropReportTests: XCTestCase {
    func testNothingSkippedSaysNothing() {
        XCTAssertNil(AttachmentDropReport.message(skipped: []))
    }

    func testSkippedFilesAreCountedAndNamed() {
        XCTAssertEqual(AttachmentDropReport.message(skipped: ["a.pdf"]), "Couldn't read 1 file: a.pdf.")
        XCTAssertEqual(AttachmentDropReport.message(skipped: ["a.pdf", "b.png"]), "Couldn't read 2 files: a.pdf, b.png.")
    }

    func testLongListsAreShortened() {
        XCTAssertEqual(AttachmentDropReport.message(skipped: ["a", "b", "c", "d", "e"]),
                       "Couldn't read 5 files: a, b, c and 2 more.")
    }

    func testFilesWithoutNamesAreStillCounted() {
        XCTAssertEqual(AttachmentDropReport.message(skipped: ["", " "]), "Couldn't read 2 files.")
        XCTAssertEqual(AttachmentDropReport.message(skipped: ["a.pdf", ""]), "Couldn't read 2 files: a.pdf and 1 more.")
    }
}
