import XCTest
@testable import VaultPass

@MainActor
final class NativeControlLogicTests: XCTestCase {
    func testValidationWaitsForInteraction() {
        XCTAssertFalse(FieldValidation(edited: false, submitted: false).shows("Required"))
        XCTAssertTrue(FieldValidation(edited: true, submitted: false).shows("Required"))
        XCTAssertTrue(FieldValidation(edited: false, submitted: true).shows("Required"))
        XCTAssertFalse(FieldValidation(edited: true, submitted: true).shows(nil))
        XCTAssertFalse(FieldValidation(edited: true, submitted: true).shows(""))
    }
    func testStrengthMappingClampsScores() {
        XCTAssertEqual(SecretStrength(score: -1), .weak)
        XCTAssertEqual(SecretStrength(score: 1), .fair)
        XCTAssertEqual(SecretStrength(score: 2), .good)
        XCTAssertEqual(SecretStrength(score: 3), .strong)
        XCTAssertEqual(SecretStrength(score: 99), .strong)
    }
    func testFileSizeFormatting() {
        XCTAssertEqual(ControlLabels.fileSize(-1), ControlLabels.fileSize(0))
        XCTAssertEqual(ControlLabels.fileSize(1024), ByteCountFormatter.string(fromByteCount: 1024, countStyle: .file))
    }
    func testActionLabelsNeverIncludeSecret() {
        XCTAssertEqual(ControlLabels.action("Copy", field: "Password"), "Copy Password")
        XCTAssertEqual(ControlLabels.action("Remove", field: ""), "Remove")
    }
}
