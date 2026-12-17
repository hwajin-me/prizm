import XCTest
@testable import VaultPass

private struct StubDetector: OneTimeCodeQRDetecting {
    var payloads: [String] = []
    var error: OneTimeCodeQRError?
    func qrPayloads(in imageData: Data) async throws -> [String] {
        if let error { throw error }
        return payloads
    }
}

final class OneTimeCodeQRTests: XCTestCase {
    private let good = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"
    private let other = "otpauth://totp/Other:bob?secret=JBSWY3DPEHPK3PXP"

    func testAcceptsTOTPAndReadsLabel() throws {
        let setups = try OneTimeCodeQR.setups(from: [good, good])
        XCTAssertEqual(setups.count, 1, "duplicates collapse")
        XCTAssertEqual(setups.first?.issuer, "Example")
        XCTAssertEqual(setups.first?.account, "alice@example.com")
        XCTAssertEqual(setups.first?.uri, good)
    }

    func testIssuerParameterWinsOverLabelPrefix() {
        let label = OneTimeCodeQR.label(of: "otpauth://totp/Old:me?secret=JBSWY3DPEHPK3PXP&issuer=New")
        XCTAssertEqual(label.issuer, "New")
        XCTAssertEqual(label.account, "me")
    }

    func testSeveralCodesAreAllReturnedForChoosing() throws {
        XCTAssertEqual(try OneTimeCodeQR.setups(from: [good, other]).map(\.title), ["Example (alice@example.com)", "Other (bob)"])
    }

    func testSpecificErrors() {
        XCTAssertThrowsError(try OneTimeCodeQR.setups(from: [])) { XCTAssertEqual($0 as? OneTimeCodeQRError, .noQRCode) }
        XCTAssertThrowsError(try OneTimeCodeQR.setups(from: ["otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1"])) {
            XCTAssertEqual($0 as? OneTimeCodeQRError, .counterBased)
        }
        XCTAssertThrowsError(try OneTimeCodeQR.setups(from: ["otpauth-migration://offline?data=AAAA"])) {
            XCTAssertEqual($0 as? AuthenticatorMigrationError, .invalidData, "a damaged export says so")
        }
        XCTAssertThrowsError(try OneTimeCodeQR.setups(from: ["otpauth://totp/x?secret=not-base32!"])) {
            XCTAssertEqual($0 as? OneTimeCodeQRError, .invalidSetupKey)
        }
        XCTAssertThrowsError(try OneTimeCodeQR.setups(from: ["https://example.com"])) {
            XCTAssertEqual($0 as? OneTimeCodeQRError, .notOneTimeCode)
        }
    }

    func testFillNeverOverwritesNameOrUsername() throws {
        let setup = try XCTUnwrap(OneTimeCodeQR.setups(from: [good]).first)
        var totp: String? = nil, username: String? = "kept", name = "Kept"
        OneTimeCodeFill.apply(setup, totp: &totp, username: &username, name: &name)
        XCTAssertEqual(totp, good)
        XCTAssertEqual(username, "kept")
        XCTAssertEqual(name, "Kept")
        var emptyUser: String? = nil, emptyName = ""
        OneTimeCodeFill.apply(setup, totp: &totp, username: &emptyUser, name: &emptyName)
        XCTAssertEqual(emptyUser, "alice@example.com")
        XCTAssertEqual(emptyName, "Example")
    }

    @MainActor
    func testScanModelAppliesOneSetupAndOffersAChoiceForSeveral() async {
        var applied: [String] = []
        let single = OneTimeCodeScanModel(detector: StubDetector(payloads: [good]))
        single.onSetup = { applied.append($0.uri) }
        await single.scan(Data([1]))
        XCTAssertEqual(applied, [good])
        XCTAssertFalse(single.messageIsError)

        let several = OneTimeCodeScanModel(detector: StubDetector(payloads: [good, other]))
        await several.scan(Data([1]))
        XCTAssertEqual(several.choices.count, 2)

        let failing = OneTimeCodeScanModel(detector: StubDetector(error: .imageTooLarge))
        await failing.scan(Data([1]))
        XCTAssertTrue(failing.messageIsError)
        XCTAssertEqual(failing.message, OneTimeCodeQRError.imageTooLarge.localizedDescription)
    }

    func testVisionDetectorRefusesOversizedAndUnreadableImages() async {
        let detector = VisionQRCodeDetector()
        do { _ = try await detector.qrPayloads(in: Data(count: OneTimeCodeQR.maxImageBytes + 1)); XCTFail() }
        catch { XCTAssertEqual(error as? OneTimeCodeQRError, .imageTooLarge) }
        do { _ = try await detector.qrPayloads(in: Data("not an image".utf8)); XCTFail() }
        catch { XCTAssertEqual(error as? OneTimeCodeQRError, .unreadableImage) }
    }
}
