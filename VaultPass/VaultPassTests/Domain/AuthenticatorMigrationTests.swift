import XCTest
@testable import VaultPass

/// Google Authenticator export parsing. Payloads are built here with a tiny protobuf encoder so
/// every field, wire type and malformed case is explicit.
final class AuthenticatorMigrationTests: XCTestCase {

    // MARK: Encoder

    private func varint(_ value: UInt64) -> [UInt8] {
        var value = value, out: [UInt8] = []
        repeat {
            var byte = UInt8(value & 0x7F)
            value >>= 7
            if value != 0 { byte |= 0x80 }
            out.append(byte)
        } while value != 0
        return out
    }
    private func bytesField(_ number: UInt64, _ bytes: [UInt8]) -> [UInt8] {
        varint(number << 3 | 2) + varint(UInt64(bytes.count)) + bytes
    }
    private func varintField(_ number: UInt64, _ value: UInt64) -> [UInt8] {
        varint(number << 3) + varint(value)
    }
    /// "Hello!" + DE AD BE EF, which is JBSWY3DPEHPK3PXP in base32.
    private let secret: [UInt8] = [0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21, 0xDE, 0xAD, 0xBE, 0xEF]

    private func parameters(name: String = "alice@example.com", issuer: String = "Example",
                            algorithm: UInt64 = 1, digits: UInt64 = 1, type: UInt64 = 2) -> [UInt8] {
        bytesField(1, secret) + bytesField(2, Array(name.utf8)) + bytesField(3, Array(issuer.utf8))
            + varintField(4, algorithm) + varintField(5, digits) + varintField(6, type)
    }
    private func payload(_ accounts: [[UInt8]], size: UInt64 = 1, index: UInt64 = 0) -> [UInt8] {
        accounts.flatMap { bytesField(1, $0) } + varintField(2, 1) + varintField(3, size)
            + varintField(4, index) + varintField(5, 42)
    }
    private func link(_ bytes: [UInt8]) -> String {
        let encoded = Data(bytes).base64EncodedString().addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
        return "otpauth-migration://offline?data=\(encoded)"
    }

    // MARK: Tests

    func testBase32MatchesRFC4648() {
        XCTAssertEqual(AuthenticatorMigration.base32(secret), "JBSWY3DPEHPK3PXP")
        XCTAssertEqual(AuthenticatorMigration.base32(Array("f".utf8)), "MY")
        XCTAssertEqual(AuthenticatorMigration.base32(Array("foobar".utf8)), "MZXW6YTBOI")
    }

    func testTOTPAccountBecomesOtpauthURI() throws {
        let batch = try AuthenticatorMigration.parse(link(payload([parameters(name: "Example:alice@example.com")])))
        XCTAssertEqual(batch.accounts.count, 1)
        let account = try XCTUnwrap(batch.accounts.first)
        XCTAssertEqual(account.issuer, "Example")
        XCTAssertEqual(account.account, "alice@example.com", "the issuer prefix is not repeated")
        XCTAssertTrue(account.uri.hasPrefix("otpauth://totp/"))
        XCTAssertTrue(account.uri.contains("secret=JBSWY3DPEHPK3PXP"))
        XCTAssertNoThrow(try TOTPSeedParser.parse(account.uri))
        XCTAssertNil(batch.partLabel)
        XCTAssertNil(batch.skippedSummary)
    }

    func testAlgorithmsAndDigitsMap() throws {
        let batch = try AuthenticatorMigration.parse(link(payload([parameters(algorithm: 2, digits: 2),
                                                                     parameters(name: "b", algorithm: 3)])))
        XCTAssertEqual(batch.accounts.count, 2)
        XCTAssertTrue(batch.accounts[0].uri.contains("algorithm=SHA256"))
        XCTAssertTrue(batch.accounts[0].uri.contains("digits=8"))
        XCTAssertTrue(batch.accounts[1].uri.contains("algorithm=SHA512"))
    }

    func testHOTPAndMD5AreCountedAndExplained() throws {
        let batch = try AuthenticatorMigration.parse(link(payload([parameters(type: 1),
                                                                     parameters(name: "m", algorithm: 4),
                                                                     parameters(name: "ok")])))
        XCTAssertEqual(batch.accounts.count, 1)
        XCTAssertEqual(batch.skippedCounterBased, 1)
        XCTAssertEqual(batch.skippedUnsupported, 1)
        XCTAssertNotNil(batch.skippedSummary)
    }

    func testMultiPartExportIsLabelled() throws {
        let batch = try AuthenticatorMigration.parse(link(payload([parameters()], size: 3, index: 1)))
        XCTAssertEqual(batch.partLabel, "Part 2 of 3")
        XCTAssertEqual(batch.batchID, 42)
    }

    func testUnknownFieldsAreSkipped() throws {
        let extra = varintField(9, 7) + varint(10 << 3 | 5) + [1, 2, 3, 4] + varint(11 << 3 | 1) + [UInt8](repeating: 0, count: 8)
        let batch = try AuthenticatorMigration.parse(link(payload([parameters() + extra]) + extra))
        XCTAssertEqual(batch.accounts.count, 1)
    }

    func testTruncatedDataIsRejected() {
        var bytes = payload([parameters()])
        bytes.removeLast(3)
        XCTAssertThrowsError(try AuthenticatorMigration.parsePayload(bytes)) {
            XCTAssertEqual($0 as? AuthenticatorMigrationError, .invalidData)
        }
    }

    func testLengthBeyondTheDataIsRejected() {
        let bytes = varint(1 << 3 | 2) + varint(10_000) + [0x0A]
        XCTAssertThrowsError(try AuthenticatorMigration.parsePayload(bytes)) {
            XCTAssertEqual($0 as? AuthenticatorMigrationError, .invalidData)
        }
    }

    func testOverlongVarintAndGroupsAreRejected() {
        let overlong = [UInt8](repeating: 0xFF, count: 11)
        XCTAssertThrowsError(try AuthenticatorMigration.parsePayload(varint(2 << 3) + overlong))
        XCTAssertThrowsError(try AuthenticatorMigration.parsePayload(varint(1 << 3 | 3)))
    }

    func testOversizedInputIsRejected() {
        let huge = "otpauth-migration://offline?data=" + String(repeating: "A", count: AuthenticatorMigration.maxLinkLength)
        XCTAssertThrowsError(try AuthenticatorMigration.parse(huge)) {
            XCTAssertEqual($0 as? AuthenticatorMigrationError, .tooLarge)
        }
        let bigPayload = [UInt8](repeating: 0, count: AuthenticatorMigration.maxPayloadBytes + 1)
        XCTAssertThrowsError(try AuthenticatorMigration.parsePayload(bigPayload)) {
            XCTAssertEqual($0 as? AuthenticatorMigrationError, .tooLarge)
        }
    }

    func testURLSafeUnpaddedBase64IsAccepted() throws {
        let encoded = Data(payload([parameters()])).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        XCTAssertEqual(try AuthenticatorMigration.parse("otpauth-migration://offline?data=\(encoded)").accounts.count, 1)
    }

    func testOtherLinksAreNotExports() {
        XCTAssertThrowsError(try AuthenticatorMigration.parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP")) {
            XCTAssertEqual($0 as? AuthenticatorMigrationError, .notMigrationLink)
        }
    }

    func testQRSetupsOfferEveryExportedAccount() throws {
        let setups = try OneTimeCodeQR.setups(from: [link(payload([parameters(), parameters(name: "bob")]))])
        XCTAssertEqual(setups.count, 2)
        XCTAssertThrowsError(try OneTimeCodeQR.setups(from: [link(payload([parameters(type: 1)]))])) {
            XCTAssertEqual($0 as? OneTimeCodeQRError, .migrationExport)
        }
    }

    func testMatchingPrefersIssuerAndUsernameAndSkipsReadOnly() {
        let account = AuthenticatorMigrationAccount(id: 1, issuer: "GitHub", account: "octo", uri: "otpauth://totp/x")
        func login(_ id: String, _ name: String, user: String?, totp: String? = nil) -> VaultItem {
            VaultItem(id: id, name: name, isFavorite: false, isDeleted: false, creationDate: .now, revisionDate: .now,
                      content: .login(LoginContent(username: user, password: nil, uris: [], totp: totp, notes: nil, customFields: [])))
        }
        let items = [login("1", "GitHub", user: "octo", totp: "JBSWY3DPEHPK3PXP"), login("2", "GitHub Work", user: "other"),
                     login("3", "Unrelated", user: nil), login("4", "GitHub", user: "octo")]
        let candidates = AuthenticatorImportMatching.candidates(for: account, in: items, canEdit: { $0.id != "4" })
        XCTAssertEqual(candidates.map(\.id), ["1", "2"])
        XCTAssertEqual(candidates.first?.hasCode, true)
    }
}
