import XCTest
@testable import VaultPass

/// Steam Guard codes: RFC 6238 TOTP (HMAC-SHA1, 30 s) shown as 5 characters from Steam's
/// alphabet. Known answers were computed independently with Python's `hmac` + `hashlib`
/// for the secret `JBSWY3DPEHPK3PXP`. The same script's decimal code at T=0 (282760) is
/// checked too, so a mismatch points at the Steam encoding rather than the HMAC pipeline.
final class SteamGuardTOTPTests: XCTestCase {
    private let secret = "JBSWY3DPEHPK3PXP"

    // MARK: - Parsing

    func testSteamSchemeParsesAsSteamGuard() throws {
        let config = try TOTPSeedParser.parse("steam://\(secret)")
        XCTAssertEqual(config.encoding, .steam)
        XCTAssertEqual(config.algorithm, .sha1)
        XCTAssertEqual(config.digits, 5)
        XCTAssertEqual(config.period, 30)
        XCTAssertEqual(try TOTPSeedParser.parse("STEAM://\(secret.lowercased())"), config)
    }

    func testOtpauthLinksMarkedAsSteamParseAsSteamGuard() throws {
        let byEncoder = try TOTPSeedParser.parse("otpauth://totp/Steam:me?secret=\(secret)&encoder=steam")
        let byIssuer = try TOTPSeedParser.parse("otpauth://totp/me?secret=\(secret)&issuer=Steam&digits=6")
        XCTAssertEqual(byEncoder.encoding, .steam)
        XCTAssertEqual(byIssuer.encoding, .steam)
        XCTAssertEqual(byIssuer.digits, 5, "Steam fixes the length whatever the link says")
    }

    func testOrdinarySeedsStayDecimal() throws {
        XCTAssertEqual(try TOTPSeedParser.parse(secret).encoding, .decimal)
        XCTAssertEqual(try TOTPSeedParser.parse("otpauth://totp/Acme:me?secret=\(secret)").encoding, .decimal)
    }

    func testEmptySteamSecretIsRejected() {
        XCTAssertThrowsError(try TOTPSeedParser.parse("steam://"))
    }

    // MARK: - Formatting

    func testSteamFormattingUsesOnlySteamsAlphabet() {
        let alphabet = Set(TOTPCodeEncoding.steamAlphabet)
        for value: UInt32 in [0, 1, 25, 26, 123_456_789, 0x7FFF_FFFF] {
            let code = TOTPCodeEncoding.steam.format(value, digits: 5)
            XCTAssertEqual(code.count, 5)
            XCTAssertTrue(code.allSatisfy(alphabet.contains), code)
        }
        XCTAssertEqual(TOTPCodeEncoding.steam.format(0, digits: 5), "22222")
        // Least significant first: 27 = 1 + 1·26 → "33" then "2"s.
        XCTAssertEqual(TOTPCodeEncoding.steam.format(27, digits: 5), "33222")
    }

    func testDecimalFormattingIsUnchanged() {
        XCTAssertEqual(TOTPCodeEncoding.decimal.format(1_234_567_890, digits: 6), "567890")
        XCTAssertEqual(TOTPCodeEncoding.decimal.format(42, digits: 6), "000042")
    }

    // MARK: - Known answers (real HMAC-SHA1)

    func testKnownSteamGuardCodes() async throws {
        let sut = GenerateTOTPCodeUseCaseImpl(crypto: VaultPassCryptoServiceImpl())
        let expected: [(TimeInterval, String)] = [(0, "VH8YJ"), (59, "2YXGV"), (1_700_000_000, "2KM2P")]
        for (time, code) in expected {
            let result = try await sut.execute(seed: "steam://\(secret)", at: Date(timeIntervalSince1970: time))
            XCTAssertEqual(result.digits, code, "at \(time)")
            XCTAssertEqual(result.period, 30)
        }
        let decimal = try await sut.execute(seed: secret, at: Date(timeIntervalSince1970: 0))
        XCTAssertEqual(decimal.digits, "282760", "the same pipeline, decimal")
    }

    func testSteamCodesAreDeterministic() async throws {
        let sut = GenerateTOTPCodeUseCaseImpl(crypto: VaultPassCryptoServiceImpl())
        let date = Date(timeIntervalSince1970: 1_234_567_890)
        let first = try await sut.execute(seed: "steam://\(secret)", at: date)
        let second = try await sut.execute(seed: "steam://\(secret)", at: date)
        XCTAssertEqual(first.digits, second.digits)
    }
}
