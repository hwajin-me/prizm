import XCTest
@testable import VaultPass

final class PhoneNumberTests: XCTestCase {
    private func parse(_ raw: String, _ region: String? = nil) throws -> PhoneNumber {
        try XCTUnwrap(PhoneNumber(parsing: raw, defaultRegion: region), raw)
    }

    func testKoreanMobileInAllCommonForms() throws {
        for raw in ["+82 10-1234-5678", "+82 010 1234 5678", "0082-10-1234-5678", "+82(0)10.1234.5678", "＋８２ １０ １２３４ ５６７８"] {
            let number = try parse(raw)
            XCTAssertEqual(number.callingCode, "82", raw)
            XCTAssertEqual(number.national, "1012345678", raw)
            XCTAssertEqual(number.e164, "+821012345678", raw)
        }
        let local = try parse("010-1234-5678", "kr")
        XCTAssertEqual(local.e164, "+821012345678")
        XCTAssertEqual(local.nationalWithTrunk, "01012345678")
        XCTAssertEqual(local.formatted, "+82 10 1234 5678")
        XCTAssertEqual(local.region, "KR")
    }

    func testNoCountryIsGuessedWithoutARegion() throws {
        let number = try parse("010-1234-5678")
        XCTAssertNil(number.callingCode)
        XCTAssertNil(number.e164)
        XCTAssertEqual(number.national, "01012345678")
        XCTAssertEqual(number.formatted, "01012345678")
        XCTAssertNil(try parse("010 1234 5678", "ZZ").callingCode, "An unknown region is not a guess")
    }

    func testUSAndSharedCodes() throws {
        let us = try parse("(415) 555-2671", "US")
        XCTAssertEqual(us.e164, "+14155552671")
        XCTAssertEqual(us.formatted, "+1 415-555-2671")
        XCTAssertNil(us.region, "+1 is shared by the NANP; no single region")
        XCTAssertEqual(try parse("1-415-555-2671", "US").national, "4155552671")
        XCTAssertEqual(try parse("+7 912 345-67-89").callingCode, "7")
        XCTAssertNil(try parse("+7 912 345-67-89").region)
        XCTAssertEqual(try parse("8 912 345 67 89", "RU").e164, "+79123456789")
        XCTAssertEqual(try parse("8 (912) 345-67-89", "RU").nationalWithTrunk, "89123456789")
    }

    func testJapanGermanyAndBritainTrunkPrefixes() throws {
        XCTAssertEqual(try parse("090-1234-5678", "JP").e164, "+819012345678")
        XCTAssertEqual(try parse("+81 3-1234-5678").national, "312345678")
        XCTAssertEqual(try parse("030 1234567", "DE").e164, "+49301234567")
        XCTAssertEqual(try parse("+49 (0)30 1234567").national, "301234567")
        let london = try parse("+44 (0)20 7946 0958")
        XCTAssertEqual(london.e164, "+442079460958")
        XCTAssertEqual(london.nationalWithTrunk, "02079460958")
        XCTAssertEqual(try parse("020 7946 0958", "GB").e164, "+442079460958")
        XCTAssertNil(try parse("+44 20 7946 0958").region, "+44 is shared with GG, IM and JE")
    }

    func testItalyKeepsItsLeadingZero() throws {
        let rome = try parse("+39 06 6982 1234")
        XCTAssertEqual(rome.national, "0669821234")
        XCTAssertEqual(rome.e164, "+390669821234")
        XCTAssertEqual(rome.nationalWithTrunk, "0669821234")
        XCTAssertEqual(try parse("06 6982 1234", "IT").e164, "+390669821234")
        XCTAssertEqual(try parse("+39 312 345 6789").national, "3123456789")
    }

    func testExtensionsStaySeparate() throws {
        for raw in ["+1 415 555 2671 ext. 22", "+1 415 555 2671 x22", "+1 (415) 555-2671 #22", "+1 415 555 2671, 22"] {
            let number = try parse(raw)
            XCTAssertEqual(number.national, "4155552671", raw)
            XCTAssertEqual(number.extensionNumber, "22", raw)
            XCTAssertEqual(number.e164, "+14155552671", raw)
        }
        XCTAssertEqual(try parse("02-123-4567 내선 89", "KR").formatted, "+82 2123 4567 ext. 89")
    }

    func testLongestPrefixAndNonGeographicCodes() throws {
        XCTAssertEqual(try parse("+353 1 234 5678").callingCode, "353")
        XCTAssertEqual(try parse("+358 9 1234 5678").callingCode, "358")
        XCTAssertEqual(try parse("+800 1234 5678").callingCode, "800")
        XCTAssertEqual(try parse("+1 242 555 0123").callingCode, "1")
    }

    func testInvalidInputIsRejected() {
        for raw in ["", "   ", "+", "abc", "+82 10 12a4 5678", "12", "+999 1234 5678", "+82 12", "1+2345678",
                    "+1 2345 6789 0123 4567", "①②③④⑤"] {
            XCTAssertNil(PhoneNumber(parsing: raw), raw)
        }
    }

    func testCountryListCoversSharedCodesOnce() {
        let regions = PhoneNumber.countries.map(\.region)
        XCTAssertEqual(regions.count, Set(regions).count, "Each region appears once")
        XCTAssertGreaterThan(regions.count, 230)
        XCTAssertTrue(PhoneNumber.countries.contains(.init(region: "KR", callingCode: "82")))
        XCTAssertEqual(Set(PhoneNumber.countries.filter { $0.callingCode == "44" }.map(\.region)), ["GB", "GG", "IM", "JE"])
        XCTAssertTrue(regions.allSatisfy { $0.count == 2 && $0 == $0.uppercased() })
    }

    func testTrunkPrefixIsAlwaysAddedToNormalisedNationalDigits() throws {
        func parse(_ raw: String, _ region: String? = nil) throws -> PhoneNumber { try XCTUnwrap(PhoneNumber(parsing: raw, defaultRegion: region), raw) }
        // Russia: national numbers may begin with 8 themselves.
        XCTAssertEqual(try parse("+7 8125551234").nationalWithTrunk, "88125551234")
        XCTAssertEqual(try parse("+7 800 555 35 35").nationalWithTrunk, "88005553535")
        XCTAssertEqual(try parse("8 812 555 1234", "RU").national, "8125551234")
        XCTAssertEqual(try parse("8 812 555 1234", "RU").nationalWithTrunk, "88125551234")
        XCTAssertEqual(try parse("+7 8 812 555 12 34").e164, "+78125551234")
        // Hungary: two-digit trunk 06, also when written after +36.
        XCTAssertEqual(try parse("+36 1 234 5678").nationalWithTrunk, "0612345678")
        XCTAssertEqual(try parse("+36 06 1 234 5678").e164, "+3612345678")
        XCTAssertEqual(try parse("06 1 234 5678", "HU").nationalWithTrunk, "0612345678")
        // Trunk 0 countries, no-trunk countries and NANP.
        XCTAssertEqual(try parse("+44 (0)20 7946 0958").nationalWithTrunk, "02079460958")
        XCTAssertEqual(try parse("+82 10-1234-5678").nationalWithTrunk, "01012345678")
        XCTAssertEqual(try parse("+34 912 345 678").nationalWithTrunk, "912345678")
        XCTAssertEqual(try parse("+39 06 6982 1234").nationalWithTrunk, "0669821234")
        XCTAssertEqual(try parse("+1 415 555 2671").nationalWithTrunk, "4155552671")
    }
}
