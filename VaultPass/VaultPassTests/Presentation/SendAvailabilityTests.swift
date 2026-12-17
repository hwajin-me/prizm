import XCTest
@testable import VaultPass

/// Wording of a Send's availability summary and validation of its typed access limit.
final class SendAvailabilityTests: XCTestCase {
    private let locale = Locale(identifier: "en_US")
    private let newYork = TimeZone(identifier: "America/New_York")!

    private func date(_ year: Int, _ month: Int, _ day: Int, _ hour: Int, _ minute: Int) -> Date {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = newYork
        return calendar.date(from: DateComponents(year: year, month: month, day: day, hour: hour, minute: minute))!
    }

    private func summary(deletion: Date, expiration: Date? = nil, limit: Int? = nil) -> String {
        SendAvailability.summary(deletion: deletion, expiration: expiration, limit: limit,
                                 now: date(2026, 12, 17, 9, 0), timeZone: newYork, locale: locale)
    }

    func testDeletionNamesWeekdayTimeAndTimeZone() {
        let text = summary(deletion: date(2026, 12, 24, 20, 47))
        XCTAssertTrue(text.hasPrefix("Deleted on Thu, Dec 24 at "), text)
        XCTAssertTrue(text.contains("8:47"), text)
        XCTAssertTrue(text.contains("(EST)"), text)
        XCTAssertFalse(text.contains("2026"), "This year's dates leave the year out: \(text)")
        XCTAssertFalse(text.contains("Expires"), text)
        XCTAssertFalse(text.contains("Max"), text)
    }

    func testAnotherYearIsShown() {
        XCTAssertTrue(summary(deletion: date(2027, 1, 8, 10, 0)).contains("2027"))
    }

    func testExpiryAndLimitAreAddedWhenSet() {
        let text = summary(deletion: date(2026, 12, 24, 20, 47), expiration: date(2026, 12, 20, 9, 5), limit: 5)
        XCTAssertTrue(text.contains("Expires on Sun, Dec 20 at "), text)
        XCTAssertTrue(text.hasSuffix("Max 5 accesses."), text)
        XCTAssertTrue(summary(deletion: date(2026, 12, 24, 20, 47), limit: 1).hasSuffix("Max 1 access."))
        XCTAssertTrue(summary(deletion: date(2026, 12, 24, 20, 47), limit: 1_000_000).hasSuffix("Max 1,000,000 accesses."))
    }

    func testTimeZoneFollowsTheGivenZone() {
        let tokyo = TimeZone(identifier: "Asia/Tokyo")!
        let text = SendAvailability.summary(deletion: date(2026, 12, 24, 20, 47), expiration: nil, limit: nil,
                                            now: date(2026, 12, 17, 9, 0), timeZone: tokyo, locale: locale)
        // 8:47 PM in New York is 10:47 AM the next day in Tokyo.
        XCTAssertTrue(text.hasPrefix("Deleted on Fri, Dec 25 at "), text)
        XCTAssertTrue(text.contains("10:47"), text)
    }

    func testLimitAcceptsWholeNumbersInRange() {
        XCTAssertEqual(SendAvailability.parseLimit("1", locale: locale), 1)
        XCTAssertEqual(SendAvailability.parseLimit(" 42 ", locale: locale), 42)
        XCTAssertEqual(SendAvailability.parseLimit("1,000", locale: locale), 1000)
        XCTAssertEqual(SendAvailability.parseLimit("1000000", locale: locale), 1_000_000)
        XCTAssertEqual(SendAvailability.parseLimit("1.000", locale: Locale(identifier: "de_DE")), 1000)
    }

    func testLimitRefusesAnythingElse() {
        for text in ["", " ", "0", "-3", "1000001", "1.5", "10x", "abc", "٣"] {
            XCTAssertNil(SendAvailability.parseLimit(text, locale: locale), text)
        }
    }
}
