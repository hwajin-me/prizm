import Foundation
import os
import XCTest
@testable import VaultPass

// MARK: - Test doubles

/// Thread-safe recorder for values written from concurrent child tasks.
private final class Recorder<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [Value] = []
    func append(_ value: Value) { lock.withLock { storage.append(value) } }
    var values: [Value] { lock.withLock { storage } }
}

/// Maps passwords to fixed 40-hex keys so tests control prefixes and suffixes.
private struct TableHasher: BreachLookupHashing {
    let table: [String: String]
    func lookupKey(for password: String) -> String { table[password]! }
}

/// Answers range requests from a table and tracks how many run at once.
private final class FakeRangeClient: PwnedPasswordsRangeFetching, @unchecked Sendable {
    let bodies: [String: String]
    let error: BreachCheckError?
    let delay: Duration
    let requested = Recorder<String>()
    private let lock = NSLock()
    private var inFlight = 0
    private(set) var maxInFlight = 0

    init(bodies: [String: String] = [:], error: BreachCheckError? = nil, delay: Duration = .zero) {
        self.bodies = bodies
        self.error = error
        self.delay = delay
    }

    func fetchRange(prefix: String) async throws -> String {
        requested.append(prefix)
        lock.withLock { inFlight += 1; maxInFlight = max(maxInFlight, inFlight) }
        defer { lock.withLock { inFlight -= 1 } }
        if delay > .zero { try await Task.sleep(for: delay) }
        if let error { throw error }
        return bodies[prefix] ?? ""
    }
}

private func httpResponse(_ status: Int, headers: [String: String] = [:]) -> HTTPURLResponse {
    HTTPURLResponse(url: PwnedPasswordsRangeClient.baseURL, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
}

// MARK: - Hasher

final class BreachLookupHasherTests: XCTestCase {
    /// SHA-1 known answers: FIPS 180-2 Appendix A ("abc") and the HIBP API documentation ("password").
    func testKnownAnswers() {
        let hasher = SHA1BreachLookupHasher()
        XCTAssertEqual(hasher.lookupKey(for: "abc"), "A9993E364706816ABA3E25717850C26C9CD0D89D")
        XCTAssertEqual(hasher.lookupKey(for: "password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8")
    }
}

// MARK: - Response parsing

final class PwnedRangeResponseParserTests: XCTestCase {
    private let body = """
    0018A45C4D1DEF81644B54AB7F969B88D65:1\r
    00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r
    1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r

    """

    func testParsesCountsIncludingPadding() throws {
        let counts = try PwnedRangeResponseParser.counts(in: body)
        XCTAssertEqual(counts.count, 3)
        XCTAssertEqual(counts["1E4C9B93F3F0682250B6CF8331B7EE68FD8"], 9_659_365)
        XCTAssertEqual(counts["00D4F6E8FA6EECAD2A3AA415EEC418D38EC"], 0)
    }

    func testPaddingEntriesAreNotBreaches() throws {
        let found = try PwnedRangeResponseParser.breachedSuffixes(
            in: body, among: ["00D4F6E8FA6EECAD2A3AA415EEC418D38EC", "1E4C9B93F3F0682250B6CF8331B7EE68FD8",
                              "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"])
        XCTAssertEqual(found, ["1E4C9B93F3F0682250B6CF8331B7EE68FD8"])
    }

    func testRejectsMalformedLines() {
        for bad in ["<html>blocked</html>", "1E4C9B93F3F0682250B6CF8331B7EE68FD8", "SHORT:1",
                    "1E4C9B93F3F0682250B6CF8331B7EE68FD8:-1", "1E4C9B93F3F0682250B6CF8331B7EE68FD8:many"] {
            XCTAssertThrowsError(try PwnedRangeResponseParser.counts(in: bad)) { error in
                XCTAssertEqual(error as? BreachCheckError, .invalidResponse)
            }
        }
    }

    func testEmptyBodyHasNoEntries() throws {
        XCTAssertTrue(try PwnedRangeResponseParser.counts(in: "").isEmpty)
    }
}

// MARK: - Range client

final class PwnedPasswordsRangeClientTests: XCTestCase {

    func testRequestSendsOnlyPrefixWithPaddingAndGenericUserAgent() async throws {
        let requests = Recorder<URLRequest>()
        let client = PwnedPasswordsRangeClient(transport: { request in
            requests.append(request)
            return (Data("ABC:0".utf8), httpResponse(200))
        })
        let body = try await client.fetchRange(prefix: "5BAA6")
        XCTAssertEqual(body, "ABC:0")
        let request = try XCTUnwrap(requests.values.first)
        XCTAssertEqual(request.url?.absoluteString, "https://api.pwnedpasswords.com/range/5BAA6")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Add-Padding"), "true")
        XCTAssertEqual(request.value(forHTTPHeaderField: "User-Agent"), "VaultPass")
        XCTAssertNil(request.httpBody)
    }

    func testRejectsAnythingButAFiveCharacterUppercasePrefix() async {
        let requests = Recorder<URLRequest>()
        let client = PwnedPasswordsRangeClient(transport: { request in
            requests.append(request)
            return (Data(), httpResponse(200))
        })
        for prefix in ["5BAA61E4C9", "5baa6", "5BAA", "GHIJK"] {
            do {
                _ = try await client.fetchRange(prefix: prefix)
                XCTFail("accepted \(prefix)")
            } catch {
                XCTAssertEqual(error as? BreachCheckError, .invalidResponse)
            }
        }
        XCTAssertTrue(requests.values.isEmpty)
    }

    func testRetriesAfterRateLimitThenSucceeds() async throws {
        let attempts = Recorder<Int>()
        let sleeps = Recorder<Duration>()
        let client = PwnedPasswordsRangeClient(transport: { _ in
            attempts.append(1)
            if attempts.values.count == 1 { return (Data(), httpResponse(429, headers: ["Retry-After": "3"])) }
            return (Data("OK:1".utf8), httpResponse(200))
        }, sleep: { sleeps.append($0) })
        let body = try await client.fetchRange(prefix: "ABCDE")
        XCTAssertEqual(body, "OK:1")
        XCTAssertEqual(sleeps.values, [.seconds(3)])
    }

    func testGivesUpAfterRepeatedRateLimits() async {
        let client = PwnedPasswordsRangeClient(transport: { _ in (Data(), httpResponse(429, headers: ["Retry-After": "600"])) },
                                               sleep: { _ in }, maxRateLimitRetries: 2)
        do {
            _ = try await client.fetchRange(prefix: "ABCDE")
            XCTFail("expected rate limit")
        } catch {
            XCTAssertEqual(error as? BreachCheckError, .rateLimited)
        }
        XCTAssertEqual(PwnedPasswordsRangeClient.retryDelay("600"), .seconds(30))
        XCTAssertEqual(PwnedPasswordsRangeClient.retryDelay(nil), .seconds(2))
        XCTAssertEqual(PwnedPasswordsRangeClient.retryDelay("0"), .seconds(1))
    }

    func testMapsOfflineAndServerErrors() async {
        let offline = PwnedPasswordsRangeClient(transport: { _ in throw URLError(.notConnectedToInternet) })
        let server = PwnedPasswordsRangeClient(transport: { _ in (Data(), httpResponse(503)) })
        for (client, expected) in [(offline, BreachCheckError.offline), (server, .serviceUnavailable)] {
            do {
                _ = try await client.fetchRange(prefix: "ABCDE")
                XCTFail("expected \(expected)")
            } catch {
                XCTAssertEqual(error as? BreachCheckError, expected)
            }
        }
    }

    func testCancelledRequestBecomesCancellation() async {
        let client = PwnedPasswordsRangeClient(transport: { _ in throw URLError(.cancelled) })
        do {
            _ = try await client.fetchRange(prefix: "ABCDE")
            XCTFail("expected cancellation")
        } catch {
            XCTAssertTrue(error is CancellationError)
        }
    }
}

// MARK: - Use case

final class CheckBreachedPasswordsUseCaseTests: XCTestCase {
    // Two distinct passwords share the prefix 11111; a third has its own prefix.
    private let hasher = TableHasher(table: [
        "alpha": "11111" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "beta": "11111" + "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        "gamma": "22222" + "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
    ])

    func testDeduplicatesAndMatchesLocally() async throws {
        let client = FakeRangeClient(bodies: [
            "11111": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:42\r\nBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:0\r\n",
            "22222": "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD:7\r\n",
        ])
        let useCase = CheckBreachedPasswordsUseCaseImpl(hasher: hasher, client: client)
        let progress = Recorder<BreachCheckProgress>()
        let result = try await useCase.execute([
            BreachCandidate(itemID: "1", password: "alpha"),
            BreachCandidate(itemID: "2", password: "alpha"),
            BreachCandidate(itemID: "3", password: "beta"),
            BreachCandidate(itemID: "4", password: "gamma"),
        ], progress: { progress.append($0) })

        XCTAssertEqual(result.breachedItemIDs, ["1", "2"])
        XCTAssertEqual(result.checkedPasswordCount, 3)
        XCTAssertEqual(client.requested.values.sorted(), ["11111", "22222"])
        XCTAssertTrue(client.requested.values.allSatisfy { $0.count == 5 })
        XCTAssertEqual(progress.values.first, BreachCheckProgress(completed: 0, total: 2))
        XCTAssertEqual(progress.values.last, BreachCheckProgress(completed: 2, total: 2))
    }

    func testBoundsConcurrentRequests() async throws {
        var table: [String: String] = [:]
        var candidates: [BreachCandidate] = []
        for index in 0..<12 {
            let prefix = String(format: "%05X", index)
            table["p\(index)"] = prefix + String(repeating: "0", count: 35)
            candidates.append(BreachCandidate(itemID: "\(index)", password: "p\(index)"))
        }
        let client = FakeRangeClient(delay: .milliseconds(20))
        let useCase = CheckBreachedPasswordsUseCaseImpl(hasher: TableHasher(table: table), client: client,
                                                        maxConcurrentRequests: 3)
        _ = try await useCase.execute(candidates, progress: { _ in })
        XCTAssertEqual(client.requested.values.count, 12)
        XCTAssertLessThanOrEqual(client.maxInFlight, 3)
    }

    func testPropagatesOffline() async {
        let useCase = CheckBreachedPasswordsUseCaseImpl(hasher: hasher, client: FakeRangeClient(error: .offline))
        do {
            _ = try await useCase.execute([BreachCandidate(itemID: "1", password: "alpha")], progress: { _ in })
            XCTFail("expected offline")
        } catch {
            XCTAssertEqual(error as? BreachCheckError, .offline)
        }
    }

    func testCancellationStopsTheCheck() async {
        let client = FakeRangeClient(delay: .seconds(30))
        let useCase = CheckBreachedPasswordsUseCaseImpl(hasher: hasher, client: client)
        let task = Task {
            try await useCase.execute([BreachCandidate(itemID: "1", password: "alpha"),
                                       BreachCandidate(itemID: "2", password: "gamma")], progress: { _ in })
        }
        try? await Task.sleep(for: .milliseconds(50))
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("expected cancellation")
        } catch {
            XCTAssertTrue(error is CancellationError)
        }
    }

    func testNoCandidatesMakesNoRequests() async throws {
        let client = FakeRangeClient()
        let result = try await CheckBreachedPasswordsUseCaseImpl(hasher: hasher, client: client).execute([], progress: { _ in })
        XCTAssertTrue(result.breachedItemIDs.isEmpty)
        XCTAssertTrue(client.requested.values.isEmpty)
    }
}
