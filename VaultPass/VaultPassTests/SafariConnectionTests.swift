import Darwin
import XCTest
@testable import VaultPass

/// Answers one end of a socket pair like the app's bridge, without signatures or the real
/// socket. Records every request it receives.
private final class FakeBridge: @unchecked Sendable {
    enum Answer { case reply, silence, hangUp, replyThenHangUp }

    private let lock = NSLock()
    private var log: [String] = []
    private var opened = 0
    private var ended = 0
    private let answer: @Sendable (String) -> Answer

    init(_ answer: @escaping @Sendable (String) -> Answer = { _ in .reply }) { self.answer = answer }

    var received: [String] { lock.withLock { log } }
    var links: Int { lock.withLock { opened } }
    var closed: Int { lock.withLock { ended } }

    func makeLink() throws -> SafariConnection.Link {
        var fds: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else { throw SafariFillError.unavailable }
        let (client, server) = (fds[0], fds[1])
        SafariSocket.configure(client)
        SafariSocket.configure(server)
        lock.withLock { opened += 1 }
        Thread.detachNewThread { [self] in
            serve(server)
            close(server)
            lock.withLock { ended += 1 }
        }
        return SafariConnection.Link(fd: client, nonce: nil, trusted: { true })
    }

    private func serve(_ fd: Int32) {
        while let data = try? SafariSocket.read(fd, deadline: Date().addingTimeInterval(20)) {
            let request = String(decoding: data, as: UTF8.self)
            lock.withLock { log.append(request) }
            switch answer(request) {
            case .silence: continue
            case .hangUp: return
            case .reply, .replyThenHangUp:
                guard (try? SafariSocket.write(Data("re:\(request)".utf8), to: fd)) != nil else { return }
                if case .replyThenHangUp = answer(request) { return }
            }
        }
    }
}

final class SafariConnectionTests: XCTestCase {
    private func connection(for bridge: FakeBridge) -> SafariConnection {
        SafariConnection(makeLink: { try bridge.makeLink() })
    }

    private func wait(_ what: String, until condition: () -> Bool) async throws {
        for _ in 0..<500 {
            if condition() { return }
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTFail("Timed out: \(what)")
    }

    func testRequestsShareOneConnection() async throws {
        let bridge = FakeBridge()
        let client = connection(for: bridge)
        client.warm()
        for text in ["one", "two"] {
            let reply = try await client.request(Data(text.utf8))
            XCTAssertEqual(String(decoding: reply, as: UTF8.self), "re:\(text)")
        }
        XCTAssertEqual(bridge.links, 1)
    }

    func testCancelledRequestsLeaveTheLineUnsent() async throws {
        let bridge = FakeBridge { $0 == "stuck" ? .silence : .reply }
        let client = connection(for: bridge)
        let stuck = Task { try await client.request(Data("stuck".utf8), timeout: 15) }
        try await wait("the first request") { bridge.received == ["stuck"] }
        let outdated = Task { try await client.request(Data("outdated".utf8)) }
        outdated.cancel()
        let started = Date()
        let current = Task { try await client.request(Data("current".utf8)) }
        stuck.cancel()
        let reply = try await current.value
        XCTAssertEqual(String(decoding: reply, as: UTF8.self), "re:current")
        XCTAssertLessThan(Date().timeIntervalSince(started), 10, "The stuck request no longer holds the line")
        XCTAssertEqual(bridge.received, ["stuck", "current"])
        for task in [stuck, outdated] {
            do { _ = try await task.value; XCTFail("A cancelled request answered") } catch { XCTAssertTrue(error is CancellationError) }
        }
    }

    func testASentRequestIsNeverSentAgain() async throws {
        let bridge = FakeBridge { $0 == "fill" ? .hangUp : .reply }
        let client = connection(for: bridge)
        _ = try await client.request(Data("list".utf8))
        do {
            _ = try await client.request(Data("fill".utf8))
            XCTFail("Answered")
        } catch {
            XCTAssertEqual(error as? SafariFillError, .noAnswer)
        }
        _ = try await client.request(Data("next".utf8))
        XCTAssertEqual(bridge.received, ["list", "fill", "next"])
        XCTAssertEqual(bridge.links, 2)
    }

    func testAConnectionTheAppClosedIsReplacedBeforeSending() async throws {
        let bridge = FakeBridge { $0 == "last" ? .replyThenHangUp : .reply }
        let client = connection(for: bridge)
        _ = try await client.request(Data("last".utf8))
        try await wait("the app to close") { bridge.closed == 1 }
        _ = try await client.request(Data("fill".utf8))
        XCTAssertEqual(bridge.received, ["last", "fill"])
        XCTAssertEqual(bridge.links, 2)
    }

    // MARK: - The app's side

    func testWorkAnsweredAsBusyNeverRuns() {
        let pending = SafariPendingResponse()
        XCTAssertEqual(pending.wait(start: 0.02, finish: 0.02), .notStarted)
        XCTAssertFalse(pending.claim(), "Given up: the main actor must not run it")
    }

    func testClaimedWorkIsAnsweredOrLeftUnanswered() {
        let slow = SafariPendingResponse()
        XCTAssertTrue(slow.claim())
        XCTAssertFalse(slow.claim(), "Runs once")
        XCTAssertEqual(slow.wait(start: 0.02, finish: 0.02), .noAnswer, "It may have run, so never reported as busy")

        let quick = SafariPendingResponse()
        Thread.detachNewThread { if quick.claim() { quick.finish(Data("done".utf8)) } }
        XCTAssertEqual(quick.wait(start: 5, finish: 5), .reply(Data("done".utf8)))
    }

    func testTheExtensionWaitsLongerThanTheApp() {
        XCTAssertGreaterThan(SafariPatience.answer, SafariPatience.startAfterBusy + SafariPatience.finish)
        XCTAssertGreaterThan(SafariPatience.startAfterBusy, SafariPatience.start)
    }
}
