import XCTest
import os
@testable import Prizm

/// Favicon privacy and resource limits. Unrun when written (no build allowed in the worker).
final class FaviconLoaderTests: XCTestCase {
    /// Every URL the stub saw, so a test can prove where requests did (not) go.
    private let requested = OSAllocatedUnfairLock<[URL]>(initialState: [])

    override func tearDown() async throws {
        StubURLProtocol.reset()
        try await super.tearDown()
    }

    private func pngBytes() -> Data {
        // 1×1 transparent PNG.
        Data(base64Encoded: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=")!
    }

    private func makeLoader(body: Data? = nil) -> FaviconLoader {
        let payload = body ?? pngBytes()
        let requested = self.requested
        StubURLProtocol.requestHandler = { request, _ in
            if let url = request.url { requested.withLock { $0.append(url) } }
            return (200, payload)
        }
        return FaviconLoader(session: StubURLProtocol.makeSession())
    }

    // MARK: - Which icon service

    func testSelfHostedServerUsesItsOwnIconServiceNeverBitwardenNet() async {
        let loader = makeLoader()
        await loader.setServer(ServerEnvironment(base: URL(string: "https://vault.example.org")!))
        let image = await loader.favicon(for: "github.com")
        XCTAssertNotNil(image)
        let urls = requested.withLock { $0 }
        XCTAssertEqual(urls.map(\.absoluteString), ["https://vault.example.org/icons/github.com/icon.png"])
        XCTAssertFalse(urls.contains { $0.host?.hasSuffix("bitwarden.net") == true },
                       "Host names of saved sites must not go to a third party")
    }

    func testIconsOverrideWins() {
        var environment = ServerEnvironment(base: URL(string: "https://vault.example.org")!)
        environment.overrides = ServerURLOverrides(icons: URL(string: "https://icons.example.org")!)
        XCTAssertEqual(FaviconLoader.iconsBase(for: environment)?.absoluteString, "https://icons.example.org")
    }

    func testBitwardenCloudUsesBitwardenIconService() {
        XCTAssertEqual(FaviconLoader.iconsBase(for: ServerEnvironment(base: URL(string: "https://vault.bitwarden.com")!))?
            .absoluteString, "https://icons.bitwarden.net")
        XCTAssertEqual(FaviconLoader.iconsBase(for: ServerEnvironment(base: URL(string: "https://vault.bitwarden.eu")!))?
            .absoluteString, "https://icons.bitwarden.eu")
    }

    func testPlainHTTPServerGetsNoIconRequests() {
        XCTAssertNil(FaviconLoader.iconsBase(for: ServerEnvironment(base: URL(string: "http://nas.lan:8080")!)),
                     "Host names would cross the network unencrypted")
    }

    func testNoServerMeansNoRequest() async {
        let loader = makeLoader()
        let image = await loader.favicon(for: "github.com")
        XCTAssertNil(image)
        XCTAssertTrue(requested.withLock { $0 }.isEmpty)
    }

    func testPrivateOrAddressHostsAreNeverAskedFor() async {
        let loader = makeLoader()
        await loader.setServer(ServerEnvironment(base: URL(string: "https://vault.example.org")!))
        for domain in ["192.168.1.1", "10.0.0.1", "::1", "localhost", "printer.local", "intranet", "nas.home.arpa"] {
            let image = await loader.favicon(for: domain)
            XCTAssertNil(image, domain)
        }
        XCTAssertTrue(requested.withLock { $0 }.isEmpty)
    }

    func testServerChangeClearsCaches() async {
        let loader = makeLoader()
        await loader.setServer(ServerEnvironment(base: URL(string: "https://one.example.org")!))
        _ = await loader.favicon(for: "github.com")
        _ = await loader.favicon(for: "github.com")   // cached
        await loader.setServer(ServerEnvironment(base: URL(string: "https://two.example.org")!))
        _ = await loader.favicon(for: "github.com")
        XCTAssertEqual(requested.withLock { $0 }.map { $0.host ?? "" }, ["one.example.org", "two.example.org"])
        await loader.setServer(nil)
        let afterSignOut = await loader.favicon(for: "github.com")
        XCTAssertNil(afterSignOut, "Nothing cached survives sign-out, and nothing is requested without a server")
    }

    // MARK: - Limits

    func testOversizedBodyWithoutContentLengthIsRefused() async {
        let loader = makeLoader(body: Data(count: FaviconLoader.maximumBytes + 1))
        await loader.setServer(ServerEnvironment(base: URL(string: "https://vault.example.org")!))
        let image = await loader.favicon(for: "big.example.com")
        XCTAssertNil(image)
    }

    func testGateLimitsParallelFetchesAndDropsTheOldestWaiter() async {
        let gate = FaviconFetchGate(limit: 2, queueLimit: 1)
        let first = await gate.acquire()
        let second = await gate.acquire()
        XCTAssertTrue(first && second)
        let third = Task { await gate.acquire() }
        try? await Task.sleep(for: .milliseconds(50))
        let fourth = Task { await gate.acquire() }
        try? await Task.sleep(for: .milliseconds(50))
        let thirdResult = await third.value
        XCTAssertFalse(thirdResult, "With the queue full, the oldest waiting row gives way to the newest")
        await gate.release()
        let fourthResult = await fourth.value
        XCTAssertTrue(fourthResult)
        let running = await gate.running
        XCTAssertEqual(running, 2)
    }

    func testGateCancelAllReleasesWaiters() async {
        let gate = FaviconFetchGate(limit: 1, queueLimit: 4)
        _ = await gate.acquire()
        let waiting = Task { await gate.acquire() }
        try? await Task.sleep(for: .milliseconds(50))
        await gate.cancelAll()
        let result = await waiting.value
        XCTAssertFalse(result)
    }
}
