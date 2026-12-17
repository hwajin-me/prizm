import XCTest
@testable import VaultPass

@MainActor
final class SSODiscoveryTests: XCTestCase {
    private final class StubSSO: SSOLogin {
        var discoverError: (any Error)?
        func discover(serverURL: String, identifier: String) async throws { if let discoverError { throw discoverError } }
        func execute(serverURL: String, identifier: String) async throws -> Account { throw SSOError.cancelled }
        func cancel() {}
    }

    private func model(_ server: String, error: (any Error)?) -> LoginViewModel {
        let stub = StubSSO()
        stub.discoverError = error
        let model = LoginViewModel(loginUseCase: MockLoginUseCase())
        model.ssoLogin = stub
        model.onSSOAuthenticated = { _ in }
        model.serverURL = server
        return model
    }

    func testServerThatAcceptsTheProbeGetsOneButton() async {
        let model = model("https://vault.example.org", error: nil)
        await model.discoverSSO()
        XCTAssertTrue(model.ssoAvailable)
        XCTAssertTrue(model.ssoDirect)
    }

    func testServerThatRefusesTheProbeOffersIdentifierEntry() async {
        let model = model("https://vault.example.org", error: SSOError.unavailable)
        await model.discoverSSO()
        XCTAssertTrue(model.ssoAvailable)
        XCTAssertFalse(model.ssoDirect)
    }

    func testUnreachableServerShowsNoSSO() async {
        let model = model("https://vault.example.org", error: URLError(.cannotFindHost))
        await model.discoverSSO()
        XCTAssertFalse(model.ssoAvailable)
    }

    func testPlainHTTPServerShowsNoSSO() async {
        let model = model("http://vault.example.org", error: nil)
        await model.discoverSSO()
        XCTAssertFalse(model.ssoAvailable)
    }
}
