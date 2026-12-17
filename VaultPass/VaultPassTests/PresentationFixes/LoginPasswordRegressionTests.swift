import XCTest
@testable import VaultPass

@MainActor
final class LoginPasswordRegressionTests: XCTestCase {
    func testWrongPasswordRemainsAvailableForRetry() async {
        let useCase = MockLoginUseCase()
        useCase.executeError = AuthError.invalidCredentials
        let model = LoginViewModel(loginUseCase: useCase)
        model.password = "retry-password"
        model.signIn()
        for _ in 0..<100 where model.flowState == .loading { await Task.yield() }
        XCTAssertEqual(model.flowState, .login)
        XCTAssertEqual(model.password, "retry-password")
    }

    func testUnexpectedFailureClearsPassword() async {
        let useCase = MockLoginUseCase()
        useCase.executeError = NSError(domain: "test", code: 1)
        let model = LoginViewModel(loginUseCase: useCase)
        model.password = "secret"
        model.signIn()
        for _ in 0..<100 where model.flowState == .loading { await Task.yield() }
        XCTAssertEqual(model.flowState, .login)
        XCTAssertEqual(model.password, "")
    }
}
