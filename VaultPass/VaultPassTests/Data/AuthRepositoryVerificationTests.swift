import XCTest
@testable import VaultPass

/// Master password re-prompt (`verifyMasterPassword`): a wrong password, throttling and an
/// unavailable check are distinct errors, and only wrong passwords are throttled.
@MainActor
final class AuthRepositoryVerificationTests: XCTestCase {

    private var sut: AuthRepositoryImpl!
    private var crypto: MockVaultPassCryptoService!
    private var keychain: MockKeychainService!
    private let userId = "user-001"

    override func setUp() async throws {
        try await super.setUp()
        crypto = MockVaultPassCryptoService()
        keychain = MockKeychainService()
        sut = AuthRepositoryImpl(apiClient: MockVaultPassAPIClient(), crypto: crypto,
                                 keychain: keychain, biometricKeychain: MockBiometricKeychainService())
        let env = ServerEnvironment(base: URL(string: "https://vault.example.com")!, overrides: nil)
        let kdf = KdfParams(type: .pbkdf2, iterations: 600_000, memory: nil, parallelism: nil)
        keychain.seed(key: KeychainKey.activeUserId, value: userId)
        keychain.seed(key: KeychainKey.user(userId, "email"), value: "alice@example.com")
        keychain.seed(key: KeychainKey.user(userId, "encUserKey"), value: "2.encKey==")
        keychain.seed(key: KeychainKey.user(userId, "kdfParams"),
                      value: String(data: try JSONEncoder().encode(kdf), encoding: .utf8)!)
        keychain.seed(key: KeychainKey.user(userId, "serverEnvironment"),
                      value: String(data: try JSONEncoder().encode(env), encoding: .utf8)!)
    }

    private func unlockSession() async {
        await crypto.unlockWith(keys: crypto.stubbedVaultKeys)
    }

    /// Makes the derived key differ from the loaded one, as a wrong password would.
    private func simulateWrongPassword() {
        let other = CryptoKeys(encryptionKey: Data(repeating: 0x42, count: 32), macKey: Data(repeating: 0x43, count: 32))
        crypto.beforeReturningCurrentKeys = { [crypto] in crypto?.stubbedVaultKeys = other }
    }

    func testCorrectPasswordVerifiesWithoutChangingSession() async throws {
        await unlockSession()
        try await sut.verifyMasterPassword(Data("right".utf8))
        XCTAssertTrue(crypto.isUnlocked)
    }

    func testWrongPasswordIsInvalidCredentials() async {
        await unlockSession()
        simulateWrongPassword()
        let sut = self.sut!
        await XCTAssertThrowsErrorAsync(try await sut.verifyMasterPassword(Data("wrong".utf8))) {
            XCTAssertEqual($0 as? AuthError, .invalidCredentials)
        }
    }

    func testRepeatedAttemptIsRateLimitedNotWrong() async {
        await unlockSession()
        simulateWrongPassword()
        let sut = self.sut!
        await XCTAssertThrowsErrorAsync(try await sut.verifyMasterPassword(Data("wrong".utf8)))
        await XCTAssertThrowsErrorAsync(try await sut.verifyMasterPassword(Data("again".utf8))) {
            XCTAssertEqual($0 as? AuthError, .verificationRateLimited)
        }
    }

    func testLockedVaultIsUnavailableAndNotThrottled() async throws {
        // Crypto locked: currentKeys() throws. That says nothing about the password.
        let sut = self.sut!
        await XCTAssertThrowsErrorAsync(try await sut.verifyMasterPassword(Data("right".utf8))) {
            XCTAssertEqual($0 as? AuthError, .verificationUnavailable)
        }
        await unlockSession()
        try await sut.verifyMasterPassword(Data("right".utf8))
    }

    func testUnreadableSessionIsUnavailable() async {
        await unlockSession()
        try? keychain.delete(key: KeychainKey.user(userId, "kdfParams"))
        let sut = self.sut!
        await XCTAssertThrowsErrorAsync(try await sut.verifyMasterPassword(Data("right".utf8))) {
            XCTAssertEqual($0 as? AuthError, .verificationUnavailable)
        }
    }

    func testLegacyUnauthenticatedKeyIsUnavailable() async {
        await unlockSession()
        keychain.seed(key: KeychainKey.user(userId, "encUserKey"), value: "0.legacy==")
        let sut = self.sut!
        await XCTAssertThrowsErrorAsync(try await sut.verifyMasterPassword(Data("right".utf8))) {
            XCTAssertEqual($0 as? AuthError, .verificationUnavailable)
        }
    }
}
