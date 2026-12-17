import XCTest
@testable import VaultPass

/// VaultPass's own sign-in and unlock forms stay out of macOS Password AutoFill.
///
/// Regression: the sign-in form's email field had `.textContentType(.username)`. With the secure
/// field below it, macOS treated the screen as a login form and its AutoFill panel
/// (AutoFillPanelService) opened under the focused field: an empty translucent panel over the
/// email and password fields, or a filled-in saved master password, submitted unasked.
final class AuthFormAutoFillTests: XCTestCase {
    private static let credentialContentTypes = [
        ".textContentType(.username)", ".textContentType(.password)", ".textContentType(.newPassword)",
    ]

    private func source(_ relativePath: String) throws -> String {
        // VaultPassTests/Presentation/<this file> → VaultPass/
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent(relativePath), encoding: .utf8)
    }

    func testSignInAndUnlockFormsSetNoCredentialContentType() throws {
        for path in ["Presentation/Login/LoginView.swift", "Presentation/Unlock/UnlockView.swift",
                     "Presentation/Components/NativeInputControls.swift",
                     "Presentation/Components/LockScreenControls.swift",
                     // Has a master password field too, so the same panel opened over it.
                     "Presentation/Vault/SafariSaveLoginView.swift"] {
            let text = try source(path)
            for type in Self.credentialContentTypes {
                XCTAssertFalse(text.contains(type), "\(path) must not use \(type)")
            }
        }
    }

    /// The locked fixture's sign-in form never reaches a server, whatever is typed or filled.
    func testLockedFixtureSignInIsRejectedLocally() async {
        let login = LockedFixtureLogin()
        do {
            _ = try await login.execute(serverURL: "https://vault.example.com", email: "user@example.com",
                                        masterPassword: Data("password".utf8))
            XCTFail("The fixture accepted a sign-in")
        } catch {
            XCTAssertEqual(error as? LockedFixtureError, .wrongPassword)
        }
        let latest = await login.latestSyncResult
        XCTAssertNil(latest)
    }
}
