#if DEBUG
import Foundation

/// Seeds an in-memory vault for XCUITest, so UI journeys can run without a server or a login.
///
/// Enabled only by the `--ui-test-vault` launch argument and compiled out of Release builds
/// (`#if DEBUG`), so a shipping password manager contains no test-vault backdoor. The fixtures
/// use made-up names and RFC 6238 test secrets, never real credentials.
enum UITestFixtures {

    static let launchArgument = "--ui-test-vault"

    static var isEnabled: Bool { CommandLine.arguments.contains(launchArgument) }

    /// With `--ui-test-open-codes`, start on the Codes list with its first item selected.
    static var opensOnCodes: Bool { CommandLine.arguments.contains("--ui-test-open-codes") }

    /// RFC 6238 Appendix B secret "12345678901234567890" in base32.
    static let rfcSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

    /// With `--ui-test-sync`, stay on the sync progress screen (to look at its layout).
    static var staysOnSync: Bool { CommandLine.arguments.contains("--ui-test-sync") }
    /// With `--ui-test-no-codes`, every sample item has no TOTP seed (to see the empty state).
    static var withoutSeeds: Bool { CommandLine.arguments.contains("--ui-test-no-codes") }

    static var items: [VaultItem] {
        let all = seededItems
        guard withoutSeeds else { return all }
        return all.map { login(id: $0.id, name: $0.name, totp: nil, isDeleted: $0.isDeleted) }
    }

    /// With `--ui-test-large`, a 10,000 item vault of every type in 20 folders, to look at
    /// the real window and measure it under load.
    static var isLarge: Bool { CommandLine.arguments.contains("--ui-test-large") }

    static var folders: [Folder] {
        isLarge ? (0..<20).map { Folder(id: "folder-\($0)", name: "Folder \($0)") } : []
    }

    private static var seededItems: [VaultItem] {
        isLarge ? (0..<10_000).map(largeItem) : smallItems
    }

    private static func largeItem(_ n: Int) -> VaultItem {
        let note = "Sample note \(n)\nsecond line"
        let content: ItemContent
        let name: String
        switch n % 10 {
        case 6:
            name = "Card \(n)"
            content = .card(CardContent(cardholderName: "Sample Holder", brand: "Visa", number: "4111111111111111",
                                        expMonth: "12", expYear: "2030", code: "123", notes: note, customFields: []))
        case 7:
            name = "Identity \(n)"
            content = .identity(IdentityContent(
                title: "Mx", firstName: "Sample", middleName: nil, lastName: "Person \(n)", address1: "1 Example Street",
                address2: nil, address3: nil, city: "Seoul", state: nil, postalCode: "04524", country: "KR",
                company: "Example", email: "person\(n)@example.com", phone: "+82 2 1234 5678", ssn: nil, username: "person\(n)",
                passportNumber: "M12345678", licenseNumber: nil, notes: note, customFields: []))
        case 8:
            name = "Note \(n)"
            content = .secureNote(SecureNoteContent(notes: note, customFields: []))
        case 9:
            name = "SSH Key \(n)"
            content = .sshKey(SSHKeyContent(privateKey: "sample", publicKey: "ssh-ed25519 AAAA sample",
                                            keyFingerprint: "SHA256:sample", notes: nil, customFields: []))
        default:
            name = "\(["Mail", "Bank", "Shop", "Forum", "Cloud", "은행"][n % 6]) \(n)"
            content = .login(LoginContent(
                username: "user\(n)@example.com", password: "pw-\(n % 4_000)",
                uris: [LoginURI(uri: "https://site\(n).example.com/login", matchType: nil)],
                totp: n % 5 == 0 ? rfcSeed : nil, notes: note, customFields: []))
        }
        return VaultItem(id: "item-\(n)", name: name, isFavorite: n % 50 == 0, isDeleted: n % 200 == 199,
                         creationDate: Date(timeIntervalSince1970: 1_700_000_000),
                         revisionDate: Date(timeIntervalSince1970: 1_700_000_000 + Double(n)),
                         content: content, folderId: n % 3 == 0 ? "folder-\(n % 20)" : nil)
    }

    private static var smallItems: [VaultItem] {
        [
            login(id: "alpha", name: "Alpha Bank", totp: rfcSeed),
            login(id: "beta", name: "Beta Mail",
                  totp: "otpauth://totp/Beta:me?secret=\(rfcSeed)&digits=8&period=60&algorithm=SHA256"),
            login(id: "gamma", name: "Gamma No Seed", totp: nil),
            login(id: "delta", name: "Delta Bad Seed", totp: "not-a-seed!"),
            login(id: "zeta", name: "Zeta Trashed", totp: rfcSeed, isDeleted: true),
        ]
    }

    private static func login(id: String, name: String, totp: String?, isDeleted: Bool = false) -> VaultItem {
        VaultItem(
            id: id, name: name, isFavorite: false, isDeleted: isDeleted,
            creationDate: Date(timeIntervalSince1970: 1_700_000_000),
            revisionDate: Date(timeIntervalSince1970: 1_700_000_000),
            content: .login(LoginContent(
                username: "user-\(id)", password: "pw-\(id)", uris: [], totp: totp, notes: nil,
                customFields: [CustomField(name: "Tags", value: id == "alpha" ? "Finance, Work/Clients" : "Work", type: .text, linkedId: nil)]
            ))
        )
    }
}
// MARK: - Locked screen fixture

/// `--ui-test-locked`: start on the unlock screen of a sample account, to look at the lock
/// screen in a Debug build. Debug builds are ad-hoc signed, so macOS denies them the real
/// keychain item and a stored session cannot be restored there.
///
/// Nothing here reads or writes the keychain, defaults or the network. The sample accounts
/// switch, add (shows the sign-in form) and sign out in memory only, and every password is
/// rejected after a short wait, so the spinner, the shake and the red line can be seen.
/// Compiled out of Release builds with the rest of this file.
enum LockedFixture {
    static let launchArgument = "--ui-test-locked"
    static var isEnabled: Bool { CommandLine.arguments.contains(launchArgument) }

    static let accounts: [AccountSummary] = [
        AccountSummary(id: "fixture-user", email: "user@example.com", name: "Sample User",
                       serverHost: "vault.example.com"),
        AccountSummary(id: "fixture-work", email: "work@example.com", name: nil,
                       serverHost: "vault.example.com", avatarColor: "#5e5ce6"),
    ]

    static func account(for summary: AccountSummary) -> Account {
        // A fixed literal, so the URL always parses.
        let base = URL(string: "https://\(summary.serverHost)") ?? URL(fileURLWithPath: "/")
        return Account(userId: summary.id, email: summary.email, name: summary.name,
                       serverEnvironment: ServerEnvironment(base: base))
    }
}

nonisolated enum LockedFixtureError: Error, LocalizedError {
    case wrongPassword
    case unavailable

    var errorDescription: String? {
        switch self {
        case .wrongPassword: "Wrong password"
        case .unavailable: "Not available in the locked-screen fixture."
        }
    }
}

/// An auth repository whose unlock always fails. It holds no keys and stores nothing.
final class LockedFixtureAuth: AuthRepository {
    private let account: Account
    init(account: Account) { self.account = account }

    var serverEnvironment: ServerEnvironment? { account.serverEnvironment }
    func validateServerURL(_ urlString: String) throws {}
    func setServerEnvironment(_ environment: ServerEnvironment) async throws { throw LockedFixtureError.unavailable }
    func loginWithPassword(email: String, masterPassword: Data) async throws -> LoginResult {
        throw LockedFixtureError.unavailable
    }
    func loginWithTOTP(code: String, rememberDevice: Bool) async throws -> Account { throw LockedFixtureError.unavailable }
    func cancelTwoFactor() {}
    func unlockWithPassword(_ masterPassword: Data) async throws -> Account {
        // Long enough to see the spinner replace the arrow.
        try await Task.sleep(for: .milliseconds(600))
        throw LockedFixtureError.wrongPassword
    }
    func verifyMasterPassword(_ password: Data) async throws { throw LockedFixtureError.wrongPassword }
    func storedAccount() -> Account? { account }
    func signOut() async throws {}
    func lockVault() async {}
    var deviceBiometricCapable: Bool { false }
    var biometricUnlockAvailable: Bool { false }
    func enableBiometricUnlock() async throws { throw LockedFixtureError.unavailable }
    func disableBiometricUnlock() async throws {}
    func unlockWithBiometrics() async throws -> Account { throw LockedFixtureError.unavailable }
}

/// Never reached (unlock always fails); throws rather than pretending to sync.
final class LockedFixtureSync: SyncUseCase {
    func execute(progress: @Sendable @escaping (String) -> Void) async throws -> SyncResult {
        throw LockedFixtureError.unavailable
    }
}

#endif
