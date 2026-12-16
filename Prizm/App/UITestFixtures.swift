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
#endif
