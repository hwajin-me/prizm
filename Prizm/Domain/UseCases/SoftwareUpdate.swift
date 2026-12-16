import Foundation

// MARK: - Version

/// A release version `major.minor.patch`, compared numerically ("1.10.0" > "1.9.0").
/// Accepts an optional leading "v" (GitHub tags) and missing trailing components
/// ("1.2" = "1.2.0"). Pre-release or build suffixes are rejected: only final releases
/// are offered.
nonisolated struct SemanticVersion: Comparable, Sendable, CustomStringConvertible {
    let major: Int
    let minor: Int
    let patch: Int

    init(major: Int, minor: Int, patch: Int) {
        self.major = major; self.minor = minor; self.patch = patch
    }

    init?(_ text: String) {
        var value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.first == "v" || value.first == "V" { value.removeFirst() }
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...3).contains(parts.count),
              parts.allSatisfy({ !$0.isEmpty && $0.count <= 9 && $0.allSatisfy(\.isASCII) && $0.allSatisfy(\.isNumber) }) else { return nil }
        let numbers = parts.compactMap { Int($0) }
        guard numbers.count == parts.count else { return nil }
        major = numbers[0]
        minor = numbers.count > 1 ? numbers[1] : 0
        patch = numbers.count > 2 ? numbers[2] : 0
    }

    static func < (lhs: Self, rhs: Self) -> Bool {
        (lhs.major, lhs.minor, lhs.patch) < (rhs.major, rhs.minor, rhs.patch)
    }

    var description: String { "\(major).\(minor).\(patch)" }
}

// MARK: - Release

/// A published release with a downloadable app archive.
nonisolated struct AvailableUpdate: Equatable, Sendable {
    let version: SemanticVersion
    /// Release notes as published, shown as plain text only.
    let notes: String
    let archiveURL: URL
    let archiveSize: Int
    let releasePage: URL?
}

nonisolated enum UpdateCheckResult: Equatable, Sendable {
    case upToDate
    /// The repository has no published (non-draft, non-prerelease) release yet.
    case noReleasePublished
    case available(AvailableUpdate)
}

nonisolated enum UpdateError: LocalizedError, Equatable {
    case network
    case invalidResponse
    case noArchive
    case untrustedLocation
    case tooLarge
    case unpackFailed
    case signatureInvalid
    case notNewer
    case saveFailed
    /// The chosen location is the running app itself.
    case wouldReplaceRunningApp
    /// Unsigned or ad-hoc build: there is no developer team to compare a download with.
    case unsignedBuild
    /// An existing item at the chosen location could not be replaced; it is unchanged.
    case replaceFailed

    var errorDescription: String? {
        switch self {
        case .network: "Could not reach GitHub. Check your connection and try again."
        case .invalidResponse: "GitHub returned an unexpected answer. Try again later."
        case .noArchive: "The latest release has no Prizm download yet."
        case .untrustedLocation: "The download was redirected to an untrusted location and was stopped."
        case .tooLarge: "The download is larger than expected and was stopped."
        case .unpackFailed: "The downloaded archive could not be unpacked."
        case .signatureInvalid: "The downloaded app is not signed by the Prizm developer. It was discarded."
        case .notNewer: "The downloaded app is not newer than this version. It was discarded."
        case .saveFailed: "The new version could not be saved to the chosen folder."
        case .wouldReplaceRunningApp: "Prizm cannot replace itself while it is running. Save the new version somewhere else, such as Downloads."
        case .replaceFailed: "The existing copy at that location could not be replaced and was left unchanged. Choose a new name or another folder."
        case .unsignedBuild: "This copy of Prizm is not signed by a developer team, so downloads cannot be verified. Download the new version from the release page instead."
        }
    }
}

// MARK: - Installation

/// How this copy of Prizm was installed, as far as the sandbox lets the app know.
nonisolated enum InstallationSource: Equatable, Sendable {
    /// Installed by the Homebrew cask: update with `brew`, so Homebrew's record stays right.
    case homebrew
    /// No Homebrew receipt exists: a direct download.
    case direct
    /// The sandbox hid a place a receipt could be, so both ways are offered.
    case unknown
}

/// Result of looking for one file-system path.
nonisolated enum PathProbe: Equatable, Sendable {
    case exists
    /// Provably absent (`ENOENT`/`ENOTDIR`).
    case missing
    /// Not readable from the App Sandbox (`EPERM`/`EACCES`), so existence is unknown.
    case denied
}

// MARK: - Service

/// Finds, downloads and verifies releases. The sandboxed app never replaces its own running
/// bundle: a verified copy is handed to the user, who moves it into Applications.
nonisolated protocol SoftwareUpdateService: Sendable {
    /// False for unsigned or ad-hoc builds: checking works, downloading does not.
    var canVerifyUpdates: Bool { get }
    var installationSource: InstallationSource { get }
    func check(current: SemanticVersion) async throws -> UpdateCheckResult
    /// Downloads, unpacks and verifies the release; returns the verified app bundle in a
    /// private temporary folder.
    func prepare(_ update: AvailableUpdate, current: SemanticVersion) async throws -> URL
    /// Copies a verified bundle to a user-chosen location and verifies the copy again.
    func save(_ verifiedApp: URL, to destination: URL, current: SemanticVersion) throws
    /// Deletes the private folder of a prepared app that will not be saved.
    func discard(_ preparedApp: URL)
    /// Deletes temporary download folders left by an earlier run (crash, forced quit).
    func removeLeftovers()
}

// MARK: - Policy

nonisolated enum SoftwareUpdatePolicy {
    static let latestReleaseURL = URL(string: "https://api.github.com/repos/hwajin-me/prizm/releases/latest")!
    /// The signed, zipped app is far below this; anything larger is not ours.
    static let maximumArchiveBytes = 200 * 1024 * 1024
    static let maximumUnpackedBytes: Int64 = 600 * 1024 * 1024
    /// An app bundle has a few thousand files; far more means a crafted archive.
    static let maximumArchiveEntries = 20_000
    /// Whole-archive inflation ratio. Signed app bundles compress about 3:1; a bomb, thousands to one.
    static let maximumCompressionRatio: Int64 = 100
    /// Upper bound for unpacking; ditto is stopped after this.
    static let maximumUnpackSeconds: Double = 300
    /// Temporary download folders are named with this prefix, so leftovers can be found.
    static let temporaryFolderPrefix = "PrizmUpdate-"
    static let checkInterval: TimeInterval = 24 * 60 * 60

    /// Downloads and redirects may only use HTTPS on GitHub hosts.
    static func isTrustedDownloadURL(_ url: URL?) -> Bool {
        guard let url, url.scheme?.lowercased() == "https", url.user == nil, url.password == nil,
              let host = url.host?.lowercased() else { return false }
        return ["github.com", "api.github.com", "objects.githubusercontent.com",
                "release-assets.githubusercontent.com", "github-releases.githubusercontent.com"].contains(host)
    }

    static func isDue(lastCheck: Date?, now: Date) -> Bool {
        guard let lastCheck else { return true }
        return now.timeIntervalSince(lastCheck) >= checkInterval || lastCheck > now
    }

    /// The update command for the cask published in this repository (README "Homebrew").
    /// Tap-qualified, so an unrelated cask named "prizm" can never be upgraded instead.
    static let homebrewUpgradeCommand = "brew update && brew upgrade --cask hwajin-me/prizm/prizm"

    /// Where Homebrew keeps the cask's receipt on Apple silicon and on Intel.
    static let caskroomPaths = ["/opt/homebrew/Caskroom/prizm", "/usr/local/Caskroom/prizm"]

    /// A receipt (or a bundle running from a Caskroom) means Homebrew; every location
    /// provably empty means a direct download; anything hidden by the sandbox means unknown.
    static func installationSource(bundlePath: String, probe: (String) -> PathProbe) -> InstallationSource {
        if bundlePath.contains("/Caskroom/") { return .homebrew }
        let results = caskroomPaths.map(probe)
        if results.contains(.exists) { return .homebrew }
        return results.allSatisfy { $0 == .missing } ? .direct : .unknown
    }

    /// Picks the app archive, published as `Prizm-<version>.zip`.
    static func archive(in assets: [(name: String, url: URL, size: Int)], version: SemanticVersion) -> (url: URL, size: Int)? {
        assets.first { $0.name == "Prizm-\(version).zip" }.map { ($0.url, $0.size) }
    }
}
