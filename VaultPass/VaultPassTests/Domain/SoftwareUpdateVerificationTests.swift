#if !APP_STORE
import XCTest
@testable import VaultPass

/// Pure decisions of the update flow: tag format and precedence, identity and version checks
/// on a verified signature, Homebrew and install-target detection, rate limits and back-off.
final class SoftwareUpdateVerificationTests: XCTestCase {

    private let team = "TEAMID1234"
    private let bundleID = SoftwareUpdatePolicy.bundleIdentifier
    private let current = SemanticVersion(major: 1, minor: 0, patch: 4)

    private func facts(team: String? = "TEAMID1234", signing: String? = "us.myong.vaultpass",
                       bundle: String? = "us.myong.vaultpass", version: String? = "1.1.0") -> SignedBundleFacts {
        SignedBundleFacts(teamIdentifier: team, signingIdentifier: signing, bundleIdentifier: bundle, shortVersion: version)
    }

    private func decide(_ facts: SignedBundleFacts, release: SemanticVersion? = nil) -> Result<SemanticVersion, UpdateError> {
        do {
            return .success(try UpdateVerificationPolicy.check(facts, expectedTeam: team, expectedBundleID: bundleID,
                                                               release: release, current: current))
        } catch let error as UpdateError {
            return .failure(error)
        } catch {
            XCTFail("unexpected error type \(type(of: error))")
            return .failure(.invalidResponse)
        }
    }

    // MARK: Verification decisions

    func testSameTeamBundleAndNewerVersionIsAccepted() {
        XCTAssertEqual(decide(facts(), release: SemanticVersion(releaseTag: "v1.1.0")),
                       .success(SemanticVersion(major: 1, minor: 1, patch: 0)))
    }

    func testAnotherTeamIsRejected() {
        XCTAssertEqual(decide(facts(team: "OTHERTEAM1")), .failure(.signatureInvalid))
        XCTAssertEqual(decide(facts(team: nil)), .failure(.signatureInvalid), "ad-hoc signatures have no team")
    }

    func testAnotherBundleIsRejected() {
        XCTAssertEqual(decide(facts(signing: "us.myong.other")), .failure(.signatureInvalid))
        XCTAssertEqual(decide(facts(bundle: "us.myong.other")), .failure(.signatureInvalid))
        XCTAssertEqual(decide(facts(signing: nil)), .failure(.signatureInvalid))
    }

    func testOlderOrSameVersionIsRejected() {
        XCTAssertEqual(decide(facts(version: "1.0.3")), .failure(.notNewer))
        XCTAssertEqual(decide(facts(version: "1.0.4")), .failure(.notNewer))
        XCTAssertEqual(decide(facts(version: "not a version")), .failure(.signatureInvalid))
        XCTAssertEqual(decide(facts(version: nil)), .failure(.signatureInvalid))
    }

    func testOlderBuildRepublishedUnderANewTagIsRejected() {
        XCTAssertEqual(decide(facts(version: "1.0.9"), release: SemanticVersion(releaseTag: "v1.1.0")),
                       .failure(.versionMismatch))
    }

    func testPrereleaseIsCheckedAgainstItsTag() {
        let beta = SemanticVersion(releaseTag: "v1.1.0-beta.1")
        XCTAssertEqual(decide(facts(version: "1.1.0"), release: beta), .success(SemanticVersion(major: 1, minor: 1, patch: 0)))
        // A pre-release of the running version is older than it.
        XCTAssertEqual(decide(facts(version: "1.0.4"), release: SemanticVersion(releaseTag: "v1.0.4-rc.1")),
                       .failure(.notNewer))
    }

    // MARK: Tags and precedence

    func testReleaseTagFormatIsStrict() {
        XCTAssertEqual(SemanticVersion(releaseTag: "v1.2.3"), SemanticVersion(major: 1, minor: 2, patch: 3))
        XCTAssertEqual(SemanticVersion(releaseTag: "1.2.3-beta.2")?.prerelease, ["beta", "2"])
        XCTAssertEqual(SemanticVersion(releaseTag: "v1.2.3-rc-1")?.description, "1.2.3-rc-1")
        for tag in ["v1.2", "1", "V1.2.3", "v01.2.3", "1.2.3+build", "1.2.3-", "1.2.3-beta..1", "1.2.3-01",
                    "1.2.3-be ta", " 1.2.3", "1.2.3.4", "v1.2.3-ß", "", String(repeating: "9", count: 70)] {
            XCTAssertNil(SemanticVersion(releaseTag: tag), tag)
        }
    }

    func testPrereleasesRankBelowTheirReleaseInSemVerOrder() throws {
        let ordered = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
                       "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1-alpha", "1.0.1"]
        let versions = try ordered.map { try XCTUnwrap(SemanticVersion(releaseTag: $0), $0) }
        for (lower, higher) in zip(versions, versions.dropFirst()) {
            XCTAssertLessThan(lower, higher, "\(lower) < \(higher)")
            XCTAssertFalse(higher < lower)
        }
        XCTAssertNil(SemanticVersion("1.0.0-beta"), "bundle versions stay final-only")
    }

    // MARK: Homebrew and install target

    func testHomebrewPathsAreDetected() {
        XCTAssertTrue(SoftwareUpdatePolicy.isHomebrewPath("/opt/homebrew/Caskroom/vaultpass/1.0.4/VaultPass.app"))
        XCTAssertTrue(SoftwareUpdatePolicy.isHomebrewPath("/usr/local/Caskroom/vaultpass/1.0.4/VaultPass.app"))
        XCTAssertFalse(SoftwareUpdatePolicy.isHomebrewPath("/Applications/VaultPass.app"))
        XCTAssertEqual(SoftwareUpdatePolicy.installTarget(bundlePath: "/opt/homebrew/Caskroom/vaultpass/1.0.4/VaultPass.app",
                                                          installationSource: .direct), .homebrew)
        XCTAssertEqual(SoftwareUpdatePolicy.installTarget(bundlePath: "/Applications/VaultPass.app",
                                                          installationSource: .homebrew), .homebrew,
                       "a Caskroom receipt wins over the bundle path")
    }

    func testInstallTargetRefusesTranslocatedAndNonBundlePaths() {
        XCTAssertEqual(SoftwareUpdatePolicy.installTarget(bundlePath: "/Applications/VaultPass.app", installationSource: .direct),
                       .replace)
        XCTAssertEqual(SoftwareUpdatePolicy.installTarget(bundlePath: "/Applications/VaultPass.app", installationSource: .unknown),
                       .replace)
        XCTAssertEqual(SoftwareUpdatePolicy.installTarget(
            bundlePath: "/private/var/folders/x/AppTranslocation/ABC/d/VaultPass.app", installationSource: .direct), .translocated)
        XCTAssertEqual(SoftwareUpdatePolicy.installTarget(bundlePath: "/usr/local/bin/vaultpass", installationSource: .direct),
                       .notAnApp)
        XCTAssertEqual(SoftwareUpdatePolicy.installTarget(bundlePath: "VaultPass.app", installationSource: .direct), .notAnApp)
    }

    // MARK: Rate limits, conditional requests, back-off

    private let now = Date(timeIntervalSince1970: 1_700_000_000)

    func testConditionalAnswersAreClassified() {
        XCTAssertEqual(SoftwareUpdatePolicy.classify(status: 200, headers: ["ETag": "W/\"abc\""], now: now),
                       .fresh(etag: "W/\"abc\""))
        XCTAssertEqual(SoftwareUpdatePolicy.classify(status: 200, headers: [:], now: now), .fresh(etag: nil))
        XCTAssertEqual(SoftwareUpdatePolicy.classify(status: 304, headers: [:], now: now), .notModified)
        XCTAssertEqual(SoftwareUpdatePolicy.classify(status: 404, headers: [:], now: now), .notFound)
        XCTAssertEqual(SoftwareUpdatePolicy.classify(status: 500, headers: [:], now: now), .unexpected)
        XCTAssertEqual(SoftwareUpdatePolicy.classify(status: 403, headers: [:], now: now), .unexpected,
                       "a 403 without rate-limit headers is a refusal, not a limit")
    }

    func testRateLimitDeadlineHonoursHeaders() {
        XCTAssertEqual(SoftwareUpdatePolicy.classify(status: 429, headers: ["Retry-After": "120"], now: now),
                       .rateLimited(until: now.addingTimeInterval(120)))
        let reset = now.addingTimeInterval(1800)
        XCTAssertEqual(SoftwareUpdatePolicy.classify(
            status: 403, headers: ["X-RateLimit-Remaining": "0", "X-RateLimit-Reset": String(Int(reset.timeIntervalSince1970))],
            now: now), .rateLimited(until: reset))
        // Neither header: at least a minute (GitHub's guidance).
        XCTAssertEqual(SoftwareUpdatePolicy.classify(status: 429, headers: [:], now: now),
                       .rateLimited(until: now.addingTimeInterval(60)))
        // Absurd values are kept between a minute and a day.
        XCTAssertEqual(SoftwareUpdatePolicy.retryDeadline(headers: ["retry-after": "0"], now: now), now.addingTimeInterval(60))
        XCTAssertEqual(SoftwareUpdatePolicy.retryDeadline(headers: ["retry-after": "9999999"], now: now),
                       now.addingTimeInterval(SoftwareUpdatePolicy.maximumRetryDelay))
    }

    func testFailuresBackOffExponentiallyUpToADay() {
        XCTAssertEqual(SoftwareUpdatePolicy.failureBackoff(failures: 0), 0)
        XCTAssertEqual(SoftwareUpdatePolicy.failureBackoff(failures: 1), 3600)
        XCTAssertEqual(SoftwareUpdatePolicy.failureBackoff(failures: 3), 4 * 3600)
        XCTAssertEqual(SoftwareUpdatePolicy.failureBackoff(failures: 10), 24 * 3600)
        XCTAssertEqual(SoftwareUpdatePolicy.failureBackoff(failures: 1000), 24 * 3600)

        var schedule = UpdateCheckSchedule()
        XCTAssertTrue(schedule.isDue(now: now))
        schedule.recordFailure(at: now, retryAfter: nil)
        schedule.recordFailure(at: now, retryAfter: nil)
        XCTAssertFalse(schedule.isDue(now: now.addingTimeInterval(3600)), "two failures: wait two hours")
        XCTAssertTrue(schedule.isDue(now: now.addingTimeInterval(2 * 3600)))

        schedule.recordFailure(at: now, retryAfter: now.addingTimeInterval(10 * 3600))
        XCTAssertFalse(schedule.isDue(now: now.addingTimeInterval(9 * 3600)), "the rate-limit deadline wins")
        XCTAssertTrue(schedule.isDue(now: now.addingTimeInterval(10 * 3600)))

        schedule.recordSuccess(at: now)
        XCTAssertEqual(schedule.consecutiveFailures, 0)
        XCTAssertFalse(schedule.isDue(now: now.addingTimeInterval(3600)), "daily after a success")
    }

    func testDeadlineFromAClockSetBackIsIgnored() {
        var schedule = UpdateCheckSchedule()
        schedule.recordFailure(at: now.addingTimeInterval(-10 * 86_400), retryAfter: now.addingTimeInterval(30 * 86_400))
        XCTAssertTrue(schedule.isDue(now: now))
    }

    func testDigestFormat() {
        let hex = String(repeating: "ab", count: 32)
        XCTAssertEqual(SoftwareUpdatePolicy.sha256Digest(from: "sha256:" + hex), hex)
        XCTAssertEqual(SoftwareUpdatePolicy.sha256Digest(from: "sha256:" + hex.uppercased()), hex)
        let rejected: [String?] = [nil, "", hex, "sha1:" + hex, "sha256:" + String(hex.dropLast()),
                                   "sha256:" + String(repeating: "zz", count: 32)]
        for text in rejected {
            XCTAssertNil(SoftwareUpdatePolicy.sha256Digest(from: text), String(describing: text))
        }
    }

    func testUserAgentNamesOnlyTheApp() {
        XCTAssertEqual(SoftwareUpdatePolicy.userAgent(SemanticVersion(major: 1, minor: 0, patch: 4)), "VaultPass/1.0.4")
        XCTAssertEqual(SoftwareUpdatePolicy.userAgent(SemanticVersion(major: 1, minor: 1, patch: 0, prerelease: ["beta"])),
                       "VaultPass/1.1.0")
    }

    func testPermissionErrorsAreRecognised() {
        XCTAssertTrue(GitHubSoftwareUpdateService.isPermissionError(CocoaError(.fileWriteNoPermission)))
        XCTAssertTrue(GitHubSoftwareUpdateService.isPermissionError(
            CocoaError(.fileWriteUnknown, userInfo: [NSUnderlyingErrorKey: POSIXError(.EPERM)])))
        XCTAssertTrue(GitHubSoftwareUpdateService.isPermissionError(POSIXError(.EROFS)))
        XCTAssertFalse(GitHubSoftwareUpdateService.isPermissionError(CocoaError(.fileNoSuchFile)))
        XCTAssertFalse(GitHubSoftwareUpdateService.isPermissionError(POSIXError(.EIO)))
    }
}

#endif
