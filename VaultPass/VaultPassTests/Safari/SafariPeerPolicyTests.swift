import XCTest
@testable import VaultPass

final class SafariPeerPolicyTests: XCTestCase {
    func testDistributionChannelsUseAuthenticatedTeamRatherThanRuntimeFlags() {
        XCTAssertTrue(SafariSocket.acceptsPeer(ownTeam: "TEAM", peerTeam: "TEAM", validSignature: true))
        XCTAssertFalse(SafariSocket.acceptsPeer(ownTeam: "TEAM", peerTeam: "OTHER", validSignature: true))
        XCTAssertFalse(SafariSocket.acceptsPeer(ownTeam: "TEAM", peerTeam: "TEAM", validSignature: false))
        XCTAssertFalse(SafariSocket.acceptsPeer(ownTeam: nil, peerTeam: nil, validSignature: true))
    }
}
