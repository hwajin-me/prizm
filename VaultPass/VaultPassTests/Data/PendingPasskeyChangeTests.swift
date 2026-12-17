import XCTest
import Darwin
@testable import VaultPass

@MainActor
final class PendingPasskeyChangeTests: XCTestCase {
    nonisolated struct Location: EncryptedVaultCacheLocation {
        let directory: URL
    }

    actor NetworkGate {
        private var released = false
        func release() { released = true }
        func wait() async throws {
            while !released { try await Task.sleep(for: .milliseconds(10)) }
        }
    }

    func testDrainDoesNotBlockExtensionAndPreservesNewRecords() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let other = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let name = try EncString.encrypt(data: Data("name".utf8), keys: keys).toString()
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject:
            ["id": "local", "type": 1, "name": name, "favorite": false, "login": [:]]))
        try await queue.enqueue(cipher: raw, credentialID: Data([1]), kind: .passkeyAdded, expectedGeneration: Data(), accountID: "test-account")
        let api = MockVaultPassAPIClient()
        let entered = expectation(description: "Fake API entered")
        let gate = NetworkGate()
        api.syncHook = {
            entered.fulfill()
            try await gate.wait()
        }
        let consumer = PendingPasskeyChangeConsumer(queue: queue)
        let task = Task { try await consumer.drain(api: api, keys: keys, orgKeys: [:], accountID: "test-account", validateSession: {}) }
        await fulfillment(of: [entered], timeout: 3)
        let second = try await PendingPasskeyChangeConsumer(queue: other).drain(api: api, keys: keys, orgKeys: [:], accountID: "test-account", validateSession: {})
        XCTAssertTrue(second.retryPending)
        let start = ContinuousClock.now
        let snapshot = try await other.records()
        XCTAssertEqual(snapshot.count, 1)
        try await other.enqueue(cipher: raw, credentialID: Data([2]), kind: .passkeyAdded, expectedGeneration: Data(), accountID: "test-account")
        XCTAssertLessThan(start.duration(to: .now), .seconds(1))
        await gate.release()
        _ = try await task.value
        let remaining = try await other.records()
        XCTAssertEqual(remaining.count, 2)
        XCTAssertTrue(remaining.contains { $0.credentialID == Data([2]) })
    }

    func testDrainReusesSnapshotForMissingCiphers() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let name = try EncString.encrypt(data: Data("name".utf8), keys: keys).toString()
        for id in ["one", "two"] {
            let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject:
                ["id": id, "type": 1, "name": name, "favorite": false, "login": [:]]))
            try await queue.enqueue(cipher: raw, credentialID: Data(id.utf8), kind: .passkeyAdded,
                expectedGeneration: Data(), accountID: "test-account")
        }
        let calls = MockLockedValue<Int>(0)
        let api = MockVaultPassAPIClient()
        api.syncHook = { calls.value += 1 }
        let result = try await PendingPasskeyChangeConsumer(queue: queue).drain(api: api, keys: keys,
            orgKeys: [:], accountID: "test-account", validateSession: {})
        XCTAssertEqual(result.issues.count, 2)
        XCTAssertEqual(calls.value, 1)
    }

    func testStoreContentionWaitsWithinBoundAndTimesOutBeyondBound() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        _ = try await queue.records()
        let fd = open(directory.appendingPathComponent("PendingPasskeys/store.lock").path, O_RDWR)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { close(fd) }
        XCTAssertEqual(flock(fd, LOCK_EX | LOCK_NB), 0)
        let reader = Task { try await queue.records() }
        try await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(flock(fd, LOCK_UN), 0)
        _ = try await reader.value
        XCTAssertEqual(flock(fd, LOCK_EX | LOCK_NB), 0)
        let start = ContinuousClock.now
        do {
            _ = try await queue.records()
            XCTFail("Expected bounded lock timeout")
        } catch {
            XCTAssertEqual((error as NSError).code, CocoaError.fileLocking.rawValue)
        }
        XCTAssertLessThan(start.duration(to: .now), .seconds(2))
    }

    func testMalformedRecordIsQuarantinedAndReported() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let folder = directory.appendingPathComponent("PendingPasskeys")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try Data("broken".utf8).write(to: folder.appendingPathComponent("broken.json"))
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let records = try await queue.records()
        XCTAssertTrue(records.isEmpty)
        let issues = try await queue.failedIssues()
        XCTAssertEqual(issues.count, 1)
        XCTAssertTrue(FileManager.default.fileExists(atPath: folder.appendingPathComponent("Quarantine/broken.json").path))
    }

    func testAuthenticatorFlagsRequireCurrentVerification() {
        XCTAssertEqual(PasskeyAuthenticatorImpl.flags(registration: false, verified: false), 0x19)
        XCTAssertEqual(PasskeyAuthenticatorImpl.flags(registration: false, verified: true), 0x1d)
        XCTAssertEqual(PasskeyAuthenticatorImpl.flags(registration: true, verified: false), 0x59)
        XCTAssertEqual(PasskeyAuthenticatorImpl.flags(registration: true, verified: true), 0x5d)
    }

    func testDrainDropsLegacyAndOtherAccountAndCleansSideFiles() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let name = try EncString.encrypt(data: Data("name".utf8), keys: keys).toString()
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject:
            ["id": "local", "type": 1, "name": name, "favorite": false, "login": [:]]))
        for account in [nil, "other"] as [String?] {
            try await queue.enqueue(cipher: raw, credentialID: Data([1]), kind: .passkeyAdded, expectedGeneration: Data(), accountID: account)
        }
        let records = try await queue.records()
        for record in records { try await queue.recordCreateAttempt(record.id) }
        try await queue.recordCreatedCipherID("server", for: "local")
        let token = Data(("local:" + Data([1]).base64EncodedString()).utf8).base64EncodedString().replacingOccurrences(of: "/", with: "_")
        try Data().write(to: directory.appendingPathComponent("PendingPasskeys/" + token + ".counter"))
        let result = try await PendingPasskeyChangeConsumer(queue: queue).drain(api: MockVaultPassAPIClient(), keys: keys, orgKeys: [:], accountID: "current", validateSession: {})
        XCTAssertEqual(result.drainedCount, 0)
        let remaining = try await queue.records()
        XCTAssertTrue(remaining.isEmpty)
        let files = try FileManager.default.contentsOfDirectory(atPath: directory.appendingPathComponent("PendingPasskeys").path)
        XCTAssertFalse(files.contains { ["counter", "attempt", "receipt"].contains(URL(fileURLWithPath: $0).pathExtension) })
    }

    func testExpiredPublicationNeverEnqueues() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let name = try EncString.encrypt(data: Data("name".utf8), keys: keys).toString()
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject:
            ["id": "local", "type": 1, "name": name, "favorite": false, "login": [:]]))
        do {
            try await queue.enqueue(cipher: raw, credentialID: Data([1]), kind: .passkeyAdded,
                                    expectedGeneration: Data(), accountID: "current", validatePublish: { throw CancellationError() })
            XCTFail("Expired request published")
        } catch is CancellationError {}
        let records = try await queue.records()
        XCTAssertTrue(records.isEmpty)
        let directoryMode = try FileManager.default.attributesOfItem(atPath: directory.appendingPathComponent("PendingPasskeys").path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(directoryMode?.intValue, 0o700)
    }

    func testDeletedCipherRetainsPendingUpdate() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let name = try EncString.encrypt(data: Data("name".utf8), keys: keys).toString()
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject:
            ["id": "missing", "type": 1, "name": name, "favorite": false, "login": [:]]))
        try await queue.enqueue(cipher: raw, credentialID: Data([1]), kind: .counterUpdated, expectedGeneration: Data(), accountID: "test-account")
        let api = MockVaultPassAPIClient()
        api.syncShouldThrow = APIError.httpError(statusCode: 404, body: "")
        let result = try await PendingPasskeyChangeConsumer(queue: queue).drain(api: api, keys: keys, orgKeys: [:], accountID: "test-account", validateSession: {})
        XCTAssertEqual(result.issues.count, 1)
        XCTAssertEqual(result.drainedCount, 0)
        let failed = try await queue.failedIssues()
        XCTAssertEqual(failed.count, 1)
        try await queue.discard(failed[0].id)
        let records = try await queue.records()
        XCTAssertEqual(records.count, 0)
    }

    func testQuarantineContinuesOtherCredentialsAndBlocksDependentsAcrossDrains() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let name = try EncString.encrypt(data: Data("name".utf8), keys: keys).toString()
        func cipher(_ id: String) throws -> RawCipher {
            try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject:
                ["id": id, "type": 1, "name": name, "favorite": false, "login": [:]]))
        }
        // Invalid operation quarantines the first record before any network write.
        try await queue.enqueue(cipher: cipher("bad"), credentialID: Data([1]), kind: .counterUpdated, expectedGeneration: Data(), isNewCipher: true, accountID: "test-account")
        try await queue.enqueue(cipher: cipher("bad"), credentialID: Data([2]), kind: .passkeyAdded, expectedGeneration: Data(), isNewCipher: true, accountID: "test-account")
        try await queue.enqueue(cipher: cipher("dependent"), credentialID: Data([1]), kind: .passkeyAdded, expectedGeneration: Data(), isNewCipher: true, accountID: "test-account")
        try await queue.enqueue(cipher: cipher("good"), credentialID: Data([3]), kind: .passkeyAdded, expectedGeneration: Data(), isNewCipher: true, accountID: "test-account")
        let api = MockVaultPassAPIClient()
        api.createCipherResponse = try cipher("server")
        let consumer = PendingPasskeyChangeConsumer(queue: queue)
        let result = try await consumer.drain(api: api, keys: keys, orgKeys: [:], accountID: "test-account", validateSession: {})
        XCTAssertEqual(result.drainedCount, 1)
        XCTAssertEqual(result.issues.count, 1)
        XCTAssertEqual(api.createCipherCallCount, 1)
        let second = try await consumer.drain(api: api, keys: keys, orgKeys: [:], accountID: "test-account", validateSession: {})
        XCTAssertEqual(second.drainedCount, 0)
        XCTAssertEqual(api.createCipherCallCount, 1)
        let retained = try await queue.records()
        XCTAssertEqual(retained.count, 3)
    }

    func testNewCipherPostsAndRecordsServerID() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let name = try EncString.encrypt(data: Data("name".utf8), keys: keys).toString()
        func cipher(_ id: String) throws -> RawCipher {
            try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject:
                ["id": id, "type": 1, "name": name, "favorite": false, "login": [:]]))
        }
        try await queue.enqueue(cipher: cipher("local"), credentialID: Data([1]), kind: .passkeyAdded, expectedGeneration: Data(), isNewCipher: true, accountID: "test-account")
        let api = MockVaultPassAPIClient()
        api.createCipherResponse = try cipher("server")
        let count = try await PendingPasskeyChangeConsumer(queue: queue).drain(api: api, keys: keys, orgKeys: [:], accountID: "test-account", validateSession: {})
        XCTAssertEqual(count.drainedCount, 1)
        XCTAssertEqual(api.createCipherCallCount, 1)
        let serverID = try await queue.createdCipherID(for: "local")
        XCTAssertNil(serverID)
        let records = try await queue.records()
        XCTAssertTrue(records.isEmpty)
    }

    func testQueueRejectsPlaintextAndRevokedWrites() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let location = Location(directory: directory)
        let queue = PendingPasskeyChangeQueue(location: location)
        let cache = EncryptedVaultCache(location: location)
        let generation = try await cache.revocationGeneration()
        let raw = try JSONDecoder().decode(RawCipher.self, from: Data(#"{"id":"cipher","type":1,"name":"plaintext-secret","favorite":false,"login":{}}"#.utf8))
        do {
            try await queue.enqueue(cipher: raw, credentialID: Data([1]), kind: .passkeyAdded, expectedGeneration: generation)
            XCTFail("plaintext accepted")
        } catch {}
        try await cache.revokeCredentials()
        do {
            try await queue.enqueue(cipher: raw, credentialID: Data([1]), kind: .passkeyAdded, expectedGeneration: generation)
            XCTFail("revoked write accepted")
        } catch {}
        let records = try await queue.records()
        XCTAssertTrue(records.isEmpty)
    }

    func testQueuePersistsCiphertextInOrderAndAcknowledgesIdempotently() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let name = try EncString.encrypt(data: Data("private-name".utf8), keys: keys).toString()
        let payload: [String: Any] = ["id": "cipher", "type": 1, "name": name, "favorite": false, "login": [:]]
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: payload))
        try await queue.enqueue(cipher: raw, credentialID: Data([1]), kind: .passkeyAdded, expectedGeneration: Data(), accountID: "test-account")
        try await queue.enqueue(cipher: raw, credentialID: Data([1]), kind: .counterUpdated, expectedGeneration: Data(), accountID: "test-account")
        let records = try await queue.records()
        XCTAssertEqual(records.map(\.kind), [.passkeyAdded, .counterUpdated])
        for record in records {
            let bytes = try Data(contentsOf: directory.appendingPathComponent("PendingPasskeys/\(record.id.uuidString).json"))
            XCTAssertFalse(String(decoding: bytes, as: UTF8.self).contains("private-name"))
            let mode = try FileManager.default.attributesOfItem(atPath: directory.appendingPathComponent("PendingPasskeys/\(record.id.uuidString).json").path)[.posixPermissions] as? NSNumber
            XCTAssertEqual(mode?.intValue, 0o600)
            try await queue.acknowledge(record.id)
            try await queue.acknowledge(record.id)
        }
        let remaining = try await queue.records()
        XCTAssertTrue(remaining.isEmpty)
    }
    func testConflictReapplyPreservesServerFieldsAndRetryIsIdempotent() throws {
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let registration = try PasskeyAuthenticatorImpl().makeCredential(rpId: "example.com", userHandle: Data([1]),
            userName: "private-user", userDisplayName: "Private", clientDataHash: Data(repeating: 0, count: 32),
            excludeCredentials: [], existingCredentials: [])
        let passkey = try PasskeyCredentialMapper().encrypt(registration.credential, keys: keys)
        func cipher(name: String, credentials: [RawFido2Credential], revision: String) throws -> RawCipher {
            let encryptedName = try EncString.encrypt(data: Data(name.utf8), keys: keys).toString()
            let login: [String: Any] = ["fido2Credentials": try JSONSerialization.jsonObject(with: JSONEncoder().encode(credentials))]
            let json: [String: Any] = ["id": "cipher", "type": 1, "name": encryptedName, "favorite": false,
                                      "login": login, "revisionDate": revision]
            return try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: json))
        }
        let target = try cipher(name: "old", credentials: [passkey], revision: "2026-01-01T00:00:00Z")
        let fresh = try cipher(name: "server-edited", credentials: [], revision: "2026-02-01T00:00:00Z")
        let record = PendingPasskeyChange(id: UUID(), cipherId: "cipher", revisionDate: target.revisionDate,
            encryptedCipher: try JSONEncoder().encode(target), credentialID: registration.credentialId,
            kind: .passkeyAdded, createdAt: Date(), revocationGeneration: Data())
        let merged = try XCTUnwrap(CipherMapper().reapplyingPendingPasskey(record, target: target, fresh: fresh, keys: keys))
        XCTAssertEqual(merged.name, fresh.name)
        XCTAssertEqual(merged.revisionDate, fresh.revisionDate)
        XCTAssertEqual(merged.login?.fido2Credentials?.count, 1)
        XCTAssertNil(try CipherMapper().reapplyingPendingPasskey(record, target: target, fresh: merged, keys: keys))
    }

    func testConsumerQuarantines4xxAndRetainsNetworkFailure() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let name = try EncString.encrypt(data: Data("private".utf8), keys: keys).toString()
        let json: [String: Any] = ["id": "cipher", "type": 1, "name": name, "favorite": false, "login": [:]]
        let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject: json))
        let api = MockVaultPassAPIClient()
        let consumer = PendingPasskeyChangeConsumer(queue: queue)
        try await queue.enqueue(cipher: raw, credentialID: Data([1]), kind: .passkeyAdded, expectedGeneration: Data(), accountID: "test-account")
        api.syncShouldThrow = URLError(.notConnectedToInternet)
        let deferred = try await consumer.drain(api: api, keys: keys, orgKeys: [:], accountID: "test-account", validateSession: {})
        XCTAssertTrue(deferred.retryPending)
        let retained = try await queue.records()
        XCTAssertEqual(retained.count, 1)
        api.syncShouldThrow = APIError.httpError(statusCode: 403, body: "private-server-body")
        let rejected = try await consumer.drain(api: api, keys: keys, orgKeys: [:], accountID: "test-account", validateSession: {})
        XCTAssertEqual(rejected.issues.count, 1)
        let remaining = try await queue.records()
        XCTAssertEqual(remaining.count, 1)
        XCTAssertEqual(remaining.first?.failureReason, "rejected")
    }

    func testLostCreateResponseReconcilesBeforeRetryAndRetains4xx() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let queue = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let name = try EncString.encrypt(data: Data("name".utf8), keys: keys).toString()
        let id = Data([1, 2, 3])
        let encryptedID = try EncString.encrypt(data: Data("b64.AQID".utf8), keys: keys).toString()
        func cipher(_ id: String) throws -> RawCipher {
            try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject:
                ["id": id, "type": 1, "name": name, "favorite": false,
                 "login": ["fido2Credentials": [["credentialId": encryptedID]]]]))
        }
        let api = MockVaultPassAPIClient()
        let consumer = PendingPasskeyChangeConsumer(queue: queue)
        try await queue.enqueue(cipher: cipher("local"), credentialID: id, kind: .passkeyAdded, expectedGeneration: Data(), isNewCipher: true, accountID: "test-account")
        api.createCipherShouldThrow = URLError(.timedOut)
        let transient = try await consumer.drain(api: api, keys: keys, orgKeys: [:], accountID: "test-account", validateSession: {})
        XCTAssertTrue(transient.retryPending)
        let base = try await api.fetchSync()
        let sync = SyncResponse(profile: base.profile, ciphers: [try cipher("server")], folders: [])
        api.syncResponse = sync
        api.createCipherShouldThrow = nil
        _ = try await consumer.drain(api: api, keys: keys, orgKeys: [:], accountID: "test-account", validateSession: {})
        XCTAssertEqual(api.createCipherCallCount, 1)
        let receipt = try await queue.createdCipherID(for: "local")
        XCTAssertNil(receipt)
        try await queue.enqueue(cipher: cipher("rejected"), credentialID: id, kind: .passkeyAdded, expectedGeneration: Data(), isNewCipher: true, accountID: "test-account")
        api.createCipherShouldThrow = APIError.httpError(statusCode: 403, body: "")
        for _ in 0..<2 {
            let rejected = try await consumer.drain(api: api, keys: keys, orgKeys: [:], accountID: "test-account", validateSession: {})
            XCTAssertEqual(rejected.issues.count, 1)
        }
        XCTAssertEqual(api.createCipherCallCount, 2)
        let records = try await queue.records()
        XCTAssertEqual(records.count, 1)
    }

    func testAcknowledgementRemovesCounterSnapshot() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let first = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let second = PendingPasskeyChangeQueue(location: Location(directory: directory))
        let keys = CryptoKeys(encryptionKey: Data(repeating: 1, count: 32), macKey: Data(repeating: 2, count: 32))
        let made = try PasskeyAuthenticatorImpl().makeCredential(rpId: "example.com", userHandle: Data([1]), userName: "u", userDisplayName: "U", clientDataHash: Data(repeating: 0, count: 32), excludeCredentials: [], existingCredentials: [])
        let rawKey = try PasskeyCredentialMapper().encrypt(made.credential, keys: keys)
        for (queue, counter) in [(first, UInt32(9)), (second, UInt32(3)), (first, UInt32(7))] {
            let credential = try PasskeyCredentialMapper().replacingCounter(in: rawKey, with: counter, keys: keys)
            let raw = try JSONDecoder().decode(RawCipher.self, from: JSONSerialization.data(withJSONObject:
                ["id": "cipher", "type": 1, "name": try EncString.encrypt(data: Data("n".utf8), keys: keys).toString(), "favorite": false, "login": ["fido2Credentials": try JSONSerialization.jsonObject(with: JSONEncoder().encode([credential]))]]))
            try await queue.enqueue(cipher: raw, credentialID: made.credentialId, kind: .counterUpdated, expectedGeneration: Data(), wrappingKeys: keys, accountID: "test-account")
            // Acknowledgement removes side files so stale snapshots cannot override new input.
            if counter != 7 {
                for record in try await queue.records() { try await queue.acknowledge(record.id) }
            }
        }
        let records = try await first.records()
        let latest = try JSONDecoder().decode(RawCipher.self, from: XCTUnwrap(records.last).encryptedCipher)
        let credential = try PasskeyCredentialMapper().credential(from: XCTUnwrap(latest.login?.fido2Credentials?.first), keys: keys)
        XCTAssertEqual(credential.counter, 7)
    }

}
