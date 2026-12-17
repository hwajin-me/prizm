import XCTest
@testable import VaultPass

/// A lock or account switch during a large unlock must stop the batch decryption early,
/// and as a cancellation (not a decryption failure).
@MainActor
final class DecryptCancellationTests: XCTestCase {

    /// Chunk boundaries the decryption reached, recorded from the decrypting task.
    private actor Boundaries {
        private(set) var reached: [Int] = []
        func record(_ index: Int) { reached.append(index) }
    }

    private let keys = CryptoKeys(encryptionKey: Data(repeating: 0xDE, count: 32),
                                  macKey: Data(repeating: 0xAD, count: 32))

    /// Ciphers whose name is not an EncString: each fails fast, so the test measures only
    /// how far the loop gets.
    private func ciphers(_ count: Int) -> [RawCipher] {
        (0..<count).map { n in
            RawCipher(id: "cipher-\(n)", organizationId: nil, folderId: nil, type: 2, name: "not-encrypted",
                      notes: nil, favorite: false, reprompt: nil, deletedDate: nil, creationDate: nil,
                      revisionDate: nil, login: nil, card: nil, identity: nil, secureNote: nil, sshKey: nil,
                      fields: [], key: nil, attachments: nil)
        }
    }

    private var count: Int { VaultPassCryptoServiceImpl.decryptChunkSize * 4 }

    func testDecryptListReturnsNameFailureDiagnostics() async throws {
        let sut = VaultPassCryptoServiceImpl()
        await sut.unlockWith(keys: keys)
        let result = try await sut.decryptList(ciphers: ciphers(1))
        XCTAssertEqual(result.failedCount, 1)
        XCTAssertEqual(result.failures.first?.cipherID, "cipher-0")
        XCTAssertEqual(result.failures.first?.reason, "nameUndecryptable")
    }

    func testWholeBatchStillDecryptsWhenNothingInterrupts() async throws {
        let sut = VaultPassCryptoServiceImpl()
        await sut.unlockWith(keys: keys)
        let result = try await sut.decryptList(ciphers: ciphers(count))
        XCTAssertEqual(result.items.count + result.failedCount, count)
    }

    func testCancelledTaskStopsAtTheFirstChunkBoundary() async throws {
        let sut = VaultPassCryptoServiceImpl()
        await sut.unlockWith(keys: keys)
        let boundaries = Boundaries()
        await sut.setChunkBoundaryHookForTesting { index in
            await boundaries.record(index)
            // Cancels the decrypting task itself, as a lock cancels the sync task.
            withUnsafeCurrentTask { $0?.cancel() }
        }
        let batch = ciphers(count)
        let task = Task { try await sut.decryptList(ciphers: batch) }
        do {
            _ = try await task.value
            XCTFail("A cancelled decryption must not return a vault")
        } catch {
            XCTAssertTrue(error is CancellationError, "Cancellation, not a decryption failure: \(error)")
        }
        let reached = await boundaries.reached
        XCTAssertEqual(reached, [VaultPassCryptoServiceImpl.decryptChunkSize], "stops at the first check")
    }

    func testLockDuringTheBatchStopsItAsCancellation() async throws {
        let sut = VaultPassCryptoServiceImpl()
        await sut.unlockWith(keys: keys)
        let boundaries = Boundaries()
        await sut.setChunkBoundaryHookForTesting { index in
            await boundaries.record(index)
            // The yield lets this lock run on the actor between chunks.
            await sut.lockVault()
        }
        do {
            _ = try await sut.decryptList(ciphers: ciphers(count))
            XCTFail("A locked vault must not finish decrypting")
        } catch {
            XCTAssertTrue(error is CancellationError, "Cancellation, not a decryption failure: \(error)")
        }
        let reached = await boundaries.reached
        XCTAssertEqual(reached.count, 1)
    }

    func testAlreadyCancelledTaskDecryptsNothing() async throws {
        let sut = VaultPassCryptoServiceImpl()
        await sut.unlockWith(keys: keys)
        let batch = ciphers(count)
        let task = Task { try await sut.decryptList(ciphers: batch) }
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("expected cancellation")
        } catch {
            XCTAssertTrue(error is CancellationError)
        }
    }
}
