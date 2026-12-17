import XCTest
@testable import VaultPass

/// Chunked encrypt-then-MAC between files (`EncryptedFileStream`): chunk boundaries, wire
/// compatibility with the in-memory primitives, the legacy layout and tampering.
/// Unrun when written (no build allowed in the worker).
final class EncryptedFileStreamTests: XCTestCase {
    private var folder: URL!
    private let crypto = VaultPassCryptoServiceImpl()
    private let key = Data((0..<64).map { UInt8($0) })
    /// Small chunks make every boundary cheap to reach.
    private let chunk = 64

    override func setUp() async throws {
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("vaultpass-stream-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: folder)
    }

    private func url(_ name: String) -> URL { folder.appendingPathComponent(name) }

    private func pattern(_ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) }) }

    private func roundTrip(_ plain: Data, chunkSize: Int, fromFile: Bool, file: StaticString = #filePath,
                           line: UInt = #line) throws {
        let tag = UUID().uuidString
        let source: EncryptedFileStream.Source
        if fromFile {
            let input = url("in-\(tag)")
            try plain.write(to: input)
            source = .file(input)
        } else {
            source = .data(plain)
        }
        let encrypted = url("enc-\(tag)")
        let size = try EncryptedFileStream.encrypt(source, key: key, to: encrypted, chunkSize: chunkSize)
        // PKCS#7 always adds 1...16 bytes.
        XCTAssertEqual(size, EncryptedFileStream.headerLength + (plain.count / 16 + 1) * 16, file: file, line: line)
        XCTAssertEqual(try Data(contentsOf: encrypted).count, size, file: file, line: line)

        let output = url("out-\(tag)")
        let count = try EncryptedFileStream.decrypt(encrypted, key: key, acceptLegacyLayout: false, to: output,
                                                    chunkSize: chunkSize)
        XCTAssertEqual(count, plain.count, file: file, line: line)
        XCTAssertEqual(try Data(contentsOf: output), plain, file: file, line: line)
        let permissions = try FileManager.default.attributesOfItem(atPath: output.path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(permissions?.intValue, 0o600, file: file, line: line)
    }

    // MARK: - Boundaries

    func testRoundTripAtChunkAndBlockBoundaries() throws {
        for count in [0, 1, 15, 16, 17, chunk - 1, chunk, chunk + 1, 3 * chunk + 5] {
            try roundTrip(pattern(count), chunkSize: chunk, fromFile: false)
            try roundTrip(pattern(count), chunkSize: chunk, fromFile: true)
        }
    }

    func testRoundTripAroundTheDefaultChunkSize() throws {
        let size = EncryptedFileStream.defaultChunkSize
        for count in [size - 1, size, size + 1, 2 * size + 17] {
            try roundTrip(pattern(count), chunkSize: size, fromFile: true)
        }
    }

    func testChunkSizeNotAMultipleOfTheBlockSize() throws {
        try roundTrip(pattern(1000), chunkSize: 37, fromFile: true)
    }

    // MARK: - Wire compatibility

    func testStreamOutputMatchesTheInMemoryFormat() throws {
        let plain = pattern(3 * chunk + 5)
        let encrypted = url("enc")
        _ = try EncryptedFileStream.encrypt(.data(plain), key: key, to: encrypted, chunkSize: chunk)
        let buffer = try Data(contentsOf: encrypted)
        XCTAssertEqual(buffer.first, EncArrayBuffer.aesCbc256HmacSha256)
        let legacy = try XCTUnwrap(EncArrayBuffer.unframe(buffer))
        XCTAssertEqual(try crypto.decryptData(legacy, attachmentKey: key), plain)
    }

    func testInMemoryFramedBlobDecryptsByStream() throws {
        let plain = pattern(200)
        let framed = try EncArrayBuffer.frame(crypto.encryptData(plain, attachmentKey: key))
        let encrypted = url("framed")
        try framed.write(to: encrypted)
        XCTAssertEqual(try EncryptedFileStream.decryptToMemory(encrypted, key: key, acceptLegacyLayout: false,
                                                               chunkSize: chunk), plain)
    }

    func testSendFileFormatInteroperates() throws {
        let keys = try SendCrypto.deriveKey(Data(repeating: 3, count: 16))
        let plain = pattern(150)
        let blob = try SendCrypto.encryptFile(plain, keys: keys, crypto: crypto)
        let encrypted = url("send")
        try blob.write(to: encrypted)
        XCTAssertEqual(try EncryptedFileStream.decryptToMemory(encrypted, key: keys.encryptionKey + keys.macKey,
                                                               acceptLegacyLayout: false), plain)

        let streamed = url("send-stream")
        _ = try EncryptedFileStream.encrypt(.data(plain), key: keys.encryptionKey + keys.macKey, to: streamed)
        XCTAssertEqual(try SendCrypto.decryptFile(Data(contentsOf: streamed), keys: keys, crypto: crypto), plain)
    }

    func testLegacyLayoutIsReadOnlyWhenAccepted() throws {
        let plain = pattern(100)
        let legacy = url("legacy")
        try crypto.encryptData(plain, attachmentKey: key).write(to: legacy)
        XCTAssertEqual(try EncryptedFileStream.decryptToMemory(legacy, key: key, acceptLegacyLayout: true,
                                                               chunkSize: chunk), plain)
        XCTAssertThrowsError(try EncryptedFileStream.decryptToMemory(legacy, key: key, acceptLegacyLayout: false))
    }

    // MARK: - Tampering

    private func assertRejected(_ mutate: (inout Data) -> Void, file: StaticString = #filePath, line: UInt = #line) throws {
        let encrypted = url("enc-\(UUID().uuidString)")
        _ = try EncryptedFileStream.encrypt(.data(pattern(3 * chunk + 5)), key: key, to: encrypted, chunkSize: chunk)
        var bytes = try Data(contentsOf: encrypted)
        mutate(&bytes)
        try bytes.write(to: encrypted)
        let output = url("out-\(UUID().uuidString)")
        XCTAssertThrowsError(try EncryptedFileStream.decrypt(encrypted, key: key, acceptLegacyLayout: true,
                                                             to: output, chunkSize: chunk), file: file, line: line)
        XCTAssertFalse(FileManager.default.fileExists(atPath: output.path),
                       "no plaintext may remain after a failed check", file: file, line: line)
        XCTAssertEqual(hiddenFiles(), [], "no partial output or snapshot may remain", file: file, line: line)
    }

    private func hiddenFiles() -> [String] {
        ((try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? []).filter { $0.hasPrefix(".") }
    }

    // MARK: - Snapshot and publishing

    func testInputRewrittenDuringDecryptionDoesNotChangeTheOutput() throws {
        let plain = pattern(5 * chunk + 3)
        let encrypted = url("enc")
        _ = try EncryptedFileStream.encrypt(.data(plain), key: key, to: encrypted, chunkSize: chunk)
        var received = Data()
        var rewritten = false
        _ = try EncryptedFileStream.decrypt(encrypted, key: key, acceptLegacyLayout: false, chunkSize: chunk) { part in
            if !rewritten {
                // Another writer replaces the file after pass 1 has verified it.
                try Data(repeating: 0x5A, count: 6 * chunk + 49).write(to: encrypted)
                rewritten = true
            }
            received.append(part)
        }
        XCTAssertTrue(rewritten)
        XCTAssertEqual(received, plain, "Both passes read the verified snapshot, not the rewritten file")
        XCTAssertEqual(hiddenFiles(), [], "The snapshot is unlinked as soon as it is open")
    }

    func testOutputIsPublishedOnlyUnderItsFinalNameAndNeverOverwrites() throws {
        let encrypted = url("enc")
        _ = try EncryptedFileStream.encrypt(.data(pattern(100)), key: key, to: encrypted, chunkSize: chunk)
        let output = url("out")
        _ = try EncryptedFileStream.decrypt(encrypted, key: key, acceptLegacyLayout: false, to: output, chunkSize: chunk)
        XCTAssertEqual(try Data(contentsOf: output), pattern(100))
        XCTAssertEqual(hiddenFiles(), [])
        XCTAssertThrowsError(try EncryptedFileStream.decrypt(encrypted, key: key, acceptLegacyLayout: false,
                                                             to: output, chunkSize: chunk))
        XCTAssertEqual(try Data(contentsOf: output), pattern(100), "An existing file is never replaced")
    }

    func testFlippedCiphertextByteIsRejected() throws {
        try assertRejected { $0[$0.count - 20] ^= 0x01 }
    }

    func testFlippedLastCiphertextByteIsRejected() throws {
        try assertRejected { $0[$0.count - 1] ^= 0x80 }
    }

    func testFlippedIVIsRejected() throws {
        try assertRejected { $0[2] ^= 0x01 }
    }

    func testFlippedMACIsRejected() throws {
        try assertRejected { $0[20] ^= 0x01 }
    }

    func testTruncatedFileIsRejected() throws {
        try assertRejected { $0.removeLast(16) }
        try assertRejected { $0 = $0.prefix(EncryptedFileStream.headerLength) }
    }

    func testWrongTypeByteIsRejected() throws {
        try assertRejected { $0[0] = 1 }
    }

    func testWrongKeyIsRejected() throws {
        let encrypted = url("enc")
        _ = try EncryptedFileStream.encrypt(.data(pattern(40)), key: key, to: encrypted)
        var other = key
        other[40] ^= 0xFF
        XCTAssertThrowsError(try EncryptedFileStream.decryptToMemory(encrypted, key: other, acceptLegacyLayout: true)) {
            XCTAssertEqual($0 as? AttachmentCryptoError, .macMismatch)
        }
    }

    func testEncryptionUsesAFreshIVEachTime() throws {
        let first = url("a"), second = url("b")
        _ = try EncryptedFileStream.encrypt(.data(pattern(32)), key: key, to: first)
        _ = try EncryptedFileStream.encrypt(.data(pattern(32)), key: key, to: second)
        XCTAssertNotEqual(try Data(contentsOf: first).prefix(17), try Data(contentsOf: second).prefix(17))
    }

    func testUnreadableSourceLeavesNoOutput() {
        let output = url("out")
        XCTAssertThrowsError(try EncryptedFileStream.encrypt(.file(url("missing")), key: key, to: output)) {
            XCTAssertEqual($0 as? AttachmentTransferError, .unreadableFile)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
    }

    // MARK: - Scratch space

    func testOverwriteAndDeleteUnlinksAtOnceAndScrubsInTheBackground() throws {
        let file = url("plain")
        try Data(repeating: 0x41, count: 3 * 1024 * 1024 + 5).write(to: file)
        let reader = try FileHandle(forReadingFrom: file)   // Simulates another open descriptor.
        defer { try? reader.close() }
        try TransferScratch.overwriteAndDelete(file)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path), "The path is gone before the overwrite runs")
        TransferScratch.waitForScrubbing()
        let remaining = try XCTUnwrap(reader.readToEnd())
        XCTAssertEqual(remaining.count, 3 * 1024 * 1024 + 5)
        XCTAssertTrue(remaining.allSatisfy { $0 == 0 }, "The unlinked inode was zero-filled")
    }

    func testScratchShredRemovesFileAndFolder() throws {
        let scratch = TransferScratch(root: url("scratch"))
        let made = try scratch.makeFolder()
        let file = made.appendingPathComponent("plain")
        try TransferScratch.createPrivateFile(at: file)
        try Data("secret".utf8).write(to: file)
        try scratch.shred(file)
        XCTAssertFalse(FileManager.default.fileExists(atPath: made.path))
    }

    func testScratchPurgeRemovesEverything() throws {
        let scratch = TransferScratch(root: url("scratch"))
        for _ in 0..<3 {
            let made = try scratch.makeFolder()
            try Data("x".utf8).write(to: made.appendingPathComponent("f"))
        }
        XCTAssertEqual(scratch.purgeAll(), 0)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: scratch.root.path), [])
    }
}
