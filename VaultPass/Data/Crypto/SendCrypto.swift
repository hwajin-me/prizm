/// Bitwarden Send key schedule and password protection. Uses CryptoKit RFC 5869 HKDF
/// and CommonCrypto RFC 8018 PBKDF2, never custom cryptographic primitives.
/// The 128-bit seed is carried only in the link fragment; the server receives its
/// user-key-encrypted form. Text and file Sends use the same derived key: file contents
/// are an EncArrayBuffer (see `EncArrayBuffer`) and the file name an EncString.
import Foundation
import CryptoKit
import CommonCrypto
import Security

nonisolated enum SendCrypto {
    /// Bitwarden Security Whitepaper, “Send”: expand the random 16-byte seed into
    /// AES-256 and HMAC-SHA256 keys, domain-separated from vault encryption.
    /// HKDF-SHA256 per RFC 5869 with salt "bitwarden-send" and info "send", 64 bytes,
    /// as `makeSendKey` in the Bitwarden clients.
    static func deriveKey(_ seed: Data) throws -> CryptoKeys {
        guard seed.count == 16 else { throw SharingError.invalidSendKey }
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: seed),
                                       salt: Data("bitwarden-send".utf8),
                                       info: Data("send".utf8), outputByteCount: 64)
        var bytes = key.withUnsafeBytes { Data($0) }
        defer { bytes.wipe() }
        return CryptoKeys(encryptionKey: Data(bytes.prefix(32)), macKey: Data(bytes.suffix(32)))
    }

    /// Bitwarden Send password authentication: PBKDF2-SHA256 (RFC 8018 §5.2), 100,000
    /// iterations, raw seed as salt, 32-byte output encoded as standard Base64 (not base64url).
    /// Matches `SendService.hashPassword` in the Bitwarden clients. The plaintext password
    /// never reaches the server; the server stores its own hash of this value. This hash is
    /// separate from content encryption, so changing or removing it never re-keys the Send.
    static func passwordHash(_ password: String, seed: Data) throws -> String {
        guard seed.count == 16 else { throw SharingError.invalidSendKey }
        var passwordBytes = Data(password.utf8)
        var output = Data(count: 32)
        defer {
            passwordBytes.wipe()
            output.wipe()
        }
        let status = passwordBytes.withUnsafeBytes { passwordBuffer in
            seed.withUnsafeBytes { saltBuffer in
                output.withUnsafeMutableBytes { result in
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBuffer.baseAddress?.assumingMemoryBound(to: Int8.self), passwordBuffer.count,
                        saltBuffer.baseAddress?.assumingMemoryBound(to: UInt8.self), saltBuffer.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 100_000,
                        result.baseAddress?.assumingMemoryBound(to: UInt8.self), result.count)
                }
            }
        }
        guard status == kCCSuccess else { throw VaultPassCryptoServiceError.kdfFailed }
        return output.base64EncodedString()
    }

    /// RFC 3986 fragment keeps the seed out of HTTP requests and server logs.
    /// Preserve self-hosted web-vault subpaths; do not substitute a hosted service.
    static func link(webVaultURL: URL, accessId: String, key: Data) throws -> URL {
        guard key.count == 16, !accessId.isEmpty,
              accessId.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }),
              var components = URLComponents(url: webVaultURL, resolvingAgainstBaseURL: false) else {
            throw SharingError.invalidSendKey
        }
        let encoded = key.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        if !components.path.hasSuffix("/") { components.path += "/" }
        components.query = nil
        components.fragment = "/send/\(accessId)/\(encoded)"
        guard let url = components.url else { throw SharingError.invalidSendKey }
        return url
    }

    /// Encrypts file contents for a file Send with the derived Send key.
    ///
    /// - Security goal: the file is readable only with the link's fragment seed.
    /// - Algorithm: the vetted AES-256-CBC + HMAC-SHA256 blob primitive
    ///   (`VaultPassCryptoService.encryptData`), re-framed as a type-2 EncArrayBuffer.
    static func encryptFile(_ data: Data, keys: CryptoKeys, crypto: any VaultPassCryptoService) throws -> Data {
        var key = keys.encryptionKey + keys.macKey
        defer { key.wipe() }
        var blob = try crypto.encryptData(data, attachmentKey: key)
        defer { blob.wipe() }
        return try EncArrayBuffer.frame(blob)
    }

    /// Verifies the MAC, then decrypts a downloaded file Send.
    static func decryptFile(_ buffer: Data, keys: CryptoKeys, crypto: any VaultPassCryptoService) throws -> Data {
        var key = keys.encryptionKey + keys.macKey
        defer { key.wipe() }
        guard var blob = EncArrayBuffer.unframe(buffer) else { throw AttachmentCryptoError.blobTooShort }
        defer { blob.wipe() }
        return try crypto.decryptData(blob, attachmentKey: key)
    }
}

/// Bitwarden binary file framing (`EncArrayBuffer` in the Bitwarden clients), used for
/// attachment and file Send blobs:
///
///     encType (1 byte, 2 = AES-256-CBC + HMAC-SHA256) ‖ IV (16) ‖ MAC (32) ‖ ciphertext
///
/// `VaultPassCryptoService.encryptData` produces the same three parts in the order
/// IV ‖ ciphertext ‖ MAC. These helpers only move bytes between the two layouts; the MAC
/// is still computed and verified by the vetted primitive over IV ‖ ciphertext.
nonisolated enum EncArrayBuffer {
    static let aesCbc256HmacSha256: UInt8 = 2
    private static let ivLength = 16
    private static let macLength = 32

    /// IV ‖ ciphertext ‖ MAC → type ‖ IV ‖ MAC ‖ ciphertext.
    static func frame(_ blob: Data) throws -> Data {
        guard blob.count > ivLength + macLength else { throw AttachmentCryptoError.blobTooShort }
        let start = blob.startIndex
        let iv = blob[start..<start + ivLength]
        let mac = blob[(blob.endIndex - macLength)..<blob.endIndex]
        let ciphertext = blob[(start + ivLength)..<(blob.endIndex - macLength)]
        var framed = Data(capacity: blob.count + 1)
        framed.append(aesCbc256HmacSha256)
        framed.append(iv)
        framed.append(mac)
        framed.append(ciphertext)
        return framed
    }

    /// type ‖ IV ‖ MAC ‖ ciphertext → IV ‖ ciphertext ‖ MAC, or nil when the buffer is not a
    /// type-2 EncArrayBuffer. Callers decide whether to try another layout.
    static func unframe(_ buffer: Data) -> Data? {
        guard buffer.count > 1 + ivLength + macLength,
              buffer[buffer.startIndex] == aesCbc256HmacSha256 else { return nil }
        let ivStart = buffer.startIndex + 1
        let macStart = ivStart + ivLength
        let dataStart = macStart + macLength
        var blob = Data(capacity: buffer.count - 1)
        blob.append(buffer[ivStart..<macStart])
        blob.append(buffer[dataStart..<buffer.endIndex])
        blob.append(buffer[macStart..<dataStart])
        return blob
    }
}

/// Send dates are ISO 8601 UTC. The server may include fractional seconds.
nonisolated enum SendDates {
    static func string(_ date: Date) -> String {
        date.formatted(.iso8601)
    }

    static func date(_ string: String?) -> Date? {
        guard let string else { return nil }
        // .NET writes up to seven fractional digits. macOS versions differ in whether they
        // refuse, truncate or keep them, so cut to milliseconds before any parsing.
        let millis = string.replacingOccurrences(of: #"(\.\d{3})\d+"#, with: "$1", options: .regularExpression)
        if let date = try? Date(millis, strategy: Date.ISO8601FormatStyle(includingFractionalSeconds: true)) { return date }
        return try? Date(millis, strategy: .iso8601)
    }
}

// MARK: - Streaming file encryption

/// Chunked AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC) between files, for attachment and
/// file Send blobs of up to 500 MB. Memory stays near two chunks instead of three copies
/// of the whole file.
///
/// - Security goal: confidentiality and integrity of file contents at rest on the server,
///   with no plaintext released for data that fails authentication.
/// - Algorithm: AES-256-CBC with PKCS#7 padding (NIST SP 800-38A) through CommonCrypto's
///   `CCCryptor` incremental API, and HMAC-SHA256 (RFC 2104, CryptoKit `HMAC<SHA256>`)
///   over `IV ‖ ciphertext`, as Bitwarden's EncString type 2 / EncArrayBuffer define it
///   (Bitwarden Security Whitepaper, "Encryption"). The output is byte-for-byte the format
///   `SendCrypto.encryptFile` and `VaultPassCryptoService.encryptData` + `EncArrayBuffer.frame`
///   produce: `0x02 ‖ IV(16) ‖ MAC(32) ‖ ciphertext`. Only the streaming differs.
/// - Decryption verifies the MAC over the whole file first (pass 1) and decrypts only after
///   it matches (pass 2), so unauthenticated ciphertext never reaches the block cipher
///   (no padding oracle, Vaudenay 2002). Both passes read one unlinked private snapshot, so
///   the bytes cannot change in between; pass 2 still recomputes the MAC. File output is
///   written under a hidden name and renamed into place only after that second check.
/// - Comparison of MACs uses CryptoKit's timing-safe `==` between an authentication code
///   and bytes.
/// - Deviation: none in the format. Legacy VaultPass attachments (`IV ‖ ciphertext ‖ MAC`,
///   written by earlier builds) are read when `acceptLegacyLayout` is true; both layouts
///   are authenticated with the same key before any decryption.
/// - What is NOT done: the IV is never reused or derived; a fresh 16-byte IV comes from
///   `SecRandomCopyBytes` for every file. Key bytes are zeroed after use; CommonCrypto
///   holds its own key schedule until `CCCryptorRelease`.
nonisolated enum EncryptedFileStream {
    static let defaultChunkSize = 1 << 20
    static let ivLength = 16
    static let macLength = 32
    static let headerLength = 1 + ivLength + macLength
    private static let blockLength = kCCBlockSizeAES128

    nonisolated enum Source: Sendable {
        case data(Data)
        case file(URL)
    }

    /// Where IV, MAC and ciphertext lie inside an encrypted file.
    nonisolated struct Layout: Sendable, Equatable {
        let ivOffset: UInt64
        let macOffset: UInt64
        let ciphertextOffset: UInt64
        let ciphertextLength: UInt64
    }

    // MARK: Encrypt

    /// Encrypts `source` into a new EncArrayBuffer file at `destination` (created 0600).
    /// Returns the encrypted size. On failure nothing is left at `destination`.
    static func encrypt(_ source: Source, key: Data, to destination: URL,
                        chunkSize: Int = defaultChunkSize) throws -> Int {
        guard key.count == 64, chunkSize > 0 else { throw AttachmentCryptoError.invalidKeyLength }
        var encKey = Data(key.prefix(32))
        var macKey = Data(key.suffix(32))
        defer {
            encKey.wipe()
            macKey.wipe()
        }
        var iv = Data(count: ivLength)
        let status = iv.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, ivLength, $0.baseAddress!) }
        guard status == errSecSuccess else { throw AttachmentCryptoError.encryptionFailed }

        let cipher = try StreamCipher(operation: CCOperation(kCCEncrypt), key: encKey, iv: iv)
        var hmac = HMAC<SHA256>(key: SymmetricKey(data: macKey))
        hmac.update(data: iv)

        try TransferScratch.createPrivateFile(at: destination)
        var completed = false
        defer { if !completed { try? FileManager.default.removeItem(at: destination) } }   // Ciphertext only.
        let output = try FileHandle(forWritingTo: destination)
        defer { if !completed { try? output.close() } }   // The thrown error is reported instead.

        var header = Data([EncArrayBuffer.aesCbc256HmacSha256])
        header.append(iv)
        header.append(Data(count: macLength))            // Placeholder, written last.
        try output.write(contentsOf: header)
        var written = header.count

        try forEachChunk(of: source, chunkSize: chunkSize) { chunk in
            let ciphertext = try cipher.update(chunk)
            hmac.update(data: ciphertext)
            try output.write(contentsOf: ciphertext)
            written += ciphertext.count
        }
        let tail = try cipher.finish()
        hmac.update(data: tail)
        try output.write(contentsOf: tail)
        written += tail.count

        try output.seek(toOffset: UInt64(1 + ivLength))
        try output.write(contentsOf: Data(hmac.finalize()))
        try output.close()
        completed = true
        return written
    }

    // MARK: Decrypt

    /// Verifies, then decrypts `encrypted` into a new file at `destination` (0600), which must
    /// not exist yet. Returns the plaintext size.
    ///
    /// Plaintext is written under a hidden temporary name in the same folder and renamed to
    /// `destination` only after the second MAC check has passed, so no file at `destination`
    /// ever holds unauthenticated output. On any failure the temporary file is shredded.
    static func decrypt(_ encrypted: URL, key: Data, acceptLegacyLayout: Bool, to destination: URL,
                        chunkSize: Int = defaultChunkSize) throws -> Int {
        guard !FileManager.default.fileExists(atPath: destination.path) else {
            throw CocoaError(.fileWriteFileExists)
        }
        let partial = destination.deletingLastPathComponent()
            .appendingPathComponent(".partial-\(UUID().uuidString)")
        try TransferScratch.createPrivateFile(at: partial)
        var published = false
        defer { if !published { try? TransferScratch.overwriteAndDelete(partial) } }   // Error rethrown.
        let output = try FileHandle(forWritingTo: partial)
        var closed = false
        defer { if !closed { try? output.close() } }   // Only reached when already failing.
        let count = try decrypt(encrypted, key: key, acceptLegacyLayout: acceptLegacyLayout,
                                chunkSize: chunkSize) { plaintext in
            try output.write(contentsOf: plaintext)
        }
        try output.close()
        closed = true
        try FileManager.default.moveItem(at: partial, to: destination)
        published = true
        return count
    }

    /// Verifies, then decrypts into memory. For small files (icons); large files use the file
    /// variant. The returned buffer belongs to the caller, who zeroes it.
    static func decryptToMemory(_ encrypted: URL, key: Data, acceptLegacyLayout: Bool,
                                chunkSize: Int = defaultChunkSize) throws -> Data {
        var result = Data()
        do {
            _ = try decrypt(encrypted, key: key, acceptLegacyLayout: acceptLegacyLayout,
                            chunkSize: chunkSize) { result.append($0) }
        } catch {
            result.wipe()
            throw error
        }
        return result
    }

    /// Finds the layout whose MAC matches (pass 1), then decrypts chunk by chunk into `sink`
    /// while recomputing the MAC (pass 2). Callers must discard what `sink` received if this
    /// throws, and must not release it before this returns. Every plaintext chunk is zeroed
    /// after `sink` returns.
    ///
    /// Both passes read one private snapshot: the input is cloned (APFS `clonefile` through
    /// `copyItem`, no extra space; a full copy on other volumes), opened, and unlinked at once.
    /// Nothing can rewrite the bytes between the passes, so the data that is decrypted is the
    /// data whose MAC was checked. The second check stays as defence in depth.
    static func decrypt(_ encrypted: URL, key: Data, acceptLegacyLayout: Bool, chunkSize: Int,
                        sink: (Data) throws -> Void) throws -> Int {
        guard key.count == 64, chunkSize > 0 else { throw AttachmentCryptoError.invalidKeyLength }
        var encKey = Data(key.prefix(32))
        var macKey = Data(key.suffix(32))
        defer {
            encKey.wipe()
            macKey.wipe()
        }
        let input = try openSnapshot(of: encrypted)
        defer { try? input.close() }   // Read-only handle; nothing to lose on a close failure.
        let size = try input.seekToEnd()

        var candidates: [Layout] = []
        if let framed = try framedLayout(input, size: size) { candidates.append(framed) }
        if acceptLegacyLayout, let legacy = legacyLayout(size: size) { candidates.append(legacy) }
        guard !candidates.isEmpty else { throw AttachmentCryptoError.blobTooShort }

        var chosen: (layout: Layout, iv: Data, mac: Data)?
        for layout in candidates {
            let iv = try readExactly(input, offset: layout.ivOffset, count: ivLength)
            let mac = try readExactly(input, offset: layout.macOffset, count: macLength)
            var hmac = HMAC<SHA256>(key: SymmetricKey(data: macKey))
            hmac.update(data: iv)
            try forEachRange(input, layout: layout, chunkSize: chunkSize) { hmac.update(data: $0) }
            if hmac.finalize() == mac {
                chosen = (layout, iv, mac)
                break
            }
        }
        guard let chosen else { throw AttachmentCryptoError.macMismatch }

        let cipher = try StreamCipher(operation: CCOperation(kCCDecrypt), key: encKey, iv: chosen.iv)
        var recheck = HMAC<SHA256>(key: SymmetricKey(data: macKey))
        recheck.update(data: chosen.iv)
        var produced = 0
        try forEachRange(input, layout: chosen.layout, chunkSize: chunkSize) { ciphertext in
            recheck.update(data: ciphertext)
            var plaintext = try cipher.update(ciphertext)
            defer { plaintext.wipe() }
            produced += plaintext.count
            try sink(plaintext)
        }
        // The file must not have changed since pass 1; check before the final block is released.
        guard recheck.finalize() == chosen.mac else { throw AttachmentCryptoError.macMismatch }
        var tail = try cipher.finish()
        defer { tail.wipe() }
        produced += tail.count
        try sink(tail)
        return produced
    }

    /// Clones `url` under a random hidden name next to it, opens the clone and unlinks it.
    /// The returned descriptor is the only way left to reach those bytes.
    private static func openSnapshot(of url: URL) throws -> FileHandle {
        let snapshot = url.deletingLastPathComponent().appendingPathComponent(".snapshot-\(UUID().uuidString)")
        try FileManager.default.copyItem(at: url, to: snapshot)
        var handle: FileHandle?
        do {
            handle = try FileHandle(forReadingFrom: snapshot)
            try FileManager.default.removeItem(at: snapshot)
        } catch {
            try? handle?.close()                                 // Error rethrown below.
            try? FileManager.default.removeItem(at: snapshot)   // Ciphertext only.
            throw error
        }
        guard let handle else { throw AttachmentCryptoError.blobTooShort }
        return handle
    }

    // MARK: Layouts

    /// `0x02 ‖ IV ‖ MAC ‖ ciphertext`, ciphertext a positive multiple of the block size.
    private static func framedLayout(_ input: FileHandle, size: UInt64) throws -> Layout? {
        let header = UInt64(headerLength)
        guard size >= header + UInt64(blockLength), (size - header) % UInt64(blockLength) == 0 else { return nil }
        let type = try readExactly(input, offset: 0, count: 1)
        guard type.first == EncArrayBuffer.aesCbc256HmacSha256 else { return nil }
        return Layout(ivOffset: 1, macOffset: 1 + UInt64(ivLength), ciphertextOffset: header,
                      ciphertextLength: size - header)
    }

    /// Legacy VaultPass attachments: `IV ‖ ciphertext ‖ MAC`.
    private static func legacyLayout(size: UInt64) -> Layout? {
        let overhead = UInt64(ivLength + macLength)
        guard size >= overhead + UInt64(blockLength), (size - overhead) % UInt64(blockLength) == 0 else { return nil }
        return Layout(ivOffset: 0, macOffset: size - UInt64(macLength), ciphertextOffset: UInt64(ivLength),
                      ciphertextLength: size - overhead)
    }

    // MARK: I/O helpers

    private static func forEachChunk(of source: Source, chunkSize: Int, _ body: (Data) throws -> Void) throws {
        switch source {
        case .data(let data):
            var start = data.startIndex
            while start < data.endIndex {
                let end = data.index(start, offsetBy: chunkSize, limitedBy: data.endIndex) ?? data.endIndex
                try body(data[start..<end])
                start = end
            }
        case .file(let url):
            let input: FileHandle
            do { input = try FileHandle(forReadingFrom: url) } catch { throw AttachmentTransferError.unreadableFile }
            defer { try? input.close() }   // Read-only handle.
            while true {
                guard var chunk = try input.read(upToCount: chunkSize), !chunk.isEmpty else { break }
                defer { chunk.wipe() }
                try body(chunk)
            }
        }
    }

    private static func forEachRange(_ input: FileHandle, layout: Layout, chunkSize: Int,
                                     _ body: (Data) throws -> Void) throws {
        try input.seek(toOffset: layout.ciphertextOffset)
        var remaining = layout.ciphertextLength
        while remaining > 0 {
            let count = Int(min(UInt64(chunkSize), remaining))
            guard let chunk = try input.read(upToCount: count), chunk.count == count else {
                throw AttachmentCryptoError.blobTooShort
            }
            try body(chunk)
            remaining -= UInt64(count)
        }
    }

    private static func readExactly(_ input: FileHandle, offset: UInt64, count: Int) throws -> Data {
        try input.seek(toOffset: offset)
        guard let data = try input.read(upToCount: count), data.count == count else {
            throw AttachmentCryptoError.blobTooShort
        }
        return data
    }
}

/// Owns one `CCCryptorRef` for AES-256-CBC with PKCS#7 padding. Used by one call on one
/// thread; never shared.
nonisolated final class StreamCipher {
    private let ref: CCCryptorRef

    init(operation: CCOperation, key: Data, iv: Data) throws {
        guard key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128 else {
            throw AttachmentCryptoError.invalidKeyLength
        }
        var created: CCCryptorRef?
        let status = key.withUnsafeBytes { keyBytes in
            iv.withUnsafeBytes { ivBytes in
                CCCryptorCreate(operation, CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                                keyBytes.baseAddress, keyBytes.count, ivBytes.baseAddress, &created)
            }
        }
        guard status == kCCSuccess, let created else {
            throw operation == CCOperation(kCCEncrypt) ? AttachmentCryptoError.encryptionFailed
                                                       : AttachmentCryptoError.decryptionFailed
        }
        ref = created
    }

    deinit { CCCryptorRelease(ref) }

    func update(_ input: Data) throws -> Data {
        guard !input.isEmpty else { return Data() }
        var output = Data(count: CCCryptorGetOutputLength(ref, input.count, false))
        var moved = 0
        let status = input.withUnsafeBytes { inBytes in
            output.withUnsafeMutableBytes { outBytes in
                CCCryptorUpdate(ref, inBytes.baseAddress, inBytes.count, outBytes.baseAddress, outBytes.count, &moved)
            }
        }
        guard status == kCCSuccess else {
            output.wipe()
            throw AttachmentCryptoError.decryptionFailed
        }
        output.count = moved
        return output
    }

    func finish() throws -> Data {
        var output = Data(count: CCCryptorGetOutputLength(ref, 0, true))
        var moved = 0
        let status = output.withUnsafeMutableBytes { outBytes in
            CCCryptorFinal(ref, outBytes.baseAddress, outBytes.count, &moved)
        }
        guard status == kCCSuccess else {
            output.wipe()
            throw AttachmentCryptoError.decryptionFailed
        }
        output.count = moved
        return output
    }
}

// MARK: - File Send streaming

/// File Send encryption between files, off the caller's actor. Same key (`SendCrypto.deriveKey`)
/// and format as `SendCrypto.encryptFile`/`decryptFile`; see `EncryptedFileStream`.
nonisolated enum SendFileStream {
    @concurrent static func encrypt(fileAt source: URL, keys: CryptoKeys, to destination: URL) async throws -> Int {
        var key = keys.encryptionKey + keys.macKey
        defer { key.wipe() }
        return try EncryptedFileStream.encrypt(.file(source), key: key, to: destination)
    }

    @concurrent static func decrypt(fileAt source: URL, keys: CryptoKeys, to destination: URL) async throws -> Int {
        var key = keys.encryptionKey + keys.macKey
        defer { key.wipe() }
        return try EncryptedFileStream.decrypt(source, key: key, acceptLegacyLayout: false, to: destination)
    }
}
