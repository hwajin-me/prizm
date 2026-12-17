import Foundation
import CommonCrypto
import CryptoKit
import Security
import Argon2Swift

/// Bitwarden's "password protected" export envelope.
///
/// Security goal: a vault export protected by a file password the user chose, readable by every
/// Bitwarden client and by VaultPass, and by nobody without that password. Wrong passwords and
/// altered files are detected before any plaintext is produced.
///
/// Format (bitwarden/clients, `libs/tools/export/vault-export/.../base-vault-export.service.ts`,
/// `buildPasswordExport`; read back by `BitwardenPasswordProtectedImporter`):
///
///     { "encrypted": true, "passwordProtected": true, "salt": <string>,
///       "kdfType": 0 | 1, "kdfIterations": n, "kdfMemory": MiB | null, "kdfParallelism": p | null,
///       "encKeyValidation_DO_NOT_EDIT": EncString(random GUID), "data": EncString(plain JSON export) }
///
/// Key = Bitwarden's `makePinKey(password, salt, kdf)`: the master-key KDF with the salt *string*
/// in place of the email, then the usual HKDF-Expand stretch to an encryption key and a MAC key
/// (Bitwarden Security Whitepaper §4). PBKDF2-SHA256 (RFC 8018 §5.2) takes the salt's UTF-8 bytes;
/// Argon2id (RFC 9106) takes SHA-256 of them, with memory given in MiB. Both EncStrings are type 2:
/// AES-256-CBC + HMAC-SHA256 encrypt-then-MAC, verified before decryption (`EncString.decrypt`).
///
/// Deviation from the account derivation in `VaultPassCryptoServiceImpl.makeMasterKey`: the salt is not
/// trimmed or lowercased. Bitwarden's salt here is base64 and case matters; normalising it would
/// derive a different key and refuse every Bitwarden file.
///
/// Not done: the KDF cost is taken from the file within fixed bounds, so a file cannot make VaultPass
/// allocate gigabytes or loop for hours; a file below the floor is refused rather than read with a
/// weak key. No key, password or plaintext is logged or written anywhere.
nonisolated enum PasswordProtectedExportCrypto {
    nonisolated enum Failure: Error, Equatable {
        case wrongPassword
        case unsupportedKdf
        case malformed
        case cryptoFailed
    }

    /// Bitwarden's default for new accounts: Argon2id, 3 passes, 64 MiB, 4 lanes. Memory-hard,
    /// which matters for a file that may be copied anywhere.
    static let defaultKdf = KdfParams(type: .argon2id, iterations: 3, memory: 64, parallelism: 4)

    /// Accepted when reading. PBKDF2's floor is Bitwarden's historical client minimum, so older
    /// exports still open; the Argon2 bounds match `VaultPassCryptoServiceImpl`'s account limits.
    nonisolated enum Bounds {
        static let pbkdf2Iterations = 5_000...10_000_000
        static let argon2MemoryMiB = 16...1024
        static let argon2Iterations = 2...10
        static let argon2Parallelism = 1...16
    }

    static func isSupported(_ kdf: KdfParams) -> Bool {
        switch kdf.type {
        case .pbkdf2:
            return Bounds.pbkdf2Iterations.contains(kdf.iterations)
        case .argon2id:
            guard let memory = kdf.memory, let parallelism = kdf.parallelism else { return false }
            return Bounds.argon2MemoryMiB.contains(memory) && Bounds.argon2Iterations.contains(kdf.iterations)
                && Bounds.argon2Parallelism.contains(parallelism)
        }
    }

    /// The envelope key for `password` and `salt`, as Bitwarden's `makePinKey` derives it.
    static func deriveKeys(password: Data, salt: String, kdf: KdfParams) throws -> CryptoKeys {
        guard isSupported(kdf) else { throw Failure.unsupportedKdf }
        let saltBytes = Data(salt.utf8)
        var master: Data
        switch kdf.type {
        case .pbkdf2:
            master = try pbkdf2SHA256(password: password, salt: saltBytes, rounds: UInt32(kdf.iterations))
        case .argon2id:
            // Bitwarden hashes the salt string for Argon2 (kdf.rs `derive`, `Kdf::Argon2id`).
            guard let memory = kdf.memory, let parallelism = kdf.parallelism else { throw Failure.unsupportedKdf }
            do {
                master = try Argon2Swift.hashPasswordBytes(password: password, salt: Salt(bytes: Data(SHA256.hash(data: saltBytes))),
                                                           iterations: kdf.iterations, memory: memory * 1024,
                                                           parallelism: parallelism, length: 32, type: .id).hashData()
            } catch {
                throw Failure.cryptoFailed
            }
        }
        defer { master.wipe() }
        // HKDF-Expand only, master key as PRK (RFC 5869 §2.3), as Bitwarden's `stretchKey`.
        return CryptoKeys(encryptionKey: hkdfExpand(prk: master, info: "enc"), macKey: hkdfExpand(prk: master, info: "mac"))
    }

    /// Encrypts a plain Bitwarden JSON export into the password-protected envelope (UTF-8 JSON).
    static func seal(_ plaintext: Data, password: Data, kdf: KdfParams = defaultKdf) throws -> Data {
        guard !password.isEmpty else { throw Failure.cryptoFailed }
        // 16 random bytes, base64: what Bitwarden writes, and 128 bits of salt.
        var saltBytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, saltBytes.count, &saltBytes) == errSecSuccess else {
            throw Failure.cryptoFailed
        }
        let salt = Data(saltBytes).base64EncodedString()
        var keys = try deriveKeys(password: password, salt: salt, kdf: kdf)
        defer { keys.encryptionKey.wipe(); keys.macKey.wipe() }
        let validation: String
        let data: String
        do {
            validation = try EncString.encrypt(data: Data(UUID().uuidString.lowercased().utf8), keys: keys).toString()
            data = try EncString.encrypt(data: plaintext, keys: keys).toString()
        } catch {
            throw Failure.cryptoFailed
        }
        let envelope: [String: Any] = [
            "encrypted": true,
            "passwordProtected": true,
            "salt": salt,
            "kdfType": kdf.type.rawValue,
            "kdfIterations": kdf.iterations,
            "kdfMemory": kdf.type == .argon2id ? kdf.memory.map { $0 as Any } ?? NSNull() : NSNull(),
            "kdfParallelism": kdf.type == .argon2id ? kdf.parallelism.map { $0 as Any } ?? NSNull() : NSNull(),
            "encKeyValidation_DO_NOT_EDIT": validation,
            "data": data
        ]
        do {
            return try JSONSerialization.data(withJSONObject: envelope, options: [.prettyPrinted, .sortedKeys])
        } catch {
            throw Failure.cryptoFailed
        }
    }

    /// Opens a password-protected envelope and returns the plain Bitwarden JSON it holds.
    static func open(_ envelope: [String: Any], password: Data) throws -> Data {
        guard let salt = envelope["salt"] as? String, !salt.isEmpty,
              let type = integer(envelope["kdfType"]).flatMap(KdfType.init(rawValue:)),
              let iterations = integer(envelope["kdfIterations"]),
              let validation = envelope["encKeyValidation_DO_NOT_EDIT"] as? String,
              let data = envelope["data"] as? String else { throw Failure.malformed }
        let kdf = KdfParams(type: type, iterations: iterations,
                            memory: type == .argon2id ? integer(envelope["kdfMemory"]) : nil,
                            parallelism: type == .argon2id ? integer(envelope["kdfParallelism"]) : nil)
        var keys = try deriveKeys(password: password, salt: salt, kdf: kdf)
        defer { keys.encryptionKey.wipe(); keys.macKey.wipe() }
        let check: EncString
        let body: EncString
        do {
            check = try EncString(string: validation)
            body = try EncString(string: data)
        } catch {
            throw Failure.malformed
        }
        // Type 2 only: a type-0 string carries no MAC, and accepting it would let an edited file
        // be decrypted unauthenticated.
        guard check.encType == .aes256Cbc_HmacSha256_B64, body.encType == .aes256Cbc_HmacSha256_B64 else {
            throw Failure.malformed
        }
        // The validation string decides "wrong password": its MAC only verifies under the right key.
        do { _ = try check.decrypt(keys: keys) } catch { throw Failure.wrongPassword }
        // The password was right, so a failure now means the data was altered or cut short.
        do { return try body.decrypt(keys: keys) } catch { throw Failure.malformed }
    }

    // MARK: - Primitives

    /// PBKDF2-HMAC-SHA256 (RFC 8018 §5.2) via CommonCrypto.
    private static func pbkdf2SHA256(password: Data, salt: Data, rounds: UInt32) throws -> Data {
        var derived = Data(count: 32)
        let status = derived.withUnsafeMutableBytes { output in
            password.withUnsafeBytes { passwordBytes in
                salt.withUnsafeBytes { saltBytes in
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                                         passwordBytes.baseAddress?.assumingMemoryBound(to: Int8.self), password.count,
                                         saltBytes.baseAddress?.assumingMemoryBound(to: UInt8.self), salt.count,
                                         CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), rounds,
                                         output.baseAddress?.assumingMemoryBound(to: UInt8.self), 32)
                }
            }
        }
        guard status == kCCSuccess else { throw Failure.cryptoFailed }
        return derived
    }

    /// One HKDF-Expand block: T(1) = HMAC-SHA256(PRK, info || 0x01).
    private static func hkdfExpand(prk: Data, info: String) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: Data(info.utf8) + Data([0x01]), using: SymmetricKey(data: prk)))
    }

    private static func integer(_ value: Any?) -> Int? {
        guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
        let double = number.doubleValue
        guard double.rounded() == double, abs(double) < 1e12 else { return nil }
        return number.intValue
    }
}

// The vault file use cases reach the envelope through the crypto service, so nothing outside the
// Data layer's crypto code handles keys. Stateless: the vault keys are not involved.
extension VaultPassCryptoService {
    nonisolated func sealPasswordProtectedExport(_ plaintext: Data, password: Data,
                                                 kdf: KdfParams = PasswordProtectedExportCrypto.defaultKdf) throws -> Data {
        try PasswordProtectedExportCrypto.seal(plaintext, password: password, kdf: kdf)
    }

    nonisolated func openPasswordProtectedExport(_ envelope: [String: Any], password: Data) throws -> Data {
        try PasswordProtectedExportCrypto.open(envelope, password: password)
    }
}
