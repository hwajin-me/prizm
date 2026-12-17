import Foundation
@testable import VaultPass

/// Test double for `VaultPassCryptoService`.
actor MockVaultPassCryptoService: VaultPassCryptoService {

    // MARK: - State
    // Mutable observations are lock-protected across actor and test executors.

    private(set) var sessionGeneration: UInt64 = 0
    private nonisolated let locked__isUnlocked = MockLockedValue<Bool>(false)
    nonisolated var _isUnlocked: Bool {
        get { locked__isUnlocked.value }
        set { locked__isUnlocked.value = newValue }
        _modify { yield &locked__isUnlocked.value }
    }
    nonisolated var isUnlocked: Bool { _isUnlocked }

    // MARK: - Stubs

    private nonisolated let locked_stubbedMasterKey = MockLockedValue<Data>(Data(count: 32))
    nonisolated var stubbedMasterKey: Data {
        get { locked_stubbedMasterKey.value }
        set { locked_stubbedMasterKey.value = newValue }
        _modify { yield &locked_stubbedMasterKey.value }
    }
    private nonisolated let locked_stubbedStretchedKeys = MockLockedValue<CryptoKeys>(CryptoKeys(
        encryptionKey: Data(count: 32),
        macKey:        Data(count: 32)
    ))
    nonisolated var stubbedStretchedKeys: CryptoKeys {
        get { locked_stubbedStretchedKeys.value }
        set { locked_stubbedStretchedKeys.value = newValue }
        _modify { yield &locked_stubbedStretchedKeys.value }
    }
    private nonisolated let locked_stubbedServerHash = MockLockedValue<String>("stubServerHash==")
    nonisolated var stubbedServerHash: String {
        get { locked_stubbedServerHash.value }
        set { locked_stubbedServerHash.value = newValue }
        _modify { yield &locked_stubbedServerHash.value }
    }
    private nonisolated let locked_stubbedVaultKeys = MockLockedValue<CryptoKeys>(CryptoKeys(
        encryptionKey: Data(count: 32),
        macKey:        Data(count: 32)
    ))
    nonisolated var stubbedVaultKeys: CryptoKeys {
        get { locked_stubbedVaultKeys.value }
        set { locked_stubbedVaultKeys.value = newValue }
        _modify { yield &locked_stubbedVaultKeys.value }
    }
    private nonisolated let locked_stubbedDecryptList = MockLockedValue<[VaultItem]>([])
    nonisolated var stubbedDecryptList: [VaultItem] {
        get { locked_stubbedDecryptList.value }
        set { locked_stubbedDecryptList.value = newValue }
        _modify { yield &locked_stubbedDecryptList.value }
    }
    private nonisolated let locked_stubbedFailedCount = MockLockedValue<Int>(0)
    nonisolated var stubbedFailedCount: Int {
        get { locked_stubbedFailedCount.value }
        set { locked_stubbedFailedCount.value = newValue }
        _modify { yield &locked_stubbedFailedCount.value }
    }
    private nonisolated let locked_beforeDecryptFolders = MockLockedValue<(@Sendable () async -> Void)?>(nil)
    nonisolated var beforeDecryptFolders: (@Sendable () async -> Void)? {
        get { locked_beforeDecryptFolders.value }
        set { locked_beforeDecryptFolders.value = newValue }
        _modify { yield &locked_beforeDecryptFolders.value }
    }
    private nonisolated let locked_rsaFailure = MockLockedValue<Bool>(false)
    nonisolated var rsaFailure: Bool {
        get { locked_rsaFailure.value }
        set { locked_rsaFailure.value = newValue }
        _modify { yield &locked_rsaFailure.value }
    }
    private nonisolated let locked_stubbedFolders = MockLockedValue<[Folder]>([])
    nonisolated var stubbedFolders: [Folder] {
        get { locked_stubbedFolders.value }
        set { locked_stubbedFolders.value = newValue }
        _modify { yield &locked_stubbedFolders.value }
    }

    // MARK: - VaultPassCryptoService

    func makeMasterKey(password: Data, email: String, kdf: KdfParams) async throws -> Data {
        stubbedMasterKey
    }

    func stretchKey(masterKey: Data) async throws -> CryptoKeys {
        stubbedStretchedKeys
    }

    func makeServerHash(masterKey: Data, password: Data) async throws -> String {
        stubbedServerHash
    }

    func decryptSymmetricKey(encUserKey: String, stretchedKeys: CryptoKeys) async throws -> CryptoKeys {
        stubbedVaultKeys
    }

    var stubbedDecryptionFailures: [CipherDecryptionFailure] = []
    func setDecryptionFailures(_ failures: [CipherDecryptionFailure]) { stubbedDecryptionFailures = failures }

    func decryptList(ciphers: [RawCipher]) async throws -> (items: [VaultItem], failedCount: Int, cipherKeys: [String: Data], failures: [CipherDecryptionFailure]) {
        (items: stubbedDecryptList, failedCount: stubbedFailedCount, cipherKeys: [:], failures: stubbedDecryptionFailures)
    }

    func decryptFolders(folders: [RawFolder]) async throws -> (folders: [Folder], failedCount: Int) {
        await beforeDecryptFolders?()
        return (folders: stubbedFolders, failedCount: 0)
    }

    func unlockWith(keys: CryptoKeys) async {
        sessionGeneration &+= 1
        _isUnlocked = true
    }

    func lockVault() async {
        sessionGeneration &+= 1
        _isUnlocked = false
    }

    nonisolated(unsafe) var beforeReturningCurrentKeys: (@Sendable () async -> Void)?

    func currentKeys() async throws -> CryptoKeys {
        guard _isUnlocked else { throw VaultPassCryptoServiceError.vaultLocked }
        let keys = stubbedVaultKeys
        await beforeReturningCurrentKeys?()
        return keys
    }

    // MARK: - Org key crypto stubs

    private nonisolated let locked_stubbedRSAPrivateKey = MockLockedValue<Data>(Data(count: 32))
    nonisolated var stubbedRSAPrivateKey: Data {
        get { locked_stubbedRSAPrivateKey.value }
        set { locked_stubbedRSAPrivateKey.value = newValue }
        _modify { yield &locked_stubbedRSAPrivateKey.value }
    }
    private nonisolated let locked_stubbedOrgKeys = MockLockedValue<[String: CryptoKeys]>([:])
    nonisolated var stubbedOrgKeys: [String: CryptoKeys] {
        get { locked_stubbedOrgKeys.value }
        set { locked_stubbedOrgKeys.value = newValue }
        _modify { yield &locked_stubbedOrgKeys.value }
    }

    func decryptRSAPrivateKey(encPrivateKey: String, vaultKeys: CryptoKeys) throws -> Data {
        if rsaFailure { throw VaultPassCryptoServiceError.kdfFailed }
        return stubbedRSAPrivateKey
    }

    func unwrapOrgKey(encOrgKey: String, rsaPrivateKey: Data) throws -> CryptoKeys {
        // Return a deterministic stub org key for tests.
        CryptoKeys(encryptionKey: Data(count: 32), macKey: Data(count: 32))
    }

    // MARK: - Attachment crypto stubs

    private nonisolated let locked_stubbedAttachmentKey = MockLockedValue<Data>(Data(count: 32))
    nonisolated var stubbedAttachmentKey: Data {
        get { locked_stubbedAttachmentKey.value }
        set { locked_stubbedAttachmentKey.value = newValue }
        _modify { yield &locked_stubbedAttachmentKey.value }
    }
    private nonisolated let locked_stubbedEncryptedData = MockLockedValue<Data>(Data())
    nonisolated var stubbedEncryptedData: Data {
        get { locked_stubbedEncryptedData.value }
        set { locked_stubbedEncryptedData.value = newValue }
        _modify { yield &locked_stubbedEncryptedData.value }
    }
    private nonisolated let locked_stubbedDecryptedData = MockLockedValue<Data>(Data())
    nonisolated var stubbedDecryptedData: Data {
        get { locked_stubbedDecryptedData.value }
        set { locked_stubbedDecryptedData.value = newValue }
        _modify { yield &locked_stubbedDecryptedData.value }
    }
    private nonisolated let locked_stubbedEncAttachmentKey = MockLockedValue<String>("2.stubEncKey|stub|stub")
    nonisolated var stubbedEncAttachmentKey: String {
        get { locked_stubbedEncAttachmentKey.value }
        set { locked_stubbedEncAttachmentKey.value = newValue }
        _modify { yield &locked_stubbedEncAttachmentKey.value }
    }
    private nonisolated let locked_stubbedDecAttachmentKey = MockLockedValue<Data>(Data(count: 32))
    nonisolated var stubbedDecAttachmentKey: Data {
        get { locked_stubbedDecAttachmentKey.value }
        set { locked_stubbedDecAttachmentKey.value = newValue }
        _modify { yield &locked_stubbedDecAttachmentKey.value }
    }
    private nonisolated let locked_stubbedEncFileName = MockLockedValue<String>("2.stubName|stub|stub")
    nonisolated var stubbedEncFileName: String {
        get { locked_stubbedEncFileName.value }
        set { locked_stubbedEncFileName.value = newValue }
        _modify { yield &locked_stubbedEncFileName.value }
    }

    nonisolated func generateAttachmentKey() throws -> Data { stubbedAttachmentKey }
    nonisolated func encryptData(_ data: Data, attachmentKey: Data) throws -> Data { stubbedEncryptedData }
    nonisolated func decryptData(_ data: Data, attachmentKey: Data) throws -> Data { stubbedDecryptedData }
    nonisolated func encryptAttachmentKey(_ key: Data, cipherKey: CryptoKeys) throws -> String { stubbedEncAttachmentKey }
    nonisolated func decryptAttachmentKey(_ encString: String, cipherKey: CryptoKeys) throws -> Data { stubbedDecAttachmentKey }
    nonisolated func encryptFileName(_ name: String, cipherKey: CryptoKeys) throws -> String { stubbedEncFileName }

    // MARK: - HMAC (TOTP) stub

    private nonisolated let locked_stubbedHMAC = MockLockedValue<Data>(Data(repeating: 0, count: 20))
    nonisolated var stubbedHMAC: Data {
        get { locked_stubbedHMAC.value }
        set { locked_stubbedHMAC.value = newValue }
        _modify { yield &locked_stubbedHMAC.value }
    }
    private nonisolated let locked_lastHMACAlgorithm = MockLockedValue<TOTPHashAlgorithm?>(nil)
    nonisolated var lastHMACAlgorithm: TOTPHashAlgorithm? {
        get { locked_lastHMACAlgorithm.value }
        set { locked_lastHMACAlgorithm.value = newValue }
        _modify { yield &locked_lastHMACAlgorithm.value }
    }
    private nonisolated let locked_lastHMACKey = MockLockedValue<Data?>(nil)
    nonisolated var lastHMACKey: Data? {
        get { locked_lastHMACKey.value }
        set { locked_lastHMACKey.value = newValue }
        _modify { yield &locked_lastHMACKey.value }
    }
    private nonisolated let locked_lastHMACMessage = MockLockedValue<Data?>(nil)
    nonisolated var lastHMACMessage: Data? {
        get { locked_lastHMACMessage.value }
        set { locked_lastHMACMessage.value = newValue }
        _modify { yield &locked_lastHMACMessage.value }
    }

    nonisolated func hmac(_ algorithm: TOTPHashAlgorithm, key: Data, message: Data) -> Data {
        lastHMACAlgorithm = algorithm
        lastHMACKey = key
        lastHMACMessage = message
        return stubbedHMAC
    }

}


// Synchronous observations cross actor boundaries; protect storage rather than
// relying on the test executor or unsafe exclusivity assumptions.
nonisolated final class MockLockedValue<Value>: @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private var storage: Value
    init(_ value: Value) { storage = value }
    var value: Value {
        get { lock.lock(); defer { lock.unlock() }; return storage }
        set { lock.lock(); defer { lock.unlock() }; storage = newValue }
        _modify {
            lock.lock()
            defer { lock.unlock() }
            yield &storage
        }
    }
}
