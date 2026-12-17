import CryptoKit
import Foundation
import os

/// Transfer history, kept in one file inside the app's sandbox container on this Mac.
///
/// Security goal: the history answers "sent or received before, changed since?" and nothing
/// more. It stores item IDs, revision dates, opaque source digests, counts and the sending
/// app's name. It never stores names, usernames, URLs, notes or secrets, and the server and
/// account appear only as a SHA-256 digest. The file is not synced (the container is local,
/// and it is excluded from backups) and is written atomically with owner-only permissions.
/// A damaged file is reported, not silently replaced, so a repeat transfer is never planned
/// on a history that is missing without the user knowing.
actor CredentialTransferHistoryStoreImpl: CredentialTransferHistoryStore {
    /// Enough for years of manual transfers; the oldest records go first beyond it.
    static let maximumRecords = 500

    private let fileURL: URL
    private let logger = Logger(subsystem: "com.vaultpass", category: "TransferHistory")

    nonisolated private struct File: Codable {
        var version = 1
        var scopes: [String: [CredentialTransferRecord]] = [:]
    }

    nonisolated enum Failure: Error { case unreadable }

    /// `directory` defaults to Application Support inside the sandbox container; tests pass a
    /// temporary directory.
    init(directory: URL? = nil) {
        let base = directory ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("VaultPass", isDirectory: true)
        fileURL = base.appendingPathComponent("credential-transfer-history.json")
    }

    func records(scope: String) async throws -> [CredentialTransferRecord] {
        try load().scopes[Self.digest(scope)] ?? []
    }

    func append(_ record: CredentialTransferRecord, scope: String) async throws {
        var file = try load()
        let key = Self.digest(scope)
        var records = file.scopes[key] ?? []
        records.append(record)
        file.scopes[key] = Array(records.suffix(Self.maximumRecords))
        try save(file)
    }

    func clear(scope: String) async throws {
        // Clearing is the way out of a damaged file, so an unreadable one starts over empty
        // (load() has already logged it) instead of blocking the user's request.
        var file = (try? load()) ?? File()
        file.scopes[Self.digest(scope)] = nil
        try save(file)
    }

    private static func digest(_ scope: String) -> String {
        SHA256.hash(data: Data(("vaultpass-transfer-scope-v1\n" + scope).utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func load() throws -> File {
        guard FileManager.default.fileExists(atPath: fileURL.path) else { return File() }
        do {
            let data = try Data(contentsOf: fileURL)
            guard data.count <= 8 * 1_024 * 1_024 else { throw Failure.unreadable }
            let file = try JSONDecoder().decode(File.self, from: data)
            guard file.version == 1 else { throw Failure.unreadable }
            return file
        } catch {
            logger.error("Transfer history could not be read")
            throw Failure.unreadable
        }
    }

    private func save(_ file: File) throws {
        do {
            let directory = fileURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            try encoder.encode(file).write(to: fileURL, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
            var url = fileURL
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try url.setResourceValues(values)
        } catch {
            logger.error("Transfer history could not be saved")
            throw error
        }
    }
}
