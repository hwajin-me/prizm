import Foundation

// MARK: - TempFileManaging

/// Owns the plaintext copies written to disk so an attachment can be opened in another
/// app or shown in Quick Look.
///
/// Placed in the Presentation layer (not Domain) because it is an infrastructure concern
/// driven by UI lifecycle events — not a business rule. `AttachmentRowViewModel` depends
/// on `any TempFileManaging` so it never imports the App-layer concrete type directly,
/// keeping the Presentation layer clean (Constitution §II).
///
/// Lifecycle of every file: removed when its preview closes (`remove(url:)`), when the vault
/// locks or the app quits (`removeAll()`), and on the next launch for anything a crash left.
/// The concrete implementation `AttachmentTempFileManager` lives in the App layer.
protocol TempFileManaging: AnyObject, Sendable {

    /// Writes `data` to a new private file named `fileName` and starts tracking it.
    /// The write happens off the main actor.
    func makeFile(named fileName: String, data: Data) async throws -> URL

    /// Moves a decrypted scratch file into this manager's private folder under `fileName`
    /// and starts tracking it, without reading it into memory.
    func adopt(_ file: DecryptedFile, named fileName: String) async throws -> URL

    /// Starts tracking a file written elsewhere.
    func register(url: URL)

    /// Overwrites and deletes one tracked file, e.g. when its Quick Look preview closes.
    func remove(url: URL)

    /// Overwrites and deletes every tracked file (vault lock, quit).
    func removeAll()

    /// Legacy hook kept for existing callers; removes files whose deadline has passed.
    func cleanup()
}

extension TempFileManaging {
    /// Fallback for simple conformers: write to the system temporary directory and register.
    func makeFile(named fileName: String, data: Data) async throws -> URL {
        let url = try await TempFileWriter.write(data, named: fileName,
                                                 in: FileManager.default.temporaryDirectory)
        register(url: url)
        return url
    }

    /// Fallback for simple conformers: copy through memory, then shred the scratch file.
    func adopt(_ file: DecryptedFile, named fileName: String) async throws -> URL {
        var data = try Data(contentsOf: file.url)
        defer { data.wipe() }
        try TransferScratch.standard.shred(file.url)
        return try await makeFile(named: fileName, data: data)
    }

    func remove(url: URL) { cleanup() }
    func removeAll() { cleanup() }
}

/// Temporary plaintext files, written off the main actor.
nonisolated enum TempFileWriter {
    /// Each file gets its own random folder so the original file name can be kept (apps
    /// show it in their title bar) without two opens colliding.
    @concurrent static func write(_ data: Data, named fileName: String, in directory: URL) async throws -> URL {
        let folder = directory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let url = folder.appendingPathComponent(safeName(fileName))
        do {
            try data.write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            try? FileManager.default.removeItem(at: folder)
            throw error
        }
        return url
    }

    /// Moves `source` into its own random folder under `directory` (a rename on the same
    /// volume, so the plaintext is not copied). On failure the source is shredded.
    @concurrent static func move(_ source: URL, named fileName: String, into directory: URL) async throws -> URL {
        do {
            let folder = directory.appendingPathComponent(UUID().uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let url = folder.appendingPathComponent(safeName(fileName))
            try FileManager.default.moveItem(at: source, to: url)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            // The scratch folder is now empty; a leftover empty folder is purged on lock anyway.
            let emptied = source.deletingLastPathComponent()
            if (try? FileManager.default.contentsOfDirectory(atPath: emptied.path))?.isEmpty == true {
                try? FileManager.default.removeItem(at: emptied)
            }
            return url
        } catch {
            try? TransferScratch.overwriteAndDelete(source)   // The move error is what the caller sees.
            throw error
        }
    }

    /// Copies a decrypted file to a user-chosen destination, replacing it atomically, without
    /// reading it into memory. The destination is complete or untouched.
    @concurrent static func export(_ source: URL, to destination: URL) async throws {
        let manager = FileManager.default
        let staging = try manager.url(for: .itemReplacementDirectory, in: .userDomainMask,
                                      appropriateFor: destination, create: true)
        defer { try? manager.removeItem(at: staging) }   // Holds nothing after the replace below.
        let staged = staging.appendingPathComponent(destination.lastPathComponent)
        try manager.copyItem(at: source, to: staged)
        if manager.fileExists(atPath: destination.path) {
            _ = try manager.replaceItemAt(destination, withItemAt: staged)
        } else {
            try manager.moveItem(at: staged, to: destination)
        }
    }

    /// Attachment names come from the server; never let one escape the folder.
    static func safeName(_ name: String) -> String {
        let last = (name as NSString).lastPathComponent
            .replacingOccurrences(of: ":", with: "-")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return last.isEmpty || last == "." || last == ".." ? "Attachment" : last
    }
}
