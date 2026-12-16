import Darwin
import Foundation
import Security
import os.log

// MARK: - GitHubSoftwareUpdateService

/// Reads the latest GitHub release of Prizm, downloads its zipped app and verifies it.
///
/// - Security goal: never offer an app that is not Prizm signed by its developer and newer
///   than the running copy. A compromised release page, redirect or download yields an error,
///   not an installable app.
/// - Network: an ephemeral session (no cookies, cache or credentials), a generic
///   `User-Agent: Prizm`, and no account or device data in any request. Every request and
///   redirect must stay on HTTPS GitHub hosts (`SoftwareUpdatePolicy.isTrustedDownloadURL`).
/// - Verification: `SecStaticCodeCheckValidity` with strict, all-architecture, nested-code
///   validation against the Developer ID requirement for identifier `us.myong.prizm` and the
///   team that signed the running app (Apple TN3127 "Inside Code Signing: Requirements").
///   The team is read from the running app's own validated signature, never hard-coded; an
///   unsigned or ad-hoc build has none and refuses to prepare updates.
/// - Installing: a verified copy is saved where the user chooses in a save panel (the App
///   Sandbox grants write access to exactly that path). An existing copy there is exchanged
///   atomically (`renamex_np(RENAME_SWAP)`), checked again and swapped back on failure.
/// - Intentionally NOT done: the *running* bundle is never replaced and Prizm never relaunches
///   itself. Swapping the bundle under a running Hardened Runtime process lets later lazy loads
///   mix two versions; files a sandboxed app creates carry a quarantine flag that it may not
///   remove, so only the user can approve the first launch (Gatekeeper, notarization) by opening
///   the new copy in Finder; and a self-installer would need a helper tool or extra entitlements.
///   The last step therefore stays with the user: quit, drag the revealed copy into
///   Applications, open it.
/// - Homebrew: whether the cask installed this copy is read from its Caskroom receipt when the
///   sandbox allows; when it hides the location the answer is "unknown" and both ways are shown.
nonisolated final class GitHubSoftwareUpdateService: SoftwareUpdateService {

    /// Developer ID Application, issued by Apple, for `team` and this bundle identifier.
    /// `team` must already be a validated ten-character team identifier.
    static func designatedRequirement(team: String) -> String {
        """
        anchor apple generic and identifier "us.myong.prizm" \
        and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
        and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
        and certificate leaf[subject.OU] = "\(team)"
        """
    }

    /// Apple team identifiers are ten uppercase letters or digits. Anything else is refused,
    /// which also keeps quotes out of the requirement string.
    static func isValidTeamIdentifier(_ value: String?) -> Bool {
        guard let value, value.count == 10 else { return false }
        return value.unicodeScalars.allSatisfy { ("A"..."Z").contains($0) || ("0"..."9").contains($0) }
    }

    /// The team of the running app, from its own signature after checking that signature.
    /// `nil` for unsigned and ad-hoc builds.
    static func runningTeamIdentifier() -> String? {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCheckValidity(code, [], nil) == errSecSuccess,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let team = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String,
              isValidTeamIdentifier(team) else { return nil }
        return team
    }

    private let session: URLSession
    private let teamIdentifier: String?
    let installationSource: InstallationSource
    private let logger = Logger(subsystem: "com.prizm", category: "SoftwareUpdate")

    /// - Parameters:
    ///   - teamIdentifier: injected for tests; defaults to the running app's team.
    ///   - installationSource: injected for tests; defaults to looking for a Homebrew receipt.
    init(session: URLSession = URLSession(configuration: .ephemeral),
         teamIdentifier: String? = GitHubSoftwareUpdateService.runningTeamIdentifier(),
         installationSource: InstallationSource? = nil) {
        self.session = session
        self.teamIdentifier = Self.isValidTeamIdentifier(teamIdentifier) ? teamIdentifier : nil
        self.installationSource = installationSource
            ?? SoftwareUpdatePolicy.installationSource(bundlePath: Bundle.main.bundleURL.path, probe: Self.probe)
    }

    var canVerifyUpdates: Bool { teamIdentifier != nil }

    /// `lstat` tells a missing path (`ENOENT`, `ENOTDIR`) from one the App Sandbox refuses to
    /// show (`EPERM`, `EACCES`); `FileManager.fileExists` reports both as "no".
    static func probe(_ path: String) -> PathProbe {
        var info = stat()
        if lstat(path, &info) == 0 { return .exists }
        switch errno {
        case ENOENT, ENOTDIR: return .missing
        default: return .denied
        }
    }

    /// Exchanges two items in one atomic step (`renamex_np` with `RENAME_SWAP`, same volume):
    /// either both move or neither does. Needs write access to exactly the two paths, which is
    /// what a save-panel grant gives a sandboxed app.
    static func swapItems(_ first: URL, _ second: URL) throws {
        let result = first.withUnsafeFileSystemRepresentation { a in
            second.withUnsafeFileSystemRepresentation { b -> Int32 in
                guard let a, let b else { return -1 }
                return renamex_np(a, b, UInt32(RENAME_SWAP))
            }
        }
        guard result == 0 else {
            throw CocoaError(.fileWriteUnknown, userInfo: [NSUnderlyingErrorKey: POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)])
        }
    }

    // MARK: Check

    private struct Release: Decodable {
        struct Asset: Decodable {
            let name: String
            let size: Int
            let browser_download_url: URL
        }
        let tag_name: String
        let draft: Bool
        let prerelease: Bool
        let body: String?
        let html_url: URL?
        let assets: [Asset]
    }

    func check(current: SemanticVersion) async throws -> UpdateCheckResult {
        var request = URLRequest(url: SoftwareUpdatePolicy.latestReleaseURL)
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("Prizm", forHTTPHeaderField: "User-Agent")
        request.timeoutInterval = 30
        let data: Data
        let response: URLResponse
        do { (data, response) = try await session.data(for: request, delegate: RedirectGuard()) }
        catch { throw Self.translate(error) }
        guard let http = response as? HTTPURLResponse else { throw UpdateError.invalidResponse }
        if http.statusCode == 404 { return .noReleasePublished }
        guard http.statusCode == 200 else { throw UpdateError.invalidResponse }
        guard let release = try? JSONDecoder().decode(Release.self, from: data) else { throw UpdateError.invalidResponse }
        guard !release.draft, !release.prerelease,
              let version = SemanticVersion(release.tag_name) else { return .noReleasePublished }
        guard version > current else { return .upToDate }
        let assets = release.assets.map { (name: $0.name, url: $0.browser_download_url, size: $0.size) }
        guard let archive = SoftwareUpdatePolicy.archive(in: assets, version: version),
              SoftwareUpdatePolicy.isTrustedDownloadURL(archive.url) else { throw UpdateError.noArchive }
        guard archive.size <= SoftwareUpdatePolicy.maximumArchiveBytes else { throw UpdateError.tooLarge }
        return .available(AvailableUpdate(version: version, notes: release.body ?? "",
                                          archiveURL: archive.url, archiveSize: archive.size,
                                          releasePage: release.html_url))
    }

    // MARK: Download, unpack, verify

    func prepare(_ update: AvailableUpdate, current: SemanticVersion) async throws -> URL {
        try await prepareOffMain(update, current: current)
    }

    /// Downloading byte by byte, unpacking and signature checks must not run on the main actor.
    @concurrent
    private func prepareOffMain(_ update: AvailableUpdate, current: SemanticVersion) async throws -> URL {
        guard let teamIdentifier else { throw UpdateError.unsignedBuild }
        guard SoftwareUpdatePolicy.isTrustedDownloadURL(update.archiveURL) else { throw UpdateError.untrustedLocation }
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent(SoftwareUpdatePolicy.temporaryFolderPrefix + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        do {
            let archive = folder.appendingPathComponent("Prizm.zip")
            try await download(update.archiveURL, to: archive)
            let unpacked = folder.appendingPathComponent("Unpacked", isDirectory: true)
            try await unpack(archive, into: unpacked)
            removeLogged(archive, what: "downloaded archive")
            let app = try singleApp(in: unpacked)
            try Self.verify(app, newerThan: current, team: teamIdentifier)
            return app
        } catch {
            removeLogged(folder, what: "temporary download")
            throw error
        }
    }

    /// Copies the verified app next to nothing the user owns first: the copy is staged and
    /// verified inside the private download folder, then moved into place. An existing item
    /// at the destination is exchanged with the staged copy atomically, so the previous copy
    /// lands in the private folder (the sandbox allows no backup next to the destination), and
    /// it is swapped back if the placed copy fails verification. A failed save never loses the
    /// user's old copy.
    func save(_ verifiedApp: URL, to destination: URL, current: SemanticVersion) throws {
        guard let teamIdentifier else { throw UpdateError.unsignedBuild }
        // The sandboxed app never replaces itself, even when the user picks its own bundle.
        let running = Bundle.main.bundleURL.standardizedFileURL.resolvingSymlinksInPath()
        guard destination.standardizedFileURL.resolvingSymlinksInPath() != running else {
            throw UpdateError.wouldReplaceRunningApp
        }
        guard let folder = Self.privateFolder(of: verifiedApp) else { throw UpdateError.saveFailed }
        let fileManager = FileManager.default
        let staging = folder.appendingPathComponent("Staging", isDirectory: true)
        let staged = staging.appendingPathComponent(destination.lastPathComponent)
        do {
            if fileManager.fileExists(atPath: staging.path) { try fileManager.removeItem(at: staging) }
            try fileManager.createDirectory(at: staging, withIntermediateDirectories: false,
                                            attributes: [.posixPermissions: 0o700])
            try fileManager.copyItem(at: verifiedApp, to: staged)
        } catch {
            logger.error("Staging the update failed: \(error.localizedDescription, privacy: .public)")
            throw UpdateError.saveFailed
        }
        try Self.verify(staged, newerThan: current, team: teamIdentifier)

        if (try? destination.checkResourceIsReachable()) == true {
            do {
                try Self.swapItems(staged, destination)
            } catch {
                // An atomic swap that fails has moved nothing.
                logger.error("Replacing the existing copy failed: \(error.localizedDescription, privacy: .public)")
                throw UpdateError.replaceFailed
            }
            do {
                try Self.verify(destination, newerThan: current, team: teamIdentifier)
            } catch {
                // `staged` now holds the previous copy: put it back.
                do { try Self.swapItems(staged, destination) } catch {
                    logger.fault("Restoring the previous copy failed: \(error.localizedDescription, privacy: .public)")
                }
                throw error
            }
            // The previous copy is inside the private folder removed below.
        } else {
            do { try fileManager.moveItem(at: staged, to: destination) } catch {
                logger.error("Saving the update failed: \(error.localizedDescription, privacy: .public)")
                throw UpdateError.saveFailed
            }
            do { try Self.verify(destination, newerThan: current, team: teamIdentifier) } catch {
                removeLogged(destination, what: "rejected copy")
                throw error
            }
        }
        removeLogged(folder, what: "temporary download")
    }

    func discard(_ preparedApp: URL) {
        guard let folder = Self.privateFolder(of: preparedApp) else {
            logger.error("Refused to discard a path outside the update folder")
            return
        }
        removeLogged(folder, what: "temporary download")
    }

    func removeLeftovers() {
        let temporary = FileManager.default.temporaryDirectory
        let entries: [URL]
        do {
            entries = try FileManager.default.contentsOfDirectory(at: temporary, includingPropertiesForKeys: nil)
        } catch {
            logger.error("Listing temporary files failed: \(error.localizedDescription, privacy: .public)")
            return
        }
        for entry in entries where entry.lastPathComponent.hasPrefix(SoftwareUpdatePolicy.temporaryFolderPrefix) {
            removeLogged(entry, what: "leftover download")
        }
    }

    /// `prepare` returns `<temporary>/PrizmUpdate-<UUID>/Unpacked/<name>.app`. Returns the
    /// `PrizmUpdate-` folder only when the path really has that shape, so a wrong argument
    /// can never delete anything else.
    static func privateFolder(of preparedApp: URL, temporary: URL = FileManager.default.temporaryDirectory) -> URL? {
        let unpacked = preparedApp.standardizedFileURL.deletingLastPathComponent()
        let folder = unpacked.deletingLastPathComponent()
        guard preparedApp.pathExtension == "app", unpacked.lastPathComponent == "Unpacked",
              folder.lastPathComponent.hasPrefix(SoftwareUpdatePolicy.temporaryFolderPrefix),
              folder.deletingLastPathComponent().resolvingSymlinksInPath().path
                == temporary.standardizedFileURL.resolvingSymlinksInPath().path else { return nil }
        return folder
    }

    /// Cleanup failures leave only our own temporary or rejected files behind; they are
    /// logged rather than shown because the user's action has already succeeded or failed.
    private func removeLogged(_ url: URL, what: String) {
        do { try FileManager.default.removeItem(at: url) } catch {
            logger.error("Could not remove the \(what, privacy: .public): \(error.localizedDescription, privacy: .public)")
        }
    }

    /// A redirect stopped by `RedirectGuard` surfaces as a cancelled request.
    private static func translate(_ error: Error) -> Error {
        if error is CancellationError { return error }
        if let urlError = error as? URLError, urlError.code == .cancelled {
            return Task.isCancelled ? CancellationError() : UpdateError.untrustedLocation
        }
        return UpdateError.network
    }

    /// Streams the archive to disk and stops as soon as it exceeds the size bound.
    private func download(_ url: URL, to file: URL) async throws {
        var request = URLRequest(url: url)
        request.setValue("Prizm", forHTTPHeaderField: "User-Agent")
        request.setValue("application/octet-stream", forHTTPHeaderField: "Accept")
        request.timeoutInterval = 60
        let bytes: URLSession.AsyncBytes
        let response: URLResponse
        do { (bytes, response) = try await session.bytes(for: request, delegate: RedirectGuard()) }
        catch { throw Self.translate(error) }
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else { throw UpdateError.invalidResponse }
        // The final URL after redirects must still be a trusted host.
        guard SoftwareUpdatePolicy.isTrustedDownloadURL(http.url) else { throw UpdateError.untrustedLocation }
        if http.expectedContentLength > Int64(SoftwareUpdatePolicy.maximumArchiveBytes) { throw UpdateError.tooLarge }

        guard FileManager.default.createFile(atPath: file.path, contents: nil),
              let handle = try? FileHandle(forWritingTo: file) else { throw UpdateError.unpackFailed }
        defer {
            do { try handle.close() } catch {
                logger.error("Closing the download failed: \(error.localizedDescription, privacy: .public)")
            }
        }
        var buffer = Data()
        buffer.reserveCapacity(1 << 16)
        var total = 0
        do {
            for try await byte in bytes {
                buffer.append(byte)
                total += 1
                if total > SoftwareUpdatePolicy.maximumArchiveBytes { throw UpdateError.tooLarge }
                if buffer.count == 1 << 16 { try handle.write(contentsOf: buffer); buffer.removeAll(keepingCapacity: true) }
            }
            try handle.write(contentsOf: buffer)
        } catch let error as UpdateError {
            throw error
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw UpdateError.network
        }
    }

    /// Unpacks with `ditto` after checking what the archive claims (`ZipCentralDirectory`),
    /// and watches the output while it runs: `ditto` is stopped as soon as the folder passes
    /// the size bound or the time limit, or the task is cancelled, so a lying archive cannot
    /// fill the disk. Afterwards every symlink must stay inside the folder.
    private func unpack(_ archive: URL, into folder: URL) async throws {
        _ = try ZipCentralDirectory.inspect(archive)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
        process.arguments = ["-x", "-k", archive.path, folder.path]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { throw UpdateError.unpackFailed }
        let started = Date()
        do {
            while process.isRunning {
                try await Task.sleep(for: .milliseconds(50))
                if Self.unpackedBytes(in: folder) > SoftwareUpdatePolicy.maximumUnpackedBytes { throw UpdateError.tooLarge }
                if Date().timeIntervalSince(started) > SoftwareUpdatePolicy.maximumUnpackSeconds { throw UpdateError.unpackFailed }
            }
        } catch {
            process.terminate()
            process.waitUntilExit()
            throw error
        }
        guard process.terminationStatus == 0 else { throw UpdateError.unpackFailed }

        let root = folder.resolvingSymlinksInPath().standardizedFileURL.path
        guard let walker = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: [.isSymbolicLinkKey, .fileSizeKey]) else {
            throw UpdateError.unpackFailed
        }
        var total: Int64 = 0
        while let item = walker.nextObject() as? URL {
            let values: URLResourceValues
            do { values = try item.resourceValues(forKeys: [.isSymbolicLinkKey, .fileSizeKey]) } catch {
                throw UpdateError.unpackFailed
            }
            total += Int64(values.fileSize ?? 0)
            if total > SoftwareUpdatePolicy.maximumUnpackedBytes { throw UpdateError.tooLarge }
            if values.isSymbolicLink == true {
                let target = item.resolvingSymlinksInPath().standardizedFileURL.path
                guard target == root || target.hasPrefix(root + "/") else { throw UpdateError.unpackFailed }
            }
        }
    }

    /// Bytes written so far. Files that `ditto` is still creating or renaming may vanish
    /// mid-walk; they are counted on the next pass, so their errors are skipped here.
    private static func unpackedBytes(in folder: URL) -> Int64 {
        guard let walker = FileManager.default.enumerator(at: folder, includingPropertiesForKeys: [.fileSizeKey],
                                                          options: [], errorHandler: { _, _ in true }) else { return 0 }
        var total: Int64 = 0
        while let item = walker.nextObject() as? URL {
            total += Int64((try? item.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? 0)
        }
        return total
    }

    private func singleApp(in folder: URL) throws -> URL {
        let entries = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil))?
            .filter { $0.lastPathComponent != "__MACOSX" } ?? []
        guard entries.count == 1, let app = entries.first, app.pathExtension == "app" else { throw UpdateError.unpackFailed }
        return app
    }

    /// Valid Developer ID signature of `team` and this bundle, and a newer version.
    static func verify(_ app: URL, newerThan current: SemanticVersion, team: String) throws {
        guard isValidTeamIdentifier(team) else { throw UpdateError.unsignedBuild }
        var code: SecStaticCode?
        var requirement: SecRequirement?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(designatedRequirement(team: team) as CFString, [], &requirement) == errSecSuccess,
              let requirement else { throw UpdateError.signatureInvalid }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate
                               | kSecCSCheckNestedCode | kSecCSRestrictSymlinks)
        guard SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess else {
            throw UpdateError.signatureInvalid
        }
        let plist = app.appendingPathComponent("Contents/Info.plist")
        guard let data = try? Data(contentsOf: plist),
              let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              info["CFBundleIdentifier"] as? String == "us.myong.prizm",
              let text = info["CFBundleShortVersionString"] as? String,
              let version = SemanticVersion(text) else { throw UpdateError.signatureInvalid }
        guard version > current else { throw UpdateError.notNewer }
    }
}

/// Refuses any redirect that leaves HTTPS GitHub hosts. Returning `nil` stops the
/// redirect, which surfaces as a non-200 response and is reported as untrusted.
nonisolated private final class RedirectGuard: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        guard SoftwareUpdatePolicy.isTrustedDownloadURL(request.url) else {
            task.cancel()
            return completionHandler(nil)
        }
        completionHandler(request)
    }
}

// MARK: - ZIP central directory

/// Reads only the central directory of a ZIP archive (PKWARE APPNOTE 6.3.x §4.3.12 and
/// §4.3.16) to learn what it claims to contain before anything is unpacked: entry count,
/// total inflated size, whole-archive compression ratio and entry names.
///
/// - Security goal: refuse zip bombs and path tricks before `ditto` writes a byte. Claims can
///   lie, so `unpack` also watches the real output while `ditto` runs.
/// - Intentionally refused: ZIP64 and multi-disk archives (a signed Prizm archive is far
///   below 4 GB), absolute names, ".." components, backslashes and NUL in names.
nonisolated enum ZipCentralDirectory {
    struct Summary: Equatable {
        let entries: Int
        let compressedBytes: Int64
        let uncompressedBytes: Int64
    }

    static let endRecordSize = 22
    static let maximumCommentSize = 0xFFFF
    static let maximumDirectoryBytes = 64 * 1024 * 1024
    private static let endSignature: UInt32 = 0x0605_4B50
    private static let entrySignature: UInt32 = 0x0201_4B50
    private static let entryHeaderSize = 46

    static func inspect(_ archive: URL) throws -> Summary {
        do {
            let handle = try FileHandle(forReadingFrom: archive)
            defer { try? handle.close() } // read-only handle; nothing to flush
            let size = try handle.seekToEnd()
            let tailLength = min(UInt64(endRecordSize + maximumCommentSize), size)
            try handle.seek(toOffset: size - tailLength)
            guard let tail = try handle.read(upToCount: Int(tailLength)), let end = endRecord(in: tail),
                  end.size <= maximumDirectoryBytes, UInt64(end.offset) + UInt64(end.size) <= size else {
                throw UpdateError.unpackFailed
            }
            try handle.seek(toOffset: UInt64(end.offset))
            guard let directory = try handle.read(upToCount: end.size), directory.count == end.size else {
                throw UpdateError.unpackFailed
            }
            return try summarize(directory, expectedEntries: end.entries)
        } catch let error as UpdateError {
            throw error
        } catch {
            throw UpdateError.unpackFailed
        }
    }

    /// The end-of-central-directory record: the last signature whose comment ends exactly
    /// at the end of the file.
    static func endRecord(in tail: Data) -> (entries: Int, size: Int, offset: Int)? {
        let bytes = [UInt8](tail)
        guard bytes.count >= endRecordSize else { return nil }
        var index = bytes.count - endRecordSize
        while index >= 0 {
            if le32(bytes, index) == endSignature,
               index + endRecordSize + Int(le16(bytes, index + 20)) == bytes.count {
                let entries = le16(bytes, index + 10)
                let size = le32(bytes, index + 12)
                let offset = le32(bytes, index + 16)
                guard le16(bytes, index + 4) == 0, le16(bytes, index + 6) == 0,
                      le16(bytes, index + 8) == entries, entries != 0xFFFF,
                      size != 0xFFFF_FFFF, offset != 0xFFFF_FFFF else { return nil }
                return (Int(entries), Int(size), Int(offset))
            }
            index -= 1
        }
        return nil
    }

    static func summarize(_ directory: Data, expectedEntries: Int) throws -> Summary {
        let bytes = [UInt8](directory)
        var index = 0
        var count = 0
        var compressed: Int64 = 0
        var uncompressed: Int64 = 0
        while index < bytes.count {
            guard index + entryHeaderSize <= bytes.count, le32(bytes, index) == entrySignature else {
                throw UpdateError.unpackFailed
            }
            let compressedSize = le32(bytes, index + 20)
            let uncompressedSize = le32(bytes, index + 24)
            guard compressedSize != 0xFFFF_FFFF, uncompressedSize != 0xFFFF_FFFF else { throw UpdateError.unpackFailed }
            let nameStart = index + entryHeaderSize
            let nameEnd = nameStart + Int(le16(bytes, index + 28))
            let next = nameEnd + Int(le16(bytes, index + 30)) + Int(le16(bytes, index + 32))
            guard next <= bytes.count else { throw UpdateError.unpackFailed }
            guard isSafeName(String(decoding: bytes[nameStart..<nameEnd], as: UTF8.self)) else {
                throw UpdateError.unpackFailed
            }
            count += 1
            compressed += Int64(compressedSize)
            uncompressed += Int64(uncompressedSize)
            guard count <= SoftwareUpdatePolicy.maximumArchiveEntries,
                  uncompressed <= SoftwareUpdatePolicy.maximumUnpackedBytes else { throw UpdateError.tooLarge }
            index = next
        }
        guard count == expectedEntries, count > 0 else { throw UpdateError.unpackFailed }
        guard uncompressed <= max(compressed, 1) * SoftwareUpdatePolicy.maximumCompressionRatio else {
            throw UpdateError.tooLarge
        }
        return Summary(entries: count, compressedBytes: compressed, uncompressedBytes: uncompressed)
    }

    static func isSafeName(_ name: String) -> Bool {
        !name.isEmpty && !name.hasPrefix("/") && !name.contains("\\") && !name.contains("\0")
            && !name.split(separator: "/", omittingEmptySubsequences: false).contains("..")
    }

    private static func le16(_ bytes: [UInt8], _ index: Int) -> UInt16 {
        UInt16(bytes[index]) | UInt16(bytes[index + 1]) << 8
    }

    private static func le32(_ bytes: [UInt8], _ index: Int) -> UInt32 {
        UInt32(bytes[index]) | UInt32(bytes[index + 1]) << 8 | UInt32(bytes[index + 2]) << 16 | UInt32(bytes[index + 3]) << 24
    }
}
