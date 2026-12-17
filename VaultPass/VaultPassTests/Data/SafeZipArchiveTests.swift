import XCTest
@testable import VaultPass

/// Hostile and valid archives, built in memory. Nothing is written to disk.
final class SafeZipArchiveTests: XCTestCase {
    private typealias Entry = ZipFixture.Entry

    private func failure(_ data: Data, limits: SafeZipArchive.Limits = .init(),
                         read name: String? = nil) -> SafeZipArchive.Failure? {
        do {
            let archive = try SafeZipArchive(data: data, limits: limits)
            if let name { _ = try archive.contents(of: name) }
            return nil
        } catch let failure as SafeZipArchive.Failure {
            return failure
        } catch {
            XCTFail("Unexpected error \(error)")
            return nil
        }
    }

    func testReadsDeflatedAndStoredEntries() throws {
        let text = Data(String(repeating: "synthetic export data ", count: 40).utf8)
        let archive = try SafeZipArchive(data: ZipFixture.archive([
            Entry(name: "export.data", data: text),
            Entry(name: "files/", data: Data(), deflate: false),
            Entry(name: "files/a.txt", data: Data("plain".utf8), deflate: false)]))
        XCTAssertEqual(try archive.contents(of: "export.data"), text)
        XCTAssertEqual(try archive.contents(of: "files/a.txt"), Data("plain".utf8))
        XCTAssertEqual(archive.entries.filter(\.isDirectory).count, 1)
    }

    func testRefusesTraversalAbsoluteAndOddNames() {
        for name in ["../evil", "a/../../evil", "/etc/passwd", "a\\b", "C:/evil", "a/./b", "bad\u{0}name", "a//b"] {
            XCTAssertEqual(failure(ZipFixture.archive([Entry(name: name, data: Data("x".utf8))])), .unsafeName, name)
        }
    }

    func testRefusesDuplicateNames() {
        let data = ZipFixture.archive([Entry(name: "export.data", data: Data("a".utf8)),
                                       Entry(name: "export.data", data: Data("b".utf8))])
        XCTAssertEqual(failure(data), .duplicateName)
    }

    func testEnforcesEntryCountAndSizeLimits() {
        let three = ZipFixture.archive((0..<3).map { Entry(name: "e\($0)", data: Data("x".utf8)) })
        XCTAssertEqual(failure(three, limits: .init(maximumEntries: 2)), .tooManyEntries)
        let big = ZipFixture.archive([Entry(name: "export.data", data: Data(repeating: 65, count: 4_096), deflate: false)])
        XCTAssertEqual(failure(big, limits: .init(maximumEntryBytes: 1_024)), .tooLarge)
        XCTAssertEqual(failure(big, limits: .init(maximumArchiveBytes: 1_024)), .tooLarge)
        XCTAssertEqual(failure(big, limits: .init(maximumTotalBytes: 1_024)), .tooLarge)
    }

    func testRefusesCompressionBombByRatio() {
        let bomb = ZipFixture.archive([Entry(name: "export.data", data: Data(repeating: 0, count: 2_000_000))])
        XCTAssertEqual(failure(bomb), .suspiciousCompression)
    }

    func testStopsInflatingWhenOutputPassesTheDeclaredSize() {
        // A header that understates the size cannot make the reader inflate more than it says.
        let lying = ZipFixture.archive([Entry(name: "export.data", data: Data(repeating: 1, count: 50_000), declaredSize: 400)])
        XCTAssertEqual(failure(lying, read: "export.data"), .suspiciousCompression)
    }

    func testRefusesBadChecksumEncryptionMethodsAndLinks() {
        XCTAssertEqual(failure(ZipFixture.archive([Entry(name: "a", data: Data("x".utf8), declaredCRC: 1)]), read: "a"), .corrupt)
        XCTAssertEqual(failure(ZipFixture.archive([Entry(name: "a", data: Data("x".utf8), flags: 1)])), .unsupported)
        XCTAssertEqual(failure(ZipFixture.archive([Entry(name: "a", data: Data("x".utf8), method: 12)])), .unsupported)
        XCTAssertEqual(failure(ZipFixture.archive([Entry(name: "link", data: Data("/etc".utf8), deflate: false,
                                                         unixMode: 0o120777)])), .unsupported)
    }

    func testRefusesNonArchivesTruncationAndZip64() {
        XCTAssertEqual(failure(Data("{\"accounts\":[]}".utf8)), .notAnArchive)
        var valid = ZipFixture.archive([Entry(name: "a", data: Data("x".utf8))])
        XCTAssertEqual(failure(valid.dropLast(5)), .notAnArchive)
        // Central directory offset 0xFFFFFFFF means "look in the ZIP64 record".
        let offset = valid.count - 6
        valid.replaceSubrange(offset..<offset + 4, with: [0xFF, 0xFF, 0xFF, 0xFF])
        XCTAssertEqual(failure(valid), .unsupported)
    }

    func testCRC32MatchesKnownAnswer() {
        // ISO 3309 / ITU-T V.42 check value for "123456789".
        XCTAssertEqual(SafeZipArchive.crc32(Data("123456789".utf8)), 0xCBF4_3926)
    }
}
