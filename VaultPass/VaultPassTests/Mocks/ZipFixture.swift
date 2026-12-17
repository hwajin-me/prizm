import Compression
import Foundation
@testable import VaultPass

/// Builds small ZIP archives in memory for import tests, including deliberately broken ones.
/// Synthetic data only.
nonisolated enum ZipFixture {
    nonisolated struct Entry {
        var name: String
        var data: Data
        var deflate = true
        /// Overrides for building hostile archives.
        var declaredSize: Int?
        var declaredCRC: UInt32?
        var flags: UInt16 = 0
        var method: UInt16?
        var unixMode: UInt32?
    }

    static func archive(_ entries: [Entry], comment: String = "") -> Data {
        var body = Data()
        var directory = Data()
        for entry in entries {
            let payload = entry.deflate ? deflate(entry.data) : entry.data
            let method: UInt16 = entry.method ?? (entry.deflate ? 8 : 0)
            let crc = entry.declaredCRC ?? SafeZipArchive.crc32(entry.data)
            let size = entry.declaredSize ?? entry.data.count
            let name = Data(entry.name.utf8)
            let offset = body.count
            body += le32(0x0403_4b50) + le16(20) + le16(entry.flags) + le16(method) + le16(0) + le16(0)
            body += le32(crc) + le32(UInt32(payload.count)) + le32(UInt32(size))
            body += le16(UInt16(name.count)) + le16(0) + name + payload
            let madeBy: UInt16 = entry.unixMode == nil ? 20 : (3 << 8) | 20
            directory += le32(0x0201_4b50) + le16(madeBy) + le16(20) + le16(entry.flags) + le16(method)
            directory += le16(0) + le16(0) + le32(crc) + le32(UInt32(payload.count)) + le32(UInt32(size))
            directory += le16(UInt16(name.count)) + le16(0) + le16(0) + le16(0) + le16(0)
            directory += le32((entry.unixMode ?? 0) << 16) + le32(UInt32(offset)) + name
        }
        let commentBytes = Data(comment.utf8)
        var end = le32(0x0605_4b50) + le16(0) + le16(0) + le16(UInt16(entries.count)) + le16(UInt16(entries.count))
        end += le32(UInt32(directory.count)) + le32(UInt32(body.count)) + le16(UInt16(commentBytes.count)) + commentBytes
        return body + directory + end
    }

    /// Raw DEFLATE (RFC 1951) through Apple's Compression framework, as ZIP method 8 stores it.
    static func deflate(_ data: Data) -> Data {
        var output = Data()
        guard let filter = try? OutputFilter(.compress, using: .zlib, writingTo: { chunk in
            if let chunk { output.append(chunk) }
        }) else { return Data() }
        try? filter.write(data)
        try? filter.finalize()
        return output
    }

    /// A minimal .1pux with the given export.data JSON object.
    static func onePux(_ json: Any, files: [String: Data] = [:]) throws -> Data {
        let exportData = try JSONSerialization.data(withJSONObject: json)
        var entries = [Entry(name: "export.attributes", data: Data(#"{"version":3}"#.utf8)),
                       Entry(name: "export.data", data: exportData)]
        entries += files.map { Entry(name: "files/" + $0.key, data: $0.value) }
        return archive(entries)
    }

    private static func le16(_ value: UInt16) -> Data { Data([UInt8(value & 0xFF), UInt8(value >> 8)]) }
    private static func le32(_ value: UInt32) -> Data { le16(UInt16(value & 0xFFFF)) + le16(UInt16(value >> 16)) }
}
