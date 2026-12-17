import Foundation

/// Definite-length deterministic CBOR for WebAuthn/COSE only. No crypto primitives.
/// RFC 8949 §4.2.1: sort encoded map keys bytewise (core deterministic encoding).
/// Our COSE/attestation keys also satisfy §4.2.3 length-first ordering.
nonisolated indirect enum CBORValue {
    case unsigned(UInt64), negative(Int64), bytes(Data), text(String), map([(CBORValue, CBORValue)])

    var encoded: Data {
        switch self {
        case .unsigned(let n): return Self.header(0, n)
        case .negative(let n):
            precondition(n < 0)
            return Self.header(1, UInt64(-(n + 1)))
        case .bytes(let data): return Self.header(2, UInt64(data.count)) + data
        case .text(let text):
            let data = Data(text.utf8)
            return Self.header(3, UInt64(data.count)) + data
        case .map(let pairs):
            let sorted = pairs.map { ($0.0.encoded, $0.1.encoded) }
                .sorted { $0.0.lexicographicallyPrecedes($1.0) }
            return sorted.reduce(Self.header(5, UInt64(sorted.count))) { $0 + $1.0 + $1.1 }
        }
    }

    private static func header(_ major: UInt8, _ value: UInt64) -> Data {
        if value < 24 { return Data([major << 5 | UInt8(value)]) }
        let width: Int = value <= 0xff ? 1 : value <= 0xffff ? 2 : value <= 0xffffffff ? 4 : 8
        let additional: UInt8 = width == 1 ? 24 : width == 2 ? 25 : width == 4 ? 26 : 27
        return Data([major << 5 | additional] + (0..<width).reversed().map {
            UInt8(truncatingIfNeeded: value >> ($0 * 8))
        })
    }
}
