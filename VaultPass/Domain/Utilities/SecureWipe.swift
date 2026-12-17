import Foundation

nonisolated extension Data {
    /// Overwrites this value's bytes with zeros before it is released.
    ///
    /// - Security goal: shorten the time in which key material or a plaintext secret can be
    ///   read from a memory dump (Constitution §III).
    /// - Why not `resetBytes(in: 0..<count)`: a slice keeps its parent's indices (the MAC key
    ///   cut from a 64-byte blob starts at 32), so a zero-based range writes outside the
    ///   slice's buffer and corrupts the heap. The buffer pointer used here covers exactly
    ///   this value's bytes, whatever its indices are.
    /// - `memset_s` is used because the compiler may not remove it as a dead store
    ///   (C11 Annex K.3.7.4.1).
    /// - Not done: other copies of the value keep their own buffer (copy on write) and must
    ///   be wiped by their owner.
    mutating func wipe() {
        withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress, buffer.count > 0 else { return }
            _ = memset_s(base, buffer.count, 0, buffer.count)
        }
    }
}
