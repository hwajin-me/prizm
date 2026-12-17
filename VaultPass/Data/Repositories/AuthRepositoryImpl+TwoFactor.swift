import CryptoKit
import Foundation
import LocalAuthentication
import os.log

// Two-step login: cancelling a pending challenge.
// Split out of AuthRepositoryImpl.swift; stored state and shared helpers stay there.
extension AuthRepositoryImpl {
    // MARK: - Two-factor

    func cancelTwoFactor() {
        // Explicitly zero the stretched key buffers before releasing the struct.
        // Setting pendingTwoFactor = nil alone does not guarantee immediate deallocation —
        // ARC may defer it. Zeroing the Data buffers in-place reduces the window during
        // which derived key material lives in the heap (Constitution §III).
        // Note: passwordHash (String) cannot be zeroed — String storage is immutable.
        // `pendingTwoFactor!` is used for the mutations rather than the local `pending`
        // copy produced by `if let` — zeroing `pending` would only zero the copy's CoW
        // buffer, not the stored struct's. In-place mutation through `pendingTwoFactor!`
        // is safe here because we verified non-nil one line above.
        pendingTwoFactor?.stretchedKeys.encryptionKey.wipe()
        pendingTwoFactor?.stretchedKeys.macKey.wipe()
        pendingTwoFactor = nil
        logger.info("Pending 2FA state cleared — stretched keys zeroed")
    }
}
