#if canImport(AppKit)
import AppKit
#else
import UIKit
#endif
import Combine
import Foundation
import os.log
import SwiftUI

extension VaultBrowserViewModel {
    #if canImport(AppKit)
    /// Pasteboard type from the nspasteboard.org convention (http://nspasteboard.org). Clipboard
    /// managers that honor it, such as most password-aware ones, skip items carrying it.
    nonisolated static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")

    /// Replaces the pasteboard contents with `value`, flagged as concealed.
    ///
    /// Security goal: copied passwords and one-time codes should not be recorded in a
    /// clipboard manager's history. Intentionally NOT done: this does not stop a process that
    /// reads the pasteboard directly; the 30-second auto-clear below limits that window.
    static func writeConcealed(_ value: String, to pasteboard: NSPasteboard) {
        pasteboard.clearContents()
        pasteboard.setString(value, forType: .string)
        // The marker's value is ignored by consumers; only its presence matters.
        pasteboard.setString("", forType: concealedType)
    }
    #else
    /// The same marker; some iOS clipboard apps honor it too.
    nonisolated static let concealedType = UIPasteboard.Name(rawValue: "org.nspasteboard.ConcealedType")
    #endif

    /// Copies `value` to the pasteboard and schedules a 30-second auto-clear (FR-011).
    /// Shows a short "Copied" capsule and has VoiceOver announce it; the value is never spoken.
    func copy(_ value: String, label: String? = nil, itemID: String? = nil) {
        SecretClipboard.shared.copy(value)
        if let itemID { recordUse(itemID) }
        showNotice(label.map { "Copied \($0)" } ?? "Copied")
    }

    /// The short capsule "Copied" uses, for other brief notes; VoiceOver announces it.
    func showNotice(_ notice: String) {
        copyNotice = notice
        AccessibilityNotification.Announcement(notice).post()
        copyNoticeTask?.cancel()
        copyNoticeTask = Task { [weak self] in
            do { try await Task.sleep(for: FeedbackTiming.copiedVisible) } catch { return }
            self?.copyNotice = nil
        }
    }
}
