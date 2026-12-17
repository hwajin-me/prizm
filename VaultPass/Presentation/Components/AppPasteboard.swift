#if canImport(AppKit)
import AppKit
#else
import UIKit
import UniformTypeIdentifiers
#endif

#if canImport(AppKit)
/// The pasteboard every copy action writes to.
///
/// Tests get a private one: the general pasteboard belongs to whoever is using the Mac, and
/// parallel test hosts would also read each other's values from it.
@MainActor
enum AppPasteboard {
    static let general: NSPasteboard = AppDefaults.isTesting ? .withUniqueName() : .general
}

/// The pasteboard operations `SecretClipboard` needs; `NSPasteboard` provides them and
/// tests pass a fake that records the options.
@MainActor
protocol SecretPasteboardWriting: AnyObject {
    var changeCount: Int { get }
    @discardableResult func prepareForNewContents(with options: NSPasteboard.ContentsOptions) -> Int
    @discardableResult func clearContents() -> Int
    @discardableResult func setString(_ string: String, forType dataType: NSPasteboard.PasteboardType) -> Bool
}

extension NSPasteboard: SecretPasteboardWriting {}
#else
@MainActor
enum AppPasteboard {
    static let general: UIPasteboard = AppDefaults.isTesting ? .withUniqueName() : .general
}

/// The pasteboard operations `SecretClipboard` needs on iOS; tests pass a fake.
@MainActor
protocol SecretPasteboardWriting: AnyObject {
    var changeCount: Int { get }
    /// `expires` is enforced by the system, so the value disappears on time even while VaultPass
    /// is suspended and its own timer cannot run. Nil keeps it until something else is copied.
    func setSecret(_ value: String, expires: Date?)
    func clearContents()
}

extension UIPasteboard: SecretPasteboardWriting {
    func setSecret(_ value: String, expires: Date?) {
        // `.localOnly` keeps the value off Universal Clipboard, like `.currentHostOnly` on macOS.
        var options: [UIPasteboard.OptionsKey: Any] = [.localOnly: true]
        if let expires { options[.expirationDate] = expires }
        setItems([[UTType.utf8PlainText.identifier: value]], options: options)
    }
    func clearContents() { items = [] }
}
#endif

/// When a copied secret is removed from the clipboard again.
nonisolated struct SecretClipboardPolicy: Equatable, Sendable {
    /// Off: the value stays after the delay and after lock, sign-out and quit, readable by
    /// other apps until something else is copied.
    var clearsAutomatically = true
    var clearAfter: Duration = .seconds(30)

    init(clearsAutomatically: Bool = true, clearAfter: Duration = .seconds(30)) {
        self.clearsAutomatically = clearsAutomatically
        self.clearAfter = clearAfter
    }

    init(settings: AppSettings) {
        self.init(clearsAutomatically: settings.clearClipboardAutomatically,
                  clearAfter: .milliseconds(Int64((max(settings.clipboardClearSeconds, 1) * 1000).rounded())))
    }
}

/// One owner survives popover and vault-model lifetimes.
///
/// Every copy marks the value with `org.nspasteboard.ConcealedType` so clipboard managers
/// skip it, and is written with `.currentHostOnly` so Universal Clipboard never hands it to
/// the user's other devices, whatever the clearing policy. The policy in force at copy time decides that
/// copy's fate: switching clearing off does not unprotect a value already copied, and
/// switching it on applies from the next copy.
@MainActor
final class SecretClipboard {
    static let shared = SecretClipboard()
    var policy = SecretClipboardPolicy()
    private let pasteboard: any SecretPasteboardWriting
    /// Change count of our last copy, only while that copy is protected.
    private var ownedChangeCount: Int?
    private var clearTask: Task<Void, Never>?
    private nonisolated(unsafe) var observer: NSObjectProtocol?

    init(pasteboard: any SecretPasteboardWriting = AppPasteboard.general, policy: SecretClipboardPolicy = SecretClipboardPolicy()) {
        self.pasteboard = pasteboard
        self.policy = policy
        observer = NotificationCenter.default.addObserver(forName: .vaultDidLock, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.clear() }
        }
    }

    deinit { if let observer { NotificationCenter.default.removeObserver(observer) } }

    /// `timeout` overrides the policy's delay for this copy; it has no effect when
    /// clearing is off.
    func copy(_ value: String, timeout: Duration? = nil) {
        clearTask?.cancel()
        clearTask = nil
        #if canImport(AppKit)
        // Replaces `clearContents()`: same new change count (the ownership check below relies
        // on it), but the contents stay on this Mac instead of syncing via Handoff.
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        pasteboard.setString(value, forType: .string)
        pasteboard.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        #else
        let lifetime = timeout ?? policy.clearAfter
        pasteboard.setSecret(value, expires: policy.clearsAutomatically
            ? Date().addingTimeInterval(TimeInterval(lifetime.components.seconds)) : nil)
        #endif
        guard policy.clearsAutomatically else {
            ownedChangeCount = nil
            return
        }
        ownedChangeCount = pasteboard.changeCount
        let delay = timeout ?? policy.clearAfter
        clearTask = Task { [weak self] in
            do { try await Task.sleep(for: delay) } catch { return }
            self?.clear()
        }
    }

    /// Removes our last protected copy if nothing else has been copied since.
    func clear() {
        clearTask?.cancel()
        clearTask = nil
        if let ownedChangeCount, pasteboard.changeCount == ownedChangeCount { pasteboard.clearContents() }
        ownedChangeCount = nil
    }
}
