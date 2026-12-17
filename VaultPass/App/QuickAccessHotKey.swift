import AppKit
import Carbon.HIToolbox
import os

/// The global Quick Access shortcut.
///
/// Carbon's `RegisterEventHotKey` is used because it delivers one registered key
/// combination to this app without Accessibility or Input Monitoring permission; a global
/// `NSEvent` monitor would need that permission and would see every key press.
@MainActor
final class QuickAccessHotKey {
    var onPress: (() -> Void)?

    private let status: QuickAccessShortcutStatus
    private var hotKeyRef: EventHotKeyRef?
    private var handlerRef: EventHandlerRef?
    /// The last shortcut tried, so unrelated settings changes do not re-register (or
    /// re-report the same failure) every time.
    private var attempted: HotKeyShortcut?
    private let logger = Logger(subsystem: "com.vaultpass", category: "QuickAccessHotKey")

    /// "PRZM": tells our hot key events apart from any other in this process.
    nonisolated static let signature: OSType = 0x5052_5A4D
    nonisolated static let identifier: UInt32 = 1

    init(status: QuickAccessShortcutStatus) {
        self.status = status
    }

    /// Registers `shortcut` when enabled and not paused (while recording a new one);
    /// otherwise removes the registration.
    func update(enabled: Bool, shortcut: HotKeyShortcut, paused: Bool) {
        let desired: HotKeyShortcut? = enabled && !paused && shortcut.isValid ? shortcut : nil
        if desired == attempted && (desired == nil || hotKeyRef != nil || status.failure != nil) { return }
        unregister()
        attempted = desired
        guard let desired else {
            if !enabled { status.failure = nil }
            return
        }
        let handlerStatus = installHandlerIfNeeded()
        guard handlerStatus == noErr else {
            report(handlerStatus, for: desired)
            return
        }
        var ref: EventHotKeyRef?
        let result = RegisterEventHotKey(UInt32(desired.keyCode), UInt32(desired.modifiers),
                                         EventHotKeyID(signature: Self.signature, id: Self.identifier),
                                         GetApplicationEventTarget(), 0, &ref)
        guard result == noErr, let ref else {
            report(result, for: desired)
            return
        }
        hotKeyRef = ref
        status.failure = nil
    }

    func invalidate() {
        unregister()
        attempted = nil
        if let handlerRef {
            let result = RemoveEventHandler(handlerRef)
            if result != noErr { logger.error("Removing the hot key handler failed: \(result, privacy: .public)") }
        }
        handlerRef = nil
    }

    private func unregister() {
        guard let hotKeyRef else { return }
        let result = UnregisterEventHotKey(hotKeyRef)
        if result != noErr { logger.error("Unregistering the Quick Access shortcut failed: \(result, privacy: .public)") }
        self.hotKeyRef = nil
    }

    private func report(_ result: OSStatus, for shortcut: HotKeyShortcut) {
        logger.error("Quick Access shortcut registration failed: \(result, privacy: .public)")
        status.failure = Self.failureMessage(result, shortcut: shortcut)
    }

    nonisolated static func failureMessage(_ result: OSStatus, shortcut: HotKeyShortcut) -> String {
        if result == OSStatus(eventHotKeyExistsErr) {
            return "\(shortcut.displayName) is already used by another app. Choose a different shortcut."
        }
        return "\(shortcut.displayName) could not be turned on (error \(result)). Choose a different shortcut."
    }

    private func installHandlerIfNeeded() -> OSStatus {
        guard handlerRef == nil else { return noErr }
        var eventType = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        // The controller lives as long as the app (owned by AppLifetimeController), so an
        // unretained pointer is safe; `invalidate()` removes the handler before release.
        let context = Unmanaged.passUnretained(self).toOpaque()
        return InstallEventHandler(GetApplicationEventTarget(), quickAccessHotKeyHandler, 1, &eventType, context, &handlerRef)
    }

    fileprivate func pressed() { onPress?() }

    /// Opens the menu bar Quick Access panel by clicking VaultPass's status item. Returns false
    /// when the status item is not on screen (hidden in Settings or by the system).
    ///
    /// MenuBarExtra does not expose its `NSStatusItem`, so the item's button is found by
    /// its public class, `NSStatusBarButton`, in the app's own windows. A process only
    /// lists its own status items, so the first visible one is VaultPass's.
    static func openMenuBarPanel() -> Bool {
        for window in NSApp.windows where window.isVisible {
            if let button = statusButton(in: window.contentView) {
                button.performClick(nil)
                return true
            }
        }
        return false
    }

    private static func statusButton(in view: NSView?) -> NSStatusBarButton? {
        guard let view else { return nil }
        if let button = view as? NSStatusBarButton { return button }
        for subview in view.subviews {
            if let button = statusButton(in: subview) { return button }
        }
        return nil
    }
}

/// Carbon delivers application-target events on the main run loop.
private nonisolated func quickAccessHotKeyHandler(_ call: EventHandlerCallRef?, _ event: EventRef?,
                                                  _ context: UnsafeMutableRawPointer?) -> OSStatus {
    guard let event, let context else { return OSStatus(eventNotHandledErr) }
    var id = EventHotKeyID()
    let result = GetEventParameter(event, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID),
                                   nil, MemoryLayout<EventHotKeyID>.size, nil, &id)
    guard result == noErr, id.signature == QuickAccessHotKey.signature, id.id == QuickAccessHotKey.identifier else {
        return OSStatus(eventNotHandledErr)
    }
    let controller = Unmanaged<QuickAccessHotKey>.fromOpaque(context).takeUnretainedValue()
    MainActor.assumeIsolated { controller.pressed() }
    return noErr
}
