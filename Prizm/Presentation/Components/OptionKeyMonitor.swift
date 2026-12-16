import AppKit
import Observation

@Observable
@MainActor
final class OptionKeyMonitor {
    private(set) var isOptionHeld = false
    @ObservationIgnored private nonisolated(unsafe) var monitor: Any?

    @ObservationIgnored private nonisolated(unsafe) var observers: [NSObjectProtocol] = []

    init() {
        for name in [NSApplication.didResignActiveNotification, NSApplication.didHideNotification, NSWindow.didResignKeyNotification, .vaultDidLock] {
            observers.append(NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.isOptionHeld = false }
            })
        }
        monitor = NSEvent.addLocalMonitorForEvents(matching: .flagsChanged) { [weak self] event in
            self?.isOptionHeld = event.modifierFlags.intersection(.deviceIndependentFlagsMask) == .option
            return event
        }
    }

    deinit {
        for observer in observers { NotificationCenter.default.removeObserver(observer) }
        if let monitor { NSEvent.removeMonitor(monitor) }
    }
}
