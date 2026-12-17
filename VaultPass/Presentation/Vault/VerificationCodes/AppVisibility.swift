import AppKit
import SwiftUI

// MARK: - AppVisibility
//
// AppKit supplies hidden/minimized state independently of scene activity. Occlusion is
// deliberately excluded: launching with open -g or covering the window does not hide or
// minimize it, and must not leave a mounted code card stopped without a visibility restart.

enum AppVisibility {
    /// True when at least one of the app's windows is visible on screen.
    @MainActor
    static var isAnyWindowVisible: Bool {
        !NSApp.isHidden && NSApp.windows.contains { $0.isVisible && !$0.isMiniaturized }
    }
}

private struct AppVisibilityModifier: ViewModifier {
    let onChange: (Bool) -> Void

    @State private var isVisible = AppVisibility.isAnyWindowVisible

    func body(content: Content) -> some View {
        content
            .task {
                // Occlusion changes fire for every window of the app; only publish real changes.
                isVisible = AppVisibility.isAnyWindowVisible
                for await _ in NotificationCenter.default.notifications(
                    named: NSWindow.didChangeOcclusionStateNotification
                ) {
                    let now = AppVisibility.isAnyWindowVisible
                    if now != isVisible { isVisible = now }
                }
            }
            // The action is invoked from `.onChange`, whose closure SwiftUI rebuilds on every
            // render. Calling it from inside the long-lived `.task` above would use the closure
            // captured when the view first appeared, so after the selection changed it would
            // restart the tracker for the OLD item and leave the new item's card on its spinner.
            .onChange(of: isVisible, initial: true) { _, visible in onChange(visible) }
    }
}

extension View {
    /// Calls `action(true)` when the app becomes visible again and `action(false)` when it is
    /// hidden or all its windows are minimized. Not called for plain focus changes.
    func onAppVisibilityChange(_ action: @escaping (Bool) -> Void) -> some View {
        modifier(AppVisibilityModifier(onChange: action))
    }
}

// MARK: - Covered window

extension EnvironmentValues {
    /// True while every VaultPass window is fully covered or on another desktop. Only for pausing
    /// decoration such as a countdown ring; codes themselves keep updating.
    @Entry var windowIsCovered = false
}

private struct WindowCoverageModifier: ViewModifier {
    @State private var isCovered = false

    func body(content: Content) -> some View {
        content
            .environment(\.windowIsCovered, isCovered)
            .onReceive(NotificationCenter.default.publisher(for: NSWindow.didChangeOcclusionStateNotification)) { _ in
                let covered = !NSApp.windows.contains { $0.canBecomeMain && $0.occlusionState.contains(.visible) }
                if covered != isCovered { isCovered = covered }
            }
    }
}

extension View {
    /// Provides `windowIsCovered` to the views inside.
    func tracksWindowCoverage() -> some View { modifier(WindowCoverageModifier()) }
}
