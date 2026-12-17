import Foundation

/// How shared screens name the device they run on.
nonisolated enum DeviceWording {
    #if os(macOS)
    static let thisDevice = "this Mac"
    #else
    static let thisDevice = "this device"
    #endif
}
