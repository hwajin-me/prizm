import Foundation

nonisolated enum SettingsDurationFormatter {
    static func string(seconds: Double) -> String {
        guard seconds > 0 else { return "Never" }
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = [.day, .hour, .minute, .second]
        formatter.unitsStyle = .full
        return formatter.string(from: seconds) ?? String(seconds)
    }
}
