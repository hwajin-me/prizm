import Foundation

/// A Wi-Fi network stored in an item, for the "Wi-Fi" detail section and its join QR code.
///
/// Read from the Router / Wi-Fi template, or from custom fields of any item that has both a
/// network name (SSID) and a Wi-Fi password. The password is a secret: callers show the
/// QR code only behind the item's secret gate and never log `payload`.
nonisolated struct WiFiNetwork: Equatable, Sendable {
    let ssid: String
    let password: String
    let security: String
    let hidden: Bool

    /// The `WIFI:` join string (ZXing format) with `\ ; , : "` escaped (`ItemTemplate.wifiPayload`).
    var payload: String {
        ItemTemplate.wifiPayload(ssid: ssid, password: password, security: security, hidden: hidden)
    }

    init(ssid: String, password: String, security: String = "WPA2", hidden: Bool = false) {
        self.ssid = ssid
        self.password = password
        self.security = security
        self.hidden = hidden
    }

    /// The Router / Wi-Fi template's fields. An open network needs no password.
    init?(template: ItemTemplate, fields: [CustomField]) {
        guard template == .router, let ssid = template.value("ssid", in: fields), !ssid.isEmpty else { return nil }
        self.init(ssid: ssid, password: template.value("wifiPassword", in: fields) ?? "",
                  security: template.value("security", in: fields) ?? "WPA2",
                  hidden: template.value("hidden", in: fields) == "true")
    }

    /// Custom fields named like an SSID and a Wi-Fi password ("SSID", "Wi-Fi Password",
    /// "WLAN key", …), on any item. Both must be present and non-empty.
    init?(customFields fields: [CustomField], itemName: String? = nil, isSecureNote: Bool = false) {
        func value(_ matches: (String) -> Bool) -> String? {
            fields.first { field in
                field.type != .linked && field.type != .boolean && matches(Self.normalized(field.name))
                    && !(field.value ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            }?.value
        }
        let clearlyWiFi = fields.contains { Self.normalized($0.name) == "apple sync wifi" }
        let wifiPassword = value { name in
            Self.isPasswordName(name) && ["wifi", "wlan", "wpa", "psk"].contains(where: name.contains)
        }
        let fallback = (isSecureNote || clearlyWiFi) && wifiPassword != nil ? itemName : nil
        let explicitSSID = value(Self.isSSIDName)
        guard let ssid = explicitSSID ?? fallback, !ssid.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              // A router item often also stores its admin password: the Wi-Fi one wins when both exist.
              let password = explicitSSID == nil ? wifiPassword : (wifiPassword ?? value(Self.isPasswordName)) else { return nil }
        let hiddenValue = fields.first { Self.normalized($0.name).contains("hidden") }.flatMap(\.value)?.lowercased()
        self.init(ssid: ssid, password: password,
                  security: value { $0.contains("security") || $0.contains("encryption") } ?? "WPA2",
                  hidden: ["true", "yes", "1"].contains(hiddenValue ?? ""))
    }

    private static func normalized(_ name: String) -> String {
        name.lowercased().replacingOccurrences(of: "-", with: "").replacingOccurrences(of: "_", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func isSSIDName(_ name: String) -> Bool {
        name.contains("ssid") || ["network name", "wifi name", "wifi network", "wlan name", "wlan"].contains(name)
    }

    static func isPasswordName(_ name: String) -> Bool {
        let network = name.contains("wifi") || name.contains("wlan") || name.contains("wpa") || name.contains("network")
        let secret = name.contains("password") || name.contains("key") || name.contains("passphrase") || name == "psk"
        return (network && secret) || name == "psk"
    }
}
