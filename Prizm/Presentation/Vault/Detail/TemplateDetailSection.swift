import SwiftUI

struct TemplateDetailSection: View {
    let template: ItemTemplate
    let fields: [CustomField]
    let itemID: String
    let onCopy: (String) -> Void

    @State private var showQR = false
    @State private var qrImage: NSImage?
    @AppStorage("secretRevealTimeoutSeconds", store: AppDefaults.store) private var revealTimeout = SecretDisplay.revealTimeoutSeconds
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.secretGate) private var gate
    @AppStorage(SecretVisibility.defaultsKey, store: AppDefaults.store) private var visibleByDefault = false

    var body: some View {
        if !template.fields.isEmpty {
        NativeDetailSection(template.titleHint.map { "\(template.title) · \($0)" } ?? template.title) {
            if let expiry = DocumentExpiry.status(template: template, fields: fields) {
                DocumentExpiryRow(expiry: expiry)
            }
            if template == .router {
                qrSection
                if template.value("adminURL", in: fields)?.lowercased().hasPrefix("http:") == true {
                    Label("Unencrypted HTTP connection", systemImage: "exclamationmark.triangle")
                        .font(Typography.fieldLabel).foregroundStyle(.orange)
                        .padding(.vertical, Spacing.rowVertical)
                }
            }
            if template == .bankAccount, let iban = template.value("iban", in: fields), !ItemTemplate.isValidIBAN(iban) {
                Label("IBAN checksum is invalid", systemImage: "exclamationmark.triangle")
                    .font(Typography.fieldLabel).foregroundStyle(.orange)
                        .padding(.vertical, Spacing.rowVertical)
            }
            ForEach(template.fields, id: \.key) { field in
                if let value = template.value(field.key, in: fields), !value.isEmpty {
                    let label = DocumentLabels.label(for: field)
                    if field.kind == .masked {
                        // Passwords, PINs and national identification numbers.
                        FieldRowView(label: label, value: display(value, field: field), itemId: itemID,
                                     isMasked: true, onCopy: { _ in onCopy(value) })
                    } else if field.kind == .phone || field.key.hasSuffix("Phone") {
                        FieldRowView(label: label, value: PhoneDisplay.text(value), itemId: itemID,
                                     url: PhoneDisplay.telURL(value), onCopy: { _ in onCopy(value) })
                    } else {
                        FieldRowView(label: label, value: display(value, field: field), itemId: itemID,
                                     url: field.url ? safeURL(value) : nil, onCopy: { _ in onCopy(value) })
                    }
                    if let warning = warnings[field.key] {
                        Label(warning, systemImage: "exclamationmark.triangle")
                            .font(Typography.fieldLabel)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            if let note = template.note {
                Text(note)
                    .font(Typography.utility)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, Spacing.rowVertical)
            }
        }
        .onChange(of: showQR) { if !showQR { qrImage = nil } }
        .onChange(of: itemID) { showQR = false; qrImage = nil }
        .onChange(of: fields) { showQR = false; qrImage = nil }
        .onChange(of: scenePhase) { if scenePhase != .active { showQR = false; qrImage = nil } }
        .onReceive(NotificationCenter.default.publisher(for: .vaultDidLock)) { _ in showQR = false; qrImage = nil }
        .onDisappear { showQR = false; qrImage = nil }
        .task(id: showQR) {
            guard showQR else { qrImage = nil; return }
            qrImage = WiFiQRCode.image(payload: payload)
            guard let delay = SecretVisibility.autoHideDelay(visibleByDefault: visibleByDefault, timeout: revealTimeout) else { return }
            do { try await Task.sleep(for: .seconds(delay)); showQR = false }
            catch { /* Reveal cancelled by navigation or explicit hide. */ }
        }
    }

    }
    /// Warn-only format messages for document numbers that look unusual.
    private var warnings: [String: String] { template.warnings(in: fields) }

    private func display(_ value: String, field: ItemTemplate.Field) -> String {
        if template == .bankAccount && field.key == "iban" { return ItemTemplate.formattedIBAN(value) }
        return field.date ? ItemTemplate.formattedDate(value) : value
    }
    private func safeURL(_ value: String) -> URL? {
        guard let url = URL(string: value), ["http", "https"].contains(url.scheme?.lowercased() ?? "") else { return nil }
        return url
    }
    private var payload: String {
        ItemTemplate.wifiPayload(ssid: template.value("ssid", in: fields) ?? "",
                                 password: template.value("wifiPassword", in: fields) ?? "",
                                 security: template.value("security", in: fields) ?? "WPA2",
                                 hidden: template.value("hidden", in: fields) == "true")
    }
    private var qrSection: some View {
        VStack {
            Button(showQR ? "Hide QR Code" : "Show QR Code") {
                // The QR code carries the Wi-Fi password, so re-prompt items verify first.
                if gate.isLocked && !showQR { gate.unlock?({ showQR = true }) } else { showQR.toggle() }
            }
                .accessibilityHint(gate.hiddenReason ?? "Wi-Fi QR code contains the network password")
                .help(gate.hiddenReason ?? "Show a QR code that joins this network")
                .disabled((template.value("ssid", in: fields) ?? "").isEmpty || gate.hiddenReason != nil)
            if showQR {
                if let image = qrImage {
                    Image(nsImage: image).interpolation(.none).resizable()
                        .frame(width: TemplateDisplay.qrSize, height: TemplateDisplay.qrSize)
                        .accessibilityLabel("Wi-Fi network QR code containing the password")
                } else {
                    Text("Unable to generate QR code").font(Typography.fieldLabel)
                }
            }
        }.padding(Spacing.rowHorizontal)
    }
}
