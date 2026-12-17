import SwiftUI

/// "Wi-Fi" detail section: a QR code that joins the network, and a larger copy in a sheet.
///
/// The code contains the Wi-Fi password, so it follows the item's secret rules: re-prompt
/// items verify first (`SecretGate.unlock`), a collection that hides passwords shows no code
/// at all, the code hides itself after the reveal timeout, and it is discarded on navigation,
/// lock, scene change and field edits. The payload is never logged.
struct WiFiNetworkSection: View {
    let network: WiFiNetwork
    let itemID: String

    @State private var showQR = false
    @State private var showLarger = false
    @State private var qrImage: PlatformImage?
    @AppStorage("secretRevealTimeoutSeconds", store: AppDefaults.store) private var revealTimeout = SecretDisplay.revealTimeoutSeconds
    @AppStorage(SecretVisibility.defaultsKey, store: AppDefaults.store) private var visibleByDefault = false
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.secretGate) private var gate

    var body: some View {
        NativeDetailSection("Wi-Fi") {
            VStack(alignment: .leading, spacing: Spacing.headerGap) {
                Text("Scan with a phone camera to join “\(network.ssid)”.")
                    .font(Typography.fieldLabel)
                    .secondaryText()
                HStack(spacing: Spacing.headerGap) {
                    Button(showQR ? "Hide QR Code" : "Show QR Code", action: toggle)
                        .accessibilityHint(gate.hiddenReason ?? "The QR code contains the network password")
                        .help(gate.hiddenReason ?? "Show a QR code that joins this network")
                        .disabled(gate.hiddenReason != nil)
                    if showQR, qrImage != nil {
                        Button("Show Larger") { showLarger = true }
                            .accessibilityHint("Opens the QR code in a larger window")
                    }
                }
                if showQR {
                    if let qrImage {
                        qrCode(qrImage, side: TemplateDisplay.qrSize)
                    } else {
                        InlineNotice(message: "The QR code could not be generated.", isError: true)
                    }
                }
            }
            .padding(.vertical, Spacing.formRowVertical)
        }
        .sheet(isPresented: $showLarger) { largerSheet }
        .onChange(of: showQR) { if !showQR { hide() } }
        .onChange(of: itemID) { hide() }
        .onChange(of: network) { hide() }
        .onChange(of: gate.hiddenReason) { if gate.hiddenReason != nil { hide() } }
        .onChange(of: scenePhase) { if scenePhase != .active { hide() } }
        .onReceive(NotificationCenter.default.publisher(for: .vaultDidLock)) { _ in hide() }
        .onDisappear { hide() }
        .task(id: showQR) {
            guard showQR else { return }
            qrImage = WiFiQRCode.image(payload: network.payload)
            guard let delay = SecretVisibility.autoHideDelay(visibleByDefault: visibleByDefault, timeout: revealTimeout) else { return }
            do {
                try await Task.sleep(for: .seconds(delay))
                hide()
            } catch {
                // Cancelled because the code was hidden or the view went away; nothing to hide.
            }
        }
    }

    private var largerSheet: some View {
        VStack(spacing: Spacing.cardBottom) {
            Text(network.ssid).font(Typography.sectionHeader).accessibilityAddTraits(.isHeader)
            if let qrImage {
                qrCode(qrImage, side: ControlMetrics.compactSheetWidth)
            }
            Button("Done") { showLarger = false }
                .keyboardShortcut(.defaultAction)
        }
        .padding(Spacing.pageMargin)
    }

    private func qrCode(_ image: PlatformImage, side: CGFloat) -> some View {
        Image(platformImage: image)
            .interpolation(.none)
            .resizable()
            .frame(width: side, height: side)
            .accessibilityLabel("QR code for the Wi-Fi network \(network.ssid), containing its password")
    }

    private func toggle() {
        // Re-prompt items verify the master password before the password leaves the vault view.
        if gate.isLocked && !showQR {
            gate.unlock?({ showQR = true })
        } else {
            showQR.toggle()
        }
    }

    private func hide() {
        showQR = false
        showLarger = false
        qrImage = nil
    }
}
