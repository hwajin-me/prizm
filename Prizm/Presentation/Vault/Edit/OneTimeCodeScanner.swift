import Combine
import AppKit
import ScreenCaptureKit
import SwiftUI
import UniformTypeIdentifiers
import os.log

// MARK: - Injection

nonisolated private struct OneTimeCodeQRDetectorKey: EnvironmentKey {
    static var defaultValue: (any OneTimeCodeQRDetecting)? { nil }
}

extension EnvironmentValues {
    /// Set once at the window root by the app (a Data-layer `VisionQRCodeDetector`). Nil hides
    /// the Scan QR Code controls.
    var oneTimeCodeQRDetector: (any OneTimeCodeQRDetecting)? {
        get { self[OneTimeCodeQRDetectorKey.self] }
        set { self[OneTimeCodeQRDetectorKey.self] = newValue }
    }
}

nonisolated private struct OneTimeCodeGeneratorKey: EnvironmentKey {
    static var defaultValue: (any GenerateTOTPCodeUseCase)? { nil }
}

extension EnvironmentValues {
    /// Set once at the window root by the app (the Data-layer generator). Nil hides the live
    /// code preview in the editor; the setup key is still checked and saved.
    var oneTimeCodeGenerator: (any GenerateTOTPCodeUseCase)? {
        get { self[OneTimeCodeGeneratorKey.self] }
        set { self[OneTimeCodeGeneratorKey.self] = newValue }
    }
}

// MARK: - Live preview

/// The code the typed setup key produces right now, so a mistyped key is caught in the editor
/// and not at the next sign-in. Nothing is stored or logged.
///
/// Idle cost: the code is regenerated only when its period ends, not every second, and not at
/// all while every window is covered or the app is hidden or minimized; it is regenerated at
/// once when the window shows again. The seconds come from the shared countdown ring
/// (`CountdownRingView`), which pauses the same way.
struct OneTimeCodePreview: View {
    let seed: String
    let generator: any GenerateTOTPCodeUseCase

    @State private var code: TOTPCode?
    @State private var problem: String?
    @State private var isHovered = false
    @State private var appIsVisible = true
    @Environment(\.windowIsCovered) private var windowIsCovered
    private let logger = Logger(subsystem: "com.prizm", category: "OneTimeCodePreview")

    private var isRunning: Bool { appIsVisible && !windowIsCovered }

    /// Restarts the refresh when the key changes or the window is shown or hidden.
    private struct Run: Hashable {
        let seed: String
        let isRunning: Bool
    }

    var body: some View {
        LabeledContent("Current Code") {
            HStack(spacing: Spacing.headerGap) {
                if let code {
                    Text(code.grouped)
                        .font(Typography.fieldValue.monospacedDigit())
                        .accessibilityLabel("Current code")
                        // Digits one by one; the time left is not spoken, it would be stale.
                        .accessibilityValue(code.digits.map(String.init).joined(separator: " "))
                        .accessibilityHint("Changes every \(code.period) seconds")
                        .accessibilityAddTraits(.updatesFrequently)
                    CountdownRingView(period: code.period, isRunning: isRunning)
                        .frame(width: ControlMetrics.countdownRing, height: ControlMetrics.countdownRing)
                        .accessibilityHidden(true)
                    RowActionButton(symbol: "doc.on.doc", label: "Copy current code", emphasized: isHovered) {
                        copyCurrentCode()
                    }
                } else if let problem {
                    InlineNotice(message: problem, isError: true)
                } else {
                    ProgressView().controlSize(.small).accessibilityLabel("Preparing code")
                }
            }
        }
        .onHover { isHovered = $0 }
        .onAppVisibilityChange { appIsVisible = $0 }
        .task(id: Run(seed: seed, isRunning: isRunning)) { await refresh(running: isRunning) }
    }

    /// One code now; then, while running, one per period boundary.
    private func refresh(running: Bool) async {
        problem = nil
        // Paused with a code on screen: keep it; the next visible moment regenerates.
        if !running && code != nil { return }
        while !Task.isCancelled {
            guard let next = await generate(at: Date()) else { return }
            code = next
            guard running else { return }
            let wait = OneTimeCodePreviewSchedule.secondsUntilNextPeriod(period: next.period, now: Date())
            do { try await Task.sleep(for: .seconds(wait)) } catch { return } // Cancelled: key or visibility changed.
        }
    }

    private func generate(at date: Date) async -> TOTPCode? {
        do {
            return try await generator.execute(seed: seed, at: date)
        } catch {
            // Only the error type: its description could quote the key.
            logger.error("Code preview failed: \(String(describing: type(of: error)), privacy: .public)")
            code = nil
            problem = "This setup key cannot make a code."
            return nil
        }
    }

    /// Copies the code valid at the moment of the click: the one on screen may belong to a
    /// period that ended while the window was covered.
    private func copyCurrentCode() {
        Task {
            guard let current = await generate(at: Date()) else { return }
            code = current
            SecretClipboard.shared.copy(current.digits)
        }
    }
}

/// When the preview's next code is due.
nonisolated enum OneTimeCodePreviewSchedule {
    /// Past the boundary by this much, so the regenerated code belongs to the new period even
    /// if the sleep wakes a little early.
    static let boundaryMargin: TimeInterval = 0.05

    static func secondsUntilNextPeriod(period: Int, now: Date) -> TimeInterval {
        let length = Double(max(1, period))
        let elapsed = now.timeIntervalSince1970.truncatingRemainder(dividingBy: length)
        return length - elapsed + boundaryMargin
    }
}

// MARK: - Fill rules

nonisolated enum OneTimeCodeFill {
    /// Stores the setup key and fills only empty name and username fields from the QR label.
    /// Existing text is never overwritten.
    static func apply(_ setup: OneTimeCodeSetup, totp: inout String?, username: inout String?, name: inout String) {
        totp = setup.uri
        if (username ?? "").trimmingCharacters(in: .whitespaces).isEmpty, let account = setup.account {
            username = account
        }
        if name.trimmingCharacters(in: .whitespaces).isEmpty, let issuer = setup.issuer {
            name = issuer
        }
    }
}

// MARK: - Model

/// Runs detection and turns its result into one setup, a choice, or a message.
/// Image bytes live only inside `scan(_:)`; nothing is logged or kept.
@MainActor
final class OneTimeCodeScanModel: ObservableObject {
    @Published private(set) var isScanning = false
    @Published var message: String?
    @Published private(set) var messageIsError = false
    @Published var choices: [OneTimeCodeSetup] = []

    private let detector: any OneTimeCodeQRDetecting
    private let logger = Logger(subsystem: "com.prizm", category: "OneTimeCodeScan")
    var onSetup: ((OneTimeCodeSetup) -> Void)?

    /// Bumped by `cancel()` (editor closed, vault locked); a detection that finishes later is
    /// dropped instead of filling a closed editor or showing secrets as choices.
    private(set) var generation = 0
    private var lockObserver: NSObjectProtocol?

    init(detector: any OneTimeCodeQRDetecting) {
        self.detector = detector
        lockObserver = NotificationCenter.default.addObserver(forName: .vaultDidLock, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.cancel() }
        }
    }

    isolated deinit {
        if let lockObserver { NotificationCenter.default.removeObserver(lockObserver) }
    }

    func cancel() {
        generation &+= 1
        choices = []
        message = nil
        isScanning = false
    }

    /// - Parameter acquiredAt: `generation` read when image acquisition began (drop, screen
    ///   capture). A cancel or lock since then makes the late image be ignored.
    func scan(_ imageData: Data, acquiredAt: Int? = nil) async {
        guard acquiredAt == nil || acquiredAt == generation else { return }
        guard !isScanning else { return }
        isScanning = true
        message = nil
        messageIsError = false
        choices = []
        let started = generation
        defer { if started == generation { isScanning = false } }
        do {
            let payloads = try await detector.qrPayloads(in: imageData)
            guard started == generation else { return }
            let setups = try OneTimeCodeQR.setups(from: payloads)
            if setups.count == 1, let setup = setups.first { choose(setup) } else { choices = setups }
        } catch let error as OneTimeCodeQRError {
            guard started == generation else { return }
            fail(error.localizedDescription)
        } catch let error as AuthenticatorMigrationError {
            guard started == generation else { return }
            fail(error.localizedDescription)
        } catch {
            guard started == generation else { return }
            // Only the error type is logged; its text could echo image metadata.
            logger.error("QR scan failed: \(String(describing: type(of: error)), privacy: .public)")
            fail(OneTimeCodeQRError.unreadableImage.localizedDescription)
        }
    }

    func choose(_ setup: OneTimeCodeSetup) {
        choices = []
        message = "One-time code added from \(setup.title)."
        messageIsError = false
        onSetup?(setup)
    }

    func fail(_ text: String, acquiredAt: Int? = nil) {
        guard acquiredAt == nil || acquiredAt == generation else { return }
        message = text
        messageIsError = true
    }
}

// MARK: - Image sources

@MainActor
enum OneTimeCodeImageSource {
    /// Open panel limited to images; the size is checked before the file is read.
    static func chooseFile() -> Result<Data, OneTimeCodeQRError>? {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image, .pdf]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.message = "Choose an image of the one-time code QR code."
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return read(url)
    }

    static func read(_ url: URL) -> Result<Data, OneTimeCodeQRError> {
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        guard size <= OneTimeCodeQR.maxImageBytes else { return .failure(.imageTooLarge) }
        guard let data = try? Data(contentsOf: url) else { return .failure(.unreadableImage) }
        return .success(data)
    }

    /// The general pasteboard's image, as PNG or TIFF bytes.
    static func pastedImage() -> Data? {
        let pasteboard = NSPasteboard.general
        return pasteboard.data(forType: .png) ?? pasteboard.data(forType: .tiff)
    }
}

/// One window, chosen by the user in the system picker, captured once.
///
/// Uses `SCContentSharingPicker`, so macOS asks for consent per capture and Prizm never sees
/// a screen or window the user did not pick. No stream is started; `SCScreenshotManager` takes
/// a single frame, which is handed to the detector and then dropped.
@MainActor
final class ScreenQRCapture: NSObject, SCContentSharingPickerObserver {
    private var continuation: CheckedContinuation<SCContentFilter?, Error>?

    /// Returns PNG bytes, or nil when the user cancels.
    func pickAndCapture() async throws -> Data? {
        guard continuation == nil else { return nil }
        let picker = SCContentSharingPicker.shared
        var configuration = SCContentSharingPickerConfiguration()
        configuration.allowedPickerModes = [.singleWindow]
        picker.defaultConfiguration = configuration
        picker.add(self)
        picker.isActive = true
        defer {
            picker.remove(self)
            picker.isActive = false
        }
        let picked: SCContentFilter? = try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            picker.present()
        }
        guard let filter = picked else { return nil }
        let stream = SCStreamConfiguration()
        let scale = CGFloat(filter.pointPixelScale)
        let width = filter.contentRect.width * scale, height = filter.contentRect.height * scale
        let shrink = min(1, CGFloat(OneTimeCodeQR.maxPixelDimension) / max(width, height, 1))
        stream.width = max(1, Int(width * shrink))
        stream.height = max(1, Int(height * shrink))
        stream.showsCursor = false
        let image = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: stream)
        return NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:])
    }

    private func finish(_ result: sending Result<SCContentFilter?, Error>) {
        continuation?.resume(with: result)
        continuation = nil
    }

    nonisolated func contentSharingPicker(_ picker: SCContentSharingPicker, didUpdateWith filter: SCContentFilter,
                                          for stream: SCStream?) {
        // SCContentFilter is not Sendable; it is handed over once and not touched here again.
        nonisolated(unsafe) let filter = filter
        Task { @MainActor in self.finish(.success(filter)) }
    }

    nonisolated func contentSharingPicker(_ picker: SCContentSharingPicker, didCancelFor stream: SCStream?) {
        Task { @MainActor in self.finish(.success(nil)) }
    }

    nonisolated func contentSharingPickerStartDidFailWithError(_ error: any Error) {
        let message = error.localizedDescription
        Task { @MainActor in self.finish(.failure(ScreenCaptureFailure(message: message))) }
    }
}

nonisolated struct ScreenCaptureFailure: LocalizedError {
    let message: String
    var errorDescription: String? { "Screen capture is unavailable: \(message)" }
}

// MARK: - Controls

/// "Scan QR Code" menu plus a drop target, for the login editor's one-time code row.
struct OneTimeCodeScanControls: View {
    let detector: any OneTimeCodeQRDetecting
    let apply: (OneTimeCodeSetup) -> Void
    @StateObject private var model: OneTimeCodeScanModel
    @State private var capture = ScreenQRCapture()
    @State private var isDropTargeted = false
    @Environment(\.colorSchemeContrast) private var contrast

    init(detector: any OneTimeCodeQRDetecting, apply: @escaping (OneTimeCodeSetup) -> Void) {
        self.detector = detector
        self.apply = apply
        _model = StateObject(wrappedValue: OneTimeCodeScanModel(detector: detector))
    }

    var body: some View {
        // One row: the scan menu at the leading edge, where the other row actions start, and
        // the drop hint trailing. The whole row is the drop target.
        VStack(alignment: .leading, spacing: Spacing.headerGap) {
            HStack(spacing: Spacing.headerGap) {
                Menu {
                    Button("Choose Image…", systemImage: "photo") { chooseFile() }
                    Button("Paste Image", systemImage: "doc.on.clipboard") { paste() }
                    Button("Capture from Screen…", systemImage: "macwindow") { captureScreen() }
                } label: {
                    Label("Scan QR Code…", systemImage: "qrcode.viewfinder")
                        .font(Typography.fieldValue)
                        .foregroundStyle(AccentStyle.text)
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .disabled(model.isScanning)
                .help("Read the setup key from a QR code image or from the screen")
                if model.isScanning { ProgressView().controlSize(.small).accessibilityLabel("Reading QR code") }
                Spacer(minLength: Spacing.headerGap)
                Label("Or drop a QR code image here", systemImage: "square.and.arrow.down")
                    .font(Typography.utility)
                    .secondaryText()
                    .lineLimit(1)
            }
            if let message = model.message {
                InlineNotice(message: message, isError: model.messageIsError)
            }
        }
        .background(isDropTargeted ? Color.accentColor.opacity(Opacity.dropTarget(contrast)) : .clear, in: .rect(cornerRadius: Spacing.headerGap))
        .onDrop(of: [.image, .fileURL], isTargeted: $isDropTargeted, perform: drop)
        .confirmationDialog("Several QR codes were found", isPresented: Binding(
            get: { !model.choices.isEmpty }, set: { if !$0 { model.choices = [] } })) {
            ForEach(model.choices) { setup in Button(setup.title) { model.choose(setup) } }
            Button("Cancel", role: .cancel) { model.choices = [] }
        } message: {
            Text("Choose the account this login is for.")
        }
        .onAppear { model.onSetup = apply }
        .onDisappear { model.cancel() }
    }

    private func run(_ data: Data) { Task { await model.scan(data) } }

    private func chooseFile() {
        switch OneTimeCodeImageSource.chooseFile() {
        case .success(let data)?: run(data)
        case .failure(let error)?: model.fail(error.localizedDescription)
        case nil: break
        }
    }

    private func paste() {
        guard let data = OneTimeCodeImageSource.pastedImage() else {
            model.fail("The clipboard does not contain an image.")
            return
        }
        run(data)
    }

    private func captureScreen() {
        let started = model.generation
        Task {
            do {
                guard let data = try await capture.pickAndCapture() else { return }
                await model.scan(data, acquiredAt: started)
            } catch {
                model.fail(error.localizedDescription, acquiredAt: started)
            }
        }
    }

    private func drop(_ providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first else { return false }
        let model = self.model
        let started = model.generation
        if provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
            _ = provider.loadObject(ofClass: URL.self) { url, _ in
                guard let url else { return }
                Task { @MainActor in
                    switch OneTimeCodeImageSource.read(url) {
                    case .success(let data): await model.scan(data, acquiredAt: started)
                    case .failure(let error): model.fail(error.localizedDescription, acquiredAt: started)
                    }
                }
            }
            return true
        }
        provider.loadDataRepresentation(forTypeIdentifier: UTType.image.identifier) { data, _ in
            Task { @MainActor in
                if let data { await model.scan(data, acquiredAt: started) }
                else { model.fail(OneTimeCodeQRError.unreadableImage.localizedDescription, acquiredAt: started) }
            }
        }
        return true
    }
}
