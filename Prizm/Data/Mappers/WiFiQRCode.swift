#if canImport(AppKit)
import AppKit
#else
import UIKit
#endif
import CoreImage.CIFilterBuiltins

/// Platform adapter; the Domain supplies only the interoperable payload.
enum WiFiQRCode {
    private static let context = CIContext()
    static func image(payload: String) -> PlatformImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(payload.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        // Four light modules provide the QR quiet zone, including in dark mode.
        let extent = output.extent.insetBy(dx: -4, dy: -4)
        let background = CIImage(color: CIColor(red: 1, green: 1, blue: 1)).cropped(to: extent)
        let code = output.composited(over: background).transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgImage = context.createCGImage(code, from: code.extent) else { return nil }
        return PlatformImage(fullSize: cgImage)
    }
}
