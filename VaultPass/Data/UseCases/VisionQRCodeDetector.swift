import CoreGraphics
import Foundation
import ImageIO
import Vision

/// QR detection for one-time code setup keys, using Vision's barcode detector.
///
/// Security goal: the image and the decoded payloads are secrets (a setup key is the TOTP seed).
/// They are held only for the duration of the call: nothing is logged, cached or written.
/// Size bounds: files over `OneTimeCodeQR.maxImageBytes` are refused before decoding, and the
/// image is downscaled to `OneTimeCodeQR.maxPixelDimension` so a huge screenshot cannot exhaust
/// memory. Detection runs on a background task, never on the main actor.
nonisolated struct VisionQRCodeDetector: OneTimeCodeQRDetecting {

    func qrPayloads(in imageData: Data) async throws -> [String] {
        guard imageData.count <= OneTimeCodeQR.maxImageBytes else { throw OneTimeCodeQRError.imageTooLarge }
        return try await Task.detached(priority: .userInitiated) {
            try Self.detect(in: imageData)
        }.value
    }

    static func detect(in imageData: Data) throws -> [String] {
        guard let source = CGImageSourceCreateWithData(imageData as CFData,
                                                       [kCGImageSourceShouldCache: false] as CFDictionary),
              CGImageSourceGetCount(source) > 0 else { throw OneTimeCodeQRError.unreadableImage }
        // A thumbnail never upscales; it only bounds the decoded size.
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: OneTimeCodeQR.maxPixelDimension,
            kCGImageSourceShouldCacheImmediately: true
        ]
        guard let image = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary) else {
            throw OneTimeCodeQRError.unreadableImage
        }
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        do {
            try VNImageRequestHandler(cgImage: image, options: [:]).perform([request])
        } catch {
            throw OneTimeCodeQRError.unreadableImage
        }
        // Vision's origin is bottom-left: sort top to bottom, then left to right.
        return (request.results ?? [])
            .sorted { lhs, rhs in
                abs(lhs.boundingBox.midY - rhs.boundingBox.midY) > 0.05
                    ? lhs.boundingBox.midY > rhs.boundingBox.midY
                    : lhs.boundingBox.midX < rhs.boundingBox.midX
            }
            .compactMap(\.payloadStringValue)
    }
}
