import Foundation

/// An attachment named `icon.<image type>` (any letter case) is the item's icon when no
/// custom icon is set in the item's metadata. This lets icons travel with items shared
/// from other Bitwarden clients, which cannot set VaultPass's icon field.
///
/// The attachment stays an ordinary, visible attachment (with a "Used as icon" badge):
/// the user named and uploaded it, so hiding it would make it impossible to download or
/// delete. Only `vaultpass-icon.png`, which VaultPass uploads itself, is hidden (`isItemIcon`).
nonisolated enum ItemIconAttachment {
    /// Preferred first when an item has several icon files.
    static let extensions = ["png", "webp", "svg", "jpg", "jpeg", "heic", "gif", "ico"]
    /// Plaintext limit; the encrypted size is checked against it before anything is downloaded.
    static let maximumBytes = 2 * 1024 * 1024

    static func isNamedIcon(_ fileName: String) -> Bool {
        rank(fileName) != nil
    }

    static func isSVG(_ attachment: Attachment) -> Bool {
        (attachment.fileName as NSString).pathExtension.lowercased() == "svg"
    }

    /// The attachment to draw, or nil. Incomplete uploads and files over the limit are skipped.
    static func candidate(in attachments: [Attachment]) -> Attachment? {
        attachments
            .compactMap { attachment -> (Attachment, Int)? in
                guard !attachment.isUploadIncomplete, !attachment.isItemIcon,
                      attachment.size <= maximumBytes + encryptionOverhead,
                      let rank = rank(attachment.fileName) else { return nil }
                return (attachment, rank)
            }
            .min { $0.1 != $1.1 ? $0.1 < $1.1 : $0.0.id < $1.0.id }
            .map { $0.0 }
    }

    /// The icon drawn for an item: the metadata icon, else an `icon.*` attachment.
    static func icon(metadata: ItemMetadata.Icon?, attachments: [Attachment]) -> ItemMetadata.Icon? {
        metadata ?? candidate(in: attachments).map { .attachment($0.id) }
    }

    /// For the Attachments list badge.
    static func isUsedAsIcon(_ attachment: Attachment, metadata: ItemMetadata.Icon?, attachments: [Attachment]) -> Bool {
        metadata == nil && candidate(in: attachments)?.id == attachment.id
    }

    /// Bitwarden's EncArrayBuffer adds a 49-byte header and up to 16 bytes of padding.
    static let encryptionOverhead = 1024

    private static func rank(_ fileName: String) -> Int? {
        let name = fileName as NSString
        guard name.deletingPathExtension.lowercased() == "icon" else { return nil }
        return extensions.firstIndex(of: name.pathExtension.lowercased())
    }
}
