import SwiftUI

// MARK: - AttachmentRowView

/// A single row in the Attachments section card displaying an attachment's name and size.
///
/// When `attachment.isUploadIncomplete` is true the row shows an "Upload incomplete" warning
/// and a Retry button instead of the normal Open / Save to Disk actions. Normal action buttons
/// (Open, Save to Disk, Delete) are added by `AttachmentRowViewModel` in task 7.
struct AttachmentRowView: View {

    let attachment: Attachment

    // Action callbacks — wired by the parent view.
    // Default no-ops keep task-5 callers (no ViewModel yet) compiling.
    var onOpen:       () -> Void = {}
    var onPreview:    () -> Void = {}
    var onSaveToDisk: () -> Void = {}
    var onDelete:     () -> Void = {}
    var onRetry:      () -> Void = {}

    @State private var isHovered = false

    var body: some View {
        Group {
            if attachment.isUploadIncomplete {
                HStack { Label(attachment.fileName, systemImage: "doc"); Spacer(); incompleteActions }
            } else {
                NativeAttachmentRow(name: attachment.fileName, bytes: Int64(attachment.size),
                                    quickLook: onPreview, open: onOpen, save: onSaveToDisk, remove: onDelete,
                                    attachmentID: attachment.id)
            }
        }
        .padding(.vertical, Spacing.formRowVertical)
        .accessibilityIdentifier(AccessibilityID.Attachment.row(attachment.id))
    }

    private var incompleteActions: some View {
        HStack(spacing: Spacing.readOnlyField) {
            Image(systemName: "exclamationmark.triangle")
                .foregroundStyle(.orange)
                .imageScale(.small)
            Text("Upload incomplete")
                .font(Typography.utility)
                .foregroundStyle(.orange)
            Button("Retry") {
                onRetry()
            }
            .buttonStyle(.borderless)
            .font(Typography.utility)
            .foregroundStyle(AccentStyle.text)
            .accessibilityIdentifier(AccessibilityID.Attachment.retryButton(attachment.id))
            .vaultMutationControl()
        }
    }
}
