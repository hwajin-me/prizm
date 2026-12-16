import SwiftUI

// MARK: - ItemEditView

/// Modal sheet container for editing a vault item.
///
/// Owns the Save and Cancel bottom bar, the per-type edit form, and the inline
/// error banner shown on save failure. Sheet presentation is managed by the caller
/// (`ItemDetailView`) which toggles `isPresented` based on `viewModel.isDismissed`.
///
/// Keyboard shortcuts:
/// - Return: Save through the shared BottomActionBar
/// - ⌘E: No-op (sheet is already open; handled in ItemDetailView)
/// - Esc: Triggers the same discard logic as the Discard button (via `.onExitCommand`)
struct ItemEditView: View {

    @ObservedObject var viewModel: ItemEditViewModel

    /// Drives sheet dismissal from the parent.
    @Binding var isPresented: Bool

    /// Called when the user confirms deletion from the edit sheet.
    var onDelete: ((String) async -> Void)? = nil

    /// Whether the discard confirmation alert is currently showing.
    @State private var showingDiscardAlert = false
    /// Whether the delete confirmation alert is currently showing.
    @State private var showingDeleteAlert = false

    @FocusState private var nameFocused: Bool
    @Environment(\.vaultReadOnly) private var readOnly

    var body: some View {
        VStack(spacing: Spacing.none) {
            notices
            Form {
            Section("Item") {
                HStack(spacing: Spacing.itemRowGap) {
                    DraftItemIconControl(fields: $viewModel.draft.metadataFields,
                                         pendingIconData: $viewModel.pendingIconData,
                                         itemID: viewModel.draft.id, isCreating: !viewModel.isEditing,
                                         transaction: viewModel.iconTransaction,
                                         item: viewModel.metadataItems.first { $0.id == viewModel.draft.id },
                                         fallbackSymbol: editorSymbol)
                    LabeledTextInput(title: "Name", text: $viewModel.draft.name,
                                     error: viewModel.nameValidationError)
                        .focused($nameFocused)
                }
                Toggle(isOn: $viewModel.draft.isFavorite) {
                    Label("Favorite", systemImage: "star")
                }
            }

            // Collection picker — shown for org items (replaces folder picker).
            // Folder picker — shown for personal items when folders exist.
            if viewModel.draft.organizationId != nil {
                // Org item: collection picker
                let orgCollections = viewModel.collections.filter {
                    $0.organizationId == viewModel.draft.organizationId
                }
                if !orgCollections.isEmpty {
                    Section("Collections") {
                        ForEach(orgCollections) { collection in
                            Toggle(collection.name, isOn: Binding(
                                get: { viewModel.draft.collectionIds.contains(collection.id) },
                                set: { selected in
                                    viewModel.draft.collectionIds.removeAll { $0 == collection.id }
                                    if selected { viewModel.draft.collectionIds.append(collection.id) }
                                }
                            ))
                        }
                    }
                }
            } else if !viewModel.folders.isEmpty {
                Section("Folder") {
                    Picker("Folder", selection: $viewModel.draft.folderId) {
                        Text("None").tag(String?.none)
                        ForEach(viewModel.folders) { folder in
                            Text(folder.name).tag(Optional(folder.id))
                        }
                    }
                    .pickerStyle(.menu)
                }
            }

            // Per-type edit form.
            typeEditForm
                ItemMetadataEditSection(fields: $viewModel.draft.metadataFields,
                                        items: viewModel.metadataItems, itemID: viewModel.draft.id,
                                        pendingIconData: $viewModel.pendingIconData, isCreating: !viewModel.isEditing)


            // Delete button — shown only when editing an existing item (not during creation).
            if viewModel.isEditing, onDelete != nil {
                Section {
                    Button("Move to Trash…", role: .destructive) {
                        showingDeleteAlert = true
                    }
                    .accessibilityIdentifier(AccessibilityID.Edit.deleteButton)
                    .vaultMutationControl()
                }
            }
            }.formStyle(.grouped)
            // Read-only freezes the form and Save; the bar's Cancel (Discard) stays enabled.
            .disabled(readOnly)
            BottomActionBar(primaryTitle: viewModel.isSaving ? "Saving…" : "Save",
                            enabled: viewModel.canSave && !readOnly, busy: viewModel.isSaving,
                            cancel: handleDiscard, perform: viewModel.save)
        }
        .frame(minWidth: ControlMetrics.editorMinWidth, idealWidth: ControlMetrics.editorIdealWidth,
               minHeight: ControlMetrics.editorMinHeight, idealHeight: ControlMetrics.editorIdealHeight)
        .task { nameFocused = true }
        // Esc key invokes the same discard logic as the Discard button (spec §8.3).
        .onExitCommand {
            handleDiscard()
        }
        // Discard confirmation alert (spec §8.3).
        .alert("Discard Changes?", isPresented: $showingDiscardAlert) {
            Button("Discard Changes", role: .destructive) {
                viewModel.discard()
            }
            Button("Keep Editing", role: .cancel) { }
        } message: {
            Text("Your unsaved changes will be lost.")
        }
        // Delete confirmation alert — dismiss sheet then execute soft-delete.
        .alert("Move to Trash?", isPresented: $showingDeleteAlert) {
            Button("Move to Trash", role: .destructive) {
                let itemId = viewModel.draft.id
                viewModel.discard()
                if let onDelete {
                    Task { await onDelete(itemId) }
                }
            }
            Button("Cancel", role: .cancel) { }
        } message: {
            Text("\"\(viewModel.draft.name)\" will be moved to Trash.")
        }
        // Dismiss the sheet when the ViewModel signals it (save success or discard).
        .disabled(viewModel.isSaving)
        .environmentObject(viewModel.iconTransaction)
        .alert("Item saved", isPresented: Binding(
            get: { viewModel.savedNotice != nil && !viewModel.isDismissed },
            set: { if !$0 { viewModel.acknowledgeSavedNotice() } }
        )) {
            Button("OK") { viewModel.acknowledgeSavedNotice() }
        } message: { Text(viewModel.savedNotice ?? "") }
        .onDisappear { viewModel.discard() }
        .onChange(of: viewModel.isDismissed) { _, dismissed in
            if dismissed { isPresented = false }
        }
        // The form is disabled while saving and errors appear above it, out of VoiceOver's
        // focus: announce both so a save that is slow or fails is not silent.
        .onChange(of: viewModel.isSaving) { _, saving in
            if saving { AccessibilityNotification.Announcement("Saving").post() }
        }
        .onChange(of: viewModel.saveError) { _, error in
            if let error { AccessibilityNotification.Announcement("Could not save. \(error)").post() }
        }
    }

    /// Save failures stay on screen until the next attempt; the draft is never cleared on error.
    /// Only a revision conflict offers Sync, inside its own notice.
    @ViewBuilder
    private var notices: some View {
        VStack(alignment: .leading, spacing: Spacing.headerGap) {
            if let notice = viewModel.draftNotice {
                InlineNotice(message: notice)
            }
            if viewModel.showsConflict {
                HStack(spacing: Spacing.headerGap) {
                    InlineNotice(message: "This item changed in another app or device. Sync to get the latest version; your changes here are kept until you close the editor.", isError: true)
                    Spacer(minLength: Spacing.headerGap)
                    if let sync = viewModel.onRequestSync {
                        Button("Sync Vault") { sync() }
                    }
                }
                .accessibilityElement(children: .contain)
            } else if let error = viewModel.saveError {
                InlineNotice(message: error, isError: true)
                    .accessibilityIdentifier(AccessibilityID.Edit.errorBanner)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, Spacing.pageMargin)
        .padding(.top, viewModel.draftNotice == nil && !viewModel.showsConflict && viewModel.saveError == nil ? Spacing.none : Spacing.rowVertical)
    }

    private var editorSymbol: String {
        if let template = ItemTemplate.parse(viewModel.draft.metadataFields.map {
            CustomField(name: $0.name, value: $0.value, type: $0.type, linkedId: $0.linkedId)
        }) { return template.symbol }
        // Several statements: the switch needs an explicit `return` (no implicit return here).
        return switch viewModel.draft.content {
        case .login: ItemType.login.sfSymbol
        case .card: ItemType.card.sfSymbol
        case .identity: ItemType.identity.sfSymbol
        case .secureNote: ItemType.secureNote.sfSymbol
        case .sshKey: ItemType.sshKey.sfSymbol
        }
    }

    // MARK: - Per-type dispatch

    @ViewBuilder
    private var typeEditForm: some View {
        if let error = viewModel.metadataValidationError {
            InlineNotice(message: error, isError: true)
        }
        if let error = viewModel.totpValidationError { InlineNotice(message: error, isError: true) }
        switch viewModel.draft.content {
        case .login(let content):
            // Use a local binding projected from the draft's associated value.
            LoginEditForm(draft: Binding(
                get:  {
                    guard case .login(let c) = viewModel.draft.content else { return content }
                    return c
                },
                set:  { newContent in viewModel.draft.content = .login(newContent) }
            ), name: $viewModel.draft.name, isCreating: !viewModel.isEditing)

        case .card(let content):
            CardEditForm(draft: Binding(
                get:  {
                    guard case .card(let c) = viewModel.draft.content else { return content }
                    return c
                },
                set:  { newContent in viewModel.draft.content = .card(newContent) }
            ))

        case .identity(let content):
            IdentityEditForm(draft: Binding(
                get:  {
                    guard case .identity(let c) = viewModel.draft.content else { return content }
                    return c
                },
                set:  { newContent in viewModel.draft.content = .identity(newContent) }
            ))

        case .secureNote(let content):
            SecureNoteEditForm(draft: Binding(
                get:  {
                    guard case .secureNote(let c) = viewModel.draft.content else { return content }
                    return c
                },
                set:  { newContent in viewModel.draft.content = .secureNote(newContent) }
            ))

        case .sshKey(let content):
            SSHKeyEditForm(draft: Binding(
                get:  {
                    guard case .sshKey(let c) = viewModel.draft.content else { return content }
                    return c
                },
                set:  { newContent in viewModel.draft.content = .sshKey(newContent) }
            ))
        }
    }

    // MARK: - Discard logic

    /// Handles both the Discard button press and the Esc key.
    ///
    /// - If no changes have been made: dismiss immediately without a prompt (spec §8.3 "no changes" scenario).
    /// - If unsaved changes exist: show the confirmation alert first (spec §8.3 "with changes" scenario).
    private func handleDiscard() {
        if viewModel.hasChanges {
            showingDiscardAlert = true
        } else {
            viewModel.discard()
        }
    }
}
