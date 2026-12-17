# Vault element inventory

Paths below are relative to `VaultPass/Presentation/Vault`.

| Element | Shared component | Files using it | Exceptions and reason |
|---|---|---|---|
| Text input, persistent label | LabeledTextInput (EditFieldRow / OptionalEditFieldRow adapters) | Edit/*Form.swift, Edit/ItemEditView.swift, SharingSheets.swift | CustomFieldsEditSection and ItemMetadataEditSection retain native TextField for editable field names and dynamic search. URI match fields retain their native composite controls. |
| Password | SecretInput | SharingSheets.swift | MaskedEditFieldRow and custom-field editors retain their existing reveal lifetime, lock subscription and generator ownership. Migrate only after shared SecretInput supports those callbacks and multiline private keys. |
| Notes | NotesInput | Edit/EditFieldRow.swift, SharingSheets.swift | SecureNoteEditForm uses EditFieldRow with multiline enabled. |
| Choices | NativeSelection / native Picker | Edit/TemplateEditSection.swift, Edit/ItemEditView.swift, Edit/ItemMetadataEditSection.swift, Edit/LoginEditForm.swift, SharingSheets.swift | Dynamic optional IDs and URI matching retain native menu Picker. Generator mode uses native radioGroup for its two exclusive modes. |
| Checkbox | NativeToggle | Edit/PasswordGeneratorView.swift, SharingSheets.swift | Template and collection choices use NativeToggle; linked-item custom controls retain native Toggle. No instant-setting switches in these sheets. |
| Date | NativeDateInput / native DatePicker | Edit/TemplateEditSection.swift, SharingSheets.swift | Template uses fixed Gregorian/time-zone field semantics; Send includes time of day, which NativeDateInput currently omits. |
| Error, information | InlineNotice | Edit/ItemEditView.swift, SharingSheets.swift | AttachmentConfirmSheet uses InlineNotice for upload errors and advisories. InlineNotice announces errors through AccessibilityNotification. |
| Tags and linked items | ItemTag | Detail/ItemDetailView.swift, Edit/ItemMetadataEditSection.swift | DetailTagLayout wraps tags at available width. Existing linked-item removal stays callback-driven. |
| Item icon | ItemIcon / ItemMetadataIcon / FaviconView | Edit/ItemEditView.swift, ItemList/ItemRowView.swift, Detail/* | Metadata and favicon adapters preserve attachment lookup and loader ownership. Editor selects a symbol from the item type. |
| Read-only text, secret, URI | FieldRowView, MaskedFieldView, URIRowView | Detail/*DetailView.swift, Detail/CustomFieldsSection.swift | Existing secure copy and URI opening policy retained. |
| Attachment | NativeAttachmentRow through AttachmentRowView | Detail/AttachmentRowView.swift, Detail/AttachmentsSectionView.swift | Drop handling stays on AttachmentsSectionView: file URL providers passed to parent callback, disabled when read-only. No document contents accessed. |
| Actions | BottomActionBar / native Button | Edit/ItemEditView.swift, SharingSheets.swift, Edit/PasswordGeneratorView.swift | Generator and sharing use native action rows to accommodate copy, progress and result actions. Editor shared bar owns Return/Escape. |
| Progress, length, count | Native ProgressView, Slider, Stepper | Edit/PasswordGeneratorView.swift, Attachments/*, SharingSheets.swift | No equivalent shared primitive; retain system keyboard/accessibility behavior. |

## Remaining component requests

- SecretInput: optional multiline secret editor and externally supplied reveal-timeout/lock callbacks before replacing the legacy masked adapters.
- NativeDateInput: optional displayedComponents to support Send timestamps.
- Shared wrapping tag Layout: move DetailTagLayout into Components when the component owner can adopt it.

## Verification limits

Render fixture coverage is opt-in through VAULTPASS_RENDER_DIR: six editors, generator, Share and Send, light/dark. Fixtures do not submit mutations. Native keyboard/VoiceOver behavior still needs interactive validation; PNGs cannot establish accessibility correctness. Inventory records remaining exceptions explicitly rather than claiming complete migration.

Render review found two shared-control refinements for the component owner: NotesInput should hide its editor's opaque scroll background within grouped forms; SecretInput should hide the native field label/prompt to avoid repeating the visible LabeledContent title on narrow sheets. Offscreen rendering requires an opaque host backdrop; otherwise non-Form regions are transparent in PNG output.

Blocking visual integration issue: BottomActionBar's FloatingActionStyle buttons render black text on the dark surface in `editor-login-dark.png`, including after setting NSWindow.darkAqua. Component/DesignSystem owner should make FloatingActionStyle inherit the effective color scheme with a semantic foreground, and ensure its glass style has readable offscreen and increased-contrast fallbacks. This worker did not edit the shared implementation.
