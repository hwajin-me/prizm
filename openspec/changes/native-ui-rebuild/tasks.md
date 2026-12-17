# Ordered migration tasks

Foundation lands first; each following group owns only the paths below. Different groups may run independently after foundation. Shared Components, DesignSystem and project file stay with the integration owner; request changes there instead of overlapping edits. Generator files are excluded from Edit ownership. Settings only invokes credential exchange; sharing group owns its sheet.

- [x] Add native controls, logic tests, project registration and preview galleries.
- [x] Extend FieldRowView without duplicating masked-field or URI policy.
- [x] Specified xcodebuild test command succeeded (4 new NativeControlLogicTests; full run: 725 passed, 0 failures).

## Auth+Unlock

- [ ] `VaultPass/Presentation/About/AboutView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/About/AboutViewModel.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Login/LoginView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Login/LoginViewModel.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Login/TOTPPromptView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Sync/SyncProgressView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Unlock/BiometricEnrollmentPromptView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Unlock/EnrollmentReason.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Unlock/UnlockView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Unlock/UnlockViewModel.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] Check keyboard, VoiceOver, display accessibility, light/dark and failure states for this group.

## Sidebar+List

- [ ] `VaultPass/Presentation/Vault/ItemList/ItemListView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/ItemList/ItemRowView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Sidebar/SidebarView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Sidebar/SyncStatusView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/SyncLabelFormatter.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Vault/Trash/TrashView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/VaultBrowserView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/VaultBrowserViewModel.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Vault/VerificationCodes/AppVisibility.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/VerificationCodes/TOTPCodeRowView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/VerificationCodes/TOTPCodesViewModel.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Vault/VerificationCodes/VerificationCodeCard.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/VerificationCodes/VerificationCodesListView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] Check keyboard, VoiceOver, display accessibility, light/dark and failure states for this group.

## Detail

- [ ] `VaultPass/Presentation/Vault/Detail/AttachmentRowView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Detail/AttachmentsSectionView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Detail/CardDetailView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Detail/CustomFieldsSection.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Detail/IdentityDetailView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Detail/ItemDetailView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Detail/ItemMetadataIcon.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Detail/LoginDetailView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Detail/SSHKeyDetailView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Detail/SecureNoteDetailView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Detail/TemplateDetailSection.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] Check keyboard, VoiceOver, display accessibility, light/dark and failure states for this group.

## Edit+Templates+Attachments

- [ ] `VaultPass/Presentation/Vault/Attachments/AttachmentAddViewModel.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Vault/Attachments/AttachmentBatchSheet.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Attachments/AttachmentBatchViewModel.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Vault/Attachments/AttachmentConfirmSheet.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Attachments/AttachmentRowViewModel.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Vault/Edit/CardEditForm.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Edit/CustomFieldsEditSection.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Edit/EditFieldRow.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Edit/IdentityEditForm.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Edit/ItemEditView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Edit/ItemEditViewModel.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Vault/Edit/ItemMetadataEditSection.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Edit/LoginEditForm.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Edit/SSHKeyEditForm.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Edit/SecureNoteEditForm.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Edit/TemplateEditSection.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] Check keyboard, VoiceOver, display accessibility, light/dark and failure states for this group.

## Settings

- [ ] `VaultPass/Presentation/Settings/BiometricUnlockToggle.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Settings/BiometricUnlockToggleViewModel.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Settings/SettingsSyncViewModel.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Settings/SettingsView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] Check keyboard, VoiceOver, display accessibility, light/dark and failure states for this group.

## Send/Sharing/Generator/Credential Exchange

- [ ] `VaultPass/Presentation/Vault/CredentialExchangeView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Edit/PasswordGeneratorView.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] `VaultPass/Presentation/Vault/Edit/PasswordGeneratorViewModel.swift`: Retain state/service behavior; verify integration with migrated views.
- [ ] `VaultPass/Presentation/Vault/SharingSheets.swift`: Migrate visible controls using proposal audit; preserve bindings and IDs.
- [ ] Check keyboard, VoiceOver, display accessibility, light/dark and failure states for this group.

## Integration

- [ ] Replace remaining legacy card containers with grouped sections; check split-view sizing and toolbar placement.
- [ ] Run all tests; manually validate focus, hover, secrets, attachments and sheet shortcuts. No app launch is part of this foundation job.

## Screen-by-screen review (2026-12-16)

Unbuilt and unrun: the owner allows one build after all workers finish.

- [x] List: rows precomputed once per refresh (`ItemListModel.swift`); ID-based multi-selection; row and section separators hidden; monogram tiles for logins without a favicon; Return/double-click edits, Delete asks to trash, Escape clears search; bulk favorite, move to folder and Trash in the context menu, Item menu and detail pane.
- [x] Sidebar: system sidebar font, collapsible Categories/Folders/Organizations, File > New Folder (⇧⌘N) starts the inline field, no selectable placeholder rows, borderless sync footer.
- [x] Detail: re-prompt items show name and ordinary fields; secrets (concealed fields, notes, codes, Wi-Fi QR) ask for the master password through `SecretGate`; labelled Location section; Grid metadata footer; tokens only.
- [x] Editor: Sync only inside the revision-conflict notice; save errors stay; custom fields are one row each (inline name, value, minus button, Move Up/Down); unique default names; template editor switches on `ItemTemplate.Field.kind`.
- [x] Duplicate (⌘D, context menu) opens the editor with `ItemDuplicate.draft(from:)` and says what was not copied.
- [x] Copy feedback capsule plus VoiceOver announcement; recently used IDs in memory, cleared on lock and sign-out.
- [x] Menu bar panel: Recently Used then Favorites when the query is empty, ⌘1–9, Copied feedback, re-prompt only gates password and code.
- [x] Codes list: codes only for visible, non-re-prompt rows.
- [ ] Build and run the full test suite; check list separators, glass toolbar and the copied capsule in a real window.

## Second round (2026-12-16)

- [x] `SecretVisibility` policy (`secretsVisibleByDefault`) used by every masked field, editor and the Wi-Fi QR timer.
- [x] Scan QR Code (file, paste, drop, window capture via SCContentSharingPicker) → Vision detector in Data behind `OneTimeCodeQRDetecting`; TOTP only; HOTP and otpauth-migration refused with messages.
- [x] Phone fields: calling-code menu + number, paste "+82 …", untouched values round-trip; detail shows formatted number with tel: link.
- [x] Large Type for concealed fields and codes; sort by name/modified/created, filters; multi-row drag to folders; "Use Strong Password" for new logins.
- [x] Sends through `SendListViewModel`; attachments Quick Look, progress and Cancel; read-only collections excluded from sharing.
- [ ] Password history (blocked: Domain does not decrypt `passwordHistory`). Open & Fill (needs the Safari extension).

## Fourth round (2026-12-16)

- [x] Password history: Login detail "Password History" section, sheet with masked entries (policy, re-prompt, Large Type, copy via clipboard owner), Restore opens the editor prefilled (`ItemEditViewModel.restorePassword`), never saves silently.
- [x] Collection permissions through `ItemPermissions` (one policy): menus, context menus, shortcuts, toolbar, multi-selection, detail pane (`SecretGate.hiddenReason`, `itemEditBlockedReason`), Codes list, menu bar panel. Hidden passwords also keep the editor closed.
- [x] Randomness provider injected through `\.randomnessProvider` (App wiring pending).
- [x] Security Check sidebar entry, ⌘4, view model kept until lock, `itemsRevision` counter.

## Fifth round (2026-12-16)

- [x] Google Authenticator export: bounded protobuf/base64 reader (`AuthenticatorMigration`), editor scan offers each account, import sheet (File menu, Codes screen) with checkboxes, matching logins, explicit "Replace existing code", secrets cleared on cancel/import/lock.
- [x] Change History sheet (local field history + synced password history, filters, day groups, masked values, Restore This Value, Clear History).
- [x] Identity documents: grouped "Identity Documents" menu (region first), document card first in editor/detail, native-script hints, expiry state with symbol and text, warn-only formats, normalisation on save.
- [x] `ItemLabel` component for detail header (clickable locations) and compact list-row symbols.

## Round 6: Custom field settings consumers

- [x] Editor, detail, list, search, diff, Security Check and export read feature names from `FieldIntegrations` (one read per pass); switched-off features show no control and their fields edit as ordinary custom fields
- [x] Search index rebuilds on `FieldIntegrations.revision`; the browser rebuilds the metadata index on `didChangeNotification`
- [x] Exports write feature fields under default names (portable); expiry keeps the user's name
- [x] Favorites: editor toggle, menu bar row action; "Prefer on this site" login control (priority feature)

## Round 7: UI and performance pass

- [x] Read-only during edit disables only mutations (form, Save, Upload); Discard/Cancel stay
- [x] Generator follows secret visibility settings and hides when the app is inactive
- [x] Multi-line fields show their link (Maps for addresses); linked custom fields resolve values behind the secret gate
- [x] List rows cached across rebuilds (search keystrokes); template flag precomputed; fallback icons decoded off main
- [x] DesignSystem tokens replace remaining literals; dead view parameters removed
- [ ] Move VaultBrowserViewModel to @Observable to stop whole-tree redraws (large refactor, deferred)

## Round 8: Appearance settings

- [x] Settings › Appearance: interface size (View › ⌘+ ⌘− ⌘0), list density, System/Light/Dark, accent themes with computed contrast
- [x] One observable scale drives Typography, Spacing, ControlMetrics and SettingsMetrics; defaults return today's values
- [x] Synced (validated closed lists) and shared with the AutoFill provider and Safari popover through the App Group
