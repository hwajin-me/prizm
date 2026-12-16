# Native UI rebuild proposal

## Goal
Rebuild all visible surfaces as a first-party macOS Tahoe experience, starting with reusable native controls. This change adds foundation only; screen migration remains explicit follow-up work. No auth, Keychain, passkey, persistence, permission, crypto, or account behavior changes.

## Source audit
Every Presentation Swift file was scanned for control/layout constructs. Rows below identify current constructs and target treatment; nonvisual files are explicitly retained. This is a source audit, not a rendered UI or VoiceOver certification.

### Auth+Unlock

| File | Current implementation / inconsistency | Native replacement / migration |
|---|---|---|
| `About/AboutView.swift` | VStack | Grouped Form + LabeledTextInput/SecretInput; retain submit/focus and biometric permissions. InlineNotice for errors; BottomActionBar for actions. Remove glass behind fields. |
| `About/AboutViewModel.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Login/LoginView.swift` | Centered stacked rounded-border inputs and prominent sign-in action; normalize persistent labels and validation disclosure. VStack, Form, TextField, SecureField, Button, LabeledContent | Grouped Form + LabeledTextInput/SecretInput; retain submit/focus and biometric permissions. InlineNotice for errors; BottomActionBar for actions. Remove glass behind fields. |
| `Login/LoginViewModel.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Login/TOTPPromptView.swift` | Standalone authentication code stack and action; use the same grouped authentication field rhythm. VStack, TextField, Toggle, Button | Grouped Form + LabeledTextInput/SecretInput; retain submit/focus and biometric permissions. InlineNotice for errors; BottomActionBar for actions. Remove glass behind fields. |
| `Sync/SyncProgressView.swift` | VStack | Grouped Form + LabeledTextInput/SecretInput; retain submit/focus and biometric permissions. InlineNotice for errors; BottomActionBar for actions. Remove glass behind fields. |
| `Unlock/BiometricEnrollmentPromptView.swift` | VStack, Button | Grouped Form + LabeledTextInput/SecretInput; retain submit/focus and biometric permissions. InlineNotice for errors; BottomActionBar for actions. Remove glass behind fields. |
| `Unlock/EnrollmentReason.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Unlock/UnlockView.swift` | Centered password/biometric stack within AuthCardSurface; avoid translucent field backing and retain focus order. VStack, SecureField, Button | Grouped Form + LabeledTextInput/SecretInput; retain submit/focus and biometric permissions. InlineNotice for errors; BottomActionBar for actions. Remove glass behind fields. |
| `Unlock/UnlockViewModel.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |

### Sidebar+List

| File | Current implementation / inconsistency | Native replacement / migration |
|---|---|---|
| `Vault/ItemList/ItemListView.swift` | Native list plus conditional empty/action surfaces; standardize empty state and toolbar actions. List, Button, ContentUnavailableView | Native sidebar List/Section/DisclosureGroup and selectable rows; searchable toolbar; system selection and context menus. ContentUnavailableView for empty results; keep verification countdown behavior. |
| `Vault/ItemList/ItemRowView.swift` | Custom row/icon shape and typography; retain native List selection and remove card-like row treatment. RoundedRectangle, VStack, HStack | Native sidebar List/Section/DisclosureGroup and selectable rows; searchable toolbar; system selection and context menus. ContentUnavailableView for empty results; keep verification countdown behavior. |
| `Vault/Sidebar/SidebarView.swift` | Custom sidebar row wrappers alongside native List; use system sidebar labels and disclosure hierarchy. HStack, List, TextField, Button | Native sidebar List/Section/DisclosureGroup and selectable rows; searchable toolbar; system selection and context menus. ContentUnavailableView for empty results; keep verification countdown behavior. |
| `Vault/Sidebar/SyncStatusView.swift` |  | Native sidebar List/Section/DisclosureGroup and selectable rows; searchable toolbar; system selection and context menus. ContentUnavailableView for empty results; keep verification countdown behavior. |
| `Vault/SyncLabelFormatter.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Vault/Trash/TrashView.swift` | List, Button, ContentUnavailableView | Native sidebar List/Section/DisclosureGroup and selectable rows; searchable toolbar; system selection and context menus. ContentUnavailableView for empty results; keep verification countdown behavior. |
| `Vault/VaultBrowserView.swift` | VStack, HStack, Button | Native sidebar List/Section/DisclosureGroup and selectable rows; searchable toolbar; system selection and context menus. ContentUnavailableView for empty results; keep verification countdown behavior. |
| `Vault/VaultBrowserViewModel.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Vault/VerificationCodes/AppVisibility.swift` |  | Native sidebar List/Section/DisclosureGroup and selectable rows; searchable toolbar; system selection and context menus. ContentUnavailableView for empty results; keep verification countdown behavior. |
| `Vault/VerificationCodes/TOTPCodeRowView.swift` | VStack, HStack, Button | Native sidebar List/Section/DisclosureGroup and selectable rows; searchable toolbar; system selection and context menus. ContentUnavailableView for empty results; keep verification countdown behavior. |
| `Vault/VerificationCodes/TOTPCodesViewModel.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Vault/VerificationCodes/VerificationCodeCard.swift` |  | Native sidebar List/Section/DisclosureGroup and selectable rows; searchable toolbar; system selection and context menus. ContentUnavailableView for empty results; keep verification countdown behavior. |
| `Vault/VerificationCodes/VerificationCodesListView.swift` | VStack, HStack, List, ContentUnavailableView | Native sidebar List/Section/DisclosureGroup and selectable rows; searchable toolbar; system selection and context menus. ContentUnavailableView for empty results; keep verification countdown behavior. |

### Detail

| File | Current implementation / inconsistency | Native replacement / migration |
|---|---|---|
| `Vault/Detail/AttachmentRowView.swift` | Attachment metadata and operation buttons; integrate NativeAttachmentRow without changing protected preview lifecycle. VStack, HStack, Button | Grouped Form/Section/LabeledContent, existing FieldRowView/MaskedFieldView/URIRowView; keep secure copy callbacks and bounded reveal. No glass on content. |
| `Vault/Detail/AttachmentsSectionView.swift` | RoundedRectangle, VStack, HStack, Button | Grouped Form/Section/LabeledContent, existing FieldRowView/MaskedFieldView/URIRowView; keep secure copy callbacks and bounded reveal. No glass on content. |
| `Vault/Detail/CardDetailView.swift` | VStack | Grouped Form/Section/LabeledContent, existing FieldRowView/MaskedFieldView/URIRowView; keep secure copy callbacks and bounded reveal. No glass on content. |
| `Vault/Detail/CustomFieldsSection.swift` | VStack, HStack | Grouped Form/Section/LabeledContent, existing FieldRowView/MaskedFieldView/URIRowView; keep secure copy callbacks and bounded reveal. No glass on content. |
| `Vault/Detail/IdentityDetailView.swift` | VStack | Grouped Form/Section/LabeledContent, existing FieldRowView/MaskedFieldView/URIRowView; keep secure copy callbacks and bounded reveal. No glass on content. |
| `Vault/Detail/ItemDetailView.swift` | Custom detail cards and metadata/action placement; use grouped sections with native toolbar actions. ScrollView, VStack, HStack, Button, ContentUnavailableView | Grouped Form/Section/LabeledContent, existing FieldRowView/MaskedFieldView/URIRowView; keep secure copy callbacks and bounded reveal. No glass on content. |
| `Vault/Detail/ItemMetadataIcon.swift` |  | Grouped Form/Section/LabeledContent, existing FieldRowView/MaskedFieldView/URIRowView; keep secure copy callbacks and bounded reveal. No glass on content. |
| `Vault/Detail/LoginDetailView.swift` | VStack, Button | Grouped Form/Section/LabeledContent, existing FieldRowView/MaskedFieldView/URIRowView; keep secure copy callbacks and bounded reveal. No glass on content. |
| `Vault/Detail/SSHKeyDetailView.swift` | VStack | Grouped Form/Section/LabeledContent, existing FieldRowView/MaskedFieldView/URIRowView; keep secure copy callbacks and bounded reveal. No glass on content. |
| `Vault/Detail/SecureNoteDetailView.swift` | VStack | Grouped Form/Section/LabeledContent, existing FieldRowView/MaskedFieldView/URIRowView; keep secure copy callbacks and bounded reveal. No glass on content. |
| `Vault/Detail/TemplateDetailSection.swift` | VStack, HStack, Button | Grouped Form/Section/LabeledContent, existing FieldRowView/MaskedFieldView/URIRowView; keep secure copy callbacks and bounded reveal. No glass on content. |

### Edit+Templates+Attachments

| File | Current implementation / inconsistency | Native replacement / migration |
|---|---|---|
| `Vault/Attachments/AttachmentAddViewModel.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Vault/Attachments/AttachmentBatchSheet.swift` | Batch transfer controls; preserve progress/error state and normalize native action placement. ScrollView, VStack, HStack, Button | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |
| `Vault/Attachments/AttachmentBatchViewModel.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Vault/Attachments/AttachmentConfirmSheet.swift` | Attachment confirmation controls; standardize grouped metadata and default/cancel action bar. VStack, HStack, Button, LabeledContent | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |
| `Vault/Attachments/AttachmentRowViewModel.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Vault/Edit/CardEditForm.swift` | ScrollView, VStack | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |
| `Vault/Edit/CustomFieldsEditSection.swift` | VStack, HStack, TextField, Toggle, Button | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |
| `Vault/Edit/EditFieldRow.swift` | Custom edit row wrapper; replace layout with persistent LabeledContent and native field controls. VStack, HStack, TextField, SecureField, TextEditor, Button | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |
| `Vault/Edit/IdentityEditForm.swift` | ScrollView, VStack | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |
| `Vault/Edit/ItemEditView.swift` | Edit sheet composes field sections and save/cancel actions; move action styling to one bottom bar. VStack, HStack, TextField, Picker, Button | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |
| `Vault/Edit/ItemEditViewModel.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Vault/Edit/ItemMetadataEditSection.swift` | VStack, TextField, Picker, Toggle, Button | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |
| `Vault/Edit/LoginEditForm.swift` | ScrollView, VStack, HStack, Picker, Button | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |
| `Vault/Edit/SSHKeyEditForm.swift` | ScrollView, VStack, HStack | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |
| `Vault/Edit/SecureNoteEditForm.swift` | ScrollView, VStack | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |
| `Vault/Edit/TemplateEditSection.swift` | HStack, Picker, Toggle, DatePicker | Grouped Form sections with LabeledTextInput, SecretInput, NotesInput, native Picker/Toggle/DatePicker, NativeAttachmentRow; BottomActionBar for save/cancel. Preserve attachment transaction and protected preview callbacks. |

### Settings

| File | Current implementation / inconsistency | Native replacement / migration |
|---|---|---|
| `Settings/BiometricUnlockToggle.swift` | VStack, Toggle | Retain grouped Form and native TabView; normalize Picker/Toggle labels, footers, errors and tokenized window sizing. Preserve all settings bindings. |
| `Settings/BiometricUnlockToggleViewModel.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Settings/SettingsSyncViewModel.swift` | VStack, HStack, TextField, Picker, Toggle, Button | Retain grouped Form and native TabView; normalize Picker/Toggle labels, footers, errors and tokenized window sizing. Preserve all settings bindings. |
| `Settings/SettingsView.swift` | Grouped forms already native; fixed dimensions and heterogeneous subsection controls need token and label consistency. Form, Picker, Toggle, Button | Retain grouped Form and native TabView; normalize Picker/Toggle labels, footers, errors and tokenized window sizing. Preserve all settings bindings. |

### Send/Sharing/Generator/Credential Exchange

| File | Current implementation / inconsistency | Native replacement / migration |
|---|---|---|
| `Vault/CredentialExchangeView.swift` | Credential exchange capability/status controls; keep native system authorization and readable notices. VStack, HStack, Form, List, Picker, Toggle, Button, LabeledContent, ContentUnavailableView | Grouped Form for options; native Picker/Toggle and SecretInput; system sheets/confirmation dialogs and BottomActionBar. Preserve capability gating and protected export/import. |
| `Vault/Edit/PasswordGeneratorView.swift` | Generator options and floating actions; keep glass only for actions, native grouped controls for options. VStack, HStack, TextField, Picker, Toggle, Button | Grouped Form for options; native Picker/Toggle and SecretInput; system sheets/confirmation dialogs and BottomActionBar. Preserve capability gating and protected export/import. |
| `Vault/Edit/PasswordGeneratorViewModel.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Vault/SharingSheets.swift` | Sharing and Send forms differ in layout/action grouping; standardize sections and sheet action bars. ScrollView, VStack, HStack, Form, TextField, SecureField, TextEditor, Picker, Toggle, DatePicker, Button | Grouped Form for options; native Picker/Toggle and SecretInput; system sheets/confirmation dialogs and BottomActionBar. Preserve capability gating and protected export/import. |

### Foundation

| File | Current implementation / inconsistency | Native replacement / migration |
|---|---|---|
| `AccessibilityIdentifiers.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Components/AttachmentIconService.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Components/CardBackground.swift` | RoundedRectangle, VStack, cardBackground | Reuse shared native components; retain nonvisual service behavior and accessibility identifiers. |
| `Components/EmbeddedTouchIDView.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Components/FaviconView.swift` |  | Reuse shared native components; retain nonvisual service behavior and accessibility identifiers. |
| `Components/FieldRowView.swift` | VStack, HStack, Button | Reuse shared native components; retain nonvisual service behavior and accessibility identifiers. |
| `Components/MaskedFieldView.swift` | HStack, Button | Reuse shared native components; retain nonvisual service behavior and accessibility identifiers. |
| `Components/NativeContentControls.swift` | VStack, HStack, Form, Button, ContentUnavailableView | Reuse shared native components; retain nonvisual service behavior and accessibility identifiers. |
| `Components/NativeControlLogic.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Components/NativeInputControls.swift` | VStack, HStack, Form, TextField, SecureField, TextEditor, Picker, Toggle, DatePicker, Button, LabeledContent | Reuse shared native components; retain nonvisual service behavior and accessibility identifiers. |
| `Components/OptionKeyMonitor.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `Components/URIRowView.swift` | VStack, Button | Reuse shared native components; retain nonvisual service behavior and accessibility identifiers. |
| `Components/VerticalLabeledContentStyle.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `ContrastAwareOpacity.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `DesignSystem.swift` | RoundedRectangle, glassEffect | Reuse shared native components; retain nonvisual service behavior and accessibility identifiers. |
| `OptionalAnimation.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |
| `TempFileManaging.swift` | Nonvisual state, policy, service, identifiers, or formatting; no control replacement | Retain logic; migration group owns binding/integration checks. No visual rewrite required. |

