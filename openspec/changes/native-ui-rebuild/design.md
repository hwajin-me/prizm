# Native foundation design

Use native controls inside grouped Form/List sections. Labels are persistent; prompts contain examples, not labels. Validation appears after editing or submission and includes readable text. The parent provides validation and strength scores; the foundation never implements password entropy or stores secrets.

Glass is limited to the navigation/control layer. BottomActionBar reuses FloatingActionStyle, which falls back to bordered buttons for Reduce Transparency or Increase Contrast. AuthCardSurface now uses an opaque system surface: it encloses fields, so glass there violates the content rule. No bespoke row background is introduced. Existing CardBackground is compatibility-only until detail migration removes it.

Controls inherit semantic fonts, locale-aware dates, system focus rings, keyboard traversal and multiline sizing. Actions are real buttons, visible to keyboard and VoiceOver even without hovering. Context menus supplement buttons. Copy callbacks retain the app's secure clipboard policy. URI opening continues through URIRowView's classified link policy. Attachment actions are callbacks: this kit neither reads documents nor creates preview files. ItemIcon composes FaviconView without creating another loader.

SecretInput masks by default, clears reveal on scene inactivity/disappearance and after the configured timeout. Existing MaskedFieldView remains the detail secret policy implementation. No custom animation is added, so Reduce Motion needs no extra transition. Tags use a system quaternary background and a real remove button, not tap gestures. Feedback includes a symbol and text, never color alone.

## Reusable API
- LabeledTextInput(title:text:example:error:submitted:)
- SecretInput(title:text:strength:generate:)
- NotesInput(title:text:)
- NativeSelection<Value>(title:selection:options:radio:)
- NativeToggle(title:isOn:switchStyle:), NativeDateInput(title:date:)
- FieldRowView(label:value:itemId:isMasked:isMultiLine:url:onCopy:) (existing, extended)
- MaskedFieldView(label:value:itemId:), URIRowView(uri:itemId:onCopy:opener:) (existing)
- ItemTag(title:remove:), ItemIcon(symbol:attachment:favicon:size:)
- NativeAttachmentRow(name:bytes:symbol:progress:quickLook:save:remove:)
- NativeSectionHeader(title:), NativeSectionFooter(text:)
- InlineNotice(message:isError:), NativeEmptyState(title:symbol:message:)
- BottomActionBar(primaryTitle:enabled:cancel:perform:)

## Verification
Logic tests cover validation disclosure, externally scored strength mapping, file-size formatting and action labels. Light/dark interactive preview galleries cover the new inputs/content controls. Screen migration must additionally check keyboard-only traversal, VoiceOver labels, large text, light/dark, Increase Contrast, Reduce Transparency, Reduce Motion, empty/error/loading states and sheet Return/Escape behavior. Do not claim rendered accessibility validation from unit tests.

### Window chrome correction

Main and Settings scenes use hidden title bars; authentication backgrounds alone
ignore the safe area. Vault and Settings retain native safe-area layout for controls,
remove title text and hide the toolbar background with a soft top scroll edge.
Settings uses a NavigationSplitView rather than a tab strip. Template categories
belong to Types, never the Trash header.

AppKit exception: the shared VaultPassWindowChrome bridge sets the titlebar separator
and background dragging on attached scene/sheet windows. SwiftUI exposes no view
modifier for these NSWindow properties; the same configuration is exercised by
WindowChromeTests. Opt-in VAULTPASS_RENDER_DIR captures real offscreen theme frames;
it cannot validate active glass compositing, hover states, or live scrolling.
