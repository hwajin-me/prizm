# Remaining UI integration (rest worker)

Implemented in the assigned view scope:
- Grouped Settings forms, content fitting Settings sizing, visibility helper footer, signed iCloud entitlement availability, server DisclosureGroup with read-only values when signed in.
- Grouped sharing/Send forms, native dates/counts, submission date validation; Send success panel with Copy and ShareLink.
- Selected export counts for logins, cards, secure notes and skipped passkeys, identities, SSH keys and attachments.
- Native generator length stepper, labeled slider, strength estimate, timed concealed preview, concealed clipboard marker.
- Codes list countdown, click-to-copy, context copy; existing native empty state retained.
- Detail collection tags and optional native favorite toggle; existing native Edit pickers/toggles retained.

Parent-owned call sites still required (not edited by this worker):
1. In VaultBrowserView's CreateSendSheet call, supply `createdLink: { viewModel.sends.last?.link }`. The existing async onCreate callback appends the created Send before returning. This enables the new success panel; without the provider the existing dismissal behavior remains.
2. In VaultBrowserView's ItemDetailView call, pass `collections: viewModel.collections` and `onToggleFavorite: { viewModel.toggleFavorite(item: $0) }` before organizations. Confirm the parent's collection property name when integrating. Without these inputs collection tags and the interactive favorite toggle cannot appear.

No app launch or manual appearance/accessibility verification was performed. Content fitting, focus order, VoiceOver, light/dark, Reduce Transparency and Increase Contrast need manual verification by the owner.

Verification: requested xcodebuild test command passed: 753 tests, 0 failures, 0 skipped (xcresult summary). git diff --check passed. Cleanup dry-run found only recent outputs to skip; no deletion, 0 bytes freed.
