- [x] 1 CXF → Draft mapper (logins, TOTP, cards, notes) with fixtures; passkeys remain explicitly listed as pending
- [x] 2 VaultItem → CXF mapper for export; secrets stay in memory only; skipped attachments/passkeys are counted
- [x] 3 Import review UI (select items, target folder/org/collections, duplicate detection by normalized host + username)
- [x] 4 Export flow (choose items, system approval, progress, typed errors, offline/lock guards)
- [ ] 5 Signed live test with Apple Passwords in both directions (manual checklist)
  - Enable the signed credential-provider extension and verify system activity registration.
  - Transfer login/TOTP, card and note fixtures from Apple Passwords; verify duplicate badges and destination.
  - Confirm pending passkeys remain available in Apple Passwords.
  - Export selected supported items to Apple Passwords and verify receiver storage, not merely system handoff.
  - Exercise user cancellation, unavailable registration, offline read-only, and vault locking during approval.
  - Inspect the import/export sheets with VoiceOver; actual visual/accessibility runtime verification remains pending.

Automated verification: the requested unsigned macOS `xcodebuild test` command succeeded.
The test-first failing run was not captured; signed exchange cannot be established by unsigned tests.

- [x] Export request explicitly identifies us.myong.vaultpass.credential-provider. Existing App/VaultPassApp.swift import-activity routing handles UUID and string tokens; inspected without modification. Signed registration remains unverified.
