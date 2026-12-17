import Foundation
import Observation

/// The save sheet for a login sent from Safari: a new login, or an update of a matching
/// login the user picks. Saving goes through the normal create/edit use cases, so an
/// update moves the previous password to password history like any other edit.
///
/// Security: the password is held only until the sheet finishes, is discarded on cancel,
/// lock or timeout (`discard()`), is never logged and is shown only on request. A re-prompt
/// login needs the master password before it can be updated.
@MainActor @Observable
final class SafariSaveLoginViewModel: Identifiable {
    enum Target: Hashable { case new, update(String) }

    let id = UUID()
    let origin: String
    let insecure: Bool
    let generated: Bool
    let candidates: [VaultItem]
    var target: Target
    var name: String
    var username: String
    var masterPassword = ""
    var revealPassword = false
    private(set) var password: String
    private(set) var error: String?
    private(set) var isSaving = false
    private(set) var isFinished = false
    @ObservationIgnored var onFinish: (() -> Void)?

    @ObservationIgnored private let create: any CreateVaultItemUseCase
    @ObservationIgnored private let edit: any EditVaultItemUseCase
    @ObservationIgnored private let verifyPassword: @MainActor (Data) async throws -> Void
    @ObservationIgnored private let isWritable: @MainActor () async -> Bool
    @ObservationIgnored private let isCurrent: @MainActor () async -> Bool
    @ObservationIgnored private let copy: @MainActor (String) -> Void
    /// Records "Never for This Site"; set only for automatic prompts (a submitted form).
    @ObservationIgnored private let never: (@MainActor () -> Void)?
    /// The automatic prompt offers "Never for This Site"; the user's own Save Login does not.
    var offersNever: Bool { never != nil }

    init(origin: String, username: String, password: String, generated: Bool, candidates: [VaultItem],
         create: any CreateVaultItemUseCase, edit: any EditVaultItemUseCase,
         verifyPassword: @escaping @MainActor (Data) async throws -> Void,
         isWritable: @escaping @MainActor () async -> Bool, isCurrent: @escaping @MainActor () async -> Bool,
         copy: @escaping @MainActor (String) -> Void = { SecretClipboard.shared.copy($0) },
         neverForThisSite: (@MainActor () -> Void)? = nil) {
        self.never = neverForThisSite
        self.origin = origin
        self.insecure = origin.lowercased().hasPrefix("http:")
        self.generated = generated
        self.candidates = candidates
        self.username = username
        self.password = password
        self.name = SafariSavePolicy.suggestedName(origin: origin)
        switch SafariSavePolicy.decision(candidates, username: username, password: password) {
        case .saveNew: self.target = .new
        case .update(let id), .unchanged(let id): self.target = .update(id)
        }
        self.create = create
        self.edit = edit
        self.verifyPassword = verifyPassword
        self.isWritable = isWritable
        self.isCurrent = isCurrent
        self.copy = copy
    }

    var targetItem: VaultItem? {
        guard case .update(let id) = target else { return nil }
        return candidates.first { $0.id == id }
    }
    var changes: [SafariSavePolicy.Change] {
        targetItem.map { SafariSavePolicy.changes(to: $0, username: username, password: password) } ?? []
    }
    var needsMasterPassword: Bool { (targetItem?.reprompt ?? 0) != 0 }
    var canSave: Bool {
        guard !isSaving, !isFinished, !password.isEmpty else { return false }
        if needsMasterPassword && masterPassword.isEmpty { return false }
        return target == .new ? !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty : !changes.isEmpty
    }

    func save() async {
        guard canSave else { return }
        isSaving = true
        error = nil
        defer { isSaving = false }
        do {
            guard await isCurrent() else {
                // Locked or switched accounts meanwhile: nothing may be saved into another session.
                error = "VaultPass locked or changed accounts. Nothing was saved."
                return discard()
            }
            guard await isWritable() else { throw VaultAccessError.readOnly }
            if needsMasterPassword {
                var bytes = Data(masterPassword.utf8)
                masterPassword = ""
                defer { bytes.wipe() }
                try await verifyPassword(bytes)
            }
            if let item = targetItem {
                _ = try await edit.execute(draft: updatedDraft(item))
            } else {
                _ = try await create.execute(draft: newDraft())
            }
            finish()
        } catch {
            self.error = (error as? LocalizedError)?.errorDescription ?? "Could not save this login. Try again."
        }
    }

    func cancel() { finish() }

    /// The site goes on the "never" list (automatic prompts only), and nothing is saved.
    func neverForThisSite() {
        guard let never, !isFinished else { return }
        never()
        finish()
    }

    /// For a generated password the page could not take: the user pastes it in. Goes through
    /// the app's clipboard owner, which marks it concealed and clears it per the user's policy.
    func copyPassword() {
        guard !password.isEmpty else { return }
        copy(password)
    }

    /// Drops every credential the sheet holds; the sheet can no longer save.
    func discard() {
        password = ""
        masterPassword = ""
        revealPassword = false
        isFinished = true
    }

    private func finish() {
        discard()
        onFinish?()
    }

    func newDraft() -> DraftVaultItem {
        var draft = DraftVaultItem.blank(type: .login)
        draft.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if case .login(var login) = draft.content {
            let typed = username.trimmingCharacters(in: .whitespacesAndNewlines)
            login.username = typed.isEmpty ? nil : typed
            login.password = password
            // The tab's origin from Safari, never a URL taken from the page.
            login.uris = [DraftLoginURI(uri: origin, matchType: nil)]
            draft.content = .login(login)
        }
        return draft
    }

    func updatedDraft(_ item: VaultItem) -> DraftVaultItem {
        var draft = DraftVaultItem(item)
        if case .login(var login) = draft.content {
            for change in changes {
                switch change {
                case .username(_, let to): login.username = to
                case .password: login.password = password
                }
            }
            draft.content = .login(login)
        }
        return draft
    }
}
