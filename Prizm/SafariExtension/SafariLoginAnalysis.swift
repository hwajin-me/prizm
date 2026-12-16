import Foundation

/// Save Login and the password generator: which boxes are new, confirmation or current
/// passwords, which form the user typed into, and where a generated password goes.
nonisolated extension SafariPageAnalysis {

    enum PasswordRole: Equatable, Sendable { case current, new, confirm }

    private static let confirmRole = Pattern(#"confirm|repeat|retype|re.?enter|again|verify|확인|재입력|다시|確認|再入力|もう一度|确认|再次|wiederhol|bestätig|confirmer|confirmation|répéte|repetir|repit|repet|confirmar|confirme|conferma|ripeti"#)
    private static let currentRole = Pattern(#"current|\bold\b|\bold.?pass|old_pass|existing|현재|기존|現在|古い|当前|原密码|旧密码|aktuell|\balt(?:es)?\b|actuel|ancien|actual|atual|attuale|vecchia"#)
    private static let newRole = Pattern(#"\bnew|new.?pass|create|choose|set.?password|sign.?up|register|새|신규|新しい|新規|新|\bneu|nouveau|nuev[oa]|crear|crie|\bnov[ao]\b|nuova"#)

    /// Role of a password box from its autocomplete tokens and hints (en/ko/ja/zh/de/fr/es/pt/it).
    static func passwordRole(autocomplete: String, hint: String) -> PasswordRole? {
        let tokens = autocomplete.lowercased().split(whereSeparator: \.isWhitespace).map(String.init)
        let text = normalized(hint)
        if tokens.contains("current-password") { return .current }
        if tokens.contains("new-password") { return confirmRole.test(text) ? .confirm : .new }
        if currentRole.test(text) { return .current }
        if confirmRole.test(text) { return .confirm }
        if newRole.test(text) { return .new }
        return nil
    }

    struct PasswordForm: Equatable, Sendable {
        let form: Int?
        var passwords: [(field: SafariFieldSnapshot, role: PasswordRole?)] = []
        var user: SafariFieldSnapshot?
        var visible = false

        static func == (a: Self, b: Self) -> Bool {
            a.form == b.form && a.user == b.user && a.visible == b.visible
                && a.passwords.map(\.field) == b.passwords.map(\.field) && a.passwords.map(\.role) == b.passwords.map(\.role)
        }
    }

    /// Every usable password box with its form and role, and the form's username box. Masked
    /// boxes for something else (security codes, ID numbers, PINs) are no passwords.
    static func passwordForms(_ snapshot: SafariPageSnapshot) -> [PasswordForm] {
        var order: [Int?] = []
        var forms: [Int?: PasswordForm] = [:]
        let roles: [String: PasswordRole] = ["current-password": .current, "new-password": .new, "confirm-password": .confirm]
        for match in matches(snapshot) where match.field.tag == "input" {
            let field = match.field
            if forms[field.form] == nil { order.append(field.form); forms[field.form] = PasswordForm(form: field.form) }
            if field.type == "password" {
                guard let role = match.role.flatMap({ roles[$0] }) else { continue }
                forms[field.form]?.passwords.append((field: field, role: PasswordRole?.some(role)))
                if inView(field.rect, viewport: snapshot.viewport) { forms[field.form]?.visible = true }
            } else if forms[field.form]?.user == nil, ["text", "email", "tel", ""].contains(field.type),
                      ["username", "email"].contains(match.role ?? "") {
                forms[field.form]?.user = field
            }
        }
        return order.compactMap { forms[$0] }.filter { !$0.passwords.isEmpty }
    }

    struct NewPasswordForm: Equatable, Sendable {
        let boxes: [SafariFieldSnapshot]
        let user: SafariFieldSnapshot?
    }

    /// The new-password boxes of one form. Unlabeled pairs count as new + confirmation; a lone
    /// unlabeled box is a sign-in box and is never chosen.
    static func newPasswordForm(_ snapshot: SafariPageSnapshot) -> NewPasswordForm? {
        var chosen: NewPasswordForm?
        var best = 0
        for entry in passwordForms(snapshot) {
            var boxes = entry.passwords.filter { $0.role == .new || $0.role == .confirm }.map(\.field)
            if boxes.isEmpty {
                let unknown = entry.passwords.filter { $0.role == nil }.map(\.field)
                if unknown.count >= 2 && !entry.passwords.contains(where: { $0.role == .current }) { boxes = Array(unknown.prefix(2)) }
                else if unknown.count == 2 && entry.passwords.count == 3 { boxes = unknown }
            }
            let score = boxes.count * 2 + (entry.visible ? 1 : 0)
            if !boxes.isEmpty && score > best { chosen = NewPasswordForm(boxes: boxes, user: entry.user); best = score }
        }
        return chosen
    }

    struct SignupInfo: Equatable, Sendable {
        var minLength: Int?
        var maxLength: Int?
        var rules: String?
    }

    /// What the page asks of a new password: minlength/maxlength and `passwordrules`.
    static func signupInfo(_ snapshot: SafariPageSnapshot) -> SignupInfo? {
        guard let form = newPasswordForm(snapshot) else { return nil }
        var info = SignupInfo()
        for box in form.boxes {
            if let min = box.minLength { info.minLength = Swift.max(info.minLength ?? 0, min) }
            if let max = box.maxLength { info.maxLength = Swift.min(info.maxLength ?? max, max) }
            if info.rules == nil, !box.passwordRules.isEmpty { info.rules = String(box.passwordRules.prefix(512)) }
        }
        info.minLength = info.minLength.map { Swift.min($0, 1024) }
        info.maxLength = info.maxLength.map { Swift.min($0, 1024) }
        return info
    }

    /// A generated password for the new and confirmation boxes of one form, never a
    /// current-password box; nil unless it fits every box.
    static func newPasswordPlan(_ password: String, snapshot: SafariPageSnapshot) -> (assignments: [SafariFillCommand.Assignment], user: SafariFieldSnapshot?)? {
        guard !password.isEmpty, let form = newPasswordForm(snapshot) else { return nil }
        guard !form.boxes.contains(where: { ($0.maxLength ?? Int.max) < password.count }) else { return nil }
        return (form.boxes.map { .init(element: $0.element, value: password) }, form.user)
    }

    enum LoginReadError: Error, Equatable, Sendable { case empty, mismatch, tooLong }

    /// Which elements Save Login reads: the visible form whose password box holds a value,
    /// preferring the focused form. Values are read only after this choice, on the user's click.
    struct LoginRead: Equatable, Sendable {
        let user: SafariFieldSnapshot?
        let passwords: [SafariFieldSnapshot]
        let roles: [PasswordRole?]

        /// `user` first (when present), then `passwords`.
        var elements: [Int] { (user.map { [$0.element] } ?? []) + passwords.map(\.element) }

        /// On a change-password form the new password is saved; a confirmation that differs,
        /// or two unlabeled boxes with different values, is refused, not guessed.
        func evaluate(_ values: [String]) -> Result<(username: String, password: String), LoginReadError> {
            guard values.count == elements.count else { return .failure(.empty) }
            let username = user == nil ? "" : values[0].trimmingCharacters(in: .whitespacesAndNewlines)
            let typed = Array(values.dropFirst(user == nil ? 0 : 1))
            let filled = zip(typed, roles).filter { !$0.0.isEmpty }
            guard !filled.isEmpty else { return .failure(.empty) }
            let fresh = filled.filter { $0.1 == .new || $0.1 == .confirm }.map(\.0)
            let candidates: [String]
            if !fresh.isEmpty { candidates = fresh }
            else {
                let notCurrent = filled.filter { $0.1 != .current }.map(\.0)
                candidates = notCurrent.isEmpty ? filled.map(\.0) : notCurrent
            }
            guard Set(candidates).count == 1, let password = candidates.first else { return .failure(.mismatch) }
            guard password.count <= SafariSavePolicy.maxPassword, username.count <= SafariSavePolicy.maxUsername else { return .failure(.tooLong) }
            return .success((username, password))
        }
    }

    static func loginRead(_ snapshot: SafariPageSnapshot) -> LoginRead? {
        let focused = snapshot.focusedField
        var chosen: PasswordForm?
        var best = -1
        for entry in passwordForms(snapshot) where entry.passwords.contains(where: { $0.field.hasValue }) {
            let holdsFocus = entry.passwords.contains { $0.field.element == focused }
                || (entry.form != nil && snapshot.fields.contains { $0.element == focused && $0.form == entry.form })
            let score = (holdsFocus ? 4 : 0) + (entry.visible ? 2 : 0) + (entry.user?.hasValue == true ? 1 : 0)
            if score > best { chosen = entry; best = score }
        }
        guard let chosen else { return nil }
        let filled = chosen.passwords.filter { $0.field.hasValue }
        return LoginRead(user: chosen.user, passwords: filled.map(\.field), roles: filled.map(\.role))
    }
}
