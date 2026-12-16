import Foundation

/// Providers whose own sign-in pages Prizm may continue automatically after the user clicks
/// "Sign in with <provider> — <username>" in the Safari popover. Compiled into the app (policy:
/// `SafariSignInFlows`) and the Safari extension (driver), so both use one list.
///
/// Security goal: a credential for the linked provider login is released only to a page whose
/// Safari-reported top-level origin is EXACTLY one of these HTTPS origins. Exact string
/// membership rejects look-alikes (accounts.google.com.evil.test, accounts-google.com, other
/// ports, http, upper-case or punycode spellings) without any suffix logic.
nonisolated enum SafariSignInProvider: String, CaseIterable, Sendable {
    case google, apple, microsoft, github, facebook, kakao, naver, line

    var origins: Set<String> {
        switch self {
        case .google: ["https://accounts.google.com"]
        case .apple: ["https://appleid.apple.com"]
        case .microsoft: ["https://login.microsoftonline.com", "https://login.live.com", "https://login.microsoft.com"]
        case .github: ["https://github.com"]
        case .facebook: ["https://www.facebook.com", "https://m.facebook.com"]
        case .kakao: ["https://accounts.kakao.com", "https://kauth.kakao.com"]
        case .naver: ["https://nid.naver.com"]
        case .line: ["https://access.line.me"]
        }
    }

    /// Apple's web form is served from a cross-origin frame (and Safari may offer its own
    /// system sheet instead). Prizm fills top frames only, so for Apple it presses the site's
    /// button and hands over; no Apple credential is ever released.
    var fillsCredentials: Bool { self != .apple }

    var name: String {
        switch self {
        case .google: "Google"
        case .apple: "Apple"
        case .microsoft: "Microsoft"
        case .github: "GitHub"
        case .facebook: "Facebook"
        case .kakao: "Kakao"
        case .naver: "NAVER"
        case .line: "LINE"
        }
    }

    /// How the provider's name appears on a site's button (Latin script as whole words).
    var words: [String] {
        switch self {
        case .google: ["google", "구글", "グーグル"]
        case .apple: ["apple", "애플", "アップル"]
        case .microsoft: ["microsoft", "마이크로소프트", "マイクロソフト"]
        case .github: ["github", "깃허브"]
        case .facebook: ["facebook", "페이스북", "フェイスブック"]
        case .kakao: ["kakao", "카카오"]
        case .naver: ["naver", "네이버"]
        case .line: ["line"]
        }
    }

    /// Phrases naming the provider that are not a sign-in (payments, sharing, repositories).
    var exclude: [String] {
        switch self {
        case .google: ["google pay", "google play", "google maps", "google calendar", "google drive"]
        case .apple: ["apple pay", "apple music", "apple tv", "app store", "apple watch"]
        case .microsoft: ["microsoft store", "microsoft edge"]
        case .github: ["star", "fork", "sponsor", "view on github", "github repository"]
        case .facebook: ["share", "like", "follow", "messenger", "공유", "シェア"]
        case .kakao: ["kakaopay", "카카오페이", "카카오톡 공유", "채널 추가", "kakao channel"]
        case .naver: ["네이버페이", "naver pay", "네이버 블로그", "naver blog"]
        case .line: ["line pay", "line official", "友だち追加", "add friend"]
        }
    }

    /// Class names and ids that provider SDKs put on their buttons. `data-provider` /
    /// `data-social` equal to the raw value counts too.
    var markers: Set<String> {
        switch self {
        case .google: ["abcRioButton", "google-signin", "btn-google", "gsi-material-button"]
        case .apple: ["appleid-signin", "signin-with-apple-button", "btn-apple"]
        case .microsoft: ["btn-microsoft"]
        case .github: ["btn-github"]
        case .facebook: ["btn-facebook"]
        case .kakao: ["btn-kakao", "kakao-login"]
        case .naver: ["naverIdLogin", "naverIdLogin_loginButton", "btn-naver"]
        case .line: ["btn-line"]
        }
    }

    /// Origins of the provider's own button frames (Google Identity Services, Facebook).
    var frameOrigins: Set<String> {
        switch self {
        case .google: ["https://accounts.google.com"]
        case .apple: ["https://appleid.apple.com"]
        case .facebook: ["https://www.facebook.com"]
        default: []
        }
    }

    static func forOrigin(_ origin: String) -> SafariSignInProvider? {
        allCases.first { $0.origins.contains(origin) }
    }
}

/// Steps on the provider's pages. Each may be used at most once per flow: retrying a rejected
/// password risks locking the account, so a repeated request is refused.
nonisolated enum SafariSignInStep: String, CaseIterable, Sendable {
    case account, username, password, otp
}

/// What a provider page asks for. Everything except the four step states is a stop.
nonisolated enum SafariSignInPageState: String, Sendable {
    case consent, captcha, passkey, approval, error, change, password, otp, sms, username, chooser, unknown

    var step: SafariSignInStep? {
        switch self {
        case .chooser: .account
        case .username: .username
        case .password: .password
        case .otp: .otp
        default: nil
        }
    }
}

nonisolated struct SafariSignInView: Equatable, Sendable {
    let state: SafariSignInPageState
    /// Changes when the page moves on: state, path, field shape and account tiles.
    let signature: String
}

/// Result of looking for the provider's button on the starting site.
nonisolated enum SafariSignInButton: Equatable, Sendable {
    case press(Int)
    case ambiguous, none, signup, foreign, frame
}

/// What to do for one released step, planned on one snapshot. Values live only in the plan.
nonisolated enum SafariSignInPlan: Equatable, Sendable {
    case fill([SafariFillCommand.Assignment], press: Int)
    case press(Int)
    /// A reason code for `SafariSignInMessages`.
    case stop(String)
}

/// Pure sign-in rules on page snapshots: no page script decides anything.
nonisolated enum SafariSignInRules {
    /// More candidates than this are ambiguous anyway.
    static let candidateLimit = 40

    // MARK: Vocabulary (lower case, NFKC): en, ko, ja, de, fr, es, it, pt, nl.

    static let signIn = ["sign in", "sign-in", "signin", "log in", "log-in", "login", "continue with", "connect with", "sign on",
                         "로그인", "계속하기", "으로 계속", "로 계속", "시작하기",
                         "ログイン", "サインイン", "で続ける", "で続行", "でつづける",
                         "anmelden", "einloggen", "weiter mit", "fortfahren mit",
                         "se connecter", "connexion", "continuer avec",
                         "iniciar sesión", "inicia sesión", "continuar con", "acceder con", "ingresar con",
                         "accedi", "continua con", "entrar com", "continuar com", "fazer login", "iniciar sessão",
                         "inloggen", "aanmelden", "doorgaan met"]
    static let signUp = ["sign up", "sign-up", "signup", "register", "create account", "create an account", "join",
                         "회원가입", "가입", "新規登録", "登録", "アカウント作成",
                         "registrieren", "konto erstellen", "s'inscrire", "inscription", "créer un compte",
                         "registrarse", "regístrate", "crear cuenta", "crear una cuenta", "registrati", "crea account", "crea un account",
                         "cadastre", "cadastrar", "criar conta", "registre-se", "registreren", "account aanmaken"]
    static let next = ["next", "continue", "sign in", "log in", "login", "verify", "submit",
                       "다음", "계속", "로그인", "확인", "次へ", "続行", "ログイン", "サインイン", "確認",
                       "weiter", "anmelden", "bestätigen", "suivant", "continuer", "se connecter", "valider", "vérifier",
                       "siguiente", "continuar", "iniciar sesión", "verificar", "avanti", "continua", "accedi", "verifica",
                       "avançar", "próximo", "entrar", "volgende", "doorgaan", "inloggen", "verifiëren"]
    static let avoid = ["forgot", "reset", "trouble", "help", "another way", "try another", "passkey", "security key", "qr code",
                        "magic link", "email me", "send code", "text me", "cancel", "back",
                        "찾기", "잊", "다른 방법", "취소", "忘れ", "別の方法", "キャンセル",
                        "vergessen", "abbrechen", "oublié", "annuler", "olvidaste", "cancelar", "dimenticat", "annulla",
                        "esqueceu", "vergeten", "annuleren"]
    static let another = ["use another account", "use a different account", "another account", "different account", "add account",
                          "다른 계정", "別のアカウント", "anderes konto", "autre compte", "otra cuenta", "altro account",
                          "outra conta", "ander account"]
    static let consent = ["wants to access", "wants access", "would like to access", "will allow", "allow access", "grant access",
                          "is requesting", "will share", "will receive", "wants to use your", "authorize",
                          "액세스하려고", "권한", "공유합니다", "제공합니다", "동의하고 계속",
                          "アクセスをリクエスト", "にアクセス", "共有します", "許可",
                          "möchte auf", "zugriff", "souhaite accéder", "partagera", "quiere acceder", "compartirá",
                          "vuole accedere", "condividerà", "quer acessar", "compartilhará", "wil toegang"]
    /// Approval wording: never pressed by Prizm, in any step.
    static let grant = ["allow", "authorize", "authorise", "accept", "approve", "grant", "agree", "consent", "continue as", "trust",
                        "허용", "동의", "승인", "수락", "許可", "同意", "承認", "承諾",
                        "zulassen", "erlauben", "autorisieren", "akzeptieren", "zustimmen", "genehmigen",
                        "autoriser", "accepter", "approuver", "j'accepte", "permitir", "autorizar", "aceptar", "aprobar",
                        "consenti", "autorizza", "accetta", "approva", "aceitar", "aprovar",
                        "toestaan", "autoriseren", "accepteren", "goedkeuren", "akkoord"]
    /// Buttons that confirm a consent screen besides explicit approval wording.
    static let proceed = ["continue", "confirm", "계속", "続行", "weiter", "continuer", "continuar", "continua", "doorgaan"]
    static let passkey = ["passkey", "security key", "use your phone or tablet", "touch id", "face id", "windows hello",
                          "패스키", "보안 키", "パスキー", "セキュリティ キー", "セキュリティキー", "sicherheitsschlüssel",
                          "clé de sécurité", "llave de seguridad", "chiave di sicurezza", "chave de segurança", "beveiligingssleutel"]
    static let approval = ["check your phone", "approve sign in", "approve the sign-in", "approve the request", "tap yes",
                           "open the authenticator app", "confirm it's you",
                           "휴대전화를 확인", "휴대폰을 확인", "로그인 요청을 승인", "スマートフォンを確認", "サインイン要求を承認",
                           "handy prüfen", "vérifiez votre téléphone", "revisa tu teléfono", "controlla il telefono",
                           "verifique seu telefone", "controleer je telefoon"]
    static let authenticator = ["authenticator", "authentication app", "인증 앱", "otp 앱", "인증기", "認証アプリ", "authentifizierungs",
                                "application d'authentification", "aplicación de autenticación", "app di autenticazione",
                                "aplicativo autenticador", "authenticatie-app", "two-factor app", "2fa app", "totp"]
    static let sms = ["text message", "sms", "sent a code", "sent to your phone", "we sent", "emailed", "문자", "메시지로",
                      "ショートメッセージ", "メールで", "per sms", "par sms", "por sms", "via sms", "por correo"]
    static let change = ["change your password", "change password", "update your password", "create a new password", "new password",
                         "비밀번호 변경", "새 비밀번호", "パスワードを変更", "新しいパスワード", "passwort ändern", "neues passwort",
                         "changer votre mot de passe", "nouveau mot de passe", "cambiar contraseña", "nueva contraseña",
                         "cambia password", "nuova password", "alterar senha", "nova senha", "wachtwoord wijzigen", "nieuw wachtwoord"]
    static let captcha = ["captcha", "type the text you hear or see", "자동입력 방지", "画像認証", "i'm not a robot"]
    /// Visible error wording (the snapshot carries text, not alert roles).
    static let errors = ["wrong password", "incorrect password", "password is incorrect", "password was incorrect",
                         "incorrect username or password", "couldn't find your", "could not find your", "doesn't exist",
                         "account or password is incorrect", "enter a valid", "too many attempts", "try again later",
                         "잘못된 비밀번호", "비밀번호가 잘못", "비밀번호가 올바르지", "찾을 수 없습니다", "잠시 후 다시",
                         "パスワードが正しくありません", "パスワードが間違って", "見つかりません", "しばらくしてから",
                         "falsches passwort", "passwort ist falsch", "mot de passe incorrect", "contraseña incorrecta",
                         "password errata", "password non corretta", "senha incorreta", "wachtwoord is onjuist", "onjuist wachtwoord"]
    static let adMarkers = ["advert", "sponsor", "google_ads", "div-gpt-ad", "adsbygoogle"]

    // MARK: Text

    static func normal(_ text: String) -> String {
        let folded = text.precomposedStringWithCompatibilityMapping.lowercased()
            .replacingOccurrences(of: "\u{2019}", with: "'").replacingOccurrences(of: "\u{2018}", with: "'")
        return folded.split(whereSeparator: \.isWhitespace).joined(separator: " ")
    }

    /// Latin phrases as whole words ("line" never matches "online"); other scripts as
    /// substrings, since they do not separate words with spaces. `text` must be `normal`.
    static func has(_ text: String, _ phrases: [String]) -> Bool {
        phrases.contains { phrase in
            guard phrase.allSatisfy(\.isASCII) else { return text.contains(phrase) }
            var start = text.startIndex
            while let range = text.range(of: phrase, range: start..<text.endIndex) {
                let before = range.lowerBound == text.startIndex ? nil : text[text.index(before: range.lowerBound)]
                let after = range.upperBound == text.endIndex ? nil : text[range.upperBound]
                if !isWordCharacter(before) && !isWordCharacter(after) { return true }
                start = text.index(after: range.lowerBound)
            }
            return false
        }
    }

    private static func isWordCharacter(_ character: Character?) -> Bool {
        guard let character, character.isASCII else { return false }
        return character.isLetter || character.isNumber
    }

    static func emails(_ text: String) -> [String] {
        let pattern = #/[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}/#
        return text.lowercased().matches(of: pattern).map { String($0.output) }
    }

    static func controlLabel(_ control: SafariControlSnapshot) -> String {
        normal([control.ariaLabel, control.title, control.dataProvider, control.text, control.imageAlt].joined(separator: " "))
    }

    // MARK: Visibility

    /// Visible, on the page horizontally, not clipped, not covered, not transparent:
    /// off-canvas, microscopic or covered elements are a known way to make a script act on
    /// something the user cannot see.
    static func usable(_ rect: SafariRect, _ visibility: SafariVisibility, viewport: SafariRect) -> Bool {
        guard visibility.rendered, !visibility.hiddenByStyle, !visibility.clipped, visibility.opacity >= 0.1,
              visibility.visibleRect.width >= 4, visibility.visibleRect.height >= 4,
              rect.maxX > 0, rect.x < viewport.width else { return false }
        return visibility.sampledPoints == 0 || visibility.ownPoints > 0
    }

    static func usable(_ field: SafariFieldSnapshot, in snapshot: SafariPageSnapshot) -> Bool {
        !field.disabled && usable(field.rect, field.visibility, viewport: snapshot.viewport)
    }

    static func usable(_ control: SafariControlSnapshot, in snapshot: SafariPageSnapshot) -> Bool {
        !control.disabled && usable(control.rect, control.visibility, viewport: snapshot.viewport)
    }

    // MARK: The site's provider button

    /// The one confident "Sign in with <provider>" control on the starting site, or why not.
    static func findButton(_ snapshot: SafariPageSnapshot, provider: SafariSignInProvider, siteOrigin: String) -> SafariSignInButton {
        var candidates: [SafariControlSnapshot] = []
        var signups = 0, foreign = 0
        for control in snapshot.controls {
            let label = controlLabel(control)
            if has(label, provider.exclude) { continue }
            let marked = control.dataProvider.lowercased() == provider.rawValue || provider.markers.contains(control.idAttribute)
                || !provider.markers.isDisjoint(with: control.classes)
            guard has(label, provider.words) || marked else { continue }
            guard usable(control, in: snapshot) else { continue }
            let markers = ([control.idAttribute] + control.classes).map { $0.lowercased() }
            if markers.contains(where: { marker in adMarkers.contains { marker.contains($0) } }) { continue }
            let isSignIn = has(label, signIn)
            if has(label, signUp) && !isSignIn { signups += 1; continue }
            // A name alone (an icon labelled "Google", a footer link) is not enough without SDK markup.
            guard isSignIn || marked else { continue }
            guard allowedTarget(control, provider: provider, siteOrigin: siteOrigin) else { foreign += 1; continue }
            candidates.append(control)
            if candidates.count > candidateLimit { return .ambiguous }
        }
        candidates = innermost(candidates)
        if candidates.count > 1 { return .ambiguous }
        if let only = candidates.first { return .press(only.element) }
        let framed = snapshot.frames.contains { provider.frameOrigins.contains($0.srcOrigin) && usable($0.rect, $0.visibility, viewport: snapshot.viewport) }
        if framed { return .frame }
        if foreign > 0 { return .foreign }
        if signups > 0 { return .signup }
        return .none
    }

    /// Same host, the site's own subdomains (www. stripped), or the provider's exact origins.
    /// Anything else (ads, trackers, look-alike hosts) is refused. Script links stay on the page.
    static func allowedTarget(_ control: SafariControlSnapshot, provider: SafariSignInProvider, siteOrigin: String) -> Bool {
        let scheme = control.hrefScheme.lowercased()
        guard !control.hrefHost.isEmpty, ["http", "https"].contains(scheme) else { return true }
        guard let site = URLComponents(string: siteOrigin), let siteHost = site.host?.lowercased() else { return false }
        let host = control.hrefHost.lowercased()
        let sitePort = site.port.map { ":\($0)" } ?? ""
        if scheme == site.scheme && (host == siteHost + sitePort || host == siteHost) { return true }
        guard scheme == "https" else { return false }
        if provider.origins.contains("https://" + host) { return true }
        let base = siteHost.hasPrefix("www.") ? String(siteHost.dropFirst(4)) : siteHost
        return host == base || host.hasSuffix("." + base)
    }

    /// Nested candidates with one label (a link around its button): keep the innermost by
    /// geometry, since the snapshot carries no ancestry. Linear per candidate pair, bounded.
    static func innermost(_ controls: [SafariControlSnapshot]) -> [SafariControlSnapshot] {
        controls.filter { outer in
            !controls.contains { inner in
                inner.element != outer.element && controlLabel(inner) == controlLabel(outer) && contains(outer.rect, inner.rect)
                    && inner.rect.width * inner.rect.height < outer.rect.width * outer.rect.height
            }
        }
    }

    private static func contains(_ outer: SafariRect, _ inner: SafariRect) -> Bool {
        inner.x >= outer.x && inner.y >= outer.y && inner.maxX <= outer.maxX && inner.maxY <= outer.maxY
    }

    // MARK: Provider pages

    static func isPassword(_ field: SafariFieldSnapshot) -> Bool { field.tag == "input" && field.type == "password" }

    static func isCode(_ field: SafariFieldSnapshot) -> Bool {
        guard field.tag == "input", ["text", "tel", "number", ""].contains(field.type) else { return false }
        if field.autocomplete.lowercased().contains("one-time-code") { return true }
        let hint = [field.name, field.idAttribute, field.ariaLabel].joined(separator: " ").lowercased()
        if hint.contains("captcha") { return false }
        return hint.contains(#/(otp|totp|2fa|mfa|one.?time|verification.?code|auth.?code|app_otp|pin_code|\bcode\b)/#)
    }

    static func isUser(_ field: SafariFieldSnapshot) -> Bool {
        guard field.tag == "input", ["text", "email", "tel", ""].contains(field.type), !isCode(field) else { return false }
        let auto = field.autocomplete.lowercased()
        if auto.contains(#/\b(username|email)\b/#) || field.type == "email" { return true }
        let hint = [field.name, field.idAttribute, field.ariaLabel].joined(separator: " ").lowercased()
        return !hint.contains("search") && hint.contains(#/(user|login|email|identifier|account|mail|phone|loginfmt|session\[)/#)
    }

    /// Account tiles: controls whose name holds an email address, except "use another account".
    static func tiles(_ snapshot: SafariPageSnapshot) -> [(control: SafariControlSnapshot, emails: [String])] {
        var result: [(control: SafariControlSnapshot, emails: [String])] = []
        for control in snapshot.controls where result.count < candidateLimit {
            let label = controlLabel(control)
            guard !has(label, another) else { continue }
            let found = emails(label)
            if !found.isEmpty && usable(control, in: snapshot) { result.append((control, found)) }
        }
        let kept = Set(innermost(result.map { $0.control }).map(\.element))
        return result.filter { kept.contains($0.control.element) }
    }

    private static func consentScreen(_ text: String, _ snapshot: SafariPageSnapshot) -> Bool {
        // Some providers print "will share your name…" on ordinary sign-in pages too; a consent
        // screen is that wording plus a button that would approve it.
        guard has(text, consent) else { return false }
        return snapshot.controls.contains { control in
            let label = controlLabel(control)
            return usable(control, in: snapshot) && (has(label, grant) || has(label, proceed))
        }
    }

    private static func captchaPresent(_ text: String, _ snapshot: SafariPageSnapshot) -> Bool {
        if has(text, captcha) { return true }
        let frameHosts = ["hcaptcha.com", "challenges.cloudflare.com", "arkoselabs.com", "funcaptcha.com", "recaptcha.net"]
        if snapshot.frames.contains(where: { frame in
            let host = URLComponents(string: frame.srcOrigin)?.host?.lowercased() ?? ""
            return frameHosts.contains { host == $0 || host.hasSuffix("." + $0) } && usable(frame.rect, frame.visibility, viewport: snapshot.viewport)
        }) { return true }
        if snapshot.fields.contains(where: { $0.hint.lowercased().contains("captcha") && usable($0, in: snapshot) }) { return true }
        return snapshot.controls.contains { control in
            control.classes.contains { $0.lowercased().contains("captcha") } && usable(control, in: snapshot)
        }
    }

    /// What the provider page asks for now. Consent and other stops come first, before any
    /// credential field, so a form holding a field and an approval button is a stop.
    static func classify(_ snapshot: SafariPageSnapshot, path: String) -> SafariSignInView {
        let text = normal(snapshot.pageText)
        let inputs = snapshot.fields.filter { usable($0, in: snapshot) }
        let passwords = inputs.filter(isPassword)
        let codes = inputs.filter(isCode)
        let users = inputs.filter(isUser)
        let tileCount = tiles(snapshot).count
        let shape = ([path, String(tileCount)] + inputs.map { "\($0.type):\($0.name):\($0.idAttribute)" }).joined(separator: "|")
        func view(_ state: SafariSignInPageState) -> SafariSignInView { SafariSignInView(state: state, signature: state.rawValue + "|" + shape) }
        if consentScreen(text, snapshot) { return view(.consent) }
        if captchaPresent(text, snapshot) { return view(.captcha) }
        let fieldCount = passwords.count + codes.count + users.count
        if fieldCount == 0 && has(text, passkey) { return view(.passkey) }
        if fieldCount == 0 && has(text, approval) { return view(.approval) }
        if has(text, errors) { return view(.error) }
        if passwords.contains(where: { $0.autocomplete.lowercased().contains("new-password") }) || (!passwords.isEmpty && has(text, change)) {
            return view(.change)
        }
        if !passwords.isEmpty { return view(.password) }
        if !codes.isEmpty { return view(has(text, authenticator) || !has(text, sms) ? .otp : .sms) }
        if !users.isEmpty { return view(.username) }
        if tileCount > 0 { return view(.chooser) }
        return view(.unknown)
    }

    // MARK: Steps

    /// The one control named Next / Sign in for `field`: in its form, else outside any form.
    /// Approval, sign-up, forgot, cancel and "another account" wording is never pressed; more
    /// than one candidate means stop.
    static func submit(for field: SafariFieldSnapshot, in snapshot: SafariPageSnapshot) -> Int? {
        let named = snapshot.controls.filter { control in
            let label = controlLabel(control)
            return usable(control, in: snapshot) && has(label, next) && !has(label, avoid) && !has(label, signUp)
                && !has(label, another) && !has(label, grant)
        }
        // The snapshot carries no ancestry: the field's own form first; outside any form, only
        // form-less controls close to the field (never a button of another form).
        let inForm = field.form.map { form in named.filter { $0.form == form } } ?? []
        let scope = inForm.isEmpty ? named.filter { $0.form == nil && near($0.rect, field.rect) } : inForm
        return scope.count == 1 ? scope[0].element : nil
    }

    /// Within one block of the sign-in form: horizontally overlapping (with slack) and at most
    /// 320 points away vertically.
    static func near(_ control: SafariRect, _ field: SafariRect) -> Bool {
        let horizontal = control.x <= field.maxX + 240 && control.maxX >= field.x - 240
        let vertical = control.y <= field.maxY + 320 && control.maxY >= field.y - 320
        return horizontal && vertical
    }

    /// nil when the page text shows the linked account; "wrongAccount" when it shows another
    /// email address; "identity" when the account cannot be verified at all.
    static func identityProblem(_ username: String, pageText: String) -> String? {
        let wanted = normal(username)
        guard !wanted.isEmpty else { return "identity" }
        let shown = emails(pageText)
        if wanted.contains("@") && !shown.isEmpty && !shown.contains(wanted) { return "wrongAccount" }
        return has(normal(pageText), [wanted]) ? nil : "identity"
    }

    /// Hosts that a provider URL says it will return to (`redirect_uri`, also nested in
    /// `continue`, `return_to`, `next` or `followup` URLs, up to three levels). Empty when the
    /// URL does not expose them.
    static func returnHosts(_ url: URL) -> [String] {
        var hosts: [String] = []
        var queue: [(String, Int)] = [(url.absoluteString, 0)]
        while let entry = queue.popLast() {
            let (text, depth) = entry
            guard depth < 4, let components = URLComponents(string: text) else { continue }
            for item in components.queryItems ?? [] {
                guard let value = item.value, !value.isEmpty else { continue }
                switch item.name.lowercased() {
                case "redirect_uri", "redirect_url":
                    if let host = URLComponents(string: value)?.host?.lowercased() { hosts.append(host) }
                case "continue", "return_to", "next", "followup", "returnurl":
                    let absolute = value.hasPrefix("/") ? (components.scheme ?? "https") + "://" + (components.host ?? "") + value : value
                    queue.append((absolute, depth + 1))
                default: break
                }
            }
        }
        return hosts
    }

    /// The site itself or one of its subdomains (www. stripped), HTTPS unless it is the site.
    static func sameSite(_ origin: String, _ siteOrigin: String) -> Bool {
        if origin == siteOrigin { return true }
        guard origin.hasPrefix("https://"), let host = URLComponents(string: origin)?.host?.lowercased() else { return false }
        return sameSiteHost(host, siteOrigin)
    }

    static func sameSiteHost(_ host: String, _ siteOrigin: String) -> Bool {
        guard let site = URLComponents(string: siteOrigin)?.host?.lowercased() else { return false }
        let base = site.hasPrefix("www.") ? String(site.dropFirst(4)) : site
        return host == site || host == base || host.hasSuffix("." + base)
    }

    /// false when the provider URL names return addresses and none belongs to the starting site:
    /// that sign-in is for another site.
    static func returnsTo(_ url: URL, siteOrigin: String) -> Bool {
        let hosts = returnHosts(url)
        return hosts.isEmpty || hosts.contains { sameSiteHost($0, siteOrigin) }
    }

    private static func one(_ fields: [SafariFieldSnapshot]) -> SafariFieldSnapshot? {
        if fields.count == 1 { return fields[0] }
        let preferred = fields.filter { $0.autocomplete.lowercased().contains(#/\b(username|email|one-time-code)\b/#) || $0.type == "email" }
        return preferred.count == 1 ? preferred[0] : nil
    }

    /// Plans one released step on the snapshot it was classified from. The plan names exact
    /// snapshot elements; the content script refuses it for another document or snapshot.
    static func plan(_ step: SafariSignInStep, snapshot: SafariPageSnapshot, values: [String: String]) -> SafariSignInPlan {
        let inputs = snapshot.fields.filter { usable($0, in: snapshot) }
        let username = values["username"] ?? ""
        switch step {
        case .account:
            let want = username.lowercased()
            let matches = tiles(snapshot).filter { $0.emails.contains(want) }
            if matches.count == 1 { return .press(matches[0].control.element) }
            if matches.count > 1 { return .stop("unknown") }
            let others = snapshot.controls.filter { usable($0, in: snapshot) && has(controlLabel($0), another) }
            return others.count == 1 ? .press(others[0].element) : .stop("wrongAccount")
        case .username:
            guard !username.isEmpty, let field = one(inputs.filter(isUser)), !field.readOnly else { return .stop("unknown") }
            guard let press = submit(for: field, in: snapshot) else { return .stop("noSubmit") }
            return .fill([SafariFillCommand.Assignment(element: field.element, value: username)], press: press)
        case .password:
            let passwords = inputs.filter { isPassword($0) && !$0.autocomplete.lowercased().contains("new-password") }
            guard passwords.count == 1, let password = values["current-password"], !password.isEmpty else { return .stop("unknown") }
            let field = passwords[0]
            var assignments: [SafariFillCommand.Assignment] = []
            let user = one(inputs.filter { isUser($0) && $0.form == field.form })
            if let user, !user.readOnly, !username.isEmpty {
                // An editable identity box gets the linked username, replacing whatever it holds.
                assignments.append(SafariFillCommand.Assignment(element: user.element, value: username))
            } else {
                // The provider shows which account is signing in (read-only box or text). Snapshots
                // never carry field values, so the page text must name the linked username, and no
                // other email address may be shown instead; otherwise the identity is unverified.
                if let code = identityProblem(username, pageText: snapshot.pageText) { return .stop(code) }
            }
            guard let press = submit(for: field, in: snapshot) else { return .stop("noSubmit") }
            assignments.append(SafariFillCommand.Assignment(element: field.element, value: password))
            return .fill(assignments, press: press)
        case .otp:
            let code = values["one-time-code"] ?? ""
            let boxes = inputs.filter(isCode)
            guard !code.isEmpty else { return .stop("unknown") }
            if boxes.count > 1, boxes.count == code.count, boxes.allSatisfy({ $0.maxLength == 1 }) {
                guard let press = submit(for: boxes[boxes.count - 1], in: snapshot) else { return .stop("noSubmit") }
                return .fill(zip(boxes, code).map { SafariFillCommand.Assignment(element: $0.element, value: String($1)) }, press: press)
            }
            guard let field = one(boxes) else { return .stop("unknown") }
            guard let press = submit(for: field, in: snapshot) else { return .stop("noSubmit") }
            return .fill([SafariFillCommand.Assignment(element: field.element, value: code)], press: press)
        }
    }
}

/// User-facing reasons. No value from the vault appears in any of them; only the provider's
/// public name or host.
nonisolated enum SafariSignInMessages {
    static func text(_ code: String, provider: String?, host: String? = nil) -> String {
        let p = provider ?? "the provider"
        let site = host ?? "that website"
        switch code {
        case "websiteAccess":
            return "Prizm needs access to \(site) to continue. In Safari, choose Prizm in the toolbar on that page and allow it on this website (or Safari Settings › Extensions › Prizm › Edit Websites), then choose the sign-in again."
        case "reprompt": return "This login asks for your master password first, so Prizm does not sign in automatically. Choose the \(p) button and fill by hand."
        case "hidden": return "Your organization hides this password, so Prizm does not sign in automatically. Choose the \(p) button and sign in by hand."
        case "uri": return "Prizm signs in automatically only when the \(p) login in Prizm has the provider’s sign-in address (for example https://accounts.google.com) as a website."
        case "chain": return "This login links through another linked login. Prizm signs in automatically for one link only; choose the button yourself."
        case "link": return "The linked \(p) login is missing or is not a login. Check the “Sign in with” link in Prizm."
        case "unavailable": return "Prizm is not running. Open it, unlock your vault and choose the sign-in again."
        case "untrusted": return "Prizm could not be verified. Install Prizm and its Safari extension from the same signed build."
        case "none": return "Prizm found no “Sign in with \(p)” button on this page. Nothing was clicked."
        case "ambiguous": return "This page has more than one \(p) sign-in button. Nothing was clicked; choose the right one yourself."
        case "signup": return "This page offers only a sign-up button for \(p). Prizm only signs in; nothing was clicked."
        case "foreign": return "The \(p) button on this page leads to another website, so Prizm did not click it."
        case "frame": return "\(p) draws its button inside its own frame here, which Prizm does not press. Choose it yourself; Prizm continues on \(p)’s page."
        case "clicked": return "Prizm chose the \(p) button. It continues on \(p)’s sign-in page and stops at anything that needs you."
        case "apple": return "Prizm chose the Apple button. Sign in with Apple continues in Apple’s own window or system sheet: finish it yourself."
        case "noNavigation": return "The site did not open \(p)’s sign-in. Choose the button yourself; Prizm continues on \(p)’s page for two minutes."
        case "changed": return "The page changed before Prizm could act. Nothing was clicked."
        case "consent": return "Prizm stopped: \(p) asks you to allow access or confirm sharing. Review it and continue yourself."
        case "captcha": return "Prizm stopped: \(p) shows a CAPTCHA or another human check. Complete it yourself."
        case "passkey": return "Prizm stopped: \(p) asks for a passkey or security key. Continue on this device yourself."
        case "approval": return "Prizm stopped: \(p) asks you to approve the sign-in on another device."
        case "sms": return "Prizm stopped: \(p) sent a code by text message or email. Enter it yourself."
        case "otpMissing": return "Prizm stopped: \(p) asks for a one-time code, and the linked login has none. Enter it yourself."
        case "change": return "Prizm stopped: \(p) asks you to change your password. Do it yourself, then update the login in Prizm."
        case "error": return "Prizm stopped: \(p) shows an error. Prizm does not retry; check the page."
        case "again": return "Prizm stopped: \(p) asked for the same step again. Prizm tries each step once only, to avoid locking your account."
        case "identity": return "Prizm stopped: it could not confirm that \(p) shows the linked account. Continue yourself."
        case "windows": return "Prizm stopped: more than one \(p) sign-in window opened. Choose the right one and continue yourself."
        case "wrongSite": return "Prizm stopped: this \(p) sign-in returns to a different website than the one you started from."
        case "wrongAccount": return "Prizm stopped: \(p) shows a different account than the linked login. Switch accounts yourself."
        case "unknown": return "Prizm stopped: it does not recognise this \(p) page. Continue yourself."
        case "noSubmit": return "Prizm stopped before filling: it found no single Next or Sign in button. Continue yourself."
        case "missing": return "Prizm stopped: the linked \(p) login has no value for this step. Continue yourself."
        case "stalled": return "Prizm stopped: \(p) did not move on after Prizm’s step. Continue yourself."
        case "expired": return "Prizm stopped: the two-minute sign-in window ended, or Prizm was locked or switched accounts."
        case "appBusy": return "Prizm is busy and did not answer in time. Choose the sign-in again in a moment."
        case "locked": return "Prizm stopped: Prizm is locked. Unlock it and choose the sign-in again."
        case "left": return "Prizm stopped: the sign-in moved to another website."
        case "closed": return "\(p)’s sign-in window closed. Check the site to see whether you are signed in."
        case "cancelled": return "The sign-in was cancelled."
        case "success": return "Signed in through \(p). Prizm’s part is done."
        case "finished": return "\(p)’s sign-in ended and returned you to a site. Check that you are signed in."
        default: return "Prizm refused this sign-in step. Nothing more was filled."
        }
    }
}
