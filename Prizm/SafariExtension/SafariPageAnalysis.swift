import Foundation

/// Field matching and fill planning for Safari pages, on snapshots from `prizm-page.js`.
///
/// Pure and synchronous: no page access, no vault access. The extension takes a snapshot,
/// asks the app for the chosen item's values, and sends the resulting plan back to the page.
/// Keys are HTML autocomplete tokens (WHATWG HTML §4.10.18.7) plus Prizm's own document keys
/// ("kr-rrn", "jp-my-number", "jp-residence-card", "document-expiry", "document-issued",
/// "kr-license-serial") and "national-ambiguous" for boxes Prizm refuses to guess.
nonisolated enum SafariPageAnalysis {

    // MARK: - Patterns

    /// A constant pattern. Patterns are literals in this file; `SafariPageAnalysisTests`
    /// compiles every one, so `try!` cannot fail in a shipped build.
    struct Pattern: @unchecked Sendable {   // NSRegularExpression is immutable and thread-safe.
        let regex: NSRegularExpression
        init(_ pattern: String, caseInsensitive: Bool = false) {
            regex = try! NSRegularExpression(pattern: pattern, options: caseInsensitive ? [.caseInsensitive] : [])
        }
        func test(_ text: String) -> Bool {
            regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) != nil
        }
    }

    static let knownTokens: Set<String> = ["passport-number", "license-number", "ssn", "cc-name", "cc-given-name", "cc-family-name",
        "cc-type", "cc-number", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-csc", "honorific-prefix", "name", "given-name",
        "additional-name", "family-name", "street-address", "address-line1", "address-line2", "address-line3", "address-level1",
        "address-level2", "postal-code", "country", "country-name", "tel", "tel-country-code", "tel-national", "tel-area-code",
        "tel-local", "tel-local-prefix", "tel-local-suffix", "tel-extension", "email", "organization", "username", "current-password"]

    private static let notCode = Pattern(#"cvc|cvv|csc|card|postal|zip|\bpin\b|promo|coupon|discount|gift|voucher|referral|captcha|security.?code|country.?code|area.?code|dial"#)
    private static let code = Pattern(#"\b(?:otp|totp|2fa|mfa)(?:[-_]?\d+)?\b|one.?time.?(?:code|pass)|verification.?code|auth(?:entication)?.?code|two.?factor|(?:sms|text|e.?mail|login|sign.?in|access|confirmation).?code\b|\bcode\b.*\b(?:sent|texted)\b|인증.?(?:코드|번호)|認証.?(?:コード|番号)|確認コード|验证码|驗證碼|bestätigungscode|code.?de.?(?:vérification|confirmation)|código.?de.?verificación"#)
    private static let confirmation = Pattern(#"confirm|repeat|retype|re.?enter|new.?password|확인|새.?비밀번호"#)
    private static let fax = Pattern(#"\bfax\b|telefax|팩스|ファックス|ファクス|传真|傳真"#)
    private static let kana = Pattern(#"フリガナ|ふりがな|カナ|\bkana\b|furigana|phonetic"#)
    private static let pin = Pattern(#"\bpin\b"#)
    static let documentIssued = Pattern(#"発行.?日|発行年月日|交付.?(?:年月)?日|발급.?일|발행.?일|issue.?date|date.?of.?issue|issued.?(?:on|date)"#)
    private static let documentExpiryNear = Pattern(#"有効期限|有効期間|満了|유효.?기간|만료|갱신.?기간|expir|valid.?(?:until|thru|through)"#)
    private static let serialPhrase = Pattern(#"암호.?일련.?번호"#)
    private static let alien = Pattern(#"외국인.?등록.?번호"#)
    private static let residentOrAlien = Pattern(#"주민\s*\(\s*외국인\s*\)"#)

    /// National and document numbers Prizm fills, one per document fill. "주민(외국인)등록번호"
    /// is the one Korean registration-number field, not a choice between two numbers.
    static let nationalRules: [(String, Pattern)] = [
        ("kr-rrn", Pattern(#"주민.?등록.?번호|주민.?번호|주민\s*\(\s*외국인\s*\)\s*등록|resident.?registration.?(?:number|no\b)|\brrn\b"#)),
        ("jp-my-number", Pattern(#"個人番号|マイナンバー|my.?number|individual.?number"#)),
        ("jp-residence-card", Pattern(#"在留カード|residence.?card.?(?:number|no\b)"#)),
        ("passport-number", Pattern(#"passport.?(?:number|no\b)|여권.?번호|旅券番号|パスポート番号|reisepass"#)),
        ("license-number", Pattern(#"licen[cs]e.?(?:number|no\b)|운전.?면허|면허.?번호|免許証.?番号|führerschein"#)),
        ("ssn", Pattern(#"\bssn\b|social.?security"#)),
    ]
    static let nationalKeys = nationalRules.map(\.0)

    /// Ordered: specific before general (card before phone, phone code before country, state
    /// before country so "Bundesland" is not a country).
    static let rules: [(String, Pattern)] = [
        ("kr-license-serial", Pattern(#"암호.?일련.?번호|security.?serial"#)),
        ("national-ambiguous", Pattern(#"신분증.?번호|본인.?확인.?번호|身分証.?番号|本人確認書類.?番号|national.?id|identification.?(?:number|no\b)|\bid.?(?:card.?)?(?:number|no\b)"#)),
    ] + nationalRules + [
        ("document-issued", documentIssued),
        ("cc-csc", Pattern(#"\bcvv\d?\b|\bcvc\d?\b|\bcsc\b|security.?code|card.?verification|verification.?value|보안.?코드|セキュリティ.?コード"#)),
        ("cc-number", Pattern(#"card.?(?:number|no\b)|\bcc.?num|카드.?번호|カード番号|kartennummer|numéro.?de.?carte|número.?de.?tarjeta"#)),
        ("cc-name", Pattern(#"card.?holder|name.?on.?card|카드.?소유|카드.?명의|カード名義"#)),
        ("cc-exp-month", Pattern(#"exp\w*.?month|만료.?월|유효.?기간.?월"#)),
        ("cc-exp-year", Pattern(#"exp\w*.?year|만료.?년|유효.?기간.?년"#)),
        ("cc-exp", Pattern(#"expir|exp.?date|\bmm\s*/\s*yy|유효.?기간|만료|有効期限|ablaufdatum"#)),
        ("document-expiry", Pattern(#"有効期間|満了日|valid.?(?:until|thru|through)|date.?of.?expiry|gültig.?bis"#)),
        ("tel-country-code", Pattern(#"(?:country|dial(?:ing)?|calling|international|phone).?(?:code|prefix)|phone.?country|country.?phone|국가.?번호|국번|国番号|国際番号|ländervorwahl|landesvorwahl|indicatif|prefijo|prefisso|código.?(?:de.?)?país|code.?pays"#)),
        ("tel-area-code", Pattern(#"area.?code|지역.?번호|市外局番|vorwahl"#)),
        ("tel-extension", Pattern(#"\bext(?:ension)?\b|내선|内線|durchwahl|\bposte\b"#)),
        ("username", Pattern(#"user.?name|user.?id|login.?id|\blogin\b|사용자.?(?:이름|명)|아이디|ユーザー.?(?:名|id)|benutzername|nom.?d.?utilisateur|usuario"#)),
        ("organization", Pattern(#"company|organi[sz]ation|회사|직장|会社|勤務先|firma|unternehmen|société|entreprise|empresa|azienda"#)),
        ("name", Pattern(#"^(?:(?:full|your)?.?name\s*)+$|성명|성함|氏名|お名前|姓名|vollständiger.?name|nom.?complet|nombre.?completo"#)),
        ("given-name", Pattern(#"first.?name|given.?name|forename|이름|^名$|vorname|prénom|prenom|nombre|\bnome\b"#)),
        ("family-name", Pattern(#"last.?name|surname|family.?name|^성$|^姓$|nachname|familienname|\bnom\b|apellido|cognome"#)),
        ("additional-name", Pattern(#"middle.?name"#)),
        ("email", Pattern(#"e.?mail|이메일|メール|邮箱|郵箱|courriel|correo"#)),
        ("address-line3", Pattern(#"address.?(?:line)?.?3|주소.?3"#)),
        ("address-line2", Pattern(#"address.?(?:line)?.?2|apartment|\bsuite\b|\bapt\b|상세.?주소|나머지.?주소|건물|建物|部屋番号|adresszusatz|complément|piso|interno"#)),
        ("postal-code", Pattern(#"postal|zip|post.?code|우편.?번호|郵便番号|〒|邮编|郵遞區號|\bplz\b|postleitzahl|code.?postal|\bcap\b|código.?postal|\bcep\b"#)),
        ("address-level1", Pattern(#"\bstate\b|province|\bregion\b|prefecture|시.?도|都道府県|省|bundesland|région|provincia|regione|estado"#)),
        ("address-level2", Pattern(#"\bcity\b|\btown\b|locality|시.?군.?구|市区町村|市町村|城市|\bort\b|\bstadt\b|\bville\b|città|ciudad|cidade|gemeinde"#)),
        ("country", Pattern(#"country|국가|国名|国家|\bland\b|\bpays\b|país|paese|nation"#)),
        ("address-line1", Pattern(#"address.?(?:line)?.?1|주소.?1|기본.?주소|도로명|番地|丁目|straße|strasse|hausnummer|\brue\b|calle"#)),
        ("street-address", Pattern(#"street|address|주소|住所|地址|adresse|dirección|indirizzo|endereço"#)),
        ("tel", Pattern(#"phone|mobile|\btel\b|\bcell|전화|휴대폰|휴대전화|핸드폰|연락처|電話|携帯|手机|手機|telefon|téléphone|telefone|teléfono|\bportable\b|\bhandy\b|móvil|celular|cellulare|телефон"#)),
        ("current-password", Pattern(#"password|passwd|비밀번호|パスワード|passwort|mot.?de.?passe|contraseña"#)),
    ]

    // MARK: - Classification

    static func normalized(_ hint: String) -> String {
        hint.lowercased().split(whereSeparator: \.isWhitespace).joined(separator: " ")
    }

    static func rule(_ text: String) -> String? { rules.first { $0.1.test(text) }?.0 }

    static func nationalKinds(_ text: String) -> [String] {
        // The licence serial (암호일련번호) is printed on the licence; it is not a second number.
        let plain = serialPhrase.regex.stringByReplacingMatches(in: text, range: NSRange(text.startIndex..., in: text), withTemplate: " ")
        var kinds = nationalRules.filter { $0.1.test(plain) }.map(\.0)
        if alien.test(plain) && !residentOrAlien.test(plain) { kinds.append("kr-alien") }
        return kinds
    }

    /// The key for an autocomplete attribute plus hint text, or nil (never fill).
    static func classify(autocomplete: String, hint: String, type: String) -> String? {
        let tokens = autocomplete.lowercased().split(whereSeparator: \.isWhitespace).map(String.init)
        let text = normalized(hint)
        // Sign-up and change-password forms never receive a stored password.
        if tokens.contains("new-password") { return nil }
        if tokens.contains("one-time-code") { return "one-time-code" }
        // Prizm stores no fax or pager number: never put the phone there.
        if tokens.contains("fax") || tokens.contains("pager") { return nil }
        if !notCode.test(text) && code.test(text) { return "one-time-code" }
        // Confirmation boxes are left to the user, even when mislabeled with a known token.
        if confirmation.test(text) { return nil }
        if let token = tokens.first(where: knownTokens.contains) { return token }
        // autocomplete="off" is deliberately ignored: every fill follows an explicit choice.
        if fax.test(text) || kana.test(text) { return nil }
        var key = rule(text)
        let national = nationalKinds(text)
        if !national.isEmpty || key == "national-ambiguous" || key == "kr-license-serial" {
            // "免許証の有効期限", "운전면허 발급일": a date printed on the document, not its number.
            if documentIssued.test(text) { return "document-issued" }
            if documentExpiryNear.test(text) { return "document-expiry" }
        }
        // A label naming two national numbers ("passport or ID number") gets neither.
        if national.count > 1 { key = "national-ambiguous" }
        if type == "password" {
            // A masked input holds a password unless its hints name another secret.
            if pin.test(text) { return nil }
            let secrets: Set<String> = Set(["cc-csc", "cc-number", "one-time-code", "kr-license-serial", "national-ambiguous"] + nationalKeys)
            if let key, secrets.contains(key) { return key }
            // New and confirmation boxes never get the stored password, in every language
            // `passwordRole` knows ("新しいパスワード", "새 비밀번호 확인") — not only English.
            if let role = passwordRole(autocomplete: autocomplete, hint: hint), role != .current { return nil }
            return "current-password"
        }
        return key
    }

    private static let callingCodeOption = Pattern(#"\+\s?\d{1,3}\b"#)

    /// `classify` for a snapshot field; a dropdown listing "+1", "+82"… is a calling-code
    /// picker whatever its label says.
    static func key(for field: SafariFieldSnapshot) -> String? {
        let key = classify(autocomplete: field.autocomplete, hint: field.hint, type: field.type)
        if field.tag == "select", key == nil || key == "tel" || key == "country" {
            let coded = field.options.filter { callingCodeOption.test($0.value + " " + $0.text) }.count
            if field.options.count >= 2 && coded * 2 > field.options.count { return "tel-country-code" }
        }
        return key
    }

    // MARK: - Visibility

    static let excludedTypes: Set<String> = ["hidden", "checkbox", "radio", "submit", "button", "reset", "file", "image", "range", "color"]

    /// Visible, enabled, writable and inside the page. Off-canvas, microscopic, transparent,
    /// clipped or covered inputs are a known way for a page to collect more than the user can
    /// see. Scrolled containers and fields below the fold stay usable.
    static func usable(_ field: SafariFieldSnapshot, viewport: SafariRect) -> Bool {
        guard !field.disabled, !field.readOnly, !excludedTypes.contains(field.type) else { return false }
        return visible(field.rect, field.visibility, viewport: viewport)
    }

    static func usable(_ control: SafariControlSnapshot, viewport: SafariRect) -> Bool {
        !control.disabled && visible(control.rect, control.visibility, viewport: viewport)
    }

    static func visible(_ rect: SafariRect, _ facts: SafariVisibility, viewport: SafariRect) -> Bool {
        guard facts.rendered, !facts.hiddenByStyle, facts.opacity >= 0.1, !facts.clipped else { return false }
        guard rect.width >= 4, rect.height >= 4, rect.maxX > 0, rect.x < viewport.width, rect.maxY + viewport.y > 0 else { return false }
        let shown = facts.visibleRect
        guard shown.width >= 4, shown.height >= 4, shown.width * shown.height >= rect.width * rect.height * 0.25 else { return false }
        // Covered: points were sampled and none of them hit the element or its own label.
        return facts.sampledPoints == 0 || facts.ownPoints > 0
    }

    static func inView(_ rect: SafariRect, viewport: SafariRect) -> Bool { rect.maxY > 0 && rect.y < viewport.height }

    /// Usable fields with their keys, in document order. `current-password` only on masked
    /// inputs; a document's expiry sits under the same labels as a card's.
    static func entries(_ snapshot: SafariPageSnapshot, values: [String: String] = [:]) -> [(field: SafariFieldSnapshot, key: String?)] {
        snapshot.fields.filter { usable($0, viewport: snapshot.viewport) }.map { field in
            var key = key(for: field)
            if key == "current-password" && field.type != "password" { key = nil }
            if key == "cc-exp" && values["cc-exp"] == nil && values["document-expiry"] != nil { key = "document-expiry" }
            return (field, key)
        }
    }

    /// Which kind of fill this page most likely wants.
    static func detectKind(_ snapshot: SafariPageSnapshot) -> String? {
        var found = Set<String>()
        for (field, key) in entries(snapshot) {
            guard let key else { continue }
            if key == "one-time-code" { found.insert("otp") }
            else if key == "username" || (key == "current-password" && field.type == "password") { found.insert("login") }
            else if key.hasPrefix("cc-") { found.insert("card") }
            else if nationalKeys.contains(key) { found.insert(key) }
            else if ["national-ambiguous", "kr-license-serial", "document-issued", "document-expiry"].contains(key) { continue }
            else if !key.hasPrefix("tel") && !["email", "current-password"].contains(key) { found.insert("identity") }
        }
        return (["otp", "login", "card", "identity"] + nationalKeys).first(where: found.contains)
    }
}
