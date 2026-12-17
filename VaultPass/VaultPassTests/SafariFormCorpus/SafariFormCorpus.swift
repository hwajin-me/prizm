/// Offline forms modelled on common patterns, written for VaultPass; none is copied from a site.
///
/// Every form control carries `x="role"`, the meaning a person would give it. The test removes
/// the attribute before the page sees it. Roles are autocomplete tokens, VaultPass's own keys, or:
/// - `-`: VaultPass must not take it for anything it fills.
/// - `role!`: recognized, but somebody else's box (a second passenger), so never filled.
struct SafariCorpusForm: Sendable {
    let category: String
    let name: String
    let language: String
    let html: String

    init(_ category: String, _ name: String, _ language: String, _ html: String) {
        self.category = category; self.name = name; self.language = language; self.html = html
    }
    init(_ category: String, _ name: String, _ html: String) { self.init(category, name, "en", html) }

    static let all: [SafariCorpusForm] =
        [logins, signUps, oneTimeCodes, addresses, people, documents, payments, businesses, travel, mixed, recognition].flatMap { $0 }
}
