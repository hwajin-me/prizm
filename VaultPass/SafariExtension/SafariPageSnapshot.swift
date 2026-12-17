import Foundation

/// The contract between the extension (Swift) and its one content script (`vaultpass-page.js`).
///
/// The script decides nothing. On request it reports facts about the top-level document's
/// form fields, buttons and links (metadata, geometry, visibility facts, never field values),
/// applies a plan to exactly the elements a snapshot named after rechecking them, presses one
/// element, or, for an explicit Save Login only, returns the values of the elements Swift
/// chose. All analysis (`SafariPageAnalysis`, the sign-in rules) runs in Swift on these types.
///
/// Every command names the `document` token and `sequence` of the snapshot it was planned
/// from. The script keeps element references for its latest snapshot only, in a closure, and
/// refuses a command for another document or an older snapshot. It runs in every frame: the
/// top frame answers everything; a sub-frame answers "vaultpass.snapshot" and a "vaultpass.fill" naming
/// its own document token, and ignores the rest. The document token therefore also names the
/// frame. Swift accepts sub-frames for card fields only (`SafariCardFrames`).
nonisolated enum SafariPageMessage {
    /// Extension → script (`SFSafariPage.dispatchMessageToScript`).
    static let ping = "vaultpass.ping"
    static let snapshot = "vaultpass.snapshot"
    static let fill = "vaultpass.fill"
    static let press = "vaultpass.press"
    static let readLogin = "vaultpass.readLogin"
    /// Focus the page's webauthn box or press its passkey button (`SafariPasskeyCommand`).
    static let passkey = "vaultpass.passkey"
    /// Hand over (and forget) what the user typed into a submitted sign-in form
    /// (`SafariSubmission`); the top frame always answers, a frame only with a capture.
    static let takeSubmission = "vaultpass.takeSubmission"
    /// Submit the form VaultPass just filled in snapshot (`document`, `sequence`); the script refuses
    /// unless that form was filled completely and has one submit control (`SafariSubmitResult`).
    static let submit = "vaultpass.submit"
    static let all: Set<String> = [ping, snapshot, fill, press, readLogin, passkey, takeSubmission, submit]
    /// Script → extension (`safari.extension.dispatchMessage`), only ever as an answer.
    static let reply = "vaultpass.reply"

    /// Every request and reply carries this correlation ID (a UUID string from Swift).
    static let idKey = "id"

    /// Bounds the script applies; Swift rejects snapshots that exceed them.
    static let maxFields = 300
    static let maxControls = 300
    static let maxFrames = 50
    static let maxOptions = 300
    static let maxText = 512
    static let maxPageText = 4000
    /// Whole-reply bounds, checked while converting it (before any task is created).
    /// A full snapshot stays far below them: 300 fields and 300 controls of ~30 values each,
    /// options shared across all selects (see `maxTotalOptions`).
    static let maxReplyNodes = 60_000
    static let maxReplyCharacters = 1_000_000
    static let maxTotalOptions = 3_000
    /// Texts around a field (nearest texts, heading, group name, form hints).
    static let maxNearText = 240
}

/// "vaultpass.snapshot" request options.
nonisolated struct SafariSnapshotRequest: Equatable, Sendable {
    /// Also collect buttons and links (sign-in, provider pages).
    var controls = false
    /// Also collect up to `maxPageText` characters of the document's visible text (provider
    /// pages: error and account names). Never requested on ordinary sites.
    var pageText = false

    var payload: [String: SafariJSON] { ["controls": .bool(controls), "pageText": .bool(pageText)] }
}

nonisolated struct SafariRect: Equatable, Sendable {
    var x: Double, y: Double, width: Double, height: Double
    var maxX: Double { x + width }
    var maxY: Double { y + height }
    static let zero = SafariRect(x: 0, y: 0, width: 0, height: 0)
}

/// Raw visibility facts for one element; `SafariPageAnalysis.usable` turns them into a verdict.
nonisolated struct SafariVisibility: Equatable, Sendable {
    /// `getClientRects().length > 0`.
    var rendered = true
    /// display: none or visibility other than visible on the element or an ancestor, `hidden`
    /// or `inert` on an ancestor.
    var hiddenByStyle = false
    /// Product of the opacities of the element and its ancestors.
    var opacity = 1.0
    /// The part of the element's rect left after every overflow-clipping ancestor (viewport
    /// coordinates). Equal to the rect when nothing clips it; zero when fully clipped.
    var visibleRect = SafariRect.zero
    /// A scrolling ancestor smaller than 4×4, or a clip-path other than a zero inset, or
    /// clip: rect() on an absolutely positioned element, on the element or an ancestor.
    var clipped = false
    /// Points of the visible rect inside the viewport, sampled with `elementFromPoint`.
    var sampledPoints = 0
    /// Of those, points where the element itself (or its own `<label>`) is on top.
    var ownPoints = 0
}

nonisolated struct SafariSelectOption: Equatable, Sendable {
    var value: String
    var text: String
}

/// A form control: input, select or textarea. No value, only whether it has one.
nonisolated struct SafariFieldSnapshot: Equatable, Sendable {
    /// Index in this snapshot; commands refer to it.
    var element: Int
    /// "input", "select" or "textarea".
    var tag: String
    /// Lowercased `type` (input) or "select-one"/"select-multiple"/"textarea".
    var type: String
    var name = ""
    var idAttribute = ""
    var autocomplete = ""
    /// Text of the element's `<label>`s, without the options or values of controls inside them.
    var label = ""
    var ariaLabel = ""
    /// Text of the `aria-labelledby` elements, or of a label drawn over an otherwise unnamed box.
    var labelledBy = ""
    /// Text of the `aria-describedby` elements: often the expected format ("MM/YYYY").
    var described = ""
    var title = ""
    /// Values of the naming attributes frameworks and payment libraries use (`formcontrolname`,
    /// `data-stripe`, `data-testid`, …).
    var dataHint = ""
    /// Name of the enclosing `<fieldset>` or ARIA group.
    var legend = ""
    /// The nearest heading above the field in document order.
    var heading = ""
    /// Last visible texts between the previous field and this one, nearest last, one per line.
    /// Only for fields without a label of their own.
    var before = ""
    /// First text after the field, e.g. "월" or "@".
    var after = ""
    var placeholder = ""
    /// Index of the owning form among the snapshot's forms; nil for form-less fields.
    var form: Int?
    var maxLength: Int?
    var minLength: Int?
    var pattern = ""
    var inputMode = ""
    /// `passwordrules` of the field, else of its form.
    var passwordRules = ""
    var disabled = false
    var readOnly = false
    /// Whether it currently holds a non-empty value (never the value itself).
    var hasValue = false
    /// `aria-invalid="true"`: the page marked the box as wrong (e.g. after a rejected password).
    var ariaInvalid = false
    var options: [SafariSelectOption] = []
    /// Index of the selected option (selects only).
    var selectedOption: Int?
    var rect = SafariRect.zero
    var visibility = SafariVisibility()

    /// The hint text the matcher reads, as fields.js joined it.
    var hint: String { [label, name, idAttribute, ariaLabel, labelledBy, title, placeholder].joined(separator: " ") }
}

/// A button, link, `[role=button]` or submit input: what sign-in analysis presses.
nonisolated struct SafariControlSnapshot: Equatable, Sendable {
    var element: Int
    /// "button", "a", "input" or another tag with role=button.
    var tag: String
    var role = ""
    /// Visible text, whitespace collapsed, bounded.
    var text = ""
    var ariaLabel = ""
    var title = ""
    /// `alt` of images inside the control (provider logos).
    var imageAlt = ""
    var idAttribute = ""
    var classes: [String] = []
    /// data-provider, data-social, data-oauth, data-idp, data-connection and similar, joined.
    var dataProvider = ""
    /// Names of icons inside the control: SVG `<title>`, a child's aria-label or title, the
    /// symbol an SVG `<use>` draws.
    var iconText = ""
    /// Host of a link's absolute `href` (lowercased); empty for non-links or javascript: URLs.
    var hrefHost = ""
    /// Scheme of a link's `href` ("https", "javascript", …).
    var hrefScheme = ""
    /// Path of a link's absolute `href`, without query or fragment (they can carry tokens).
    var hrefPath = ""
    /// Host of the owning form's `action` (or the button's `formaction`), lowercased.
    var formActionHost = ""
    /// The nearest enclosing landmark: "nav", "footer", "aside", "header" or "" (ads and
    /// navigation buttons are not sign-in buttons).
    var landmark = ""
    var form: Int?
    var disabled = false
    var rect = SafariRect.zero
    var visibility = SafariVisibility()
}

/// An `<iframe>` of the top document: origin of its `src` (as written by the page, so only a
/// hint) and geometry. VaultPass never fills or reads frames.
nonisolated struct SafariFrameSnapshot: Equatable, Sendable {
    var srcOrigin: String
    var rect: SafariRect
    var visibility: SafariVisibility
    /// The iframe's content box, which is the embedded document's viewport size. Negative
    /// when missing: such a frame never matches a sub-frame's report.
    var contentWidth: Double = -1
    var contentHeight: Double = -1
}

nonisolated struct SafariPageSnapshot: Equatable, Sendable {
    /// Random per-document token chosen by the script on its first request.
    var document: String
    /// Increases with every snapshot of this document.
    var sequence: Int
    /// `location.origin` as the script sees it. Compared with Safari's origin; a mismatch
    /// discards the snapshot. Never used as the origin for policy.
    var scriptOrigin: String
    /// `window === window.top` in the script's isolated world. Only the top frame's snapshot is
    /// used for anything but card fields.
    var isTop = true
    /// `location.ancestorOrigins`, nearest first; the last one is the top page's origin.
    /// Read in the isolated world, where page scripts cannot change it (design.md: trust).
    var ancestorOrigins: [String] = []
    /// x/y: scroll offsets; width/height: the viewport size (`innerWidth`/`innerHeight`).
    var viewport: SafariRect
    /// `document.documentElement.lang`, for country names in the page's language.
    var language = ""
    /// A field asks for passkeys from AutoFill (`autocomplete="… webauthn"`, WebAuthn
    /// conditional mediation), visible or not.
    var conditionalPasskey = false
    /// Number of forms; field and control `form` indexes are below it.
    var formCount: Int
    /// For each form: its id, name, action path and submit buttons' texts.
    var formHints: [String] = []
    /// Texts of submit buttons outside any form, after the first field.
    var looseHint = ""
    var fields: [SafariFieldSnapshot]
    var controls: [SafariControlSnapshot] = []
    var frames: [SafariFrameSnapshot] = []
    /// Index of the focused field, if a field has focus.
    var focusedField: Int?
    var pageText = ""
    /// Texts of visible `[role=alert]` / `[aria-live=assertive]` elements (with `controls`).
    var alerts: [String] = []
    /// True when the script stopped at a bound.
    var truncated = false
    /// The page's own passkey sign-in, when the script found one (vaultpass-page.js
    /// `passkeyAffordance`). Only the top frame's counts.
    var passkey: SafariPasskeyAffordance?
}

/// How the page itself starts a passkey sign-in: a box with `autocomplete="… webauthn"`
/// (WebAuthn conditional mediation: Safari lists passkeys once it has the focus) or a button
/// or same-site link that says "sign in with a passkey". `ref` names the element in the
/// script's latest reading; the script checks it again before acting.
nonisolated struct SafariPasskeyAffordance: Equatable, Sendable {
    enum Kind: String, Sendable { case conditional, button }
    var kind: Kind
    var ref: Int

    init(kind: Kind, ref: Int) { self.kind = kind; self.ref = ref }

    /// The snapshot's `passkey`; anything else (unknown kind, a fraction, out of range) is none.
    init?(json: [String: SafariJSON]?) {
        guard let json, let kind = json["kind"]?.string.flatMap(Kind.init(rawValue:)),
              let number = json["ref"]?.number, let ref = Int(exactly: number),
              (0...SafariPageMessage.maxFields + SafariPageMessage.maxControls).contains(ref) else { return nil }
        self.init(kind: kind, ref: ref)
    }
}

/// "vaultpass.passkey": start the page's passkey sign-in in snapshot (`document`, `sequence`).
/// Nothing is filled and no value is sent: Safari's system sheet and VaultPass's
/// CredentialProvider do the sign-in, after the user chooses the passkey there.
nonisolated struct SafariPasskeyCommand: Equatable, Sendable {
    var document: String
    var sequence: Int
    var affordance: SafariPasskeyAffordance

    var payload: [String: SafariJSON] {
        ["document": .string(document), "sequence": .number(Double(sequence)),
         "kind": .string(affordance.kind.rawValue), "ref": .number(Double(affordance.ref))]
    }
}

/// "vaultpass.fill": values for exactly these elements of snapshot (`document`, `sequence`).
/// The script rechecks each element (still connected, same tag/type, still rendered and not
/// hidden) and sets values with the native setter plus input/change events.
nonisolated struct SafariFillCommand: Equatable, Sendable {
    nonisolated struct Assignment: Equatable, Sendable {
        var element: Int
        /// Text value, or for selects the option's `value`.
        var value: String
    }
    var document: String
    var sequence: Int
    var assignments: [Assignment]

    var payload: [String: SafariJSON] {
        ["document": .string(document), "sequence": .number(Double(sequence)),
         "assignments": .array(assignments.map { .object(["element": .number(Double($0.element)), "value": .string($0.value)]) })]
    }
}

/// "vaultpass.press": click one control of snapshot (`document`, `sequence`) after rechecking it.
nonisolated struct SafariPressCommand: Equatable, Sendable {
    var document: String
    var sequence: Int
    var element: Int
    var payload: [String: SafariJSON] {
        ["document": .string(document), "sequence": .number(Double(sequence)), "element": .number(Double(element))]
    }
}

/// "vaultpass.readLogin": Save Login only. Values of exactly these fields, chosen in Swift.
nonisolated struct SafariReadLoginCommand: Equatable, Sendable {
    var document: String
    var sequence: Int
    var elements: [Int]
    var payload: [String: SafariJSON] {
        ["document": .string(document), "sequence": .number(Double(sequence)), "elements": .array(elements.map { .number(Double($0)) })]
    }
}

/// Replies. `status` is "ok", "stale" (other document or older snapshot), "gone" (an element
/// failed its recheck) or "invalid".
nonisolated struct SafariCommandResult: Equatable, Sendable {
    var status: String
    /// fill: elements actually set. press: the pressed element.
    var applied: [Int] = []
    /// readLogin: values in the order of `elements`.
    var values: [String] = []
}

// MARK: - Decoding (replies are untrusted input from page context)

nonisolated extension SafariJSON {
    /// A non-negative whole number below 10⁹; anything else (NaN, fractions, huge) is nil.
    var index: Int? {
        guard let value = number, value.isFinite, value >= 0, value < 1e9, value.rounded() == value else { return nil }
        return Int(value)
    }
}

nonisolated extension SafariPageSnapshot {
    /// `init(json:)` away from the main actor: a full snapshot has tens of thousands of values.
    @concurrent static func decode(_ json: [String: SafariJSON]) async -> SafariPageSnapshot? { SafariPageSnapshot(json: json) }

    init?(json: [String: SafariJSON]) {
        func int(_ value: SafariJSON?) -> Int? { value?.index }
        guard let document = json["document"]?.string, (8...64).contains(document.count),
              let sequence = int(json["sequence"]), let scriptOrigin = json["scriptOrigin"]?.string,
              let viewport = SafariRect(json: json["viewport"]), let formCount = int(json["formCount"]),
              let rawFields = json["fields"]?.array, rawFields.count <= SafariPageMessage.maxFields else { return nil }
        let rawControls = json["controls"]?.array ?? []
        let rawFrames = json["frames"]?.array ?? []
        guard rawControls.count <= SafariPageMessage.maxControls, rawFrames.count <= SafariPageMessage.maxFrames else { return nil }
        var fields: [SafariFieldSnapshot] = []
        for raw in rawFields {
            guard let field = SafariFieldSnapshot(json: raw.object, formCount: formCount) else { return nil }
            fields.append(field)
        }
        var controls: [SafariControlSnapshot] = []
        for raw in rawControls {
            guard let control = SafariControlSnapshot(json: raw.object, formCount: formCount) else { return nil }
            controls.append(control)
        }
        var frames: [SafariFrameSnapshot] = []
        for raw in rawFrames {
            guard let object = raw.object, let rect = SafariRect(json: object["rect"]) else { return nil }
            func size(_ key: String) -> Double {
                guard let value = object[key]?.number, value.isFinite, value >= 0, value < 100_000 else { return -1 }
                return value
            }
            frames.append(SafariFrameSnapshot(srcOrigin: Self.bounded(object["srcOrigin"]?.string, SafariPageMessage.maxText),
                                              rect: rect, visibility: SafariVisibility(json: object["visibility"]?.object),
                                              contentWidth: size("contentWidth"), contentHeight: size("contentHeight")))
        }
        // Element indexes must be unique so a command cannot address two elements at once.
        let indexes = fields.map(\.element) + controls.map(\.element)
        guard Set(indexes).count == indexes.count else { return nil }
        let focused = int(json["focusedField"])
        // Built in steps: as one expression this is too slow for the type checker.
        let ancestorValues: ArraySlice<SafariJSON> = (json["ancestorOrigins"]?.array ?? []).prefix(16)
        let ancestors: [String] = ancestorValues.compactMap { $0.string.map { Self.bounded($0, 2048) } }
        let alertValues: ArraySlice<SafariJSON> = (json["alerts"]?.array ?? []).prefix(10)
        let alertTexts: [String] = alertValues.compactMap { $0.string.map { Self.bounded($0, SafariPageMessage.maxText) } }
        let hintValues: ArraySlice<SafariJSON> = (json["formHints"]?.array ?? []).prefix(formCount)
        let hints: [String] = hintValues.map { Self.bounded($0.string, SafariPageMessage.maxNearText) }
        let focusedField: Int? = focused.flatMap { index in fields.contains { $0.element == index } ? index : nil }
        self.init(document: document, sequence: sequence, scriptOrigin: Self.bounded(scriptOrigin, 2048),
                  isTop: json["isTop"]?.bool ?? false,
                  ancestorOrigins: ancestors, viewport: viewport,
                  language: Self.bounded(json["language"]?.string, 35),
                  conditionalPasskey: json["conditionalPasskey"]?.bool ?? false, formCount: formCount,
                  formHints: hints, looseHint: Self.bounded(json["looseHint"]?.string, SafariPageMessage.maxNearText), fields: fields, controls: controls, frames: frames,
                  focusedField: focusedField,
                  pageText: Self.bounded(json["pageText"]?.string, SafariPageMessage.maxPageText),
                  alerts: alertTexts,
                  truncated: json["truncated"]?.bool ?? false,
                  passkey: SafariPasskeyAffordance(json: json["passkey"]?.object))
    }

    static func bounded(_ value: String?, _ limit: Int) -> String {
        guard let value else { return "" }
        return value.count <= limit ? value : String(value.prefix(limit))
    }
}

nonisolated extension SafariRect {
    init?(json: SafariJSON?) {
        guard let object = json?.object,
              let x = object["x"]?.number, let y = object["y"]?.number,
              let width = object["width"]?.number, let height = object["height"]?.number,
              [x, y, width, height].allSatisfy(\.isFinite), width >= 0, height >= 0 else { return nil }
        self.init(x: x, y: y, width: width, height: height)
    }
}

nonisolated extension SafariVisibility {
    /// Missing or malformed facts make the element unusable, never usable.
    init(json: [String: SafariJSON]?) {
        guard let json, let visible = SafariRect(json: json["visibleRect"]) else {
            self.init(rendered: false, hiddenByStyle: true, opacity: 0, visibleRect: .zero, clipped: true, sampledPoints: 0, ownPoints: 0)
            return
        }
        let sampled = json["sampledPoints"]?.index ?? 0
        let own = json["ownPoints"]?.index ?? 0
        self.init(rendered: json["rendered"]?.bool ?? false, hiddenByStyle: json["hiddenByStyle"]?.bool ?? true,
                  opacity: min(1, max(0, json["opacity"]?.number ?? 0)), visibleRect: visible,
                  clipped: json["clipped"]?.bool ?? true, sampledPoints: max(0, min(sampled, 100)),
                  ownPoints: max(0, min(own, sampled)))
    }
}

nonisolated extension SafariFieldSnapshot {
    init?(json: [String: SafariJSON]?, formCount: Int) {
        guard let json, let element = json["element"]?.index,
              let tag = json["tag"]?.string, ["input", "select", "textarea"].contains(tag),
              let rect = SafariRect(json: json["rect"]) else { return nil }
        func text(_ key: String) -> String { SafariPageSnapshot.bounded(json[key]?.string, SafariPageMessage.maxText) }
        func count(_ key: String) -> Int? { json[key]?.index.flatMap { $0 <= 100_000 ? $0 : nil } }
        self.init(element: element, tag: tag, type: text("type").lowercased())
        name = text("name"); idAttribute = text("idAttribute"); autocomplete = text("autocomplete").lowercased()
        label = text("label"); ariaLabel = text("ariaLabel"); placeholder = text("placeholder")
        func near(_ key: String) -> String { SafariPageSnapshot.bounded(json[key]?.string, SafariPageMessage.maxNearText) }
        labelledBy = near("labelledBy"); described = near("described"); title = text("title"); dataHint = near("dataHint")
        legend = near("legend"); heading = near("heading"); before = near("before"); after = near("after")
        form = count("form").flatMap { $0 < formCount ? $0 : nil }
        maxLength = count("maxLength").flatMap { $0 > 0 ? $0 : nil }
        minLength = count("minLength").flatMap { $0 > 0 ? $0 : nil }
        pattern = text("pattern"); inputMode = text("inputMode").lowercased(); passwordRules = text("passwordRules")
        disabled = json["disabled"]?.bool ?? true
        readOnly = json["readOnly"]?.bool ?? true
        hasValue = json["hasValue"]?.bool ?? false
        ariaInvalid = json["ariaInvalid"]?.bool ?? false
        options = (json["options"]?.array ?? []).prefix(SafariPageMessage.maxOptions).compactMap { option in
            guard let object = option.object else { return nil }
            return SafariSelectOption(value: SafariPageSnapshot.bounded(object["value"]?.string, SafariPageMessage.maxText),
                                      text: SafariPageSnapshot.bounded(object["text"]?.string, SafariPageMessage.maxText))
        }
        selectedOption = count("selectedOption").flatMap { $0 < options.count ? $0 : nil }
        self.rect = rect
        visibility = SafariVisibility(json: json["visibility"]?.object)
    }
}

nonisolated extension SafariControlSnapshot {
    init?(json: [String: SafariJSON]?, formCount: Int) {
        guard let json, let element = json["element"]?.index,
              let tag = json["tag"]?.string, !tag.isEmpty, let rect = SafariRect(json: json["rect"]) else { return nil }
        func text(_ key: String) -> String { SafariPageSnapshot.bounded(json[key]?.string, SafariPageMessage.maxText) }
        self.init(element: element, tag: SafariPageSnapshot.bounded(tag, 32).lowercased())
        role = text("role").lowercased(); self.text = text("text"); ariaLabel = text("ariaLabel"); title = text("title")
        imageAlt = text("imageAlt"); idAttribute = text("idAttribute"); iconText = text("iconText")
        hrefPath = SafariPageSnapshot.bounded(json["hrefPath"]?.string, 128)
        classes = (json["classes"]?.array ?? []).prefix(32).compactMap { $0.string.map { SafariPageSnapshot.bounded($0, 128) } }
        dataProvider = text("dataProvider").lowercased(); hrefHost = text("hrefHost").lowercased(); hrefScheme = text("hrefScheme").lowercased()
        formActionHost = text("formActionHost").lowercased()
        landmark = ["nav", "footer", "aside", "header"].contains(text("landmark")) ? text("landmark") : ""
        form = json["form"]?.index.flatMap { $0 < formCount ? $0 : nil }
        disabled = json["disabled"]?.bool ?? true
        self.rect = rect
        visibility = SafariVisibility(json: json["visibility"]?.object)
    }
}

nonisolated extension SafariCommandResult {
    init?(json: [String: SafariJSON]) {
        guard let status = json["status"]?.string, ["ok", "stale", "gone", "changed", "invalid"].contains(status) else { return nil }
        let applied = (json["applied"]?.array ?? []).compactMap(\.index)
        let values = (json["values"]?.array ?? []).compactMap(\.string)
        self.init(status: status, applied: applied, values: values)
    }
}
