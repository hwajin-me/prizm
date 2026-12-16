import Foundation

/// Validation is disclosed after an edit or an attempted submission, never on first display.
struct FieldValidation {
    var edited = false
    var submitted = false
    func shows(_ message: String?) -> Bool {
        (edited || submitted) && !(message?.isEmpty ?? true)
    }
}

/// Maps a caller-provided strength score to presentation; this does not estimate entropy.
enum SecretStrength: String, CaseIterable {
    case weak = "Weak", fair = "Fair", good = "Good", strong = "Strong"
    init(score: Int) { self = Self.allCases[min(max(score, 0), Self.allCases.count - 1)] }
}

/// Shared metadata and VoiceOver labels. Never pass a secret as the field name.
enum ControlLabels {
    static func action(_ verb: String, field: String) -> String {
        field.isEmpty ? verb : "\(verb) \(field)"
    }
    static func fileSize(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: max(0, bytes), countStyle: .file)
    }
}

/// One decision for every masked secret in the app (detail, editor, custom fields, templates).
///
/// Security goal: secrets stay concealed unless the user chose otherwise. With "Show secrets by
/// default" on (`secretsVisibleByDefault`, synced by Settings and mirrored to AppDefaults) a
/// secret starts revealed and the reveal timeout does not hide it again; the eye button still
/// hides one. Re-prompt items are never revealed before the master password is verified.
nonisolated enum SecretVisibility {
    /// Bool in `AppDefaults.store`, default false. Written by the Settings worker.
    static let defaultsKey = "secretsVisibleByDefault"

    /// Revealed state for a freshly shown secret (new item, editor opened, app reactivated).
    static func initiallyRevealed(visibleByDefault: Bool, gated: Bool = false) -> Bool {
        visibleByDefault && !gated
    }

    /// Seconds until an explicit reveal is hidden again; nil means it stays revealed.
    /// `timeout` 0 already means "never" in Settings; non-finite falls back to the default.
    static func autoHideDelay(visibleByDefault: Bool, timeout: Double) -> Double? {
        guard !visibleByDefault, timeout != 0 else { return nil }
        return timeout.isFinite ? max(1, timeout) : SecretDisplay.revealTimeoutSeconds
    }
}
