import Combine
import SwiftUI

/// ViewModel for the password generator popover.
/// Owns the config, generated value, and clipboard logic.
/// Instantiated as `@StateObject` inside `EditFieldRow` so plaintext
/// is released when the popover closes (design D7, Constitution §III).
@MainActor
final class PasswordGeneratorViewModel: ObservableObject {

    // MARK: - Published config properties

    @Published var mode: PasswordGeneratorConfig.Mode = .password { didSet { generate() } }
    @Published var length: Int = 16 { didSet { generate() } }
    @Published var includeUppercase: Bool = true { didSet { generate() } }
    @Published var includeLowercase: Bool = true { didSet { generate() } }
    @Published var includeDigits: Bool = true { didSet { generate() } }
    @Published var includeSymbols: Bool = true { didSet { generate() } }
    @Published var avoidAmbiguous: Bool = false { didSet { generate() } }
    @Published var wordCount: Int = 6 { didSet { generate() } }
    @Published var separator: String = "-" { didSet { generate() } }
    @Published var capitalize: Bool = false { didSet { generate() } }
    @Published var includeNumber: Bool = false { didSet { generate() } }

    // MARK: - Output

    @Published private(set) var generatedValue: String = ""
    @Published private(set) var errorMessage: String?

    var strengthBits: Double {
        if mode == .passphrase { return Double(wordCount) * log2(Double(max(1, PasswordGenerator.effWordList.count))) }
        let pool = (includeUppercase ? 26 : 0) + (includeLowercase ? 26 : 0)
            + (includeDigits ? 10 : 0) + (includeSymbols ? 32 : 0)
        return Double(length) * log2(Double(max(1, pool - (avoidAmbiguous ? 8 : 0))))
    }
    var strengthFraction: Double { min(1, strengthBits / 128) }
    var strengthLabel: String {
        strengthBits < 40 ? "Weak" : strengthBits < 60 ? "Fair" : strengthBits < 80 ? "Good" : "Strong"
    }

    // MARK: - Dependencies

    private let provider: RandomnessProvider
    private let generator = PasswordGenerator()
    private let defaults: UserDefaults
    private let reloadBeforeGenerate: Bool
    private var isInitializing = true

    // MARK: - Init

    /// - Parameter generatesOnInit: false defers the first value to the first `generate()`.
    ///   The menu-bar generator lives as long as the app but only generates when its button
    ///   is pressed; generating at launch cost a random draw (and, in passphrase mode, loading
    ///   the EFF word list) for a value that `generate()` replaces before it is ever copied.
    /// - Parameter policy: the organization generator minimums in force, read at every
    ///   generation (the menu-bar generator outlives lock and unlock, so a value captured at
    ///   init would go stale).
    init(provider: RandomnessProvider, defaults: UserDefaults = AppDefaults.store, reloadBeforeGenerate: Bool = false,
         generatesOnInit: Bool = true,
         policy: @escaping @MainActor () -> PasswordGeneratorPolicy? = { OrganizationPolicyState.shared.effective.passwordGenerator },
         policyAttribution: @escaping @MainActor () -> String? = {
             OrganizationPolicyState.shared.effective.attribution(.passwordGenerator)
         }) {
        self.reloadBeforeGenerate = reloadBeforeGenerate
        self.provider = provider
        self.defaults = defaults
        self.policyProvider = policy
        self.attributionProvider = policyAttribution
        var config = PasswordGeneratorConfig.load(from: defaults)
        // An organization's preferred kind decides where the generator opens.
        if let kind = policy()?.defaultKind {
            config.mode = kind == .passphrase ? .passphrase : .password
        }
        self.mode = config.mode
        self.length = config.length
        self.includeUppercase = config.includeUppercase
        self.includeLowercase = config.includeLowercase
        self.includeDigits = config.includeDigits
        self.includeSymbols = config.includeSymbols
        self.avoidAmbiguous = config.avoidAmbiguous
        self.wordCount = config.wordCount
        self.separator = config.separator
        self.capitalize = config.capitalize
        self.includeNumber = config.includeNumber
        isInitializing = false
        if generatesOnInit { generate() }
    }


    // MARK: - Actions

    func generate() {
        guard !isInitializing else { return }
        if reloadBeforeGenerate {
            isInitializing = true
            let c = PasswordGeneratorConfig.load(from: defaults)
            mode = c.mode; length = c.length
            includeUppercase = c.includeUppercase; includeLowercase = c.includeLowercase
            includeDigits = c.includeDigits; includeSymbols = c.includeSymbols
            avoidAmbiguous = c.avoidAmbiguous; wordCount = c.wordCount
            separator = c.separator; capitalize = c.capitalize; includeNumber = c.includeNumber
            isInitializing = false
        }
        if let problem = PolicyEvaluator.generatorProblem(policy) {
            // Nothing generated: a value below the organization's minimum must not be offered.
            errorMessage = policyAttribution.map { problem + " " + $0 } ?? problem
            generatedValue = ""
            return
        }
        applyPolicy()
        do {
            let config = PolicyEvaluator.applying(policy, to: currentConfig())
            switch mode {
            case .password:
                generatedValue = try generator.generatePassword(config: config, provider: provider)
            case .passphrase:
                generatedValue = try generator.generatePassphrase(config: config, provider: provider)
            }
            errorMessage = nil
            config.save(to: defaults)
        } catch {
            errorMessage = "Generation failed: \(error.localizedDescription)"
            generatedValue = ""
        }
    }

    func copyToClipboard() {
        SecretClipboard.shared.copy(generatedValue)
    }

    // MARK: - Organization policy

    /// The organization minimums in force now; nil when no policy applies.
    var policy: PasswordGeneratorPolicy? { policyProvider() }
    /// Who sets them ("Required by Acme."); nil when unknown.
    var policyAttribution: String? { attributionProvider() }
    /// Lowest length and word count the controls offer.
    /// Clamped only so a control's range stays valid; a policy beyond the generator's range is
    /// refused in `generate()` (`PolicyEvaluator.generatorProblem`), never quietly lowered.
    var minimumLength: Int {
        min(PasswordGenerator.lengthRange.upperBound, max(PasswordGenerator.lengthRange.lowerBound, policy?.minLength ?? 0))
    }
    var minimumWordCount: Int {
        min(PasswordGenerator.wordCountRange.upperBound, max(PasswordGenerator.wordCountRange.lowerBound, policy?.minNumberWords ?? 0))
    }

    /// One sentence for the popover: which organization rules the controls follow.
    var policyNotice: String? {
        guard let policy else { return nil }
        var parts: [String] = []
        if policy.minLength > 0 { parts.append("at least \(policy.minLength) characters") }
        if policy.minNumbers > 1 { parts.append("at least \(policy.minNumbers) digits") }
        if policy.minSpecial > 1 { parts.append("at least \(policy.minSpecial) symbols") }
        if policy.minNumberWords > 0 { parts.append("at least \(policy.minNumberWords) words") }
        let sets = [(policy.useUppercase, "uppercase"), (policy.useLowercase, "lowercase"),
                    (policy.useNumbers || policy.minNumbers > 0, "digits"), (policy.useSpecial || policy.minSpecial > 0, "symbols")]
            .filter(\.0).map(\.1)
        if !sets.isEmpty { parts.append(sets.formatted(.list(type: .and)) + " included") }
        if policy.capitalize { parts.append("capitalized words") }
        if policy.includeNumber { parts.append("a number in passphrases") }
        guard !parts.isEmpty else { return nil }
        let sentence = "Generated passwords need " + parts.formatted(.list(type: .and)) + "."
        return policyAttribution.map { sentence + " " + $0 } ?? sentence
    }

    /// Raises the visible settings to the policy, so the controls show what is generated.
    /// Done without triggering `generate()` again from the property observers.
    private func applyPolicy() {
        let current = currentConfig()
        let applied = PolicyEvaluator.applying(policy, to: current)
        guard applied != current else { return }
        let wasInitializing = isInitializing
        isInitializing = true
        length = applied.length
        includeUppercase = applied.includeUppercase; includeLowercase = applied.includeLowercase
        includeDigits = applied.includeDigits; includeSymbols = applied.includeSymbols
        wordCount = applied.wordCount; capitalize = applied.capitalize; includeNumber = applied.includeNumber
        isInitializing = wasInitializing
    }

    // MARK: - Private

    private let policyProvider: @MainActor () -> PasswordGeneratorPolicy?
    private let attributionProvider: @MainActor () -> String?

    private func currentConfig() -> PasswordGeneratorConfig {
        var config = PasswordGeneratorConfig()
        config.mode = mode
        config.length = length
        config.includeUppercase = includeUppercase
        config.includeLowercase = includeLowercase
        config.includeDigits = includeDigits
        config.includeSymbols = includeSymbols
        config.avoidAmbiguous = avoidAmbiguous
        config.wordCount = wordCount
        config.separator = separator
        config.capitalize = capitalize
        config.includeNumber = includeNumber
        return config
    }
}
