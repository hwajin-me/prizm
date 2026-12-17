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
    init(provider: RandomnessProvider, defaults: UserDefaults = AppDefaults.store, reloadBeforeGenerate: Bool = false,
         generatesOnInit: Bool = true) {
        self.reloadBeforeGenerate = reloadBeforeGenerate
        self.provider = provider
        self.defaults = defaults
        let config = PasswordGeneratorConfig.load(from: defaults)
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
        do {
            let config = currentConfig()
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

    // MARK: - Private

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
