import Foundation

/// The value a linked custom field stands for: the item's own field it points to. Shared by
/// the detail view and Safari custom-field fill (compiled into the Safari extension too).
nonisolated enum LinkedFieldValue {
    static func value(_ id: LinkedFieldId, in content: ItemContent) -> String? {
        switch (content, id) {
        case (.login(let login), .loginUsername): login.username
        case (.login(let login), .loginPassword): login.password
        case (.card(let card), .cardCardholderName): card.cardholderName
        case (.card(let card), .cardExpMonth): card.expMonth
        case (.card(let card), .cardExpYear): card.expYear
        case (.card(let card), .cardCode): card.code
        case (.card(let card), .cardBrand): card.brand
        case (.card(let card), .cardNumber): card.number
        case (.identity(let identity), _): identityValue(id, identity)
        default: nil
        }
    }

    /// Targets that are secrets wherever they are shown.
    static func isConcealed(_ id: LinkedFieldId) -> Bool {
        [.loginPassword, .cardCode, .cardNumber, .identitySsn, .identityPassportNumber, .identityLicenseNumber].contains(id)
    }

    private static func identityValue(_ id: LinkedFieldId, _ identity: IdentityContent) -> String? {
        switch id {
        case .identityTitle: identity.title
        case .identityFirstName: identity.firstName
        case .identityMiddleName: identity.middleName
        case .identityLastName: identity.lastName
        case .identityFullName:
            [identity.firstName, identity.middleName, identity.lastName].compactMap { $0 }.filter { !$0.isEmpty }
                .joined(separator: " ").nilIfEmpty
        case .identityAddress1: identity.address1
        case .identityAddress2: identity.address2
        case .identityAddress3: identity.address3
        case .identityCity: identity.city
        case .identityState: identity.state
        case .identityPostalCode: identity.postalCode
        case .identityCountry: identity.country
        case .identityCompany: identity.company
        case .identityEmail: identity.email
        case .identityPhone: identity.phone
        case .identitySsn: identity.ssn
        case .identityUsername: identity.username
        case .identityPassportNumber: identity.passportNumber
        case .identityLicenseNumber: identity.licenseNumber
        default: nil
        }
    }
}

nonisolated private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
