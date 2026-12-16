import Foundation

/// Creates an independent item; server identity and opaque encrypted state never carry over.
nonisolated enum ItemDuplicate {
    static func draft(from item: VaultItem, configuration: FieldIntegrationSettings) -> DraftVaultItem {
        var content = DraftVaultItem(item).content
        if case .login(let source) = item.content {
            content = .login(DraftLoginContent(LoginContent(
                username: source.username, password: source.password, uris: source.uris,
                totp: source.totp, notes: source.notes, customFields: source.customFields
            )))
        }
        var draft = DraftVaultItem(
            id: UUID().uuidString, folderId: item.folderId, name: item.name + " copy",
            isFavorite: item.isFavorite, isDeleted: false, creationDate: item.creationDate,
            revisionDate: item.revisionDate, content: content, reprompt: item.reprompt,
            organizationId: item.organizationId, collectionIds: item.collectionIds
        )
        // Attachments are not copied, so an icon pointing at one would point at the original's
        // attachment. Checked under every name Icon owns, whether or not Icon is switched on
        // now: switched back on, a kept reference would be read again. Other icon values
        // (symbols, URLs) and other fields stay.
        let names = Set(configuration.ownedNames(.icon))
        draft.metadataFields.removeAll { field in
            field.type == .text && names.contains(field.name)
                && (field.value?.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix(ItemMetadata.attachmentIconPrefix) ?? false)
        }
        return draft
    }
}
