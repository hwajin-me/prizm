import Foundation
import os.log

extension VaultRepositoryImpl {
    // MARK: - Collection CRUD

    /// Creates a new collection within an organization.
    ///
    /// - Security goal: collection names are encrypted with the *org* symmetric key
    ///   (not the vault key) so that all members of the organization can decrypt them.
    ///   Reference: Bitwarden Security Whitepaper §4 — "Organization Key Wrapping".
    func createCollection(name: String, organizationId: String) async throws -> OrgCollection {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        try requireCollectionCreator(organizationId)
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultError.decryptionFailed("empty collection name") }
        let encName = try await encryptCollectionName(trimmed, organizationId: organizationId)
        // The session may have changed while encrypting or checking access: never send one
        // account's change with the next account's credentials.
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let raw = try await apiClient.createCollection(organizationId: organizationId,
                                                        encryptedName: encName)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        // Bitwarden gives the member who creates a collection Manage access to it; the next
        // sync confirms. Without it a manager could not rename what they just created.
        let collection = OrgCollection(id: raw.id, organizationId: organizationId, name: trimmed,
                                       readOnly: raw.readOnly, hidePasswords: raw.hidePasswords, manage: true)
        collectionStore.append(collection)
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Collection created: \(raw.id, privacy: .public)")
        return collection
    }

    /// Renames an existing collection. New name encrypted with the org key.
    func renameCollection(id: String, organizationId: String, name: String) async throws -> OrgCollection {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        try requireCollectionEditor(id, organizationId: organizationId)
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultError.decryptionFailed("empty collection name") }
        let encName = try await encryptCollectionName(trimmed, organizationId: organizationId)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        _ = try await apiClient.renameCollection(id: id, organizationId: organizationId,
                                                  encryptedName: encName)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let existing = collectionStore.first(where: { $0.id == id })
        let collection = OrgCollection(id: id, organizationId: organizationId, name: trimmed,
                                       readOnly: existing?.readOnly ?? false,
                                       hidePasswords: existing?.hidePasswords ?? false,
                                       manage: existing?.manage ?? false)
        if let idx = collectionStore.firstIndex(where: { $0.id == id }) {
            collectionStore[idx] = collection
        }
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Collection renamed: \(id, privacy: .public)")
        return collection
    }

    /// Deletes a collection from an organization and removes it from the local cache.
    ///
    /// Items that were in the collection are NOT deleted — they remain in the vault
    /// with stale `collectionIds` entries that no longer match a known collection.
    func deleteCollection(id: String, organizationId: String) async throws {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        try requireCollectionDeleter(id, organizationId: organizationId)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        try await apiClient.deleteCollection(id: id, organizationId: organizationId)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        collectionStore.removeAll { $0.id == id }
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Collection deleted: \(id, privacy: .public)")
    }
}
