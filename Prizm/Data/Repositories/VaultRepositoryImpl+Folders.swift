import Foundation
import os.log

extension VaultRepositoryImpl {
    // MARK: - Folder CRUD

    func createFolder(name: String) async throws -> Folder {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultError.decryptionFailed("empty folder name") }
        let encName = try await encryptFolderName(trimmed)
        let raw = try await apiClient.createFolder(encryptedName: encName)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let folder = Folder(id: raw.id, name: trimmed)
        folderStore.append(folder)
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Folder created: \(raw.id, privacy: .public)")
        return folder
    }

    func renameFolder(id: String, name: String) async throws -> Folder {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultError.decryptionFailed("empty folder name") }
        let encName = try await encryptFolderName(trimmed)
        _ = try await apiClient.updateFolder(id: id, encryptedName: encName)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        let folder = Folder(id: id, name: trimmed)
        if let idx = folderStore.firstIndex(where: { $0.id == id }) {
            folderStore[idx] = folder
        }
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Folder renamed: \(id, privacy: .public)")
        return folder
    }

    func deleteFolder(id: String) async throws {
        let generation = sessionGeneration
        try await accessState?.requireWritable()
        try await apiClient.deleteFolder(id: id)
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        folderStore.removeAll { $0.id == id }
        // Unfolder items that were in this folder (server does this too).
        for i in items.indices where items[i].folderId == id {
            items[i] = items[i].with(folderId: .some(nil))
        }
        indexesChanged()
        await notifyChanged(generation)
        logger.info("Folder deleted: \(id, privacy: .public)")
    }
}
