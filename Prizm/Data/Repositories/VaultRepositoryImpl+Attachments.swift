import Foundation
import os.log

extension VaultRepositoryImpl {
    // MARK: - Attachment cache patch

    /// Replaces the `attachments` array for the item identified by `cipherId` in the
    /// in-memory store without triggering a full re-sync.
    func updateAttachments(_ attachments: [Attachment], for cipherId: String) async {
        let generation = sessionGeneration
        let lease: ItemLease
        do {
            lease = try await acquireItem(cipherId, generation: generation)
        } catch {
            logger.info("Attachment list not patched: vault locked or task cancelled; next sync refreshes it")
            return
        }
        defer { releaseItem(lease) }
        guard generation == sessionGeneration else { return }
        guard let index = items.firstIndex(where: { $0.id == cipherId }) else {
            logger.error("updateAttachments: cipher not found in cache — id=\(cipherId, privacy: .public)")
            return
        }
        items[index] = items[index].with(attachments: attachments)
        itemsChanged([cipherId])
        await refreshMutation(id: cipherId)
        await notifyChanged(generation)
        logger.info("Vault item attachments updated: cipher=\(cipherId, privacy: .public) count=\(attachments.count, privacy: .public)")
    }
}
