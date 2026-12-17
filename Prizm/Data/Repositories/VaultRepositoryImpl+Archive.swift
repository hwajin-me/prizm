import Foundation
import os.log

extension VaultRepositoryImpl {
    // MARK: - Archive

    /// Archives or unarchives the item with `id` on the server, then refetches it.
    ///
    /// - Security goal: same as `restoreItem`: only the cipher ID is sent; no key material.
    /// - Unsupported servers (Vaultwarden, or Bitwarden with the feature off) answer 404 or 405.
    ///   That is remembered until the vault locks and reported as `VaultError.archiveUnsupported`;
    ///   nothing changes locally, because a local-only flag would hide the item here while every
    ///   other device still shows it. A 404 can also mean the item is gone, so it disables
    ///   Archive only when the capability is missing on its own (`archiveFailureCause`).
    /// - Not used: Bitwarden's `GET /api/config` `featureStates`. An archive flag there would be
    ///   the better capability signal, but its exact name could not be verified for this change
    ///   (no server or source at hand), and a guessed name would silently hide Archive.
    ///   TODO: read the flag from `featureStates` once its name is confirmed against the server.
    func setArchived(_ archived: Bool, id: String) async throws {
        let generation = sessionGeneration
        let lease = try await acquireItem(id, generation: generation)
        defer { releaseItem(lease) }
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        guard !archiveUnsupported else { throw VaultError.archiveUnsupported }
        try await accessState?.requireWritable()
        guard let item = items.first(where: { $0.id == id }) else { throw VaultError.itemNotFound(id) }
        // Archive and Trash are separate places: a trashed item is restored first.
        guard !item.isDeleted else { throw VaultError.itemNotFound(id) }
        guard item.isArchived != archived else { return }
        guard item.canEdit(in: collectionStore) else { throw VaultError.readOnlyItem }
        do {
            if archived {
                try await apiClient.archiveCipher(id: id)
            } else {
                try await apiClient.unarchiveCipher(id: id)
            }
        } catch APIError.httpError(let status, let body) where Self.archiveUnsupportedStatuses.contains(status) {
            switch await archiveFailureCause(status: status, body: body, id: id) {
            case .serverLacksArchive:
                if generation == sessionGeneration { archiveUnsupported = true }
                logger.error("Archive unsupported by this server (HTTP \(status, privacy: .public))")
                throw VaultError.archiveUnsupported
            case .itemGone:
                logger.info("Archive target no longer exists on the server; removed locally")
                await forgetGoneItem(id, generation: generation)
                throw VaultError.itemNoLongerExists
            case .undetermined:
                // Neither proven: report the server's answer and keep Archive available.
                throw APIError.httpError(statusCode: status, body: body)
            }
        }
        guard generation == sessionGeneration else { throw VaultError.vaultLocked }
        // The server's date replaces this one in `refreshMutation`, or at the next sync.
        if let index = items.firstIndex(where: { $0.id == id }) {
            items[index] = items[index].with(archivedDate: .some(archived ? Date() : nil))
            itemsChanged([id])
        }
        await refreshMutation(id: id)
        await notifyChanged(generation)
        logger.info("Vault item \(archived ? "archived" : "unarchived", privacy: .public): \(id, privacy: .public)")
    }

    func isArchiveSupported() async -> Bool { !archiveUnsupported }

    enum ArchiveFailureCause: Equatable { case serverLacksArchive, itemGone, undetermined }

    /// Why an archive request answered 404 or 405.
    ///
    /// Fix (red team P2): every 404 used to disable Archive for the session, also when another
    /// client had just deleted the item. Now:
    /// - 405, or a 404 whose body is not a JSON object (an HTML page or nothing, as routers send
    ///   for a path they do not know): the route is missing.
    /// - A JSON 404 is also what Bitwarden sends for a cipher it does not have, so the cipher is
    ///   fetched (`GET /ciphers/{id}`): still there means the route is missing; a 404 means the
    ///   item is gone; anything else (offline, 5xx) proves neither.
    func archiveFailureCause(status: Int, body: String, id: String) async -> ArchiveFailureCause {
        if status == 405 || !Self.looksLikeJSONObject(body) { return .serverLacksArchive }
        do {
            _ = try await apiClient.fetchCipher(id: id)
            return .serverLacksArchive
        } catch APIError.httpError(let code, _) where code == 404 {
            return .itemGone
        } catch {
            logger.error("Archive 404 not classified: \(String(describing: type(of: error)), privacy: .public)")
            return .undetermined
        }
    }

    /// The error text is a prefix of the body and may be cut off, so only its start is checked.
    nonisolated static func looksLikeJSONObject(_ body: String) -> Bool {
        body.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{")
    }

    /// The server says the item is gone: drop it here too, as a sync would.
    private func forgetGoneItem(_ id: String, generation: UInt64) async {
        guard generation == sessionGeneration else { return }
        items.removeAll { $0.id == id }
        staleMutationIds.remove(id)
        itemsChanged([id])
        await dropKey(for: id, generation: generation)
        await notifyChanged(generation)
    }

    /// Not Found and Method Not Allowed: the route does not exist on this server.
    nonisolated static let archiveUnsupportedStatuses: Set<Int> = [404, 405]
}
