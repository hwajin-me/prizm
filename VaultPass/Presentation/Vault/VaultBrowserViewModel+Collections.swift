#if canImport(AppKit)
import AppKit
#else
import UIKit
#endif
import Combine
import Foundation
import os.log
import SwiftUI

extension VaultBrowserViewModel {
    func refreshOrganizations() {
        let generation = lockGeneration
        Task { [weak self] in
            guard let self else { return }
            do {
                let loadedOrganizations = try await vault.organizations()
                let loadedCollections = try await vault.collections()
                // Loaded with the organizations: role exemptions depend on them.
                let loadedPolicies = try await vault.effectivePolicies()
                guard generation == lockGeneration else { return }
                organizations = loadedOrganizations
                collections = loadedCollections
                OrganizationPolicyState.shared.update(loadedPolicies)
            } catch {
                logger.error("Failed to load organizations: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    // MARK: - Collection CRUD

    func createCollection(name: String, organizationId: String) {
        guard allowMutation() else { return }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        Task {
            do {
                _ = try await createCollectionUseCase.execute(name: trimmed, organizationId: organizationId)
                refreshOrganizations()
                refreshCounts()
            } catch {
                logger.error("Create collection failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
            }
        }
    }

    func renameCollection(id: String, organizationId: String, name: String) {
        guard allowMutation() else { return }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        Task {
            do {
                _ = try await renameCollectionUseCase.execute(collectionId: id, name: trimmed,
                                                               organizationId: organizationId)
                refreshOrganizations()
                refreshCounts()
            } catch {
                logger.error("Rename collection failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
            }
        }
    }

    func deleteCollection(id: String, organizationId: String) {
        guard allowMutation() else { return }
        Task {
            do {
                let wasSelected = if case .collection(let cid) = sidebarSelection { cid == id } else { false }
                try await deleteCollectionUseCase.execute(collectionId: id, organizationId: organizationId)
                if wasSelected { sidebarSelection = .allItems }
                refreshOrganizations()
                refreshCounts()
            } catch {
                logger.error("Delete collection failed: \(error.localizedDescription, privacy: .public)")
                actionError = error.localizedDescription
            }
        }
    }
}
