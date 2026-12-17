import Foundation

/// The pure part of the Apple Passwords sync: matching, the three-way compare, and the values
/// a save writes. No I/O, no clock, no actor: everything it needs is passed in, so it runs off
/// the main actor and is tested directly.
///
/// The three-way compare, per field group: the base is the digest of the value both sides
/// last agreed on (`AppleSyncLink.base`).
///   - neither side differs from the base: unchanged
///   - one side differs: that side's value goes to the other
///   - both differ: the same new value converges; different values are a conflict, and no
///     winner is ever chosen automatically
/// Passkeys are only ever added: a passkey new on either side goes to the other one, and a
/// removal does not travel, because losing a passkey cannot be undone.
nonisolated enum AppleSyncPlanner {
    static let exchangeDomain = "exchange-id"
    static let matchDomain = "site-username"

    /// Digests of every group of `fields`, keyed by the group's raw value.
    static func fingerprints(_ fields: AppleSyncFields, hasher: any AppleSyncKeyedHasher) -> [String: String] {
        Dictionary(uniqueKeysWithValues: AppleSyncFieldGroup.allCases.map {
            ($0.rawValue, hasher.digest(fields[$0], domain: $0.rawValue))
        })
    }

    // MARK: Plan

    nonisolated private enum Target { case linked(String), candidates([String]), unmatched, notLogin }

    static func plan(vaultpass: [VaultItem], collections: [OrgCollection], incoming: [AppleSyncIncomingItem],
                     state: AppleSyncState, hasher: any AppleSyncKeyedHasher, now: Date = Date()) -> AppleSyncPlan {
        var plan = AppleSyncPlan()
        let items = Dictionary(vaultpass.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var fields: [String: AppleSyncFields] = [:]
        for item in vaultpass { fields[item.id] = AppleSyncFields(item) }
        let links = Dictionary(state.links.map { ($0.itemID, $0) }, uniquingKeysWith: { first, _ in first })
        var linkByExchange: [String: String] = [:]
        var linksByAppleKey: [String: [String]] = [:]
        for link in state.links {
            if let key = link.exchangeKey { linkByExchange[key] = link.itemID }
            for key in link.appleKeys { linksByAppleKey[key, default: []].append(link.itemID) }
        }
        // Unlinked, usable VaultPass logins by every website + username pair, in memory only.
        var candidatesByKey: [String: [String]] = [:]
        for item in vaultpass where !item.isDeleted && links[item.id] == nil {
            for key in fields[item.id]?.matchKeys ?? [] { candidatesByKey[key, default: []].append(item.id) }
        }

        // First pass: which identity each received item points at. The exchange identity is
        // proof; a website + username is only a hint, so it counts every linked and unlinked
        // item that shares any of the pairs, and anything but exactly one goes to review.
        // Items with the same pairs share one lookup (and one candidate array), so many
        // same-site items cost one bucket scan, not one per item.
        var targets: [Target] = []
        var claims: [String: Int] = [:]
        var identitiesBySignature: [String: [String]] = [:]
        var signatureCount: [String: Int] = [:]
        var received: [(fields: AppleSyncFields?, exchange: String?, appleKeys: [String])] = []
        for entry in incoming {
            let appleFields = AppleSyncFields(entry.item)
            let exchange = entry.exchangeKey.map { hasher.digest($0, domain: exchangeDomain) }
            let keys = appleFields?.matchKeys ?? []
            let appleKeys = keys.map { hasher.digest($0, domain: matchDomain) }
            received.append((appleFields, exchange, appleKeys))
            guard appleFields != nil else { targets.append(.notLogin); continue }
            if let exchange, let itemID = linkByExchange[exchange] {
                targets.append(.linked(itemID))
                claims[itemID, default: 0] += 1
                continue
            }
            let signature = keys.joined(separator: "\u{1}")
            if identitiesBySignature[signature] == nil {
                var seen = Set<String>()
                var found: [String] = []
                for key in appleKeys { for id in linksByAppleKey[key] ?? [] where seen.insert(id).inserted { found.append(id) } }
                for key in keys { for id in candidatesByKey[key] ?? [] where seen.insert(id).inserted { found.append(id) } }
                identitiesBySignature[signature] = found
            }
            let found = identitiesBySignature[signature] ?? []
            signatureCount[signature, default: 0] += 1
            if found.count == 1, links[found[0]] != nil {
                targets.append(.linked(found[0]))
            } else {
                targets.append(found.isEmpty ? Target.unmatched : .candidates(found))
            }
        }
        for (signature, count) in signatureCount {
            for id in identitiesBySignature[signature] ?? [] { claims[id, default: 0] += count }
        }

        var touched = Set<String>()
        for (index, entry) in incoming.enumerated() {
            let (appleFields, exchange, appleKeys) = received[index]
            var row = AppleSyncRow(id: "apple-" + entry.id, kind: .newFromApple, title: entry.item.name,
                                   incomingID: entry.id, exchangeKey: exchange, appleKeys: appleKeys)
            guard let appleFields else {
                row.kind = .held
                row.reason = "Only logins take part in the sync. Use Receive to import this item."
                plan.rows.append(row)
                continue
            }
            row.appleFingerprints = fingerprints(appleFields, hasher: hasher)
            switch targets[index] {
            case .notLogin, .unmatched:
                break
            case .linked(let itemID):
                touched.insert(itemID)
                row.itemID = itemID
                guard claims[itemID, default: 0] == 1 else {
                    row.kind = .possibleDuplicate
                    row.candidates = [itemID]
                    row.reason = "Passwords sent more than one item for this VaultPass item. Remove the extra one in Passwords."
                    break
                }
                guard let link = links[itemID], let item = items[itemID], !item.isDeleted, let vaultpassFields = fields[itemID] else {
                    row.kind = .missingInVaultPass
                    row.reason = items[itemID]?.isDeleted == true ? "In VaultPass's trash." : "No longer in VaultPass."
                    break
                }
                row.title = item.name
                row.reviewedRevision = item.revisionDate
                row.needsMasterPassword = item.reprompt != 0
                compare(&row, link: link, vaultpass: vaultpassFields, apple: appleFields, hasher: hasher)
                hold(&row, item: item, collections: collections)
                if row.kind == .unchanged {
                    var refreshed = AppleSyncLink(itemID: itemID, exchangeKey: exchange ?? link.exchangeKey,
                        appleKeys: appleKeys.isEmpty ? link.appleKeys : appleKeys,
                        base: agreedBase(vaultpass: fingerprints(vaultpassFields, hasher: hasher), apple: row.appleFingerprints,
                                         previous: link.pending?.fingerprints == row.appleFingerprints
                                             ? link.pending?.fingerprints ?? link.base : link.base),
                        vaultpassRevision: item.revisionDate, syncedAt: link.syncedAt, pending: nil)
                    if refreshed != link {
                        refreshed.syncedAt = now
                        plan.linkRefreshes.append(refreshed)
                    }
                }
            case .candidates(let found):
                for id in found { touched.insert(id) }
                row.candidates = found
                if found.count == 1, links[found[0]] == nil, claims[found[0], default: 0] == 1, let item = items[found[0]],
                   let vaultpassFields = fields[found[0]],
                   AppleSyncFieldGroup.allCases.allSatisfy({ $0 == .passkeys || vaultpassFields.same($0, as: appleFields) }) {
                    // Identical website, username and values: the same login, proven by content
                    // that cannot differ. Link it; any passkey difference is merged like any other.
                    row.itemID = item.id
                    row.title = item.name
                    row.reviewedRevision = item.revisionDate
                    row.needsMasterPassword = item.reprompt != 0
                    let provisional = AppleSyncLink(itemID: item.id, exchangeKey: exchange, appleKeys: appleKeys,
                                                    base: fingerprints(vaultpassFields, hasher: hasher)
                                                        .merging([AppleSyncFieldGroup.passkeys.rawValue: ""]) { _, new in new },
                                                    vaultpassRevision: item.revisionDate, syncedAt: now)
                    compare(&row, link: provisional, vaultpass: vaultpassFields, apple: appleFields, hasher: hasher)
                    hold(&row, item: item, collections: collections)
                    if row.kind == .unchanged {
                        var link = provisional
                        link.base = agreedBase(vaultpass: fingerprints(vaultpassFields, hasher: hasher),
                                               apple: row.appleFingerprints, previous: provisional.base)
                        plan.linkRefreshes.append(link)
                    }
                } else {
                    // Never infer identity from differing content: the user decides.
                    row.kind = .possibleDuplicate
                    row.reason = found.count == 1
                        ? "A VaultPass login has the same website and username."
                        : "\(found.count) VaultPass logins share a website and username with it."
                }
            }
            plan.rows.append(row)
        }

        for item in vaultpass where !touched.contains(item.id) && !item.isDeleted {
            guard let vaultpassFields = fields[item.id] else { continue }
            var row = AppleSyncRow(id: "vaultpass-" + item.id, kind: .newInVaultPass, title: item.name, itemID: item.id,
                                   needsMasterPassword: item.reprompt != 0, reviewedRevision: item.revisionDate)
            if let link = links[item.id] {
                row.kind = .missingInApple
                row.appleKeys = link.appleKeys
                row.exchangeKey = link.exchangeKey
                let current = fingerprints(vaultpassFields, hasher: hasher)
                if let pending = link.pending, pending.fingerprints == current {
                    row.reason = "Sent to Passwords and not in this transfer yet."
                } else {
                    row.reason = "Not in this transfer. If you exported only some items, nothing is wrong."
                    if current != link.base { row.toApple = changedGroups(current, link.base) }
                }
            } else {
                row.toApple = AppleSyncFieldGroup.allCases.filter { !vaultpassFields[$0].isEmpty }
            }
            hold(&row, item: item, collections: collections)
            plan.rows.append(row)
        }
        return plan
    }

    /// Fills `toVaultPass`, `toApple`, `conflicts` and `kind` from the three-way compare.
    private static func compare(_ row: inout AppleSyncRow, link: AppleSyncLink, vaultpass: AppleSyncFields,
                                apple: AppleSyncFields, hasher: any AppleSyncKeyedHasher) {
        let vaultpassNow = fingerprints(vaultpass, hasher: hasher)
        let appleNow = row.appleFingerprints
        var base = link.base
        var unconfirmed = false
        if let pending = link.pending {
            if pending.fingerprints == appleNow {
                // Passwords shows exactly what was sent: the send is confirmed.
                base = pending.fingerprints
            } else {
                unconfirmed = true
            }
        }
        for group in AppleSyncFieldGroup.allCases {
            let key = group.rawValue
            let p = vaultpassNow[key], a = appleNow[key], b = base[key]
            guard p != a else { continue }
            if group == .passkeys {
                // Added only: each side gets the passkeys it lacks, when the other side gained them.
                let vaultpassKeys = Set(vaultpass[.passkeys].split(separator: "\n")), appleKeys = Set(apple[.passkeys].split(separator: "\n"))
                if a != b, !appleKeys.subtracting(vaultpassKeys).isEmpty { row.toVaultPass.append(group) }
                if p != b || unconfirmed, !vaultpassKeys.subtracting(appleKeys).isEmpty { row.toApple.append(group) }
                continue
            }
            if unconfirmed {
                // A send Passwords does not show. Resend only while Passwords still has the
                // value from before; anything else is decided by the user, never assumed.
                if a == b { row.toApple.append(group) } else { row.conflicts.append(group) }
                continue
            }
            let vaultpassChanged = p != b, appleChanged = a != b
            switch (vaultpassChanged, appleChanged) {
            case (true, false): row.toApple.append(group)
            case (false, true): row.toVaultPass.append(group)
            default: row.conflicts.append(group)
            }
        }
        row.kind = !row.conflicts.isEmpty ? .conflict : (row.toVaultPass.isEmpty && row.toApple.isEmpty ? .unchanged : .update)
    }

    /// Holds a row the user's permissions or the item's organization do not allow.
    private static func hold(_ row: inout AppleSyncRow, item: VaultItem, collections: [OrgCollection]) {
        let sends = !row.toApple.isEmpty || row.kind == .newInVaultPass || row.kind == .conflict
        let writes = !row.toVaultPass.isEmpty || row.kind == .conflict
        if sends, !item.canViewPassword(in: collections) {
            row.kind = .held
            row.reason = "An organization hides this item's password from you, so it cannot be sent."
        } else if writes, !item.canEdit(in: collections) {
            row.kind = .held
            row.reason = "You cannot edit this item in VaultPass, so changes from Passwords cannot be saved."
        }
    }

    /// The base after a sync: the agreed value where both sides are equal, and the previous
    /// base where they still differ, so the difference is seen again next time.
    static func agreedBase(vaultpass: [String: String], apple: [String: String], previous: [String: String]) -> [String: String] {
        var base: [String: String] = [:]
        for group in AppleSyncFieldGroup.allCases {
            let key = group.rawValue
            base[key] = vaultpass[key] == apple[key] ? apple[key] : previous[key] ?? ""
        }
        return base
    }

    private static func changedGroups(_ now: [String: String], _ base: [String: String]) -> [AppleSyncFieldGroup] {
        AppleSyncFieldGroup.allCases.filter { now[$0.rawValue] != base[$0.rawValue] }
    }

    /// Groups whose values differ, for a pair the user links by hand.
    static func differences(_ vaultpass: AppleSyncFields, _ apple: AppleSyncFields) -> [AppleSyncFieldGroup] {
        AppleSyncFieldGroup.allCases.filter { $0 != .passkeys && !vaultpass.same($0, as: apple) }
    }

    // MARK: Writing Apple's values

    /// `existing` with the chosen groups taken from `apple`. Everything Passwords cannot hold
    /// (custom fields, attachments, folder, organization, collections, history, re-prompt,
    /// favourite) stays as it is. Passkeys are added separately, through the passkey merge.
    static func applying(_ groups: Set<AppleSyncFieldGroup>, from apple: VaultItem, to existing: VaultItem) -> VaultItem {
        guard case .login(let current) = existing.content, case .login(let received) = apple.content else { return existing }
        var uris = current.uris
        if groups.contains(.sites) {
            // Keep VaultPass's address (path, match rule) for every website Passwords still has.
            let appleSites = Set(received.uris.compactMap { AppleSyncFields.site($0.uri) })
            uris = current.uris.filter { AppleSyncFields.site($0.uri).map(appleSites.contains) ?? false }
            let kept = Set(uris.compactMap { AppleSyncFields.site($0.uri) })
            uris += received.uris.filter { AppleSyncFields.site($0.uri).map { !kept.contains($0) } ?? false }
                .map { LoginURI(uri: $0.uri, matchType: nil) }
        }
        var login = LoginContent(username: groups.contains(.username) ? received.username : current.username,
                                 password: groups.contains(.password) ? received.password : current.password,
                                 uris: uris,
                                 totp: groups.contains(.otp) ? received.totp : current.totp,
                                 notes: groups.contains(.notes) ? received.notes : current.notes,
                                 customFields: current.customFields, passkeys: current.passkeys)
        login.passwordHistory = current.passwordHistory
        var content = ItemContent.login(login)
        content.updateContext = existing.content.updateContext
        return VaultItem(id: existing.id, name: groups.contains(.title) ? apple.name : existing.name,
                         isFavorite: existing.isFavorite, isDeleted: existing.isDeleted,
                         creationDate: existing.creationDate, revisionDate: existing.revisionDate, content: content,
                         reprompt: existing.reprompt, attachments: existing.attachments, folderId: existing.folderId,
                         organizationId: existing.organizationId, collectionIds: existing.collectionIds,
                         access: existing.access)
    }

    // MARK: Status

    /// Counts for the status between syncs. Never-sent logins count as waiting.
    static func status(vaultpass: [VaultItem], collections: [OrgCollection], state: AppleSyncState,
                       hasher: any AppleSyncKeyedHasher) -> AppleSyncStatus {
        var status = AppleSyncStatus(lastSync: state.lastSync, toReview: state.openReview,
                                     interrupted: state.attempt?.isInterrupted == true ? state.attempt?.phase : nil)
        let links = Dictionary(state.links.map { ($0.itemID, $0) }, uniquingKeysWith: { first, _ in first })
        for item in vaultpass where !item.isDeleted {
            guard let fields = AppleSyncFields(item), item.canViewPassword(in: collections) else { continue }
            guard let link = links[item.id] else { status.waitingToSend += 1; continue }
            let now = fingerprints(fields, hasher: hasher)
            if let pending = link.pending, pending.fingerprints == now {
                status.awaitingConfirmation += 1
            } else if now != link.base {
                status.waitingToSend += 1
            }
        }
        return status
    }
}
