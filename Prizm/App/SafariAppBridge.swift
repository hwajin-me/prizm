import Combine
import Foundation
import Darwin
import Security
import os

/// The app alone reads the already-decrypted vault. The extension receives no key.
@MainActor final class SafariAppBridge {
    private static var retained: SafariAppBridge?
    private let session = SafariFillSession()
    /// "Sign in with" flows; ended with the fill grants on lock, account switch and epoch change.
    private let signIn = SafariSignInFlows()
    private var lastEpoch: UInt64?
    private var watcher: Task<Void, Never>?
    private var prewarming: Task<Void, Never>?
    private weak var root: RootViewModel?
    private let vault: VaultRepositoryImpl
    /// Save Login and Generate Password. Nil: the bridge answers those with "rejected".
    private let saves: SafariSaveCoordinator?
    static func start(root: RootViewModel, vault: VaultRepositoryImpl, saves: SafariSaveCoordinator? = nil) {
        guard !AppContainer.isRunningTests else { return }
        let bridge = SafariAppBridge(root: root, vault: vault, saves: saves)
        retained = bridge
        bridge.watch(root)
        bridge.listen()
    }

    /// Lock, sign-out and account switch all change the root's screen: forget grants, the
    /// index and sign-in flows at once, not at the next Safari request. (The published value
    /// is read as an async sequence; PrizmApp.swift stays untouched.)
    private func watch(_ root: RootViewModel) {
        let screens = root.$screen.values
        watcher = Task { [weak self] in
            for await _ in screens {
                guard let self else { return }
                self.prewarming?.cancel()
                await self.session.forget()
                await self.signIn.forget()
                self.prewarmIndex()
            }
        }
    }

    /// After unlock, builds the site index off the main actor, so the first popover answers as
    /// fast as the later ones. The vault may still be loading, so it looks again for a while.
    private func prewarmIndex() {
        let vault = self.vault, session = self.session
        prewarming = Task { [weak self] in
            for _ in 0..<30 {
                guard !Task.isCancelled, let root = self?.root, root.isVaultUnlocked, !root.safariBlocked else { return }
                let ticket = await session.forgotten
                do {
                    let snapshot = try await vault.itemsSnapshot()
                    if !snapshot.items.isEmpty { return await session.prewarm(snapshot.items, revision: snapshot.revision, ticket: ticket) }
                    try await Task.sleep(for: .milliseconds(500))
                } catch {
                    Self.log.debug("Safari index not prepared: \(String(describing: type(of: error)), privacy: .public)")
                    return
                }
            }
        }
    }
    private init(root: RootViewModel, vault: VaultRepositoryImpl, saves: SafariSaveCoordinator?) {
        self.root = root; self.vault = vault; self.saves = saves
    }
    nonisolated private static let log = Logger(subsystem: "com.prizm", category: "Safari")

    /// Records why Safari cannot reach Prizm, for the extension's popover; nil clears it.
    /// Only a short code is stored, never a path.
    private static func report(_ failure: String?) {
        if let failure { log.error("Safari connection unavailable: \(failure, privacy: .public)") }
        SharedPreferences.store?.set(failure, forKey: SafariSocket.failureKey)
    }

    /// A kernel queue that becomes readable when an entry of the socket's folder is added,
    /// removed or renamed. Nil when the folder cannot be watched.
    private static func watchFolder(of path: String) -> (queue: Int32, folder: Int32)? {
        let folder = open((path as NSString).deletingLastPathComponent, O_EVTONLY)
        guard folder >= 0 else { return nil }
        let queue = kqueue()
        var change = kevent(ident: UInt(folder), filter: Int16(EVFILT_VNODE), flags: UInt16(EV_ADD | EV_CLEAR),
                            fflags: UInt32(NOTE_WRITE | NOTE_DELETE | NOTE_RENAME), data: 0, udata: nil)
        guard queue >= 0, kevent(queue, &change, 1, nil, 0, nil) == 0 else {
            if queue >= 0 { close(queue) }
            close(folder)
            return nil
        }
        return (queue, folder)
    }

    private func listen() {
        let path: String
        do { path = try SafariSocket.path() } catch { return Self.report("container") }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return Self.report("socket errno=\(errno)") }
        // Only one app instance should own this endpoint. Never unlink a live listener.
        let probe = socket(AF_UNIX, SOCK_STREAM, 0)
        // Non-blocking, because this runs on the main thread while launching. A listener that
        // is too busy to answer at once is still alive.
        if probe >= 0 { _ = fcntl(probe, F_SETFL, O_NONBLOCK) }
        let connected = probe >= 0 ? try? SafariSocket.withAddress { connect(probe, $0, $1) } : nil
        let probeError = errno
        let active = connected == 0 || (connected != nil && [EINPROGRESS, EAGAIN].contains(probeError))
        if probe >= 0 { close(probe) }
        guard !active else {
            close(fd)
            Self.log.info("Another Prizm instance owns the Safari connection")
            return
        }
        unlink(path)
        let bound: Int32
        do { bound = try SafariSocket.withAddress { bind(fd, $0, $1) } } catch {
            close(fd); return Self.report("address")
        }
        guard bound == 0 else { let code = errno; close(fd); return Self.report("bind errno=\(code)") }
        guard Darwin.listen(fd, 4) == 0 else { let code = errno; close(fd); return Self.report("listen errno=\(code)") }
        chmod(path, 0o600)
        var node = stat()
        guard lstat(path, &node) == 0 else { let code = errno; close(fd); return Self.report("lstat errno=\(code)") }
        let inode = node.st_ino
        Self.report(nil)
        let watch = Self.watchFolder(of: path)
        Thread.detachNewThread { [weak self] in
            while true {
                var current = stat()
                if lstat(path, &current) != 0 || current.st_ino != inode {
                    close(fd)
                    if let watch { close(watch.queue); close(watch.folder) }
                    Task { @MainActor [weak self] in self?.listen() }
                    return
                }
                // Sleeps until a connection arrives or the folder changes (the socket was
                // replaced); without the folder watch it has to look now and then.
                var ready = [pollfd(fd: fd, events: Int16(POLLIN), revents: 0),
                             pollfd(fd: watch?.queue ?? -1, events: Int16(POLLIN), revents: 0)]
                let polled = poll(&ready, 2, watch == nil ? 5_000 : 60_000)
                if polled == 0 { continue }
                if let watch, polled > 0, ready[1].revents != 0 {
                    var event = kevent(); var now = timespec()
                    _ = kevent(watch.queue, nil, 0, &event, 1, &now)   // Consumes the notification.
                }
                if polled < 0 {
                    let code = errno
                    Logger(subsystem: "com.prizm", category: "Safari").error("poll errno=\(code)")
                    if code != EINTR { Thread.sleep(forTimeInterval: 0.1) }
                    continue
                }
                guard ready[0].revents != 0 else { continue }
                let peer = accept(fd, nil, nil)
                if peer < 0 {
                    let code = errno
                    Logger(subsystem: "com.prizm", category: "Safari").error("accept errno=\(code)")
                    if code == EINTR || code == ECONNABORTED { continue }
                    Thread.sleep(forTimeInterval: code == EMFILE ? 1 : 0.1)
                    continue
                }
                // One thread per connection: a slow or idle connection never blocks another.
                guard SafariConnectionCount.shared.enter() else { close(peer); continue }
                Thread.detachNewThread { [weak self] in
                    defer { close(peer); SafariConnectionCount.shared.leave() }
                    self?.serve(peer)
                }
            }
        }
    }

    /// One kept connection: full signature check and nonce once, then requests until the
    /// extension goes quiet. Before each request the peer's audit token and code validity are
    /// checked again, and again before the reply is written.
    nonisolated private func serve(_ peer: Int32) {
        SafariSocket.configure(peer)
        guard let verified = SafariSocket.verify(peer, identifier: "us.myong.prizm.safari") else { return }
        var nonce = Data(count: 32)
        let randomStatus = nonce.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        guard randomStatus == errSecSuccess, (try? SafariSocket.write(nonce, to: peer, deadline: Date().addingTimeInterval(2))) != nil else { return }
        var first = true
        var patience = SafariPatience.start
        while true {
            // Idle connections close after a while; the extension reconnects on demand.
            let idle = Date().addingTimeInterval(first ? 2 : SafariConnectionCount.idleTimeout)
            guard let packet = try? SafariSocket.read(peer, maximum: first ? 8224 : 8192, deadline: idle),
                  SafariSocket.stillTrusted(peer, verified) else { return }
            let body: Data
            if first {
                guard packet.prefix(32) == nonce else { return }
                body = Data(packet.dropFirst(32)); first = false
            } else {
                body = packet
            }
            let pending = SafariPendingResponse()
            Task { @MainActor [weak self] in
                // A request already answered "appBusy" must never run later.
                guard let self, pending.claim() else { return }
                pending.finish(await self.respond(body))
            }
            let response: Data
            switch pending.wait(start: patience, finish: SafariPatience.finish) {
            case .reply(let data):
                response = data
                patience = SafariPatience.start
            case .notStarted:
                // The main thread is busy: say so, instead of a silence that looks like a lock.
                // The next request on this connection waits longer.
                Self.log.info("Safari request answered as busy")
                response = SafariSaveReply.status("appBusy")
                patience = SafariPatience.startAfterBusy
            case .noAnswer:
                Self.log.error("Safari request did not finish in time")
                return
            }
            guard SafariSocket.stillTrusted(peer, verified),
                  (try? SafariSocket.write(response, to: peer, deadline: Date().addingTimeInterval(2))) != nil else { return }
        }
    }

    private func respond(_ request: Data) async -> Data {
        let locked = SafariSaveReply.status("locked")
        // Locked: answer "locked" before decoding, so a sent login is never even parsed or kept.
        guard let root, root.isVaultUnlocked, !root.safariBlocked else {
            await session.forget(); await signIn.forget()
            return locked
        }
        let epoch = root.safariEpoch
        if lastEpoch != epoch {
            // Unlock, lock or account switch since the last request: earlier grants and saves are stale.
            if lastEpoch != nil { saves?.discardAll() }
            lastEpoch = epoch; await session.invalidate(); await signIn.forget()
        }
        let generation = await vault.sessionGeneration
        if SafariSignInRequest.isSignIn(request) {
            return await handleSignIn(request, root: root, epoch: epoch, generation: generation)
        }
        let parsed: SafariFillRequest
        do { parsed = try SafariFillRequest.decode(request) } catch { return SafariSaveReply.status("rejected") }
        if ["save", "generate"].contains(parsed.action) {
            return await save(parsed, root: root, epoch: epoch, generation: generation)
        }
        do {
            let vault = self.vault
            let response = try await session.handlePending(request, peerTrusted: true, generation: generation,
                revisioned: {
                    let snapshot = try await vault.itemsSnapshot()
                    return (items: snapshot.items, revision: Optional(snapshot.revision))
                }, currentGeneration: { await vault.sessionGeneration },
                oneTimeCode: { seed in
                    try await GenerateTOTPCodeUseCaseImpl(crypto: PrizmCryptoServiceImpl()).execute(seed: seed, at: Date()).digits
                })
            let currentGeneration = await vault.sessionGeneration
            guard root.isVaultUnlocked, !root.safariBlocked, root.safariEpoch == epoch, currentGeneration == generation else { await session.invalidate(); return locked }
            return response
        } catch { return SafariSaveReply.status("rejected") }
    }

    /// "Sign in with": the flow actor releases one provider value per step, on the provider's
    /// exact origin only. A reply is withheld if Prizm locked or switched while it was made.
    private func handleSignIn(_ request: Data, root: RootViewModel, epoch: UInt64, generation: UInt64) async -> Data {
        let locked = SafariSaveReply.status("locked")
        do {
            let vault = self.vault
            let snapshot = try await vault.itemsSnapshot()
            let items = snapshot.items
            let collections = try await vault.collections()
            let index = await session.index(for: items, revision: snapshot.revision)
            let response = try await signIn.handle(request, generation: generation, items: items, index: index, collections: collections,
                oneTimeCode: { seed in
                    try await GenerateTOTPCodeUseCaseImpl(crypto: PrizmCryptoServiceImpl()).execute(seed: seed, at: Date()).digits
                })
            let currentGeneration = await vault.sessionGeneration
            guard root.isVaultUnlocked, !root.safariBlocked, root.safariEpoch == epoch, currentGeneration == generation else {
                await signIn.forget(); await session.invalidate()
                return locked
            }
            return response
        } catch {
            Logger(subsystem: "com.prizm", category: "Safari").error("Sign-in request refused: \(String(describing: type(of: error)), privacy: .public)")
            return SafariSaveReply.status("rejected")
        }
    }

    /// Routes Save Login / Generate Password to the coordinator, which only ever opens a
    /// sheet the user confirms. The shared rate limit applies; lock races discard everything.
    private func save(_ request: SafariFillRequest, root: RootViewModel, epoch: UInt64, generation: UInt64) async -> Data {
        guard let saves else { return SafariSaveReply.status("rejected") }
        do {
            try await session.admit()
            let reply = try await saves.receive(request, generation: generation)
            let currentGeneration = await vault.sessionGeneration
            guard root.isVaultUnlocked, !root.safariBlocked, root.safariEpoch == epoch, currentGeneration == generation else {
                saves.discardAll(); await session.invalidate()
                return SafariSaveReply.status("locked")
            }
            return try JSONSerialization.data(withJSONObject: reply)
        } catch {
            let status = SafariSaveReply.status(for: error)
            if status == "rejected" {
                Logger(subsystem: "com.prizm", category: "Safari").error("Safari \(request.action, privacy: .public) refused: \(String(describing: type(of: error)), privacy: .public)")
            }
            return SafariSaveReply.status(status)
        }
    }
}

/// Status replies the popup understands. Holds no credential.
nonisolated enum SafariSaveReply {
    static func status(_ value: String) -> Data {
        Data("{\"version\":1,\"status\":\"\(value)\"}".utf8)
    }
    static func status(for error: any Error) -> String {
        switch error {
        case is VaultAccessError: "readOnly"
        case SafariSaveError.unsatisfiableRules: "unsatisfiable"
        case SafariSaveError.busy: "busy"
        default: "rejected"
        }
    }
}

/// Hands one request from the socket thread to the main actor and its reply back. The main
/// actor claims the request before touching it; the socket thread can give up only on a request
/// nobody claimed. So each request either runs, or is reported as not run, never both.
nonisolated final class SafariPendingResponse: @unchecked Sendable {
    nonisolated enum Outcome: Equatable {
        case reply(Data)
        /// Nobody claimed it in time, and nobody can any more.
        case notStarted
        /// It began but did not finish in time.
        case noAnswer
    }
    nonisolated private enum State { case waiting, started, abandoned, finished(Data) }
    private let condition = NSCondition()
    private var state = State.waiting

    func claim() -> Bool {
        condition.withLock {
            guard case .waiting = state else { return false }
            state = .started
            condition.signal()
            return true
        }
    }

    func finish(_ data: Data) {
        condition.withLock {
            state = .finished(data)
            condition.signal()
        }
    }

    func wait(start: TimeInterval, finish: TimeInterval) -> Outcome {
        condition.withLock {
            let startBy = Date().addingTimeInterval(start)
            while case .waiting = state, condition.wait(until: startBy) {}
            if case .waiting = state {
                state = .abandoned
                return .notStarted
            }
            let finishBy = Date().addingTimeInterval(finish)
            while case .started = state, condition.wait(until: finishBy) {}
            if case .finished(let data) = state { return .reply(data) }
            return .noAnswer
        }
    }
}

/// Bounds concurrent extension connections (Safari runs one extension process; a few are
/// enough for a restart overlapping an old process).
nonisolated final class SafariConnectionCount: @unchecked Sendable {
    static let shared = SafariConnectionCount()
    static let limit = 4
    static let idleTimeout: TimeInterval = 30
    private let lock = NSLock()
    private var count = 0

    func enter() -> Bool {
        lock.withLock {
            guard count < Self.limit else { return false }
            count += 1
            return true
        }
    }

    func leave() { lock.withLock { count -= 1 } }
}
