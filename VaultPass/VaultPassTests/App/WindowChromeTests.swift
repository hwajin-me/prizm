import AppKit
import SwiftUI
import XCTest
@testable import VaultPass

@MainActor
final class WindowChromeTests: XCTestCase {
    func testAllSceneWindowProperties() {
        for scene in ["login", "totp", "unlock", "loading", "syncing", "vault", "settings", "about", "sheet"] {
            let window = makeWindow(AnyView(Text(scene)))
            XCTAssertEqual(window.titleVisibility, .hidden, scene)
            XCTAssertTrue(window.titlebarAppearsTransparent, scene)
            XCTAssertTrue(window.styleMask.contains(.fullSizeContentView), scene)
            XCTAssertEqual(window.titlebarSeparatorStyle, .none, scene)
            XCTAssertFalse(window.isMovableByWindowBackground, scene)
            XCTAssertFalse(window.isVisible, scene)
            window.close()
        }
    }

    func testRenderProductionRootsWhenRequested() async throws {
        guard let directory = ProcessInfo.processInfo.environment["VAULTPASS_RENDER_DIR"] else { return }
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        let auth = MockAuthRepository()
        let account = Account(userId: "fixture", email: "preview@example.com", name: nil,
                              serverEnvironment: ServerEnvironment(base: URL(string: "https://example.invalid")!, overrides: nil))
        let vault = MockVaultRepository()
        let repo = MockSyncTimestampRepository(storedDate: nil)
        let browser = VaultBrowserViewModel(vault: vault, search: RepositorySearchVaultUseCase(vault: vault),
            delete: StubDeleteUseCase(), permanentDelete: StubPermanentDeleteUseCase(), restore: StubRestoreUseCase(),
            createFolder: StubCreateFolder(), renameFolder: StubRenameFolder(), deleteFolder: StubDeleteFolder(),
            moveItem: StubMoveItem(), createCollection: StubCreateCollection(), renameCollection: StubRenameCollection(),
            deleteCollection: StubDeleteCollection(), syncTimestamp: repo, getLastSyncDate: GetLastSyncDateUseCaseImpl(repository: repo))
        let settings = SettingsSyncViewModel(repository: SettingsSyncRepositoryImpl(store: SettingsSyncRepositoryTests.Store(), defaults: InMemoryDefaults()), defaults: AppDefaults.store)
        let roots: [(String, AnyView)] = [
            ("login", AnyView(LoginView(viewModel: LoginViewModel(loginUseCase: MockLoginUseCase())))),
            ("unlock", AnyView(UnlockView(viewModel: UnlockViewModel(auth: auth, sync: MockSyncUseCase(), account: account)))),
            ("vault", AnyView(VaultBrowserView(viewModel: browser, faviconLoader: FaviconLoader(), makeEditViewModel: { _ in fatalError("Unused fixture action") }, makeCreateViewModel: { _, _, _ in fatalError("Unused fixture action") }))),
            ("settings", AnyView(SettingsView(authRepository: auth, settingsSync: settings)))
        ]
        for (name, root) in roots {
            for dark in [false, true] {
                let window = makeWindow(AnyView(root.preferredColorScheme(dark ? .dark : .light)))
                window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
                // Never order front/key: render the real theme frame while offscreen.
                try await Task.sleep(for: .milliseconds(300))
                let frame = try XCTUnwrap(window.contentView?.superview)
                frame.layoutSubtreeIfNeeded()
                let bitmap = try XCTUnwrap(frame.bitmapImageRepForCachingDisplay(in: frame.bounds))
                window.appearance?.performAsCurrentDrawingAppearance {
                    frame.cacheDisplay(in: frame.bounds, to: bitmap)
                }
                let png = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
                try png.write(to: URL(fileURLWithPath: directory).appendingPathComponent("\(name)-\(dark ? "dark" : "light").png"))
                XCTAssertFalse(window.isKeyWindow)
                XCTAssertFalse(window.isVisible)
                window.close()
            }
        }
    }

    private func makeWindow(_ root: AnyView) -> NSWindow {
        let window = NSWindow(contentRect: NSRect(x: -2000, y: -2000, width: 1100, height: 700),
                              styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        VaultPassWindowChrome.apply(to: window)
        window.contentView = NSHostingView(rootView: root.vaultpassWindowChrome()
            .background { Color(nsColor: .windowBackgroundColor).ignoresSafeArea() })
        return window
    }
}



private final class StubDeleteUseCase: DeleteVaultItemUseCase {
    func execute(id: String) async throws {}
}

private final class StubPermanentDeleteUseCase: PermanentDeleteVaultItemUseCase {
    func execute(id: String) async throws {}
}

private final class StubRestoreUseCase: RestoreVaultItemUseCase {
    func execute(id: String) async throws {}
}

private struct StubCreateFolder: CreateFolderUseCase {
    func execute(name: String) async throws -> Folder { Folder(id: "stub", name: name) }
}
private struct StubRenameFolder: RenameFolderUseCase {
    func execute(id: String, name: String) async throws -> Folder { Folder(id: id, name: name) }
}
private struct StubDeleteFolder: DeleteFolderUseCase {
    func execute(id: String) async throws {}
}
private struct StubMoveItem: MoveItemToFolderUseCase {
    func execute(itemId: String, folderId: String?) async throws {}
    func execute(itemIds: [String], folderId: String?) async throws {}
}
private struct StubCreateCollection: CreateCollectionUseCase {
    func execute(name: String, organizationId: String) async throws -> OrgCollection {
        OrgCollection(id: "stub", organizationId: organizationId, name: name)
    }
}
private struct StubRenameCollection: RenameCollectionUseCase {
    func execute(collectionId: String, name: String, organizationId: String) async throws -> OrgCollection {
        OrgCollection(id: collectionId, organizationId: organizationId, name: name)
    }
}
private struct StubDeleteCollection: DeleteCollectionUseCase {
    func execute(collectionId: String, organizationId: String) async throws {}
}
