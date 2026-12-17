import XCTest
@testable import VaultPass

/// "Moved to Trash · Undo": what one undo restores, when the offer ends, and how a second
/// removal replaces it. The restore step is a recording closure; no vault is involved.
@MainActor
final class RemovalUndoModelTests: XCTestCase {

    private struct Failure: LocalizedError { var errorDescription: String? { "Server said no" } }

    /// Records every restore and every finished outcome. Main-actor bound like the model.
    @MainActor
    private final class Recorder {
        var restored: [String] = []
        var outcomes: [RemovalUndoModel.Outcome] = []
        var failing: Set<String> = []
    }

    private func offer(_ model: RemovalUndoModel, _ ids: [String], kind: RemovalUndoModel.Kind = .trashed,
                       into recorder: Recorder) {
        model.offer(kind, itemIDs: ids, restore: { id in
            if recorder.failing.contains(id) { throw Failure() }
            recorder.restored.append(id)
        }, finished: { recorder.outcomes.append($0) })
    }

    func testUndoRestoresExactlyTheRemovedItems() async {
        let model = RemovalUndoModel(lifetime: .seconds(600))
        let recorder = Recorder()
        offer(model, ["a", "b", "c"], into: recorder)
        XCTAssertEqual(model.pending?.itemIDs, ["a", "b", "c"])
        XCTAssertEqual(model.pending?.message, "3 items moved to Trash")

        let outcome = await model.undo()
        XCTAssertEqual(recorder.restored, ["a", "b", "c"])
        XCTAssertEqual(outcome, RemovalUndoModel.Outcome(kind: .trashed, restored: ["a", "b", "c"], failed: [], firstError: nil))
        XCTAssertEqual(recorder.outcomes, [outcome].compactMap { $0 }, "the owner hears about it once")
        XCTAssertNil(model.pending, "an undo is used up")

        let again = await model.undo()
        XCTAssertNil(again)
        XCTAssertEqual(recorder.restored, ["a", "b", "c"], "a second undo restores nothing")
    }

    func testExpiryClearsThePendingUndo() async throws {
        let model = RemovalUndoModel(lifetime: .milliseconds(30))
        let recorder = Recorder()
        offer(model, ["a"], into: recorder)
        for _ in 0..<100 where model.pending != nil { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertNil(model.pending, "the offer ends on its own")
        let outcome = await model.undo()
        XCTAssertNil(outcome)
        XCTAssertTrue(recorder.restored.isEmpty, "nothing is restored after expiry")
    }

    func testASecondRemovalReplacesThePendingUndo() async throws {
        let model = RemovalUndoModel(lifetime: .milliseconds(150))
        let recorder = Recorder()
        offer(model, ["a"], into: recorder)
        try await Task.sleep(for: .milliseconds(100))
        offer(model, ["b", "c"], kind: .archived, into: recorder)
        XCTAssertEqual(model.pending?.itemIDs, ["b", "c"])
        XCTAssertEqual(model.pending?.message, "2 items archived")
        // The first offer's timer would have fired by now; it must not end the second one.
        try await Task.sleep(for: .milliseconds(80))
        XCTAssertEqual(model.pending?.itemIDs, ["b", "c"])

        _ = await model.undo()
        XCTAssertEqual(recorder.restored, ["b", "c"], "only the latest removal is undone")
    }

    func testFailuresAreReportedAndTheRestStillRestored() async {
        let model = RemovalUndoModel(lifetime: .seconds(600))
        let recorder = Recorder()
        recorder.failing = ["b"]
        offer(model, ["a", "b", "c"], into: recorder)
        let outcome = await model.undo()
        XCTAssertEqual(outcome?.restored, ["a", "c"])
        XCTAssertEqual(outcome?.failed, ["b"])
        XCTAssertEqual(outcome?.firstError, "Server said no")
    }

    func testDuplicatesAndEmptyOffersAreIgnored() {
        let model = RemovalUndoModel(lifetime: .seconds(600))
        let recorder = Recorder()
        offer(model, [], into: recorder)
        XCTAssertNil(model.pending)
        offer(model, ["a", "a", "b"], into: recorder)
        XCTAssertEqual(model.pending?.itemIDs, ["a", "b"])
        XCTAssertEqual(model.pending?.message, "2 items moved to Trash")
        offer(model, ["x"], into: recorder)
        XCTAssertEqual(model.pending?.message, "Moved to Trash")
        model.dismiss()
        XCTAssertNil(model.pending)
    }

    func testLockDuringAMultiItemUndoStopsTheRemainingRestores() async throws {
        let model = RemovalUndoModel(lifetime: .seconds(600))
        let recorder = Recorder()
        model.offer(.trashed, itemIDs: ["a", "b", "c"], restore: { id in
            recorder.restored.append(id)
            if id == "a" {
                NotificationCenter.default.post(name: .vaultDidLock, object: nil)
                // Lets a queued observer run before the next item.
                try await Task.sleep(for: .milliseconds(20))
            }
        }, finished: { recorder.outcomes.append($0) })

        let outcome = await model.undo()
        XCTAssertEqual(recorder.restored, ["a"], "no restore starts after the lock")
        XCTAssertEqual(outcome?.interrupted, true)
        XCTAssertTrue(recorder.outcomes.isEmpty, "the owner is not told, so nothing is reselected")
        XCTAssertNil(model.pending)
        XCTAssertFalse(model.isUndoing)
    }

    func testInvalidateStopsAnUndoBetweenItems() async {
        let model = RemovalUndoModel(lifetime: .seconds(600))
        let recorder = Recorder()
        model.offer(.archived, itemIDs: ["a", "b"], restore: { [weak model] id in
            recorder.restored.append(id)
            model?.invalidate()  // account switch while the first request runs
        }, finished: { recorder.outcomes.append($0) })
        let outcome = await model.undo()
        XCTAssertEqual(recorder.restored, ["a"])
        XCTAssertEqual(outcome?.interrupted, true)
        XCTAssertTrue(recorder.outcomes.isEmpty)
    }

    func testLockingTheVaultDropsTheOffer() async throws {
        let model = RemovalUndoModel(lifetime: .seconds(600))
        offer(model, ["a"], into: Recorder())
        NotificationCenter.default.post(name: .vaultDidLock, object: nil)
        for _ in 0..<100 where model.pending != nil { try await Task.sleep(for: .milliseconds(5)) }
        XCTAssertNil(model.pending, "no item IDs outlive the session")
    }
}
