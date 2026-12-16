import AppKit
import SwiftUI

/// The countdown ring with the remaining seconds in the middle.
///
/// An AppKit view on purpose: any SwiftUI view that changes every second makes the hosting view
/// lay the window out again every second (about 13 ms each time), for as long as a code is on
/// screen. This one only redraws its own few points.
struct CountdownRingView: NSViewRepresentable {

    let period: Int
    /// False while the window is covered: nothing is drawn then, so nothing needs to tick.
    let isRunning: Bool

    func makeNSView(context: Context) -> CountdownRingNSView { CountdownRingNSView() }

    func updateNSView(_ view: CountdownRingNSView, context: Context) {
        view.period = period
        view.isRunning = isRunning
    }

    static func dismantleNSView(_ view: CountdownRingNSView, coordinator: ()) {
        view.isRunning = false
    }
}

final class CountdownRingNSView: NSView {

    var period = 30 {
        didSet { if period != oldValue { needsDisplay = true } }
    }

    var isRunning = false {
        didSet { if isRunning != oldValue { updateTimer() } }
    }

    override var isFlipped: Bool { true }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        updateTimer()
    }

    /// Joins or leaves the shared clock: a long Codes list has one timer, not one per row.
    private func updateTimer() {
        if isRunning, window != nil {
            needsDisplay = true
            CountdownClock.shared.add(self)
        } else {
            CountdownClock.shared.remove(self)
        }
    }

    override func draw(_ dirtyRect: NSRect) {
        let code = TOTPCodeRowView.code(TOTPCode(digits: "", period: period, secondsRemaining: period), at: .now)
        let expiring = code.isExpiringSoon
        let width: CGFloat = expiring ? 4 : 2
        let center = NSPoint(x: bounds.midX, y: bounds.midY)
        let radius = min(bounds.width, bounds.height) / 2 - 2

        let track = NSBezierPath(ovalIn: NSRect(x: center.x - radius, y: center.y - radius,
                                                width: radius * 2, height: radius * 2))
        track.lineWidth = width
        NSColor.quaternaryLabelColor.setStroke()
        track.stroke()

        let progress = CGFloat(code.secondsRemaining) / CGFloat(max(code.period, 1))
        let arc = NSBezierPath()
        arc.appendArc(withCenter: center, radius: radius, startAngle: -90, endAngle: -90 + 360 * progress)
        arc.lineWidth = width
        arc.lineCapStyle = .round
        (expiring ? NSColor.systemOrange : NSColor.controlAccentColor).setStroke()
        arc.stroke()

        // The same size as Typography.utility, which is a SwiftUI font and cannot be drawn here.
        let size = NSFont.preferredFont(forTextStyle: .caption1).pointSize
        let text = NSAttributedString(string: "\(code.secondsRemaining)", attributes: [
            .font: NSFont.monospacedDigitSystemFont(ofSize: size, weight: expiring ? .bold : .regular),
            .foregroundColor: NSColor.labelColor,
        ])
        let textSize = text.size()
        text.draw(at: NSPoint(x: center.x - textSize.width / 2, y: center.y - textSize.height / 2))
    }
}

/// One once-per-second timer for every visible countdown ring, running only while at least
/// one ring is visible. Rings are held weakly, so a ring that goes away without leaving (a
/// torn-down window) cannot keep the timer alive.
@MainActor
final class CountdownClock {
    static let shared = CountdownClock()

    private let views = NSHashTable<CountdownRingNSView>.weakObjects()
    private var timer: Timer?

    /// Rings currently ticking; for tests.
    var count: Int { views.allObjects.count }
    var isTicking: Bool { timer != nil }

    func add(_ view: CountdownRingNSView) {
        views.add(view)
        guard timer == nil else { return }
        // Fires just after each full second, so the numbers change together with the clock.
        let next = Date(timeIntervalSince1970: Date.now.timeIntervalSince1970.rounded(.down) + 1.005)
        let timer = Timer(fire: next, interval: 1, repeats: true) { _ in
            MainActor.assumeIsolated { CountdownClock.shared.tick() }
        }
        timer.tolerance = 0.05
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    func remove(_ view: CountdownRingNSView) {
        views.remove(view)
        if views.allObjects.isEmpty { stop() }
    }

    private func tick() {
        let visible = views.allObjects
        guard !visible.isEmpty else { return stop() }
        for view in visible { view.needsDisplay = true }
    }

    private func stop() {
        timer?.invalidate()
        timer = nil
    }
}
