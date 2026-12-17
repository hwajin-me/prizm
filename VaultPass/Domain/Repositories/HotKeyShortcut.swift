import Foundation

/// A global keyboard shortcut: a hardware-independent virtual key code (`kVK_*`, US ANSI
/// layout positions) and a Carbon modifier mask. Domain-only, so the values are literals
/// rather than Carbon imports.
nonisolated struct HotKeyShortcut: Equatable, Sendable {
    /// Carbon modifier bits (`cmdKey`, `shiftKey`, `optionKey`, `controlKey`).
    enum Modifier {
        static let command = 0x0100
        static let shift   = 0x0200
        static let option  = 0x0800
        static let control = 0x1000
        static let all     = command | shift | option | control
    }

    var keyCode: Int
    var modifiers: Int

    /// Shift-Command-Space, like 1Password's Quick Access.
    static let defaultShortcut = HotKeyShortcut(keyCode: 49, modifiers: Modifier.command | Modifier.shift)

    /// A global shortcut needs Command, Option or Control; Shift alone would capture typing.
    var isValid: Bool {
        (0...127).contains(keyCode)
            && modifiers & ~Modifier.all == 0
            && modifiers & (Modifier.command | Modifier.option | Modifier.control) != 0
    }

    /// Menu-style text such as "⇧⌘Space", in the order macOS uses (⌃⌥⇧⌘).
    var displayName: String {
        var text = ""
        if modifiers & Modifier.control != 0 { text += "⌃" }
        if modifiers & Modifier.option != 0 { text += "⌥" }
        if modifiers & Modifier.shift != 0 { text += "⇧" }
        if modifiers & Modifier.command != 0 { text += "⌘" }
        return text + (Self.keyNames[keyCode] ?? "Key \(keyCode)")
    }

    private static let keyNames: [Int: String] = {
        var names: [Int: String] = [
            49: "Space", 36: "Return", 48: "Tab", 51: "Delete", 53: "Esc", 117: "⌦",
            123: "←", 124: "→", 125: "↓", 126: "↑", 115: "Home", 119: "End", 116: "Page Up", 121: "Page Down",
            27: "-", 24: "=", 33: "[", 30: "]", 42: "\\", 41: ";", 39: "'", 43: ",", 47: ".", 44: "/", 50: "`",
        ]
        let letters: [(Int, String)] = [(0, "A"), (11, "B"), (8, "C"), (2, "D"), (14, "E"), (3, "F"), (5, "G"),
            (4, "H"), (34, "I"), (38, "J"), (40, "K"), (37, "L"), (46, "M"), (45, "N"), (31, "O"), (35, "P"),
            (12, "Q"), (15, "R"), (1, "S"), (17, "T"), (32, "U"), (9, "V"), (13, "W"), (7, "X"), (16, "Y"), (6, "Z")]
        let digits: [(Int, String)] = [(29, "0"), (18, "1"), (19, "2"), (20, "3"), (21, "4"), (23, "5"),
            (22, "6"), (26, "7"), (28, "8"), (25, "9")]
        let functionKeys: [(Int, String)] = [(122, "F1"), (120, "F2"), (99, "F3"), (118, "F4"), (96, "F5"),
            (97, "F6"), (98, "F7"), (100, "F8"), (101, "F9"), (109, "F10"), (103, "F11"), (111, "F12")]
        for (code, name) in letters + digits + functionKeys { names[code] = name }
        return names
    }()
}
