import Foundation
import VaultCore

/// Pass step 3, the command side: before `add`, `forget`, `rule` or `import` changes the vault, it asks the menu bar
/// app whether a full pass covers the change. The app decides from the kernel (is this command in the bound agent's
/// process tree?), journals the change and seals any value it replaces before it answers. Nothing here grants
/// anything: no answer, or any answer but `change`, means the usual panel.
@MainActor
enum FullPassAsk {
    enum Outcome: Equatable {
        /// Covered and journaled: no panel.
        case covered(pass: String)
        /// A full pass runs but asks for this one: the widen panel when `widen` is set, else the usual panel.
        case panel(widen: String?, reason: String?)
        /// No full pass for this command: the usual flow.
        case none
    }

    static func ask(_ kind: FullChange.Kind, key: String, args: [String] = []) -> Outcome {
        switch PassClient.ask(.change(FullChange(kind: kind, key: key, args: args, person: false)), timeout: 3) {
        case .change(let pass, let seq)?: Journaled.add(seq); return .covered(pass: pass)
        case .panel(let w, let r)?: return .panel(widen: w, reason: r)
        default: return .none
        }
    }

    /// After the person approved a change in a panel, before it is made: the running full pass (if this command is in
    /// its agent's tree) journals it, outside its budget, so the summary lists it and Undo covers it.
    static func record(_ kind: FullChange.Kind, key: String, args: [String] = []) {
        if case .recorded(let seq)? = PassClient.ask(.change(FullChange(kind: kind, key: key, args: args, person: true)), timeout: 3) {
            Journaled.add(seq)
        }
    }

    /// The usual approval, unless the full pass covers the change. A change a person approves while a full pass runs
    /// is recorded in its journal before it is made.
    /// Nil: the person declined. Asks the holder once, so a change is journaled once.
    static func gate(_ kind: FullChange.Kind, key: String, args: [String] = [], panel: () -> Bool) -> Outcome? {
        let o = ask(kind, key: key, args: args)
        if case .covered = o { return o }
        guard panel() else { return nil }
        if case .panel = o { record(kind, key: key, args: args) }
        return o
    }

    static func isCovered(_ o: Outcome?) -> Bool { if case .covered? = o { return true }; return false }

    /// The journal entries this command was given. When it then fails or is cancelled (`fail`), it asks the holder to
    /// drop each, newest first; the holder drops only those the vault shows were not made, so a change that did
    /// happen stays in the summary and Undo whatever this process says.
    nonisolated enum Journaled {
        nonisolated(unsafe) static var seqs: [Int] = []
        static func add(_ seq: Int) { seqs.append(seq) }
        static func dropUnmade() {
            for s in seqs.reversed() { _ = PassClient.ask(.drop(seq: s), timeout: 2) }
            seqs = []
        }
    }

    /// The panel for a change that widens an existing key during a full pass. Touch ID, like every widening.
    static func widen(_ key: String, adds: String, rule: [String]) -> Bool {
        ConfirmFlow.present(symbol: "arrow.up.forward.app.fill", title: "Let the full pass widen \(key)?",
                            subtitle: "A full pass does not cover sending an existing key further than it goes today.",
                            rows: [("Key", key), ("Adds", adds), ("Rule", rule.joined(separator: " "))],
                            action: "Allow with Touch ID", reason: "widen the rule for \(key)")
    }
}
