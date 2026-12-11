import AppKit
import VaultCore

/// Item 2a (2026-11-24): a running gate holds its keys in memory, so Lock, sleep and the end of the unlock window must
/// reach it. `hushporter gate` watches the unlock window (every 2 s, and at once on a screen lock, unlock, sleep or
/// wake, and on any program's Lock) and tells the gate on a pipe only this process can write: "L" while the vault is
/// locked (it refuses with `locked`), "U" once it is unlocked again (it serves again, no restart). A signal, which any
/// program running as the user could send, would let any of them unlock the gate. The unlock window's end is timed
/// to the second; the 2 s poll covers anything else (an item deleted by hand), so that is the worst-case gap.
enum GateLockWatch {
    /// The write end of the gate's lock channel.
    nonisolated(unsafe) static var channel: Int32 = -1
    nonisolated(unsafe) private static var expiry: Timer?
    nonisolated(unsafe) private static var sent: Bool?
    nonisolated(unsafe) private static var timer: Timer?

    static func begin() { DispatchQueue.main.async { MainActor.assumeIsolated { start() } } }

    @MainActor static func start() {
        guard timer == nil else { return }
        let t = Timer(timeInterval: 2, repeats: true) { _ in MainActor.assumeIsolated { check() } }
        RunLoop.main.add(t, forMode: .common)
        timer = t
        for n in ["com.apple.screenIsLocked", "com.apple.screenIsUnlocked", Session.changedNotification] {
            DistributedNotificationCenter.default().addObserver(forName: .init(n), object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { check() }
            }
        }
        let ws = NSWorkspace.shared.notificationCenter
        ws.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { _ in MainActor.assumeIsolated { send(locked: true) } }
        ws.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { _ in MainActor.assumeIsolated { check() } }
        check()
    }

    @MainActor static func check() {
        let s = Session.current()
        send(locked: s == nil)
        // The unlock window's end, to the second.
        expiry?.invalidate(); expiry = nil
        if let until = s?.until {
            let t = Timer(fire: until.addingTimeInterval(0.1), interval: 0, repeats: false) { _ in MainActor.assumeIsolated { check() } }
            RunLoop.main.add(t, forMode: .common)
            expiry = t
        }
    }

    @MainActor static func send(locked: Bool) {
        guard channel >= 0, locked != sent else { return }
        if sent == nil && !locked { sent = false; return }   // the gate starts serving; nothing to say
        sent = locked
        _ = (locked ? "L\n" : "U\n").withCString { write(channel, $0, 2) }
        Audit.log(.init(kind: "gate", outcome: locked ? "refused" : "allowed",
                        reason: locked ? "the vault locked: the running gate refuses until it is unlocked" : "the vault unlocked: the gate serves again"))
    }
}
