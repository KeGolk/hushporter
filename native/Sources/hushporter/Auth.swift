import Foundation
import LocalAuthentication
import OpenDirectory
import VaultCore

/// Touch ID, with the Mac password as the system's own fallback, in the system sheet.
enum Auth {
    /// Blocks until the person answers. `reason` completes "hushporter is trying to ...".
    static func confirm(_ reason: String) -> Bool {
        PanelGuard.check("the Touch ID sheet (\(reason))")
        #if DEBUG
        // The guard check's control: with the guard opted out, say the sheet was reached instead of showing it.
        if let dir = ProcessInfo.processInfo.environment["HUSHPORTER_SNAPSHOT_CONFIRM"] {
            FileManager.default.createFile(atPath: dir + "/auth-reached", contents: Data(reason.utf8))
            return false
        }
        #endif
        let ctx = LAContext()
        ctx.localizedCancelTitle = "Cancel"
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { return false }
        let done = DispatchSemaphore(value: 0)
        var ok = false
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { success, _ in
            ok = success
            done.signal()
        }
        // The reply comes on a private queue; keep the main run loop turning for any panel on screen.
        while done.wait(timeout: .now()) == .timedOut {
            RunLoop.main.run(mode: .default, before: Date(timeIntervalSinceNow: 0.05))
        }
        return ok
    }

    /// Non-blocking: panels call this so their run loop keeps serving the Touch ID sheet (a nested wait inside a
    /// button action starved it, and touches were ignored; found live 2026-10-24).
    @MainActor
    static func begin(_ reason: String, _ done: @escaping @MainActor (Bool) -> Void) -> LAContext {
        PanelGuard.check("the Touch ID sheet (\(reason))")
        let ctx = LAContext()
        ctx.localizedCancelTitle = "Cancel"
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
            DispatchQueue.main.async { MainActor.assumeIsolated { done(ok) } }
        }
        return ctx
    }

    static var hasBiometrics: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    /// Checks a Mac login password in-process (Open Directory), so it never appears on a command line.
    static func isMacPassword(_ password: String) -> Bool {
        guard let node = try? ODNode(session: ODSession.default(), type: ODNodeType(kODNodeTypeAuthentication)),
              let record = try? node.record(withRecordType: kODRecordTypeUsers, name: NSUserName(), attributes: nil)
        else { return false }
        return (try? record.verifyPassword(password)) != nil
    }
}
