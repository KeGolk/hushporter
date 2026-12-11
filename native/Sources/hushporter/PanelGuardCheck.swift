import Foundation
import VaultCore

extension PanelGuard {
    /// Call right before a panel, Touch ID sheet, file chooser or sudo. In a debug build with a test folder set (and no
    /// opt-in) it prints why and exits at once, before anything is on screen. Release builds: does nothing.
    static func check(_ what: String) {
        #if DEBUG
        guard let r = refusal(what, env: ProcessInfo.processInfo.environment) else { return }
        FileHandle.standardError.write(Data((r + "\n").utf8))
        exit(PanelGuard.exitCode)
        #endif
    }
}
