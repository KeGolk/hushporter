import Foundation

/// The whole environment for a `sudo -A` we start. Not the caller's environment: sudo runs the askpass helper with the
/// environment it was given, and that helper shows the Mac password panel, so nothing the caller set (DYLD_*, PATH
/// order, HUSHPORTER_*, a proxy) may reach it. sudo 1.9 uses the helper with `-A` and SUDO_ASKPASS alone; DISPLAY is
/// only needed without `-A` (ARCHITECTURE.md, measured), so it is not passed.
public enum SudoEnv {
    public static func askpass(_ helper: String, home: String, user: String) -> [String: String] {
        ["PATH": "/usr/bin:/bin", "HOME": home, "USER": user, "SUDO_ASKPASS": helper]
    }
}
