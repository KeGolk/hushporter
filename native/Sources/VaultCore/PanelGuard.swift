import Foundation

/// Debug builds: while a test folder is set, a real panel, Touch ID sheet, file chooser or sudo is refused at once, so a
/// test or sample run can never put one in front of the owner by mistake (2026-12-09: `unlock hours 12` under a throwaway
/// state showed the real unlock sheet for ten minutes). A check that means to show one sets `optIn`.
public enum PanelGuard {
    public static let testFolders = ["HUSHPORTER_TEST_STATE", "HUSHPORTER_TEST_HOME", "HUSHPORTER_TEST_VAULT", "HUSHPORTER_TEST_POLICY_FILE"]
    public static let optIn = "HUSHPORTER_TEST_PANELS_OK"
    public static let exitCode: Int32 = 69   // EX_UNAVAILABLE

    /// The line to print instead of showing `what`, or nil when it may show.
    public static func refusal(_ what: String, env: [String: String]) -> String? {
        let set = testFolders.filter { env[$0] != nil }
        guard !set.isEmpty, env[optIn] != "1" else { return nil }
        return "hushporter: refused to show \(what): \(set.joined(separator: ", ")) is set, so this is a test run. "
            + "A check that means to show one sets \(optIn)=1."
    }
}
