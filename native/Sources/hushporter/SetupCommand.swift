import Foundation
import VaultCore

/// `setup touch` (M14, step 1): Touch ID in our own panel, so the Get Started card can say it works on this Mac. The panel
/// is the shared approval shell (Touch ID, or the Mac password where there is no Touch ID); no vault item is read and
/// nothing is stored here. Exit 0 means the person approved; the app notes the date.
enum SetupCommand {
    @MainActor
    static func touch() -> Never {
        guard ConfirmFlow.present(symbol: "touchid", title: "Check Touch ID?", subtitle: "Check that Touch ID can approve your keys.",
                                  rows: [("Check", "Touch ID, or your Mac password"), ("Reads", "Nothing from your vault")],
                                  action: "Check with Touch ID", reason: "check that Touch ID can approve your keys") else { fail("cancelled", code: 77) }
        print("approved")
        exit(0)
    }
}
