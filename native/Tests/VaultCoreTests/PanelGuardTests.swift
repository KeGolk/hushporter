import Foundation
import Testing
@testable import VaultCore

struct PanelGuardTests {
    @Test func eachTestFolderRefusesAPanel() {
        for k in PanelGuard.testFolders {
            let r = PanelGuard.refusal("the unlock sheet", env: [k: "/tmp/x"])
            #expect(r?.contains("the unlock sheet") == true && r?.contains(k) == true, "\(k)")
        }
    }

    @Test func noTestFolderLetsItShow() {   // the control: an ordinary run is untouched
        #expect(PanelGuard.refusal("a panel", env: [:]) == nil)
        #expect(PanelGuard.refusal("a panel", env: ["HUSHPORTER_TEST_CONFIRM": "yes", "HOME": "/Users/x"]) == nil)
    }

    @Test func onlyAnExplicitOptInLetsATestRunShowOne() {
        #expect(PanelGuard.refusal("a panel", env: ["HUSHPORTER_TEST_STATE": "/tmp/x", PanelGuard.optIn: "1"]) == nil)
        for v in ["", "0", "yes", "true"] {
            #expect(PanelGuard.refusal("a panel", env: ["HUSHPORTER_TEST_STATE": "/tmp/x", PanelGuard.optIn: v]) != nil, "\(v)")
        }
    }

    @Test func theRefusalSaysHowAWillingCheckOptsIn() {
        #expect(PanelGuard.refusal("a panel", env: ["HUSHPORTER_TEST_HOME": "/tmp/h"])?.contains(PanelGuard.optIn + "=1") == true)
    }
}

/// Every place that puts something on screen or starts sudo calls PanelGuard.check first, in the same function.
struct PanelGuardSourceTests {
    static let sinkPattern = #"runModal\(|evaluatePolicy\(|fileURLWithPath: "/usr/bin/sudo"|runQuiet\("/usr/bin/sudo"|NSOpenPanel\(\)|NSSavePanel\(\)|NSAlert\(\)"#

    static func unguarded(_ ls: [SelfPathSourceTests.Line]) -> [String] {
        let sink = try! NSRegularExpression(pattern: sinkPattern)
        return ls.indices.filter { i in
            guard ls[i].file.hasPrefix("native/Sources/hushporter/"),
                  sink.firstMatch(in: ls[i].text, range: NSRange(ls[i].text.startIndex..., in: ls[i].text)) != nil else { return false }
            var j = i
            while j > 0, ls[j - 1].file == ls[i].file {
                j -= 1
                if ls[j].text.contains("PanelGuard.check(") { return false }
                if ls[j].text.contains("func ") { break }
            }
            return true
        }.map { "\(ls[$0].file):\(ls[$0].number)" }
    }

    @Test func everyPanelSheetChooserAndSudoIsGuarded() throws {
        let ls = try SelfPathSourceTests.lines()
        #expect(Self.unguarded(ls).isEmpty, "\(Self.unguarded(ls))")
        // The sinks are really there (a pattern that matched nothing would pass silently).
        let sink = try NSRegularExpression(pattern: Self.sinkPattern)
        #expect(ls.filter { $0.file.hasPrefix("native/Sources/hushporter/") && sink.firstMatch(in: $0.text, range: NSRange($0.text.startIndex..., in: $0.text)) != nil }.count >= 12)
    }

    @Test func theCheckRefusesOnlyInDebugBuilds() throws {
        let ls = try SelfPathSourceTests.lines().filter { $0.file == "native/Sources/hushporter/PanelGuardCheck.swift" }
        #expect(ls.contains { $0.text.contains("exit(PanelGuard.exitCode)") && $0.inDebug })
        #expect(!ls.contains { $0.text.contains("exit(") && !$0.inDebug })
    }
}
