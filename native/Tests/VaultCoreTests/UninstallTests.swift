import Foundation
import Testing
@testable import VaultCore

/// M13, in a temp HOME only: what uninstall finds, and decoy removal that leaves the rest of a file untouched.
struct UninstallTests {
    let home: URL = {
        let h = FileManager.default.temporaryDirectory.appendingPathComponent("hp-uninstall-\(UUID().uuidString)")
        try! FileManager.default.createDirectory(at: h, withIntermediateDirectories: true)
        return h
    }()
    let dest = "/usr/local/libexec/hushporter"

    func write(_ rel: String, _ text: String) -> String {
        let f = home.appendingPathComponent(rel)
        try! FileManager.default.createDirectory(at: f.deletingLastPathComponent(), withIntermediateDirectories: true)
        try! Data(text.utf8).write(to: f)
        return f.path
    }

    func plist(_ program: String) -> String {
        """
        <?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>ProgramArguments</key><array><string>\(program)</string></array></dict></plist>
        """
    }

    @Test func findsOnlyWhatIsOurs() {
        _ = write("Library/LaunchAgents/hushporter.app.plist", plist(dest + "/hushporter"))
        _ = write("Library/LaunchAgents/other.plist", plist("/usr/bin/true"))
        _ = write(".local/state/hushporter/gate/env", "")
        _ = write("Library/Application Support/Google/Chrome/NativeMessagingHosts/com.hushporter.fill.json", #"{"path":"\#(dest)/hushporter"}"#)
        _ = write("Library/Application Support/Chromium/NativeMessagingHosts/com.hushporter.fill.json", #"{"path":"/tmp/evil"}"#)
        let items = Uninstall.plan(home: home, dest: dest, honey: [], vaultCount: 3)
        #expect(items.filter { $0.kind == .loginItem }.map { ($0.path as NSString).lastPathComponent } == ["hushporter.app.plist"])
        #expect(items.contains { $0.kind == .state })
        #expect(items.filter { $0.kind == .browserHost }.count == 1, "a host pointing elsewhere is not ours")
        #expect(items.contains { $0.kind == .vault && $0.detail.hasPrefix("3 ") })
        #expect(Uninstall.plan(home: home, dest: dest, honey: [], vaultCount: 0).allSatisfy { $0.kind != .vault })
    }

    @Test func decoysAreRemovedAndNothingElse() {
        let id = "AKIA" + UUID().uuidString.prefix(16), secret = UUID().uuidString
        let aws = "[default]\naws_access_key_id = real\n\n[decoy]\naws_access_key_id = \(id)\naws_secret_access_key = \(secret)\n[work]\nregion = x\n"
        let e = Honey.Entry(name: "aws:decoy", file: write(".aws/credentials", aws), hashes: [Honey.hash(id), Honey.hash(secret)])
        #expect(Uninstall.unplant(aws, e) == "[default]\naws_access_key_id = real\n[work]\nregion = x\n")
        let v = UUID().uuidString
        let env = "A=1\nSTRIPE_KEY=\(v)\nB=2\n"
        let e2 = Honey.Entry(name: "env:STRIPE_KEY", file: write("app/.env", env), hashes: [Honey.hash(v)])
        #expect(Uninstall.unplant(env, e2) == "A=1\nB=2\n")
        #expect(Uninstall.plan(home: home, dest: dest, honey: [e, e2], vaultCount: 0).filter { $0.kind == .honeytoken }.count == 2)
        // Edited by the user since: the line no longer holds the decoy, so it is left alone.
        #expect(Uninstall.unplant("A=1\nSTRIPE_KEY=mine\n", e2) == nil)
        #expect(Uninstall.unplant("[decoy]\naws_access_key_id = mine\n", e) == nil)
    }
}
