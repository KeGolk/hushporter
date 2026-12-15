import Foundation
import Testing
@testable import VaultCore

// RT-07: `integrations import` parses untrusted JSON/XML only inside the sandboxed import helper. The vault process
// opens the file and hands over the descriptor; it never runs the parser itself.

private final class IntegrationsHelperLocator {}
private var integrationsHelper: URL? {
    let u = Bundle(for: IntegrationsHelperLocator.self).bundleURL.deletingLastPathComponent().appendingPathComponent("hushporter-import-helper")
    return FileManager.default.isExecutableFile(atPath: u.path) ? u : nil
}

private func tempFile(_ body: Data) throws -> String {
    let u = FileManager.default.temporaryDirectory.appendingPathComponent("rt07-\(UUID().uuidString)")
    try body.write(to: u)
    return u.path
}

@Suite(.serialized) struct IntegrationsSandboxTests {
    @Test func integrationsImportParsesOnlyInTheHelper() throws {
        guard let helper = integrationsHelper else { Issue.record("build the helper first: swift build"); return }
        let before = EcosystemIntegrations.inProcessParses
        let f = try tempFile(Data(#"[{"key":"RT07_KEY","value":"fixture-rt07-value"}]"#.utf8))
        defer { try? FileManager.default.removeItem(atPath: f) }
        let recs = try EcosystemIntegrations.parseImportSandboxed(format: "bws-json", file: f, helper: helper)
        #expect(recs.map(\.name) == ["RT07_KEY"])
        #expect(recs.first?.value == Data("fixture-rt07-value".utf8))
        #expect(EcosystemIntegrations.inProcessParses == before)
        // Positive control: the seam does count a parse in this process.
        _ = try? EcosystemIntegrations.parseImport(format: "dotenv", data: Data("A=b\n".utf8))
        #expect(EcosystemIntegrations.inProcessParses == before + 1)
    }

    @Test func hostileFilesAreRefusedByTheHelper() throws {
        guard let helper = integrationsHelper else { Issue.record("build the helper first: swift build"); return }
        let before = EcosystemIntegrations.inProcessParses
        let laughs = """
        <?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
        <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;"><!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">]><l>&d;</l>
        """
        let xxe = #"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>"#
        let deep = String(repeating: "[", count: 200_000) + String(repeating: "]", count: 200_000)
        for (fmt, body) in [("sops-json", laughs), ("k8s-secret", xxe), ("infisical-json", deep), ("bws-json", "{ not json")] {
            let f = try tempFile(Data(body.utf8))
            defer { try? FileManager.default.removeItem(atPath: f) }
            #expect(throws: (any Error).self, "\(fmt)") { try EcosystemIntegrations.parseImportSandboxed(format: fmt, file: f, helper: helper) }
        }
        // An unknown format and an oversized file are refused before a helper starts.
        let f = try tempFile(Data("A=1\n".utf8))
        defer { try? FileManager.default.removeItem(atPath: f) }
        #expect(throws: (any Error).self) { try EcosystemIntegrations.parseImportSandboxed(format: "keepass-xml", file: f, helper: helper) }
        let big = try tempFile(Data(count: EcosystemIntegrations.maxImportBytes + 1))
        defer { try? FileManager.default.removeItem(atPath: big) }
        #expect(throws: (any Error).self) { try EcosystemIntegrations.parseImportSandboxed(format: "dotenv", file: big, helper: helper) }
        #expect(EcosystemIntegrations.inProcessParses == before)
    }

    @Test func dotenvIsReadWholeFromTheHandedDescriptor() throws {
        guard let helper = integrationsHelper else { Issue.record("build the helper first: swift build"); return }
        // A dotenv file is read whole from the handed descriptor (no path is opened by the helper).
        let f = try tempFile(Data("RT07_A=fixture-a\nexport RT07_B='fixture-b'\n".utf8))
        defer { try? FileManager.default.removeItem(atPath: f) }
        let recs = try EcosystemIntegrations.parseImportSandboxed(format: "dotenv", file: f, helper: helper)
        #expect(recs.map(\.name) == ["RT07_A", "RT07_B"])
    }
}
