import Foundation
import Testing
@testable import VaultCore

/// `hushporter list --hosts`: each key's name and hosts, never a value, and a port marked as the refusal it now is.
struct HostsListTests {
    static let planted = "hpplant" + UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()

    func policy(host: String = "api.example.com") -> Policy {
        var p = Policy()
        var a = KeyRule(mode: .automatic, programs: ["/usr/bin/curl"], hosts: [host, "uploads.example.com"])
        a.note = "note holding \(HostsListTests.planted)"   // a field the list never prints
        a.envAllow = [HostsListTests.planted.uppercased()]
        p.keys["API_KEY"] = a
        p.keys["ANY_HOST"] = KeyRule(mode: .ask)
        var pg = KeyRule(mode: .automatic, hosts: ["db.example.com"])
        pg.gate = GateRule(); pg.gate!.pgPort = 6543; pg.gate!.pgUser = "app"
        p.keys["PG_PASSWORD"] = pg
        p.keys["PORTED"] = KeyRule(mode: .automatic, hosts: ["api.example.com:8443"])
        return p
    }

    @Test func namesAndHostsOnlyInNameOrder() {
        let lines = HostsList.lines(policy())
        #expect(lines == [
            "  ANY_HOST  any host",
            "  API_KEY  api.example.com, uploads.example.com",
            "  PG_PASSWORD  db.example.com (Postgres on port 6543)",
            "  PORTED  api.example.com:8443  (refused: api.example.com:8443: ports are not supported; the gate sends only to 443. Bind the bare host: hushporter rule PORTED hosts api.example.com)",
        ], "\(lines)")
    }

    @Test func noFieldBeyondNameAndHostsIsPrinted() {
        let out = HostsList.lines(policy()).joined(separator: "\n").lowercased()
        #expect(!out.contains(HostsListTests.planted), "a note or env_allow name reached the list")
        // Positive control: the same search finds the planted text where the list does print it, in a host.
        #expect(HostsList.lines(policy(host: "\(HostsListTests.planted).example.com")).joined().contains(HostsListTests.planted))
    }
}
