import Foundation
import Testing
@testable import VaultCore

/// 2026-11-24: a store line says how a key came in and, for the CLI, which program ran it: names only.
struct AuditSourceTests {
    @Test func aStoreLineCarriesTheWayInAndTheParentsNameOnly() throws {
        let e = Audit.Entry.stored("NEW_KEY", replacing: false, via: "cli add", parent: "/bin/zsh")
        #expect(e.kind == "store" && e.key == "NEW_KEY" && e.via == "cli add" && e.parent == "zsh")
        #expect(e.reason == "added in cli add" && e.program == nil && e.command == nil)
        let d = try JSONEncoder().encode(e)
        let o = try #require(JSONSerialization.jsonObject(with: d) as? [String: Any])
        #expect(Set(o.keys).isSubset(of: ["at", "kind", "key", "outcome", "reason", "via", "parent", "prev"]))
        #expect(Audit.Entry.stored("K", replacing: true, via: "window", parent: nil).parent == nil)
    }
    @Test func linesWrittenBeforeTheFieldStillRead() throws {
        let old = #"{"at":"2026-11-11T00:31:30Z","kind":"store","key":"K","outcome":"allowed","reason":"added","prev":"start"}"#
        let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601
        let e = try d.decode(Audit.Entry.self, from: Data(old.utf8))
        #expect(e.via == nil && e.parent == nil && e.reason == "added")
    }
}
