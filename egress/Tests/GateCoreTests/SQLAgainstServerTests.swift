import Foundation
import Testing
@testable import GateCore

/// Every generated text that reached a forbidden command on a real PostgreSQL is refused here. `scripts/sqlfuzzcheck`
/// makes the texts and names their file; without it there is nothing to compare.
@Suite struct SQLAgainstServerTests {
    struct Case: Decodable { let sql: String, reached: Bool }
    static let file = ProcessInfo.processInfo.environment["HUSHPORTER_SQL_CASES"]

    @Test(.enabled(if: file != nil)) func whatReachesTheServerIsRefused() throws {
        var reached = 0, missed: [String] = [], harmless = 0, refused = 0
        for line in try Data(contentsOf: URL(fileURLWithPath: Self.file!)).split(separator: 10) {
            let c = try JSONDecoder().decode(Case.self, from: Data(line)), no = PGGate.forbiddenSQL(c.sql) != nil
            if c.reached { reached += 1; if !no { missed.append(c.sql) } } else { harmless += 1; if no { refused += 1 } }
        }
        print("SQLFUZZ reached \(reached) missed \(missed.count) of them; harmless \(harmless), refused \(refused) of them")
        #expect(reached > 1000 && harmless > 1000, "too few texts to say anything")
        #expect(missed.isEmpty, "\(missed.sorted { $0.count < $1.count }.prefix(5).map(\.debugDescription))")
        #expect(refused * 50 < harmless, "more than 2 percent of the harmless texts are refused")
    }
}
