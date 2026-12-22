import Foundation
import Testing
@testable import GateCore

/// Text written so that Swift and the program that reads it disagree about where a character, a comment or a word ends
/// (2026-12-22). Swift compares whole visible characters: an ASCII sign with a combining mark after it is one character,
/// so `contains`, `split` and a regular expression that ends on the sign all miss it.
@Suite struct OddTextTests {
    static let mark = "\u{301}"

    @Test(arguments: [
        // a combining mark after the sign the check looks for
        "select pg_read_file(\u{301}) from (select '/x' as \u{301}) t",
        "select lo_import(\u{200d}) from (select '/x' as \u{200d}) t",
        // PostgreSQL ends a -- comment at a carriage return as well as at a line feed
        "-- note\rcopy t to program 'id'",
        "-- note\r\ncopy t to program 'id'",
        // a quoted name or a string needs no space before it
        "select\"pg_read_file\"('/x')",
        "copy t to\"x\";select\"lo_export\"(1,'/x')",
        "do $$begin execute'copy t to program ''id''';end$$",
        "do $$begin execute$q$copy t to program 'id'$q$;end$$",
        // a dollar quote straight after a number or a parameter
        "select 1$$--$$;copy t to program 'id'",
        "select $1$$--$$;copy t to program 'id'",
        // no character outside ASCII is a space to PostgreSQL, so one can be a dollar quote's tag
        "select $\u{a0}$--$\u{a0}$;copy t to program 'id'", "select $\u{2014}$/*$\u{2014}$;copy t to program 'id'",
        // two tags that differ only outside ASCII, one of them written with a combining mark
        "select $\u{e9}$ $e\u{301}$ /* $\u{e9}$;copy t to program 'id'", "select $\u{2014}$ $\u{17e}$ /* $\u{2014}$;copy t to program 'id'",
        // DO and CREATE FUNCTION take their code as a string too, with whatever escapes the string has
        "do 'begin copy t to/**/program ''x'';end'", "do $$begin execute 'copy t to/**/ program ''x''';end$$",
        "do E'begin copy t to\\nprogram \\'x\\';end'", "do e'begin c\\x6fpy t to pr\\157gram \\'x\\';end'",
        "do U&'begin \\0063opy t to p\\+000072ogram ''x'';end'", "do U&'begin !0063opy t to program ''x'';end' uescape '!'",
        "select U&\"\\0070g_read_file\"('/x')",
        // vertical tab and form feed are spaces in PostgreSQL 16 and later
        "copy t to\u{0b}program 'id'", "copy t to\u{0c}program 'id'",
    ]) func theDatabaseCheckReadsItAsPostgreSQLDoes(_ sql: String) {
        #expect(PGGate.forbiddenSQL(sql) != nil, "not refused: \(sql.debugDescription)")
    }

    @Test func ordinarySQLWithOtherLettersStillPasses() {
        for sql in ["select 'žuta kuća' as opis", "select naziv from \"Šifre\" where opis = 'cópy'", "insert into t values ($$\u{1F600} e\u{301}$$)",
                    "insert into t values ($$ $x$ and $y$ and $z$ and $a$ and $b$ and $c$ and $d$ and $e$ and $f$ and $g$ $$)",
                    "select a$b$c$d$e$f$g$h$i$j$k from t", "select $1, $2, $3", "select 'U&\"' as program", "insert into t values ('it''s a program, don''t copy \"it\"')", "copy t to stdout\r\n", "select 1 -- program\r\n"] {
            #expect(PGGate.forbiddenSQL(sql) == nil, "refused: \(sql.debugDescription)")
        }
    }

    @Test func aRequestTargetIsPlainASCII() {
        let g = try! Gate(grants: [Grant(name: "K", value: "v-0123456789abcdef", hosts: ["api.example.com"])])
        for path in ["/v1/pay?\u{301}", "/v1/x/..?\u{301}", "/v1/x#\u{301}", "/v1/x?\u{301}&_method=DELETE", "/v1/ž"] {
            let d = g.decide(Request(method: "POST", host: "api.example.com", path: path, headers: [("Authorization", "Bearer x")], body: Data()))
            guard case .refuse(_, _, let code, _) = d else { Issue.record("not refused: \(path.debugDescription)"); continue }
            #expect(code == "path-not-plain", "\(path.debugDescription): \(code)")
        }
    }

    /// A long hostile text costs time in step with its size, and never the process.
    @Test func theDatabaseCheckIsFastAndDoesNotCrash() {
        let n = 1 << 18
        func fill(_ s: String) -> String { "program " + String(repeating: s, count: n / s.utf8.count) }
        let texts = ["many copy": fill("copy "), "many to": fill("copy to "), "distinct tags": (0..<(n / 9)).map { "$a\($0)$ " }.joined(),
                     "open strings": fill("'a "), "open quotes": fill("\"a "), "open comments": fill("/* "), "spaces after a call": "pg_read_file" + fill(" "),
                     "long tag": "$" + fill("a") + "$ $" + fill("a"), "nested": (0..<4000).map { "$a\($0)$" }.joined() + (0..<4000).reversed().map { "$a\($0)$" }.joined()]
        for (name, sql) in texts {
            let start = Date()
            _ = PGGate.forbiddenSQL(sql)
            let took = Date().timeIntervalSince(start)
            #expect(took < 20, "\(name): \(took) s for \(sql.utf8.count) bytes")
        }
        // Closed quotes inside each other more than eight deep are refused, not read.
        let deep = (0..<20).map { "$a\($0)$" }.joined(separator: " ") + " x " + (0..<20).reversed().map { "$a\($0)$" }.joined(separator: " ")
        #expect(PGGate.forbiddenSQL("select 'program' " + deep) != nil)
        #expect(PGGate.forbiddenSQL(deep) == nil)   // nothing in it to find
    }
}
