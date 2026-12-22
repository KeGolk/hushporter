import Foundation
import Testing
@testable import GateCore

/// Stand-in 1.0.2, SPEC 7.4 step 7: the rows of conformance cases C6 and C6e, read by the gate's own check.
@Suite struct MethodOverrideTests {
    static let form = "application/x-www-form-urlencoded", multipart = "multipart/form-data; boundary=b"

    func overrides(_ path: String, _ type: String? = nil, _ body: Data = Data()) -> Bool {
        Gate.overridesMethod(headers: type.map { [("Content-Type", $0)] } ?? [], path: path, body: body)
    }

    @Test(arguments: ["/x?_method=DELETE", "/x?a=1?&_method=DELETE", "/x??_method=DELETE", "/x?_method%00x=DELETE",
                      "/x?a=1;_method=DELETE", "/x?%255Fmethod=DELETE", "/x?_HttpMethod=DELETE", "/x?$httpMethod=DELETE",
                      "/x?%24httpHeaders=X-A%3A1", "/x?x-tunneled-method=DELETE"])
    func aQueryFieldIsAnOverride(_ path: String) { #expect(overrides(path)) }

    @Test func fieldsThatOnlyLookLikeOneAreNot() {
        #expect(!overrides("/x?method=x&httpMethod=y&a_method=z&q=a?b;c"))
    }

    static let bodies: [(String, String)] = [
        (form, ".method=DELETE"), (form, "+.method=DELETE"), (form, "%5Fmethod=DELETE"),
        ("application/json", "{\"a\":{\"b\":[{\"\\u005fmethod\":\"DELETE\"}]}}"),
        (multipart, "--b\r\nContent-Disposition: form-data; name=\".method\"\r\n\r\nDELETE\r\n--b--"),
        (multipart, "--b\r\nContent-Disposition: form-data; name*=utf-8''%5Fmethod\r\n\r\nDELETE\r\n--b--"),
        (multipart, "--b\r\nContent-Disposition: form-data; name*0=\"_met\"; name*1=\"hod\"\r\n\r\nDELETE\r\n--b--"),
        ("Application/JSON", "{\"_method\":\"DELETE\"}"),
        ("text/plain", "{\"_method\":\"DELETE\"} x"),
        ("application/json", "{\"_meth\\u006fd\":\"DELETE\"} x"),
        ("text/plain", "x \"_method\"\u{a0}: 1"),
        ("application/json", String(repeating: "[", count: 65) + String(repeating: "]", count: 65)),
        ("application/json", "{\"a\":\"me\u{0}thod\"}"),
        (form, "a=1&name\u{b}*0=x"),
        (multipart, "--b\r\nContent-Disposition: form-data; name=\"_method\u{b}\"\r\n\r\nDELETE\r\n--b--"),
        (multipart, "--b\r\nContent-Disposition: form-data; name=\"_method\u{85}\"\r\n\r\nDELETE\r\n--b--"),
        (multipart, "--b\r\nContent-Disposition: form-data; name=\"_meth\\od\"\r\n\r\nDELETE\r\n--b--"),
        (form, "a=1&_method%00x=DELETE"),
        (form, "a=1&X-HTTP-Method-Override=DELETE"),
    ]

    @Test func aBodyFieldIsAnOverride() {
        for (type, body) in Self.bodies { #expect(overrides("/x", type, Data(body.utf8)), "\(type) \(body.prefix(40))") }
        let utf16 = "{\"_method\":\"DELETE\"}".data(using: .utf16LittleEndian)!
        #expect(overrides("/x", "application/json", utf16))
    }

    /// Ordinary requests: deep but not too deep, text that is not JSON with "method" in it, text that opens like JSON
    /// but is not sent as JSON, and the forms, uploads and JSON agents send every day.
    @Test func ordinaryBodiesPass() {
        let fine: [(String, String)] = [
            ("application/json", String(repeating: "[", count: 64) + String(repeating: "]", count: 64)),
            ("text/plain", "the method is { open"), ("text/plain", "[note] the method is fine"),
            ("application/json; charset=UTF-8", "{\"title\":\"ok\"}"),
            ("application/json", "{\"method\":\"card\",\"payment_method\":\"pm_1\",\"name\":\"Ann\",\"tags\":[\"a\",\"b\"]}"),
            (Self.form, "name=Ann+Lee&email=ann%40example.com&payment_method=card&note=50%25+off"),
            (Self.form, "grant_type=client_credentials&scope=read%3Aall"),
            (Self.multipart, "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"method notes.txt\"\r\n"
                + "Content-Type: text/plain\r\n\r\nthe method is fine\r\n--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n--b--"),
            ("application/json", "{\"query\":\"query { user(name: \\\"x\\\") { id } }\",\"variables\":{\"method\":1}}"),
            ("text/plain", "plain text with nothing to see"),
        ]
        for (type, body) in fine { #expect(!overrides("/x", type, Data(body.utf8)), "\(type) \(body.prefix(40))") }
    }

    /// The patterns a backtracking engine runs over a run of white space again and again, and the ones that are only
    /// quadratic, which 3 KB does not show. A debug build reads each in about 0.6 s on an idle M5 Max; the bound leaves
    /// room for a busy machine and stays far below the minutes a reader that goes back over the text would take.
    @Test func longTextIsReadInStepWithItsLength() {
        var rows: [(String, String)] = ["name*", "name*1", "name=\"_method"].map { ("text/plain", $0 + String(repeating: " ", count: 3000)) }
        rows += [("text/plain", " ", 200_000), (Self.form, ".", 200_000), ("application/json", "{", 200_000),
                 (Self.multipart, "content-disposition:", 10_000), (Self.multipart, "name=\"", 33_000),
                 ("text/plain", "name=\"", 33_000), ("text/plain", "name ", 40_000), ("text/plain", "\"_method\" ", 20_000)]
            .map { ($0.0, "method" + String(repeating: $0.1, count: $0.2)) }
        for (type, body) in rows {
            let t = Date()
            _ = overrides("/x", type, Data(body.utf8))
            #expect(Date().timeIntervalSince(t) < 5, "\(type) \(body.prefix(20)): \(Date().timeIntervalSince(t)) s")
        }
    }

    /// The same inputs through this gate and the Go swap point: `HUSHPORTER_MO_CASES` names a JSON-lines file of
    /// {q, ct, b (base64)}, and the answers (encoded, override or pass), one a line, go to `HUSHPORTER_MO_OUT`.
    @Test func answersForAComparison() throws {
        guard let cases = ProcessInfo.processInfo.environment["HUSHPORTER_MO_CASES"],
              let out = ProcessInfo.processInfo.environment["HUSHPORTER_MO_OUT"] else { return }
        var answers: [String] = []
        for line in try String(contentsOfFile: cases, encoding: .utf8).split(separator: "\n") {
            let c = try JSONSerialization.jsonObject(with: Data(line.utf8)) as! [String: String]
            let headers = c["ct"]!.isEmpty ? [] : [("Content-Type", c["ct"]!)]
            let body = Data(base64Encoded: c["b"]!)!
            let path = "/x" + (c["q"]!.isEmpty ? "" : "?" + c["q"]!)
            answers.append(Gate.unreadableBody(headers) != nil ? "encoded"
                           : Gate.overridesMethod(headers: headers, path: path, body: body) ? "override" : "pass")
        }
        try (answers.joined(separator: "\n") + "\n").write(toFile: out, atomically: true, encoding: .utf8)
    }
}
