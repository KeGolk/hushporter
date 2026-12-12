import Foundation
import Testing

/// P23: every word a view shows comes from the catalog. Scans the app's sources for a string literal that reaches the
/// screen without `L(...)`: the first, unlabelled argument of a SwiftUI view or modifier that shows words (`Text`,
/// `Button`, `.help`, ...), an argument whose label carries words (`title:`, `label:`, `subtitle:`, ...) of a type or a
/// panel function, the first
/// element of a `rows:` tuple, and an AppKit text property set from a literal (`alert.messageText = "..."`).
/// Not shown, so not counted: `Text(verbatim:)`, literals with fewer than two letters in a row, `#if DEBUG` code,
/// snapshot writers (a function taking `_ dir: String`: they draw made-up data) and a line marked `// loc: data`.
/// It cannot see words kept in a variable, an array or an enum raw value: the Serbian pictures are the check for those.
struct LocSourceTests {
    static let sinks: Set<String> = ["Text", "Button", "Label", "Toggle", "Section", "TextField", "SecureField", "Picker", "Menu",
                                     "GroupBox", "LabeledContent", "Link", "DisclosureGroup", "ProgressView", "help", "accessibilityLabel",
                                     "accessibilityHint", "accessibilityValue", "navigationTitle", "alert", "confirmationDialog"]
    static let textLabels: Set<String> = ["label", "title", "subtitle", "detail", "message", "prompt", "placeholder", "caption", "note",
                                          "hint", "text", "header", "footer", "action", "withTitle", "reason"]
    /// Lower-case calls whose labelled text arguments are on screen (`ConfirmFlow.present`, `ConfirmFlow.view`).
    /// Other lower-case calls with a `reason:` or `label:` (an audit line, a keychain item label) are not shown.
    static let uiFunctions: Set<String> = ["present", "view"]
    static let textProperties = try! NSRegularExpression(pattern: #"\.(messageText|informativeText|prompt|message|title|toolTip|nameFieldLabel|placeholderString)\s*=\s*$"#)

    struct Finding: CustomStringConvertible { let file: String; let line: Int; let text: String
        var description: String { "\(file):\(line) \"\(text)\"" } }

    private struct Frame { var bracket: Character; var callee: String; var label: String?; var index = 0 }

    /// The literals in one source file that reach the screen without the catalog.
    static func findings(_ source: String, file: String) -> [Finding] {
        // Drop #if DEBUG branches, keeping line numbers; note the lines marked as data.
        var kept: [String] = [], stack: [Bool] = [], data = Set<Int>()
        for (i, raw) in source.components(separatedBy: "\n").enumerated() {
            let t = raw.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("#if ") { stack.append(t == "#if DEBUG"); kept.append(""); continue }
            if t.hasPrefix("#else") || t.hasPrefix("#elseif") { if !stack.isEmpty { stack[stack.count - 1] = !stack[stack.count - 1] && t == "#else" ? false : false }; kept.append(""); continue }
            if t.hasPrefix("#endif") { _ = stack.popLast(); kept.append(""); continue }
            if raw.contains("// loc: data") { data.insert(i + 1) }
            kept.append(stack.contains(true) ? "" : raw)
        }
        let s = Array(kept.joined(separator: "\n"))
        var out: [Finding] = [], frames: [Frame] = [], line = 1, i = 0
        var skipDepth: Int? = nil   // inside a snapshot writer: the brace depth its body closes at
        func ident(before j: Int) -> String {
            var k = j - 1
            while k >= 0, s[k] == " " || s[k] == "?" || s[k] == "!" { k -= 1 }
            var e = k
            while k >= 0, s[k].isLetter || s[k].isNumber || s[k] == "_" { k -= 1 }
            return e >= k + 1 ? String(s[(k + 1)...e]) : { e = 0; return "" }()
        }
        func labelAt(_ j: Int) -> String? {
            var k = j
            while k < s.count, s[k] == " " || s[k] == "\n" { k += 1 }
            let start = k
            while k < s.count, s[k].isLetter || s[k].isNumber || s[k] == "_" { k += 1 }
            guard k > start, k < s.count, s[k] == ":", k + 1 < s.count, s[k + 1] != ":" else { return nil }
            return String(s[start..<k])
        }
        func braceDepth() -> Int { frames.filter { $0.bracket == "{" }.count }
        while i < s.count {
            let c = s[i]
            if c == "\n" { line += 1; i += 1; continue }
            if c == "/", i + 1 < s.count, s[i + 1] == "/" { while i < s.count, s[i] != "\n" { i += 1 }; continue }
            if c == "/", i + 1 < s.count, s[i + 1] == "*" {
                i += 2
                while i + 1 < s.count, !(s[i] == "*" && s[i + 1] == "/") { if s[i] == "\n" { line += 1 }; i += 1 }
                i += 2; continue
            }
            if c == "\"" || (c == "#" && i + 1 < s.count && s[i + 1] == "\"") {
                let raw = c == "#"; if raw { i += 1 }
                let triple = i + 2 < s.count && s[i + 1] == "\"" && s[i + 2] == "\""
                let startLine = line
                i += triple ? 3 : 1
                var text = "", depth = 0
                while i < s.count {
                    let d = s[i]
                    if d == "\n" { line += 1 }
                    if depth == 0 {
                        if !raw, d == "\\", i + 1 < s.count {
                            if s[i + 1] == "(" { depth = 1; i += 2; continue }
                            i += 2; continue
                        }
                        if d == "\"" && (!triple || (i + 2 < s.count && s[i + 1] == "\"" && s[i + 2] == "\"")) {
                            i += triple ? 3 : 1
                            if raw, i < s.count, s[i] == "#" { i += 1 }
                            break
                        }
                        text.append(d)
                    } else {
                        if d == "(" { depth += 1 } else if d == ")" { depth -= 1 }
                    }
                    i += 1
                }
                if skipDepth == nil, !data.contains(startLine), shown(text, frames: frames, before: lineText(s, upTo: i, literalLength: 0)) {
                    out.append(Finding(file: file, line: startLine, text: text))
                }
                continue
            }
            switch c {
            case "(", "[", "{":
                if c == "{", skipDepth == nil {
                    // A snapshot writer's body: `func name(_ dir: String ...) ... {`
                    let head = lineText(s, upTo: i, literalLength: 0)
                    if head.range(of: #"func \w+\(_ dir: String"#, options: .regularExpression) != nil { skipDepth = braceDepth() }
                }
                var f = Frame(bracket: c, callee: c == "(" ? ident(before: i) : "")
                if c == "(" { f.label = labelAt(i + 1) }
                frames.append(f)
            case ")", "]", "}":
                if let last = frames.popLast(), last.bracket == "{", let d = skipDepth, braceDepth() == d { _ = last; skipDepth = nil }
            case ",":
                if let k = frames.indices.last, frames[k].bracket == "(" { frames[k].index += 1; frames[k].label = labelAt(i + 1) }
            default: break
            }
            i += 1
        }
        return out
    }

    /// The text of the current line up to position `j`.
    static func lineText(_ s: [Character], upTo j: Int, literalLength: Int) -> String {
        var k = j - 1
        while k >= 0, s[k] != "\n" { k -= 1 }
        return String(s[(k + 1)..<max(k + 1, j)])
    }

    private static func shown(_ text: String, frames: [Frame], before: String) -> Bool {
        guard text.range(of: #"\p{L}\p{L}"#, options: .regularExpression) != nil else { return false }
        if frames.contains(where: { $0.bracket == "(" && $0.callee == "L" }) { return false }
        // `x.prompt = "..."`: the line before the literal (the literal itself is the last thing read).
        let head = before.replacingOccurrences(of: #""[^"]*"?$"#, with: "", options: .regularExpression)
        if textProperties.firstMatch(in: head, range: NSRange(head.startIndex..., in: head)) != nil { return true }
        guard let k = frames.lastIndex(where: { $0.bracket == "(" }) else { return false }
        let f = frames[k]
        if let l = f.label { return textLabels.contains(l) && (f.callee.first?.isUppercase == true || uiFunctions.contains(f.callee)) }
        if sinks.contains(f.callee) { return true }
        if f.callee.isEmpty, f.index == 0, let p = frames[..<k].lastIndex(where: { $0.bracket == "(" }), frames[p].label == "rows" { return true }
        return false
    }

    static func appFindings() throws -> [Finding] {
        let dir = SelfPathSourceTests.root.appendingPathComponent("native/Sources/hushporter")
        var out: [Finding] = []
        for f in try FileManager.default.contentsOfDirectory(atPath: dir.path).sorted() where f.hasSuffix(".swift") {
            out += findings(try String(contentsOf: dir.appendingPathComponent(f), encoding: .utf8), file: f)
        }
        return out
    }

    /// Files whose strings are not in the catalog yet, with how many the check finds in each. A count may only go
    /// down: each P23 area PR lowers or removes its files. A file not listed must have none.
    static let pending: [String: Int] = [
        "ApiCommand.swift": 20,
        "App.swift": 52,
        "Backup.swift": 33,
        "BrowserCommand.swift": 4,
        "ConnectCommand.swift": 8,
        "Flows.swift": 32,
        "FullPassAsk.swift": 7,
        "FullPassUI.swift": 21,
        "Handover.swift": 6,
        "HealthUI.swift": 55,
        "ImportFlow.swift": 6,
        "ImportPanels.swift": 49,
        "KeyValue.swift": 20,
        "McpWrap.swift": 4,
        "Panel.swift": 15,
        "PassKeeper.swift": 12,
        "Place.swift": 7,
        "ReceiptReset.swift": 8,
        "RecoveryCommand.swift": 4,
        "RecoveryViews.swift": 97,
        "RelayCommand.swift": 12,
        "RevealField.swift": 1,
        "SSHAgentCommand.swift": 5,
        "SSHCertCommand.swift": 14,
        "ScanCommand.swift": 5,
        "SetupCommand.swift": 6,
        "SetupSample.swift": 10,
        "Sources.swift": 5,
        "TeamCommand.swift": 2,
        "UninstallCommand.swift": 4,
        "UpdateCommand.swift": 12,
        "main.swift": 38,
    ]

    @Test func everyViewStringIsInTheCatalog() throws {
        let all = try Self.appFindings()
        let byFile = Dictionary(grouping: all, by: \.file)
        for (file, found) in byFile.sorted(by: { $0.key < $1.key }) {
            let allowed = Self.pending[file] ?? 0
            if found.count > allowed {
                Issue.record("\(file): \(found.count) view string(s) not in the catalog (allowed \(allowed)): \(found.prefix(8).map(\.description).joined(separator: "; "))")
            }
        }
        for (file, n) in Self.pending where (byFile[file]?.count ?? 0) < n {
            Issue.record("\(file): now \(byFile[file]?.count ?? 0), lower its pending count from \(n)")
        }
    }

    /// Positive control: planted lines of each kind are found, and catalogued or non-shown ones are not.
    @Test func theScanFindsEachKindAndOnlyThose() {
        let planted = """
        Text("Vault")
        Button(on ? "Unlock" : "Lock") { }
        MiniStat(value: "3", label: "Keys")
        .help("Copy the name")
        ConfirmFlow.present(symbol: "trash", title: "Remove it?", rows: [("Now", "1 h")], reason: "remove it")
        alert.messageText = "Move the files?"
        Text(model.x.map { "Unlocked · \\($0)" } ?? "Locked")
        Text(L("Vault"))
        Text(verbatim: "$ hushporter")
        Image(systemName: "lock.fill")
        Text("\\(n)")
        Text("Hushporter") // loc: data
        func sample(_ dir: String) { Text("Made up") }
        Audit.log(.init(kind: "rule", outcome: "allowed", reason: "unbind"))
        try Keychain.write(name, data, label: "hushporter: rules")
        """
        let found = Self.findings(planted, file: "x").map(\.text)
        #expect(found == ["Vault", "Unlock", "Lock", "Keys", "Copy the name", "Remove it?", "Now", "remove it", "Move the files?", "Unlocked · ", "Locked"], "\(found)")
    }
}
