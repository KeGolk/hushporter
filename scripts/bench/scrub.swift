// Scrubber throughput, built by scripts/bench with Scrub.swift and Shapes.swift (swiftc -O, one module, no vault).
// Random values stand in for vault keys; none is ever printed. Usage: scrub-bench [KEYS] [MB] [nul]
// `nul`: only the C28 forms, a value with a run of NULs between its characters (64, 200,000 and 300,000), in 64 KiB
// chunks as the suite sends them; run alone so `/usr/bin/time -l` gives their peak memory.
import Foundation

let keys = CommandLine.arguments.count > 1 ? Int(CommandLine.arguments[1]) ?? 24 : 24
let mb = CommandLine.arguments.count > 2 ? Int(CommandLine.arguments[2]) ?? 4 : 4
let alnum = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
func random(_ n: Int) -> String { String((0..<n).map { _ in alnum.randomElement()! }) }
let secrets = (0..<keys).map { (name: "BENCH_KEY_\($0)", value: random(20 + $0 % 45)) }

let words = "the quick brown fox jumps over the lazy dog lorem ipsum dolor sit amet ".utf8
func text(_ bytes: Int, newlines: Bool) -> Data {
    var d = Data(capacity: bytes)
    var i = 0
    while d.count < bytes { d.append(contentsOf: words); i += 1; if newlines, i % 2 == 0 { d.append(0x0A) } }
    return d.prefix(bytes)
}
func hexBlob(_ bytes: Int) -> Data { Data((0..<bytes).map { _ in Array("0123456789abcdef".utf8).randomElement()! }) }

@discardableResult
func run(_ label: String, _ input: Data, shapes: Bool, standIn: Bool = false, chunk: Int = 16384, reps: Int = 3) -> Double {
    var best = Double.infinity
    for _ in 0..<reps {
        let s = Scrubber(secrets: secrets, shapes: shapes, standIn: standIn)
        let t0 = DispatchTime.now().uptimeNanoseconds
        var out = 0, i = input.startIndex
        while i < input.endIndex {
            let j = min(i + chunk, input.endIndex)
            out += s.feed(input[i..<j]).count
            i = j
        }
        out += s.finish().count
        let dt = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e9
        precondition(out > 0)
        best = min(best, dt)
    }
    let mbps = Double(input.count) / 1_048_576 / best
    print(label.padding(toLength: 44, withPad: " ", startingAt: 0) + String(format: " %8.1f ms  %8.1f MB/s", best * 1000, mbps))
    return best
}

func setup() {
    let t0 = DispatchTime.now().uptimeNanoseconds
    for _ in 0..<20 { _ = Scrubber(secrets: secrets, shapes: true) }
    print("build scrubber (\(keys) keys), each".padding(toLength: 44, withPad: " ", startingAt: 0) + String(format: " %8.2f ms", Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e6 / 20))
}

/// C28: one key's value with `run` NULs between its characters.
func nulSpread(_ run: Int) -> Data {
    let v = Array(secrets[0].value.utf8)
    var d = Data(capacity: v.count * (run + 1))
    for (i, c) in v.enumerated() { if i > 0 { d.append(Data(count: run)) }; d.append(c) }
    return d
}
if CommandLine.arguments.count > 3, CommandLine.arguments[3] == "nul" {
    print("scrubber, \(keys) random keys, C28 NUL forms, 64 KB chunks, shapes on")
    for r in [64, 200_000, 300_000] {
        let d = nulSpread(r)
        run("NUL runs of \(r), \(d.count >> 10) KB", d, shapes: true, chunk: 1 << 16, reps: r > 64 ? 1 : 3)
    }
    exit(0)
}
print("scrubber, \(keys) random keys, best of 3, 16 KB chunks")
setup()
run("2 KB tool result, one chunk", text(2048, newlines: false), shapes: false, chunk: 1 << 20, reps: 20)
run("\(mb) MB text with newlines, shapes off", text(mb << 20, newlines: true), shapes: false)
run("\(mb) MB text with newlines, shapes on", text(mb << 20, newlines: true), shapes: true)
run("\(mb) MB one-line JSON, shapes off", text(mb << 20, newlines: false), shapes: false)
run("\(mb) MB one-line JSON, shapes on (gate)", text(mb << 20, newlines: false), shapes: true)
run("1 MB hex blob, shapes on (worst case)", hexBlob(1 << 20), shapes: true, reps: 1)

// The gate checks each response header's NAME against every form of every key, in any letter case (Server.swift).
// 10,000 ordinary names, as from 1,000 responses of 10 headers each; best of 3.
do {
    let names = ["Content-Type", "Date", "Server", "Cache-Control", "X-Request-Id", "Vary", "ETag", "Strict-Transport-Security",
                 "Access-Control-Allow-Origin", "X-RateLimit-Remaining"]
    let s = Scrubber(secrets: secrets, shapes: true, standIn: true)
    var best = Double.infinity, hits = 0
    for _ in 0..<3 {
        let t0 = DispatchTime.now().uptimeNanoseconds
        for i in 0..<10_000 where s.holdsSecretIgnoringCase(names[i % names.count]) { hits += 1 }
        best = min(best, Double(DispatchTime.now().uptimeNanoseconds - t0) / 1e9)
    }
    precondition(hits == 0)
    print("header names checked, 10,000 (\(keys) keys)".padding(toLength: 44, withPad: " ", startingAt: 0) + String(format: " %8.1f ms", best * 1000))
}

// Worst cases for the stand-in scrub (C32, 2026-12-08), each with a ceiling: a change that makes one slower than this
// fails the bench. Measured 2026-12-08 on an M5 Max: 0.85, 0.79, 0.65, 1.35, 0.08 and 0.06 s; each ceiling is about twice that. Escapes that decode to token characters are held like a token run, so they cost more than plain text;
// an `&` with its `;` far away once cost a search to the end of the text each (548 s for 1 MB).
print("\nstand-in worst cases, best of 3, 16 KB chunks, ceilings")
var over = 0
func ceiling(_ label: String, _ input: Data, _ limit: Double) {
    let t = run(label, input, shapes: true, standIn: true)
    if t > limit { over += 1; print("  OVER the ceiling of \(Int(limit * 1000)) ms") }
}
func repeated(_ s: String, _ bytes: Int, then end: String = "") -> Data { Data((String(repeating: s, count: bytes / s.utf8.count) + end).utf8) }
ceiling("1 MB &amp;a, one ; at the end", repeated("&amp;a", 1 << 20, then: ";"), 2.0)
ceiling("1 MB &amp;#0, one ; at the end", repeated("&amp;#0", 1 << 20, then: ";"), 2.0)
ceiling("1 MB a\\nb\\/c&amp; with no space", repeated("a\\nb\\/c&amp;", 1 << 20), 1.5)
ceiling("4 MB %41 (escapes that decode to A)", repeated("%41", 4 << 20), 3.0)
ceiling("6 MB %20", repeated("%20", 6 << 20), 0.5)
ceiling("6 MB %00", repeated("%00", 6 << 20), 0.5)
// Plain English with shapes on: the Go reference gate tried every one of its 42 shapes at almost every letter (140 ms
// for 1 MB, 11.8 ms once its prefixes were indexed by first byte, 2026-12-08). Here `Shapes.byFirst` has indexed the
// anchors by first byte since 2026-10-29; measured 2026-12-08 on an M5 Max: about 8 ms. The ceiling catches a return.
ceiling("1 MB plain English words (Go's 140 ms case)", text(1 << 20, newlines: false), 0.05)
if over > 0 { print("BENCH OVER CEILING: \(over)"); exit(1) }
