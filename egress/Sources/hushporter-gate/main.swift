import Foundation
import GateCore
import VaultCore

let usage = """
usage: hushporter-gate pg [--port N] [--state DIR] [--lock-fd N]
       hushporter-gate serve [--port N] [--listen ADDR]
                      [--relay-token-file FILE] [--state DIR] [--notify-command EXE --approve-base URL] [--intercept]
                      [--receipt-head-lines] [--refuse-lines]

Started by `hushporter gate` and `hushporter pg`, not by hand and not through `hushporter run`: the hosts come from
your rules. Reads one JSON grant per line on stdin (from the broker, never from a terminal), then serves
http://ADDR:PORT/<host>/<path> and forwards to https://<host>/<path>, attaching the real value only in the
bound header for a bound host. Writes DIR/env with placeholders and base URLs for the agent to source.
"""

let args = Array(CommandLine.arguments.dropFirst())
// N12: `pg [--port N] [--state DIR]` serves one Postgres grant (a JSON line on stdin) behind a placeholder password.
if args.first == "pg" {
    var port = 0
    var pgLockFD: Int32?
    var dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/state/hushporter/pg")
    var j = 1
    while j < args.count {
        switch args[j] {
        case "--port": port = Int(j + 1 < args.count ? args[j + 1] : "") ?? -1; j += 2
        case "--state": dir = URL(fileURLWithPath: j + 1 < args.count ? args[j + 1] : ""); j += 2
        case "--lock-fd": pgLockFD = Int32(j + 1 < args.count ? args[j + 1] : ""); j += 2
        default: FileHandle.standardError.write(Data("hushporter-gate: unknown option \(args[j])\n".utf8)); exit(64)
        }
    }
    func stop(_ m: String) -> Never { FileHandle.standardError.write(Data("hushporter-gate: \(m)\n".utf8)); exit(1) }
    guard (0...65535).contains(port) else { stop("bad --port") }
    guard isatty(0) == 0 else { stop("the grant comes from the broker on stdin, never from a terminal") }
    let line = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    let g: PGGate
    do {
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        g = try PGGate(grant: JSONDecoder().decode(PGGate.Grant.self, from: Data(line.utf8)), audit: Audit(url: dir.appendingPathComponent("audit.log")))
    } catch { stop("\(error)") }
    #if DEBUG
    g.insecureTLS = ProcessInfo.processInfo.environment["HUSHPORTER_PG_TEST_INSECURE_TLS"] == "1"
    #endif
    // RT-05: the vault's lock state from the broker (the same channel and protocol as `serve --lock-fd`). Locking closes
    // every live session and refuses new ones; the channel's end stops the gate.
    if let fd = pgLockFD {
        g.followLock(fd: fd) {
            FileHandle.standardError.write(Data("hushporter-gate: the broker's lock channel closed; stopping\n".utf8))
            exit(143)
        }
    }
    let p: Int
    do { p = try g.start(port: port) } catch { stop("\(error)") }
    let env = "export PGHOST=127.0.0.1\nexport PGPORT=\(p)\nexport PGUSER=\(g.grant.user)\nexport PGPASSWORD=\(g.placeholder)\nexport PGSSLMODE=disable\n"
        + (g.grant.database.map { "export PGDATABASE=\($0)\n" } ?? "")
    let envURL = dir.appendingPathComponent("env")
    FileManager.default.createFile(atPath: envURL.path, contents: Data(env.utf8), attributes: [.posixPermissions: 0o600])
    print("hushporter-gate: postgres \(g.grant.name) for \(g.grant.host):\(g.grant.port) on 127.0.0.1:\(p) (\(g.grant.tls == "require" ? "TLS" : "plain") upstream)")
    print("hushporter-gate: source \(envURL.path)   (PGPASSWORD there is a placeholder)")
    fflush(stdout)
    dispatchMain()
}

guard args.first == "serve" else { print(usage); exit(args.first == "-h" || args.first == "--help" ? 0 : 64) }

var port = 8899, listen = "127.0.0.1", tokenFile: String?, notify: String?, approveBase: String?, intercept = false
var state = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".local/state/hushporter/gate")
var peers: [String]?
var rotationLines = false
var receiptHeadLines = false
var refuseLines = false
var lockFD: Int32?
var i = 1
while i < args.count {
    let a = args[i], v = i + 1 < args.count ? args[i + 1] : nil
    switch a {
    case "--port": port = Int(v ?? "") ?? -1; i += 2
    case "--listen": listen = v ?? ""; i += 2
    case "--relay-token-file": tokenFile = v; i += 2
    case "--state": state = URL(fileURLWithPath: v ?? ""); i += 2
    case "--notify-command": notify = v; i += 2
    case "--approve-base": approveBase = v; i += 2
    case "--intercept": intercept = true; i += 1
    case "--rotation-lines": rotationLines = true; i += 1
    case "--receipt-head-lines": receiptHeadLines = true; i += 1
    case "--refuse-lines": refuseLines = true; i += 1
    case "--peers": peers = (v ?? "").split(separator: ",").map(String.init); i += 2
    case "--lock-fd": lockFD = Int32(v ?? ""); i += 2
    default: FileHandle.standardError.write(Data("hushporter-gate: unknown option \(a)\n".utf8)); exit(64)
    }
}
func die(_ m: String) -> Never { FileHandle.standardError.write(Data("hushporter-gate: \(m)\n".utf8)); exit(1) }
guard (0...65535).contains(port) else { die("bad --port") }
guard isatty(0) == 0 else { die("keys come from the broker on stdin, never from a terminal") }

#if DEBUG
Minter.allowHTTP = ProcessInfo.processInfo.environment["HUSHPORTER_GATE_TEST_UPSTREAM"] != nil   // the leak check's local token endpoint
#endif
let intake = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
let gate: Gate
let receiptLog: Intake.ReceiptLog?
let approverURL: URL?
do {
    let parts = try Intake.parts(intake)
    gate = try Gate(grants: parts.grants)
    receiptLog = parts.receipts
    approverURL = parts.approver
} catch { die("\(error)") }
guard !gate.grants.isEmpty else { die("no grants on stdin") }

var token: [RelayConsumer]?
if let f = tokenFile {
    // One token (32+ characters), or a JSON list of consumers each with its own token and limits (S15).
    guard let list = (try? String(contentsOfFile: f, encoding: .utf8)).flatMap(RelayConsumer.load) else {
        die("relay token file missing, unreadable, or a token shorter than 32 characters")
    }
    token = list
}

try? FileManager.default.createDirectory(at: state, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
// One gate per state folder: a second one would overwrite the first's env and manifest, and agents and the MCP
// server would lose the first gate's placeholders (found live 2026-10-28). An exclusive flock on gate.lock decides, taken
// before anything is written and held until this process ends; a manifest or a port that answers decides nothing.
do { _ = try GateLock.acquire(in: state) }
catch GateLock.Failure.held { die("a gate already runs on the state folder \(state.path). Stop the hushporter gate that is running (end its process, or the session that started it), then start again; one gate serves one state folder.") }
catch { die("\(error)") }
let server: Server
do { server = try Server(gate: gate, host: listen, port: port, relay: token, audit: Audit(url: state.appendingPathComponent("audit.log"))) }
catch { die("\(error)") }
if intercept {
    guard token == nil else { die("--intercept is loopback only; it cannot be combined with a relay token") }
    do { server.authority = try Authority() } catch { die("\(error)") }
}
/// One writer at a time on stdout: framed lines (rotations, receipt heads) must never interleave.
let stdoutLock = NSLock()

/// Stand-in 9: hands each new receipt head to the broker, off the log's lock; a burst collapses to its latest head.
final class HeadOut: @unchecked Sendable {
    let q = DispatchQueue(label: "hushporter-gate.receipts-head")
    let lock = NSLock()
    var latest: Receipts.Head?
    func push(_ h: Receipts.Head) {
        let idle = lock.withLock { () -> Bool in defer { latest = h }; return latest == nil }
        guard idle else { return }
        q.async { [self] in
            guard let h = lock.withLock({ () -> Receipts.Head? in defer { latest = nil }; return latest }) else { return }
            stdoutLock.withLock { FileHandle.standardOutput.write(Data(ReceiptHeadLine.line(count: h.count, last: h.last).utf8)) }
        }
    }
    /// Waits until every head pushed so far is out.
    func drain() { q.sync {} }
}
let headOut = HeadOut()

// Stand-in 9: the receipt log, keyed and checked against the head the broker kept in the keychain. A log that does not
// verify stops the start; a relay syncs each line to the disk (F_FULLFSYNC) before the request leaves.
if let log = receiptLog {
    let path = state.appendingPathComponent("receipts.jsonl").path
    let r: Receipts
    do { r = try Receipts(path: path, key: log.key, head: log.head, sync: token != nil, headMayLag: true) }
    catch let e as Receipts.Broken {
        die("the receipt log \(path) does not verify at line \(e.line): a line was changed, removed or cut. The gate did not start, since the key quotas it rebuilds from the log could be given back that way. To start a new log (the old one is kept, and every quota starts over), run: hushporter receipts reset")
    } catch { die("\(error)") }
    server.use(receipts: r)
    if receiptHeadLines {
        r.onWrite = { headOut.push($0) }
        headOut.push(r.head())   // a log that ran past the stored head: the broker catches up now
    }
}
server.notifyCommand = notify
// Stand-in 8: the Mac's approval panel, when the broker started one. Its address (which holds a token) came on stdin.
if let u = approverURL {
    do { server.approver = CardApprover(url: u, devices: try ApprovalDevices(jwks: []), timeout: 130) } catch { die("\(error)") }
}
server.allowedPeers = peers
server.approveBase = approveBase
if rotationLines {
    // S11: one framed line per rotated refresh token. Only the broker asks for these (`--rotation-lines`), and its
    // line filter takes each one out of the output and into the vault before anything reaches a terminal.
    server.onRotate { name, value in
        guard let d = try? JSONSerialization.data(withJSONObject: ["name": name, "value": value]) else { return }
        stdoutLock.withLock { FileHandle.standardOutput.write(Data(RotationLine.prefix.utf8) + d + Data("\n".utf8)) }
    }
}
if refuseLines {
    // Pass step 2: one framed line per refusal, so the broker can tell the Mac's pass holder (three end a use pass).
    // Only the broker asks for these, and its line filter takes each one out of the output.
    server.onRefuse = { consumer in
        stdoutLock.withLock { FileHandle.standardOutput.write(Data(RefusedLine.line(consumer: consumer).utf8)) }
    }
}
nonisolated(unsafe) var stopSources: [DispatchSourceSignal] = []
#if DEBUG
server.testUpstream = ProcessInfo.processInfo.environment["HUSHPORTER_GATE_TEST_UPSTREAM"]
server.reportRejections = server.testUpstream == nil
#endif

// C30 and the wrapper's kill (2026-10-29): SIGTERM or SIGHUP stops accepting, gives requests in flight 1 s, and exits
// 143, so `hushporter gate` and its gate end together.
// Item 2a: the vault's lock state, from the broker only. `--lock-fd N` is the read end of a pipe whose write end only
// the `hushporter gate` process holds, so no other program can unlock this gate (a signal can come from any program
// running as the user; SIGUSR1 and SIGUSR2 are ignored). "L" locks, "U" unlocks; anything else, a read error or the
// pipe's end locks, and at the end the gate stops: its broker is gone, so nothing can tell it the vault's state.
signal(SIGUSR1, SIG_IGN); signal(SIGUSR2, SIG_IGN)
if let fd = lockFD {
    Thread.detachNewThread {
        let h = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var pending = Data()
        while true {
            let d = h.availableData
            if d.isEmpty { break }
            pending.append(d)
            while let nl = pending.firstIndex(of: 0x0A) {
                let line = String(decoding: pending[pending.startIndex..<nl], as: UTF8.self)
                pending.removeSubrange(pending.startIndex...nl)
                let isLocked = line != "U"
                if server.locked != isLocked {
                    server.locked = isLocked
                    FileHandle.standardError.write(Data((isLocked ? "hushporter-gate: the vault is locked; refusing until it is unlocked\n"
                                                                  : "hushporter-gate: the vault is unlocked; serving again\n").utf8))
                }
            }
        }
        server.locked = true
        FileHandle.standardError.write(Data("hushporter-gate: the broker's lock channel closed; stopping\n".utf8))
        DispatchQueue.main.async { server.stop(); DispatchQueue.main.asyncAfter(deadline: .now() + 1) { headOut.drain(); exit(143) } }
    }
}
for sig in [SIGTERM, SIGHUP] {
    signal(sig, SIG_IGN)
    let src = DispatchSource.makeSignalSource(signal: sig, queue: .main)
    src.setEventHandler {
        server.stop()
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { headOut.drain(); exit(143) }
    }
    src.resume()
    stopSources.append(src)
}

Task {
    do {
        let p = try await server.start()
        let envURL = state.appendingPathComponent("env")
        FileManager.default.createFile(atPath: envURL.path, contents: Data(gate.envFile(port: p).utf8), attributes: [.posixPermissions: 0o600])
        FileManager.default.createFile(atPath: state.appendingPathComponent("manifest.json").path, contents: gate.manifest(port: p), attributes: [.posixPermissions: 0o600])
        print("hushporter-gate: listening on \(listen):\(p), \(gate.grants.count) key(s): \(gate.grants.keys.sorted().joined(separator: ", "))")
        print("hushporter-gate: source \(envURL.path)")
        if let a = server.authority {
            let ca = state.appendingPathComponent("ca.pem")
            try? FileManager.default.removeItem(at: ca)
            try? FileManager.default.copyItem(at: a.caPEM, to: ca)
            print("hushporter-gate: interception on; HTTPS_PROXY=http://\(listen):\(p), trust \(ca.path) (ephemeral, dies with the gate)")
        }
        fflush(stdout)
    } catch { die("\(error)") }
}
dispatchMain()
