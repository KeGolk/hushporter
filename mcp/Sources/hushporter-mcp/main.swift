import Foundation
import MCPCore
import Security

// stdio MCP server: one JSON-RPC message per line on stdin, replies on stdout. Logs go to stderr only.

// It ends with its client: on stdin EOF (below), and when the process that started it exits, even if another process
// still holds the pipe (an orphan kept alive by an inherited stdin, measured 2026-11-10). kqueue NOTE_EXIT on the
// parent taken at start, no polling; a parent already gone at start (re-parented to launchd) ends it at once.
let parentAtStart = getppid()
if parentAtStart == 1 { exit(0) }
let parentWatch = DispatchSource.makeProcessSource(identifier: parentAtStart, eventMask: .exit, queue: .global())
parentWatch.setEventHandler { exit(0) }
parentWatch.activate()
// The parent can exit between getppid() and the watch being armed: then the watch never fires, so look once more.
if getppid() != parentAtStart { exit(0) }

let home = FileManager.default.homeDirectoryForCurrentUser
var manifest = ProcessInfo.processInfo.environment["HUSHPORTER_GATE_STATE"].map { URL(fileURLWithPath: $0) }
    ?? home.appendingPathComponent(".local/state/hushporter/gate")
// RT-12 (3): the port in the manifest must be served by the installed gate. Only the debug conformance harness skips it.
var trustPort: @Sendable (Int) -> Bool = { GateListener.isInstalledGate(port: $0) }
#if DEBUG
// The leak and memory checks run a debug gate: HUSHPORTER_TEST_GATE_BIN names that binary's exact path, and the port
// must still be served by it and nothing else. Debug builds only; a release build always wants the installed gate.
if let bin = ProcessInfo.processInfo.environment["HUSHPORTER_TEST_GATE_BIN"] {
    let want = URL(fileURLWithPath: bin).resolvingSymlinksInPath().path
    trustPort = { port in
        let pids = GateListener.listeners(port: port)
        return !pids.isEmpty && pids.allSatisfy { GateListener.executablePath($0) == want }
    }
}
// Stand-in conformance (protocol/conformance/mcp.mjs -- hushporter-mcp --config PATH), debug builds only: the HTTP
// harness (egress standin-harness) is started with the same config and this server is pointed at it.
if let i = CommandLine.arguments.firstIndex(of: "--config"), i + 1 < CommandLine.arguments.count {
    manifest = StandinAdapter.start(config: CommandLine.arguments[i + 1])
    trustPort = { _ in true }
}
#else
// A release build has no Stand-in harness: refuse the flag rather than ignore it.
if CommandLine.arguments.contains("--config") {
    FileHandle.standardError.write(Data("hushporter-mcp: --config is for debug builds only\n".utf8)); exit(64)
}
#endif
let broker = ["/usr/local/libexec/hushporter/hushporter", "/usr/local/libexec/askpass/askpass-vault"]
    .first { FileManager.default.isExecutableFile(atPath: $0) }

final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection r: HTTPURLResponse,
                    newRequest: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
    /// Stand-in 7.7, as VaultCore's SystemTrust (this package does not link VaultCore): only the roots macOS ships.
    /// The MCP server talks to the loopback gate over plain HTTP today, so this only matters if that ever changes.
    func urlSession(_ s: URLSession, task: URLSessionTask, didReceive c: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard c.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else { return completionHandler(.performDefaultHandling, nil) }
        var anchors: CFArray?
        guard let t = c.protectionSpace.serverTrust, SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess, let anchors,
              SecTrustSetAnchorCertificates(t, anchors) == errSecSuccess, SecTrustSetAnchorCertificatesOnly(t, true) == errSecSuccess,
              SecTrustEvaluateWithError(t, nil) else { return completionHandler(.cancelAuthenticationChallenge, nil) }
        completionHandler(.useCredential, URLCredential(trust: t))
    }
}
let cfg = URLSessionConfiguration.ephemeral
cfg.connectionProxyDictionary = [:]
// Every call goes to the gate: an ephemeral session still caches in memory, and a cached answer skips the gate's
// scopes, quota and audit line (found live 2026-10-28: a second GET of example.com never reached the gate).
cfg.urlCache = nil
cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
let session = URLSession(configuration: cfg, delegate: NoRedirect(), delegateQueue: nil)

let server = MCPServer(
    manifestURL: manifest.appendingPathComponent("manifest.json"),
    apisDir: manifest.deletingLastPathComponent().appendingPathComponent("apis"),
    trustPort: trustPort,
    fetch: { r in
        let (d, resp) = try await session.data(for: r)
        let h = resp as? HTTPURLResponse
        return .init(status: h?.statusCode ?? 0, headers: (h?.allHeaderFields as? [String: String]) ?? [:], body: d)
    },
    run: { args in
        guard let broker else { throw ToolError("Hushporter is not installed") }
        // RT-12 (3): its own process group, awaited without blocking a cooperative thread; a cancelled call kills the group.
        // The broker subcommand comes first: run, add (request_key) or api verify.
        return try await ChildProcess.run(broker, args)
    })

let lock = NSLock()
func send(_ obj: [String: Any]) {
    guard let d = try? JSONSerialization.data(withJSONObject: obj) else { return }
    lock.lock(); FileHandle.standardOutput.write(d + Data("\n".utf8)); lock.unlock()
}

// P5: each request is handled as it arrives, so parallel tool calls run in parallel (they queued one behind another
// before); replies carry their id, as JSON-RPC allows them in any order. At the end of input, calls that may be
// waiting for an approval are dropped (Stand-in section 8: the client has gone, so a yes on an open card must send
// nothing); other requests still running finish and reply before the process exits.
let requests = StdioRequests(handle: server.handle, send: send)
Task {
    await withDiscardingTaskGroup { group in
        do {
            for try await line in FileHandle.standardInput.bytes.lines {
                guard let obj = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else {
                    send(["jsonrpc": "2.0", "id": NSNull(), "error": ["code": -32700, "message": "parse error"]]); continue
                }
                if let work = await requests.receive(obj) {
                    group.addTask { await work.value }
                }
            }
        } catch {}
        await requests.inputEnded()
    }
    let dropped = await requests.dropped
    if dropped > 0 {
        #if DEBUG
        // The conformance harness is this server's own child and ends with it; a real gate goes on. Leave it the time to
        // see the call go and write its receipt.
        if CommandLine.arguments.contains("--config") { try? await Task.sleep(for: .seconds(1)) }
        #endif
        FileHandle.standardError.write(Data("hushporter-mcp: the input was closed while \(dropped) call(s) with a key that asks for approval were open; they were stopped\n".utf8))
    }
    exit(0)
}
dispatchMain()
