#if DEBUG
import Foundation

/// The suite's MCP config, for debug builds only. The keys, the upstream and the receipts go to the HTTP harness
/// (egress/.build/debug/standin-harness, or HUSHPORTER_STANDIN_HARNESS), which maps them closed-world: a member it does
/// not know stops it, and then this server exits with its status, so the suite starts again without that key. The
/// harness's Stand-in manifest becomes the gate manifest this server reads (port, names, handles, header, format,
/// hosts; never a value). The harness is stopped on every way out of this process but SIGKILL.
enum StandinAdapter {
    nonisolated(unsafe) static var child: Process?
    nonisolated(unsafe) static var signals: [DispatchSourceSignal] = []
    nonisolated(unsafe) static var dir: URL?

    static func stop() {
        if let c = child, c.isRunning { c.terminate() }
        if let dir { try? FileManager.default.removeItem(at: dir) }
    }

    static func fail(_ why: String, _ code: Int32) -> Never {
        FileHandle.standardError.write(Data("hushporter-mcp --config: \(why)\n".utf8)); stop(); exit(code)
    }

    /// The state folder to read manifest.json from.
    static func start(config: String) -> URL {
        let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let harness = ProcessInfo.processInfo.environment["HUSHPORTER_STANDIN_HARNESS"]
            ?? repo.appendingPathComponent("egress/.build/debug/standin-harness").path
        guard FileManager.default.isExecutableFile(atPath: harness) else { fail("no harness at \(harness); swift build --package-path egress", 2) }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: harness)
        p.arguments = ["--config", config]
        let out = Pipe()
        p.standardOutput = out; p.standardError = FileHandle.standardError; p.standardInput = FileHandle.nullDevice
        atexit { StandinAdapter.stop() }
        for sig in [SIGTERM, SIGINT, SIGHUP] {
            signal(sig, SIG_IGN)
            let s = DispatchSource.makeSignalSource(signal: sig, queue: .global())
            s.setEventHandler { stop(); exit(128 + sig) }
            s.resume(); signals.append(s)
        }
        // The harness dies, this server dies with its status (a key it refused, or a crash).
        p.terminationHandler = { c in exit(c.terminationStatus == 0 ? 1 : c.terminationStatus) }
        do { try p.run() } catch { fail("cannot start the harness: \(error)", 2) }
        child = p

        // "listening http://127.0.0.1:PORT" is its first line.
        var line = Data()
        let h = out.fileHandleForReading
        while !line.contains(0x0A) {
            let d = h.availableData
            if d.isEmpty { fail("the harness ended before it listened", 2) }
            line.append(d)
        }
        let first = String(decoding: line, as: UTF8.self).split(separator: "\n").first.map(String.init) ?? ""
        guard first.hasPrefix("listening http://127.0.0.1:"), let port = Int(first.dropFirst("listening http://127.0.0.1:".count)) else {
            fail("the harness said something else first", 2)
        }
        // Keep draining its stdout, so it never blocks on a full pipe.
        h.readabilityHandler = { _ = $0.availableData }

        let done = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var body: Data?
        URLSession(configuration: .ephemeral).dataTask(with: URL(string: "http://127.0.0.1:\(port)/.well-known/stand-in")!) { d, _, _ in
            body = d; done.signal()
        }.resume()
        _ = done.wait(timeout: .now() + 10)
        guard let body, let m = try? JSONSerialization.jsonObject(with: body) as? [String: Any], let keys = m["keys"] as? [[String: Any]] else {
            fail("the harness gave no Stand-in manifest", 2)
        }
        let gateKeys = keys.compactMap { k -> [String: Any]? in
            guard let name = k["name"] as? String, let handle = k["handle"] as? String, let site = k["site"] as? [String: Any] else { return nil }
            var g: [String: Any] = ["name": name, "placeholder": (site["prefix"] as? String ?? "") + handle,
                                    "header": site["header"] as? String ?? "Authorization",
                                    "format": (site["template"] as? String ?? "{secret}").replacingOccurrences(of: "{secret}", with: "{value}"),
                                    "hosts": (k["locations"] as? [String] ?? []).map { $0.hasPrefix("https://") ? String($0.dropFirst(8)) : $0 }]
            if let a = k["actions"] as? [String], !a.isEmpty { g["methods"] = a }
            if let p = k["paths"] as? [String], !p.isEmpty { g["pathPrefixes"] = p }
            if let q = site["query"] as? String { g["query"] = q }
            g["asks"] = k["approval"] as? String != "none"
            if let s = site["sigv4"] as? [String: Any], let r = s["region"] as? String, let v = s["service"] as? String { g["sigv4"] = ["region": r, "service": v] }
            return g
        }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-mcp-standin-\(getpid())")
        StandinAdapter.dir = dir
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let manifest = try? JSONSerialization.data(withJSONObject: ["port": port, "keys": gateKeys])
        guard let manifest, FileManager.default.createFile(atPath: dir.appendingPathComponent("manifest.json").path, contents: manifest,
                                                          attributes: [.posixPermissions: 0o600]) else { fail("cannot write the manifest", 2) }
        return dir
    }
}
#endif
