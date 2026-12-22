import Foundation
import Network
import os
import Security

/// Interception mode (ROADMAP S4) for clients without a base-URL setting: `HTTPS_PROXY=http://127.0.0.1:PORT`
/// plus the gate's CA in the client's trust (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`).
/// The CA is made fresh at every start and dies with the gate; it is never added to the keychain. CONNECT is
/// accepted only for bound hosts, and requests inside the tunnel go through the same Gate.decide as base-URL mode.
public final class Authority: @unchecked Sendable {
    let dir: URL
    let lock = NSLock()
    var identities: [String: SecIdentity] = [:]
    /// RT-12 (1): the CA's private key lives only in this process's memory for the gate's life. openssl gets it on a
    /// pipe (stdin), never as a file or an argument; every private key (the CA's and each leaf's) is made on a pipe too.
    /// Only public material (the CA certificate, a CSR, a leaf certificate, an extensions file) is ever written, to a
    /// 0700 folder under $TMPDIR.
    private let caKey: Data
    public var caPEM: URL { dir.appendingPathComponent("ca.pem") }

    public init() throws {
        Authority.sweep(FileManager.default.temporaryDirectory)
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("hushporter-ca-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        caKey = try Authority.openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout"])
        try Authority.openssl(["req", "-x509", "-new", "-key", "/dev/stdin", "-sha256", "-days", "2",
                               "-subj", "/CN=Hushporter gate (ephemeral)", "-out", caPEM.path,
                               "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"],
                              stdinData: caKey)
    }

    deinit { try? FileManager.default.removeItem(at: dir) }

    /// Gates before 1.0.1 kept the CA key as ca.key in their folder, and a gate that was killed never removed it. A
    /// folder older than the CA's two-day life is of no use to any gate still running: it goes, key and all.
    static func sweep(_ tmp: URL, now: Date = Date()) {
        let fm = FileManager.default
        for d in (try? fm.contentsOfDirectory(at: tmp, includingPropertiesForKeys: [.contentModificationDateKey])) ?? []
        where d.lastPathComponent.hasPrefix("hushporter-ca-") {
            guard let m = (try? d.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate,
                  now.timeIntervalSince(m) > 2 * 86400 else { continue }
            try? fm.removeItem(at: d)
        }
    }
    public func cleanup() { try? FileManager.default.removeItem(at: dir) }

    /// Runs /usr/bin/openssl with `stdinData` on its standard input and returns its standard output.
    @discardableResult
    static func openssl(_ args: [String], stdinData: Data? = nil) throws -> Data {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        p.arguments = args
        let out = Pipe()
        p.standardOutput = out; p.standardError = FileHandle.nullDevice
        let input = Pipe()
        if stdinData == nil { p.standardInput = FileHandle.nullDevice } else { p.standardInput = input }
        try p.run()
        if let stdinData {
            // Written off this thread: a large input must not wait on a full output pipe.
            Thread.detachNewThread {
                try? input.fileHandleForWriting.write(contentsOf: stdinData)
                try? input.fileHandleForWriting.close()
            }
        }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw GateError.badIntake("openssl \(args.first ?? "") failed") }
        return data
    }

    /// Leaf for one normalised host, signed by the ephemeral CA, imported to memory only.
    public func identity(for host: String) throws -> SecIdentity {
        if let id = lock.withLock({ identities[host] }) { return id }
        let base = dir.appendingPathComponent(host)
        defer { for e in ["csr", "crt", "ext"] { try? FileManager.default.removeItem(at: base.appendingPathExtension(e)) } }
        let ext = base.appendingPathExtension("ext"), csr = base.appendingPathExtension("csr")
        try "subjectAltName=DNS:\(host)\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            .write(to: ext, atomically: true, encoding: .utf8)
        // RSA leaf: SecPKCS12Import(memory only) throws in _SecKeyCheck on LibreSSL's EC PKCS#12 output.
        let leafKey = try Authority.openssl(["genrsa", "2048"])
        try Authority.openssl(["req", "-new", "-key", "/dev/stdin", "-subj", "/CN=\(host)", "-out", csr.path], stdinData: leafKey)
        var serial = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, serial.count, &serial) == errSecSuccess else { throw GateError.badIntake("random") }
        serial[0] &= 0x7f
        let crt = try Authority.openssl(["x509", "-req", "-in", csr.path, "-CA", caPEM.path, "-CAkey", "/dev/stdin",
                                         // SHA-256: LibreSSL's default here is SHA-1, which macOS refuses
                                         // ("broken signature algorithm"), so 1.0.0's leaves did not verify.
                                         "-set_serial", "0x" + serial.map { String(format: "%02x", $0) }.joined(), "-sha256", "-days", "2",
                                         "-extfile", ext.path], stdinData: caKey)
        try crt.write(to: base.appendingPathExtension("crt"))
        // The PKCS#12 never touches the disk (stdout), so its password protects nothing: a fixed one, not a secret.
        let pass = "hushporter-memory-only"
        let data = try Authority.openssl(["pkcs12", "-export", "-inkey", "/dev/stdin", "-in", base.appendingPathExtension("crt").path,
                                          "-passout", "pass:\(pass)", "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1"],
                                         stdinData: leafKey)
        var items: CFArray?
        let opts: [String: Any] = [kSecImportExportPassphrase as String: pass, kSecImportToMemoryOnly as String: true]
        guard SecPKCS12Import(data as CFData, opts as CFDictionary, &items) == errSecSuccess,
              let first = (items as? [[String: Any]])?.first, let id = first[kSecImportItemIdentity as String] else {
            throw GateError.badIntake("leaf import failed for \(host)")
        }
        let identity = id as! SecIdentity
        lock.withLock { identities[host] = identity }
        return identity
    }
}

extension Server {
    /// CONNECT host:443 -> 200, then the tunnel is spliced into a per-host TLS listener that serves with a leaf.
    func connect(_ c: NWConnection, _ raw: HTTP.Raw) {
        guard let authority else { return reply(c, 405, "interception mode is off; start the gate with --intercept") }
        let target = raw.target
        guard let host = HostName.normalize(target), target.hasSuffix(":443") || !target.contains(":"),
              gate.grants.values.contains(where: { $0.hosts.contains(host) }) else {
            audit.write("CONNECT", target, "", nil, 403, "host not bound")
            return reply(c, 403, "host is not bound to any key", code: "host-not-bound")
        }
        do {
            let port = try tlsListener(for: host, authority: authority)
            let inner = NWConnection(host: "127.0.0.1", port: .init(integerLiteral: UInt16(port)), using: .tcp)
            inner.start(queue: queue)
            c.send(content: Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8), completion: .contentProcessed { _ in
                Server.splice(c, inner)
            })
        } catch {
            reply(c, 502, "cannot intercept \(host)")
        }
    }

    /// Both directions of a tunnel. The end of one side is passed on (only `.finalMessage` sends a FIN on TCP), so the
    /// gate inside sees an agent that left; when both sides have ended, or one broke, both connections are closed.
    static func splice(_ a: NWConnection, _ b: NWConnection) {
        let open = OSAllocatedUnfairLock(initialState: 2)
        @Sendable func pass(_ from: NWConnection, _ to: NWConnection) {
            from.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, done, err in
                if let data, !data.isEmpty { to.send(content: data, completion: .idempotent) }
                guard done || err != nil else { return pass(from, to) }
                let left = open.withLock { $0 -= 1; return $0 }
                to.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                    if left == 0 || err != nil { a.cancel(); b.cancel() }
                })
            }
        }
        pass(a, b); pass(b, a)
    }

    func tlsListener(for host: String, authority: Authority) throws -> Int {
        if let p = lock.withLock({ tlsPorts[host] }) { return p }
        let id = try authority.identity(for: host)
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, sec_identity_create(id)!)
        sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv12)
        let params = NWParameters(tls: tls)
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: 0)
        let l = try NWListener(using: params)
        let ready = DispatchSemaphore(value: 0)
        l.stateUpdateHandler = { s in if case .ready = s { ready.signal() }; if case .failed = s { ready.signal() } }
        l.newConnectionHandler = { [weak self, weak l] conn in
            // M2: this port is for the splice above only. Anything else connecting to it straight would skip the
            // front door's checks (--peers), so a connection whose client end is not this process is dropped.
            guard case .hostPort(_, let cp) = conn.endpoint, let lp = l?.port?.rawValue,
                  Peer.isSelf(clientPort: cp.rawValue, gatePort: lp) else {
                self?.audit.write("TLS", host, "", nil, 403, "direct connection to the interception port refused")
                return conn.cancel()
            }
            conn.start(queue: self?.queue ?? .global())
            self?.read(conn, Data(), fixedHost: host)
        }
        l.start(queue: queue)
        _ = ready.wait(timeout: .now() + 5)
        guard let port = l.port?.rawValue, port > 0 else { throw GateError.badIntake("tls listener") }
        lock.withLock { tlsPorts[host] = Int(port); tlsListeners.append(l) }
        return Int(port)
    }
}
