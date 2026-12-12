import Foundation
import Network
import Security

/// Interception mode (ROADMAP S4) for clients without a base-URL setting: `HTTPS_PROXY=http://127.0.0.1:PORT`
/// plus the gate's CA in the client's trust (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`).
/// The CA is made fresh at every start and dies with the gate; it is never added to the keychain. CONNECT is
/// accepted only for bound hosts, and requests inside the tunnel go through the same Gate.decide as base-URL mode.
public final class Authority: @unchecked Sendable {
    let dir: URL
    let lock = NSLock()
    var identities: [String: SecIdentity] = [:]
    public var caPEM: URL { dir.appendingPathComponent("ca.pem") }

    public init() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("hushporter-ca-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let caKey = dir.appendingPathComponent("ca.key")
        try Authority.openssl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                               "-subj", "/CN=Hushporter gate (ephemeral)", "-keyout", caKey.path,
                               "-out", caPEM.path, "-addext", "basicConstraints=critical,CA:TRUE",
                               "-addext", "keyUsage=critical,keyCertSign"])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: caKey.path)
    }

    deinit { try? FileManager.default.removeItem(at: dir) }
    public func cleanup() { try? FileManager.default.removeItem(at: dir) }

    static func openssl(_ args: [String], stdinData: Data? = nil) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        p.arguments = args
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        if let stdinData {
            let pipe = Pipe()
            p.standardInput = pipe
            try p.run()
            try? pipe.fileHandleForWriting.write(contentsOf: stdinData)
            try? pipe.fileHandleForWriting.close()
        } else {
            p.standardInput = FileHandle.nullDevice
            try p.run()
        }
        p.waitUntilExit()
        guard p.terminationStatus == 0 else { throw GateError.badIntake("openssl \(args.first ?? "") failed") }
    }

    /// Leaf for one normalised host, signed by the ephemeral CA, imported to memory only.
    public func identity(for host: String) throws -> SecIdentity {
        if let id = lock.withLock({ identities[host] }) { return id }
        let base = dir.appendingPathComponent(host)
        defer { for e in ["key", "csr", "crt", "p12", "ext"] { try? FileManager.default.removeItem(at: base.appendingPathExtension(e)) } }
        let ext = base.appendingPathExtension("ext")
        try "subjectAltName=DNS:\(host)\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n".write(to: ext, atomically: true, encoding: .utf8)
        // RSA leaf: SecPKCS12Import(memory only) throws in _SecKeyCheck on LibreSSL's EC PKCS#12 output.
        try Authority.openssl(["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=\(host)",
                               "-keyout", base.appendingPathExtension("key").path, "-out", base.appendingPathExtension("csr").path])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: base.appendingPathExtension("key").path)
        try Authority.openssl(["x509", "-req", "-in", base.appendingPathExtension("csr").path, "-CA", caPEM.path,
                               "-CAkey", dir.appendingPathComponent("ca.key").path, "-CAcreateserial", "-days", "2",
                               "-extfile", ext.path, "-out", base.appendingPathExtension("crt").path])
        let pass = UUID().uuidString
        // Pass passphrase via stdin pipe (never argv, which `ps` / KERN_PROCARGS2 exposes to same-UID processes).
        try Authority.openssl(["pkcs12", "-export", "-inkey", base.appendingPathExtension("key").path, "-in", base.appendingPathExtension("crt").path,
                               "-out", base.appendingPathExtension("p12").path, "-passout", "stdin",
                               "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1"],
                              stdinData: Data((pass + "\n").utf8))
        let data = try Data(contentsOf: base.appendingPathExtension("p12"))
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
                Server.splice(c, inner); Server.splice(inner, c)
            })
        } catch {
            reply(c, 502, "cannot intercept \(host)")
        }
    }

    static func splice(_ from: NWConnection, _ to: NWConnection) {
        from.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, done, err in
            if let data, !data.isEmpty { to.send(content: data, completion: .idempotent) }
            if done || err != nil { to.send(content: nil, isComplete: true, completion: .idempotent); return }
            splice(from, to)
        }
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
