import Foundation
import Network
import Security
import Testing
@testable import GateCore
import VaultCore

/// A throwaway CA and a localhost leaf, made with openssl in a temp folder. The identity is imported to memory only:
/// nothing reaches any keychain or trust setting.
struct ThrowawayChain {
    let ca: SecCertificate, leaf: SecCertificate, identity: SecIdentity

    static func make() throws -> ThrowawayChain {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hp-trust-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n".write(to: dir.appendingPathComponent("ca.ext"), atomically: true, encoding: .utf8)
        try "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n".write(to: dir.appendingPathComponent("leaf.ext"), atomically: true, encoding: .utf8)
        for args in [
            ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.csr", "-subj", "/CN=Hushporter throwaway test CA"],
            ["x509", "-req", "-in", "ca.csr", "-signkey", "ca.key", "-out", "ca.pem", "-days", "2", "-extfile", "ca.ext"],
            ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=localhost"],
            ["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "leaf.pem", "-days", "2", "-extfile", "leaf.ext"],
            ["pkcs12", "-export", "-inkey", "leaf.key", "-in", "leaf.pem", "-out", "leaf.p12", "-passout", "pass:throwaway"],
            ["x509", "-in", "ca.pem", "-outform", "der", "-out", "ca.der"],
            ["x509", "-in", "leaf.pem", "-outform", "der", "-out", "leaf.der"],
        ] {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
            p.arguments = args
            p.currentDirectoryURL = dir
            p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
            try p.run(); p.waitUntilExit()
            guard p.terminationStatus == 0 else { throw CocoaError(.fileReadUnknown) }
        }
        let der = { (n: String) in SecCertificateCreateWithData(nil, try! Data(contentsOf: dir.appendingPathComponent(n)) as CFData)! }
        var items: CFArray?
        let opts: [String: Any] = [kSecImportExportPassphrase as String: "throwaway", kSecImportToMemoryOnly as String: true]
        guard SecPKCS12Import(try Data(contentsOf: dir.appendingPathComponent("leaf.p12")) as CFData, opts as CFDictionary, &items) == errSecSuccess,
              let first = (items as? [[String: Any]])?.first, let id = first[kSecImportItemIdentity as String] else { throw CocoaError(.fileReadCorruptFile) }
        return ThrowawayChain(ca: der("ca.der"), leaf: der("leaf.der"), identity: id as! SecIdentity)
    }
}

/// A loopback TLS server with the throwaway identity that answers every request 200.
final class TLSServer: @unchecked Sendable {
    let listener: NWListener
    var port: Int { Int(listener.port?.rawValue ?? 0) }
    init(_ id: SecIdentity) throws {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, sec_identity_create(id)!)
        listener = try NWListener(using: .loopback(NWParameters(tls: tls)))
        let q = DispatchQueue(label: "tls-server")
        listener.newConnectionHandler = { c in
            c.start(queue: q)
            c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { _, _, _, _ in
                c.send(content: Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".utf8), completion: .contentProcessed { _ in c.cancel() })
            }
        }
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
        listener.start(queue: q)
        _ = ready.wait(timeout: .now() + 5)
    }
    deinit { listener.cancel() }
}

/// Trusts exactly the given roots: how the default evaluation behaves once a trust setting has made a root trusted.
final class TrustsRoot: NSObject, URLSessionDelegate, @unchecked Sendable {
    let roots: [SecCertificate]
    init(_ roots: [SecCertificate]) { self.roots = roots }
    func urlSession(_ s: URLSession, didReceive c: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let t = c.protectionSpace.serverTrust else { return completionHandler(.performDefaultHandling, nil) }
        SecTrustSetAnchorCertificates(t, roots as CFArray)
        completionHandler(SecTrustEvaluateWithError(t, nil) ? .useCredential : .cancelAuthenticationChallenge, URLCredential(trust: t))
    }
}

func status(_ session: URLSession, _ url: URL) -> Int {
    let sem = DispatchSemaphore(value: 0)
    nonisolated(unsafe) var code = 0
    session.dataTask(with: URLRequest(url: url, timeoutInterval: 10)) { _, r, _ in code = (r as? HTTPURLResponse)?.statusCode ?? 0; sem.signal() }.resume()
    sem.wait()
    return code
}

@Suite(.serialized) struct SystemTrustTests {
    /// 7.7 (a): a root trusted by a trust setting (the default evaluation accepts the chain then) is not trusted here.
    @Test func aRootTrustedOutsideTheSystemSetIsRefused() throws {
        let c = try ThrowawayChain.make()
        var trust: SecTrust?
        #expect(SecTrustCreateWithCertificates([c.leaf, c.ca] as CFArray, SecPolicyCreateSSL(true, "localhost" as CFString), &trust) == errSecSuccess)
        let t = try #require(trust)
        // Positive control: with the root trusted, what URLSession's default handling relied on accepts the chain.
        SecTrustSetAnchorCertificates(t, [c.ca] as CFArray)
        #expect(SecTrustEvaluateWithError(t, nil))
        #expect(!SystemTrust.accepts(t))
    }

    /// And a system root still evaluates: the policy narrows trust to the shipped set, it does not refuse everything.
    @Test func aSystemRootIsAccepted() throws {
        let anchors = try #require(SystemTrust.anchors as? [SecCertificate])
        #expect(anchors.count > 50)
        let ok = anchors.prefix(20).filter { a in
            var t: SecTrust?
            SecTrustCreateWithCertificates(a, SecPolicyCreateBasicX509(), &t)
            guard let t else { return false }
            return SystemTrust.accepts(t)
        }
        #expect(!ok.isEmpty)
    }

    /// End to end on the gate's own upstream connection (RT-09: pinned, the one Forward and the token mint use): a MITM
    /// with a root the Mac "trusts" gets no request, and the certificate must be for the host name, not the address.
    @Test func theGateConnectionRefusesAUserTrustedRootAndAWrongName() async throws {
        let c = try ThrowawayChain.make()
        let server = try TLSServer(c.identity)
        let url = URL(string: "https://localhost:\(server.port)/x")!
        // Positive control: the server and chain work for a client that trusts the root.
        let control = URLSession(configuration: .ephemeral, delegate: TrustsRoot([c.ca]), delegateQueue: nil)
        #expect(status(control, url) == 200)
        func get(_ host: String) async -> Int {
            let r = PinnedRequest(method: "GET", tls: true, host: host, port: UInt16(server.port), target: "/x", headers: [], body: Data())
            return (try? await Server.collect(r, addresses: ["127.0.0.1"], check: false, dial: Pinned.literal, idle: 10, limit: 1024).0) ?? 0
        }
        // Positive control on the pinned client itself: the throwaway root as the only anchor, the right name.
        Pinned.testAnchors = [c.ca]
        #expect(await get("localhost") == 200)
        // Same chain, another name: the certificate is checked for the host the gate means, not for the address.
        #expect(await get("api.example.com") == 0)
        Pinned.testAnchors = []
        SystemTrust.testUserTrusted = [c.ca]
        defer { SystemTrust.testUserTrusted = [] }
        #expect(await get("localhost") == 0)
    }
}
