import Foundation
import Security

/// Stand-in 7.7: a TLS connection Hushporter makes trusts only the roots macOS ships (the system anchor set), never a
/// root that a user or admin trust setting added. A root in the login keychain marked trusted (mkcert, a debugging
/// proxy, anything a process running as the user got trusted) would otherwise let a local man in the middle read the
/// real key on its way upstream. A local mkcert-style root therefore no longer works through the gate.
public enum SystemTrust {
    /// The system anchors, read once.
    nonisolated(unsafe) public static let anchors: CFArray? = {   // immutable once read
        var a: CFArray?
        return SecTrustCopyAnchorCertificates(&a) == errSecSuccess ? a : nil
    }()

    #if DEBUG
    /// Tests only: roots the handler treats as if a trust setting had marked them trusted, set on the trust object
    /// before the policy runs, the way a login-keychain setting reaches the default evaluation. Never written to any
    /// keychain or trust setting.
    nonisolated(unsafe) public static var testUserTrusted: [SecCertificate] = []
    #endif

    /// Evaluates the trust against the system anchors and nothing else, keeping its policy (SSL with the host name).
    public static func accepts(_ trust: SecTrust) -> Bool {
        guard let anchors, CFArrayGetCount(anchors) > 0,
              SecTrustSetAnchorCertificates(trust, anchors) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess else { return false }
        return SecTrustEvaluateWithError(trust, nil)
    }

    /// The challenge answer for a URLSession delegate: server trust by `accepts`, anything else by default handling.
    public static func answer(_ challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else { return (.performDefaultHandling, nil) }
        guard let trust = challenge.protectionSpace.serverTrust else { return (.cancelAuthenticationChallenge, nil) }
        #if DEBUG
        if !testUserTrusted.isEmpty {
            SecTrustSetAnchorCertificates(trust, testUserTrusted as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, false)
        }
        #endif
        return accepts(trust) ? (.useCredential, URLCredential(trust: trust)) : (.cancelAuthenticationChallenge, nil)
    }
}

/// A session delegate that applies SystemTrust to every connection of its session. Subclasses add task behaviour
/// (no redirects).
open class SystemTrustDelegate: NSObject, URLSessionDelegate, @unchecked Sendable {
    public override init() { super.init() }
    open func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                         completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let (d, c) = SystemTrust.answer(challenge)
        completionHandler(d, c)
    }
}

/// SystemTrust plus no redirects: a request that carries a key never follows one, so the key never reaches another host.
public final class SystemTrustNoRedirect: SystemTrustDelegate, URLSessionTaskDelegate, @unchecked Sendable {
    public func urlSession(_ s: URLSession, task: URLSessionTask, willPerformHTTPRedirection r: HTTPURLResponse,
                           newRequest: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}
