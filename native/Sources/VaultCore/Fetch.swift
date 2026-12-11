import Foundation

/// One HTTP GET for Hushporter's own checks (HIBP, the health datasets): no system or PAC proxy, no cookies, no cache,
/// system anchors only (SystemTrust). A request that carries a key (`followRedirects: false`) gets a redirect back as
/// its answer instead of following it: URLSession sends a request's own headers on to the redirect's host, so
/// `hibp-api-key` would reach whatever host the redirect names.
public enum Fetch {
    public static func get(_ url: URL, headers: [String: String] = [:], followRedirects: Bool, timeout: TimeInterval = 20) -> (Int, Data?) {
        var req = URLRequest(url: url, timeoutInterval: timeout)
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.httpCookieAcceptPolicy = .never
        cfg.httpShouldSetCookies = false
        cfg.httpCookieStorage = nil
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        let session = URLSession(configuration: cfg, delegate: followRedirects ? SystemTrustDelegate() : SystemTrustNoRedirect(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let sem = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var result: (Int, Data?) = (0, nil)
        session.dataTask(with: req) { d, resp, _ in
            result = ((resp as? HTTPURLResponse)?.statusCode ?? 0, d)
            sem.signal()
        }.resume()
        sem.wait()
        return result
    }
}
