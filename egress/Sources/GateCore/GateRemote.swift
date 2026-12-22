import Foundation

/// Stand-in 7.4 step 4 and 8 for remote consumers: who issues root grants (the custodian), what this swap point is
/// called (the audience) and where consumers reach it (the public URL), the revocation set, the DPoP replay memory,
/// and the counters of every detail of every link, which every chain holding that link spends from.
public final class GateRemote: @unchecked Sendable {
    public let custodianID: String
    public let custodianJWK: (x: String, y: String)
    public let audience: String
    public let publicURL: String
    /// A relay answers no request that comes without a grant (R10).
    public let relay: Bool
    let proofs = GrantProof()
    /// Stand-in 8.1: the user's devices whose signed approvals count. Set when the swap point has an approver.
    public var devices: ApprovalDevices?
    private let lock = NSLock()
    private var revoked: Set<String> = []
    private var revocationSeq = -1
    private var recent: [String: [Date]] = [:]
    private var sent: [String: Int] = [:]

    public init(custodianID: String, custodianJWK: (x: String, y: String), audience: String, publicURL: String, relay: Bool = false) {
        self.custodianID = custodianID; self.custodianJWK = custodianJWK; self.audience = audience
        self.publicURL = publicURL.hasSuffix("/") ? String(publicURL.dropLast()) : publicURL
        self.relay = relay
    }

    /// The verified links of `chain` and nil, or nil and why not: the chain (5.4), its revocation, then the proof (7.2).
    public func verify(chain: String, proof: String?, method: String, host: String, target: String, body: Data, contentType: String?, now: Date,
                       fresh: Bool = true) -> ([GrantChain.Link]?, String?) {
        let gone = lock.withLock { revoked }
        let links: [GrantChain.Link]
        do { links = try GrantChain.verify(chain, anchorID: custodianID, anchorJWK: custodianJWK, audience: audience, revoked: gone, now: now) }
        catch let e as GrantError { return (nil, e.reason) } catch { return (nil, "grant unreadable") }
        guard let leaf = links.last else { return (nil, "grant missing") }
        guard let proof else { return (nil, "no DPoP proof") }
        if let why = proofs.check(proof, leafJWK: leaf.cnfJWK, method: method, publicURL: publicURL, host: host, target: target,
                                  grant: chain, body: body, contentType: contentType, now: now, fresh: fresh) { return (nil, why) }
        return (links, nil)
    }

    /// A revocation list (`sti-revocation+jwt`) from the custodian, for this swap point, fresh, with a seq above the
    /// last one taken. It adds to the set (Stand-in 5.5): a later list need not name what an earlier one revoked. nil
    /// when taken, else why not.
    public func apply(statement jws: String, now: Date) -> String? {
        do {
            let p = try GrantJOSE.verify(jws, key: custodianJWK)
            let c = p.claims
            // Section 13, closed world: a claim the statement's type cannot have refuses it, not taken in part.
            let member = ["sti-revocation+jwt": "revoked", "sti-devices+jwt": "devices"][p.header["typ"] as? String ?? ""]
            if let member, let k = c.keys.first(where: { !["iss", "aud", "iat", "seq", member].contains($0) }) { return "unknown claim \(k)" }
            if p.header["typ"] as? String == "sti-devices+jwt" {
                guard c["iss"] as? String == custodianID else { return "not from the custodian" }
                guard c["aud"] as? String == audience else { return "for another swap point" }
                guard let iat = GrantJOSE.integer(c["iat"]), abs(now.timeIntervalSince1970 - Double(iat)) <= 300 else { return "stale or from the future" }
                guard let seq = GrantJOSE.integer(c["seq"]), let list = c["devices"] as? [Any] else { return "no seq or device list" }
                guard let devices else { return "this swap point takes no approvals" }
                return devices.replace(list, seq: seq)
            }
            guard p.header["typ"] as? String == "sti-revocation+jwt" else { return "not a revocation list" }
            guard c["iss"] as? String == custodianID else { return "not from the custodian" }
            guard c["aud"] as? String == audience else { return "for another swap point" }
            guard let iat = GrantJOSE.integer(c["iat"]), abs(now.timeIntervalSince1970 - Double(iat)) <= 300 else { return "stale or from the future" }
            guard let seq = GrantJOSE.integer(c["seq"]), let list = c["revoked"] as? [Any] else { return "no seq or list" }
            let jtis = try list.map { guard let s = $0 as? String, !s.isEmpty else { throw GrantError("the list holds jti strings") }; return s }
            return lock.withLock {
                guard seq > revocationSeq else { return "a seq already used" }
                revocationSeq = seq
                revoked.formUnion(jtis)
                return nil
            }
        } catch let e as GrantError { return e.reason } catch { return "unreadable statement" }
    }

    /// Step 8 for the details: every applying detail of every link, root first, each in its link's order. Checks all
    /// of them before charging any, so a refusal spends nothing. `key` runs first under the same lock (the key's own
    /// limits), and is charged only when every detail passes too.
    func charge(_ applying: [(link: GrantChain.Link, detail: GrantChain.Detail, index: Int)], now: Date,
                key: () -> (refusal: Decision?, commit: () -> Void), commit: Bool = true) -> Decision? {
        lock.lock(); defer { lock.unlock() }
        let k = key()
        if let r = k.refusal { return r }
        var commits: [() -> Void] = []
        for a in applying {
            let id = "\(a.link.linkSHA256)#\(a.index)", l = a.detail.limits
            if let h = l.hours, !Gate.within(hours: h, at: now, calendar: Gate.calendar(l.tz)) {
                return .refuse(status: 403, reason: "the grant allows this only between \(h)", code: "outside-hours")
            }
            if let n = l.perMinute {
                let window = (recent[id] ?? []).filter { now.timeIntervalSince($0) < 60 }
                if window.count >= n {
                    return .refuse(status: 429, reason: "the grant's rate limit", code: "rate-limited", retryAfter: max(1, Int((60 - now.timeIntervalSince(window.first ?? now)).rounded(.up))))
                }
                commits.append { [self] in recent[id] = window + [now] }
            }
            if let q = l.quota {
                if sent[id, default: 0] >= q { return .refuse(status: 429, reason: "the grant's quota of \(q) is used", code: "quota", retryAfter: 3600) }
                commits.append { [self] in sent[id, default: 0] += 1 }
            }
        }
        guard commit else { return nil }
        k.commit()
        commits.forEach { $0() }
        return nil
    }
}
