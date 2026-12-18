import Foundation
import Testing
@testable import VaultCore

@Test func totpMatchesRFC6238() {
    let secret = Data("12345678901234567890".utf8)
    #expect(LoginFill.totp(secret: secret, at: Date(timeIntervalSince1970: 59), digits: 8) == "94287082")
    #expect(LoginFill.totp(secret: secret, at: Date(timeIntervalSince1970: 1_111_111_109), digits: 8) == "07081804")
    #expect(LoginFill.totp(secret: secret, at: Date(timeIntervalSince1970: 59)) == "287082")
    #expect(LoginFill.base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") == secret)
    #expect(LoginFill.base32("gezd gnbv gy3t qojq gezd gnbv gy3t qojq") == secret)
    #expect(LoginFill.base32("not base32!") == nil)
}

@Test func onlyTheLoginsOwnSiteOverHttpsIsFilled() {
    let site = "https://github.com"
    #expect(LoginFill.pageMatches("https://github.com/login", site: site))
    // CRIT-07: exact origin by default; subdomains match only when explicitly opted in.
    #expect(!LoginFill.pageMatches("https://gist.github.com/x", site: site))
    #expect(LoginFill.pageMatches("https://gist.github.com/x", site: site, allowSubdomains: true))
    for bad in ["http://github.com/login", "https://github.com.evil.test/login", "https://evilgithub.com", "https://evil.test/?u=https://github.com", "javascript:alert(1)", "file:///github.com"] {
        #expect(!LoginFill.pageMatches(bad, site: site), "\(bad)")
    }
    #expect(LoginFill.host(of: "http://github.com") == nil && LoginFill.host(of: "https://u:p@github.com") == nil)
}

@Test func nativeMessagesAndTheExtensionID() {
    let f = [UInt8](LoginFill.nativeFrame(["a": 1])!)
    #expect(f.prefix(4) == [7, 0, 0, 0] && String(decoding: f.dropFirst(4), as: UTF8.self) == #"{"a":1}"#)
    let id = LoginFill.extensionID(publicKeyBase64: Data("k".utf8).base64EncodedString())!
    #expect(id.count == 32 && id.allSatisfy { ("a"..."p").contains($0) })
}
