import Foundation
import Testing
@testable import GateCore

@Test func aRotatedRefreshTokenIsHandedBackOnceAndUsedNext() async throws {
    var g = Grant(name: "GHO", value: "ghr_first_0123456789", hosts: ["api.github.com"])
    g.processor = "oauth_refresh"; g.tokenURL = "https://github.com/login/oauth/access_token"; g.clientId = "Ov23liTEST"
    var forms: [String] = [], accepts: [String?] = [], n = 0
    let m = Minter(grant: g) { r in
        forms.append(String(decoding: r.httpBody ?? Data(), as: UTF8.self)); accepts.append(r.value(forHTTPHeaderField: "Accept"))
        n += 1
        return (200, Data(#"{"access_token":"gho_\#(n)","expires_in":30,"refresh_token":"ghr_next_\#(n)"}"#.utf8))
    }
    var handed: [(String, String)] = []
    m.onRotate = { handed.append(($0, $1)) }
    let now = Date()
    #expect(try await m.current(now: now) == "gho_1")
    #expect(try await m.current(now: now.addingTimeInterval(60)) == "gho_2")   // 30 s life: minted again
    #expect(handed.map(\.1) == ["ghr_next_1", "ghr_next_2"] && handed.allSatisfy { $0.0 == "GHO" })
    #expect(forms[0].contains("refresh_token=ghr_first_0123456789") && forms[0].contains("client_id=Ov23liTEST") && !forms[0].contains("client_secret"))
    #expect(forms[1].contains("refresh_token=ghr_next_1"))
    #expect(accepts.allSatisfy { $0 == "application/json" })
}
