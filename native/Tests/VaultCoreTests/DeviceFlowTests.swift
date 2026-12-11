import Foundation
import Testing
@testable import VaultCore

@Test func deviceFlowRequestsCarryNoSecret() {
    let p = DeviceFlow.provider("github")!
    let c = DeviceFlow.codeRequest(p, clientId: "Ov23liTEST", scope: "repo read:org")
    #expect(c.url?.absoluteString == "https://github.com/login/device/code" && c.value(forHTTPHeaderField: "Accept") == "application/json")
    #expect(String(decoding: c.httpBody!, as: UTF8.self) == "client_id=Ov23liTEST&scope=repo%20read%3Aorg")
    let r = DeviceFlow.pollRequest(p, clientId: "Ov23liTEST", deviceCode: "dc")
    let body = String(decoding: r.httpBody!, as: UTF8.self)
    #expect(body.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code") && !body.contains("secret"))
}

@Test func deviceFlowAnswersAreRead() {
    let c = DeviceFlow.parseCode(Data(#"{"device_code":"d","user_code":"WDJB-MJHT","verification_uri":"https://github.com/login/device","expires_in":900,"interval":5}"#.utf8))
    #expect(c?.userCode == "WDJB-MJHT" && c?.interval == 5)
    #expect(DeviceFlow.parseCode(Data(#"{"device_code":"d","user_code":"x","verification_uri":"http://evil.test"}"#.utf8)) == nil)
    #expect(DeviceFlow.parsePoll(Data(#"{"error":"authorization_pending"}"#.utf8), interval: 5) == .pending)
    #expect(DeviceFlow.parsePoll(Data(#"{"error":"slow_down","interval":10}"#.utf8), interval: 5) == .slowDown(10))
    #expect(DeviceFlow.parsePoll(Data(#"{"error":"slow_down"}"#.utf8), interval: 5) == .slowDown(10))
    guard case .failed = DeviceFlow.parsePoll(Data(#"{"error":"access_denied"}"#.utf8), interval: 5) else { Issue.record("denied"); return }
    let done = DeviceFlow.parsePoll(Data(#"{"access_token":"a","refresh_token":"r","expires_in":28800}"#.utf8), interval: 5)
    #expect(done == .done(.init(access: "a", refresh: "r", expiresIn: 28800)))
}

@Test func aRefreshTokenIsMintedFromAndAPlainTokenIsSent() {
    let p = DeviceFlow.provider("github")!
    let minted = DeviceFlow.rule(p, clientId: "Ov23liTEST", tokens: .init(access: "a", refresh: "r", expiresIn: 1))
    #expect(minted.processor == "oauth_refresh" && minted.tokenURL == p.tokenURL && minted.clientId == "Ov23liTEST")
    let plain = DeviceFlow.rule(p, clientId: "Ov23liTEST", tokens: .init(access: "a", refresh: nil, expiresIn: nil))
    #expect(plain.processor == nil && plain.format == "Bearer {value}")
}

@Test func rotationLinesAreRecognisedAndNeverPassedOn() {
    let good = Data((RotationLine.prefix + #"{"name":"GITHUB_OAUTH","value":"ghr_x"}"# + "\n").utf8)
    #expect(RotationLine.parse(good)??.value == "ghr_x")
    let broken = Data((RotationLine.prefix + "not json\n").utf8)
    #expect(RotationLine.parse(broken) != nil && RotationLine.parse(broken)! == nil)   // framed: still taken out
    #expect(RotationLine.parse(Data("hushporter-gate: listening\n".utf8)) == nil)
}
