import Foundation
import Testing
@testable import VaultCore

func sshString(_ d: [UInt8]) -> [UInt8] { let n = UInt32(d.count); return [UInt8(n >> 24), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)] + d }

@Test func onlyListingAndSigningGetThrough() {
    #expect(SSHAgent.decide(Data([11])) == .pass)
    let blob = Array("ssh-ed25519 test".utf8)
    let fp = SSHAgent.fingerprint(Data(blob))
    #expect(SSHAgent.decide(Data([13] + sshString(blob) + sshString([1, 2]) + [0, 0, 0, 0]), comments: [fp: "me@mac"]) == .ask(key: fp, comment: "me@mac"))
    for t: UInt8 in [9, 17, 18, 19, 20, 21, 22, 23, 25, 26, 27, 99] { #expect(SSHAgent.decide(Data([t])) == .refuse) }
    #expect(SSHAgent.decide(Data([13, 0, 0, 0, 50])) == .refuse)   // a sign request whose key is cut short
    #expect(SSHAgent.decide(Data()) == .refuse)
}

@Test func messagesAreFramedAndBadLengthsDropTheConnection() {
    var buf = SSHAgent.frame([11]) + SSHAgent.frame([13, 1]) + Data([0, 0, 0, 9, 1])
    #expect(SSHAgent.messages(&buf) == [Data([11]), Data([13, 1])])
    #expect(buf == Data([0, 0, 0, 9, 1]))   // the partial one waits
    var huge = Data([0x7f, 0, 0, 0, 1])
    #expect(SSHAgent.messages(&huge) == nil)
    var zero = Data([0, 0, 0, 0])
    #expect(SSHAgent.messages(&zero) == nil)
}

@Test func identitiesNameTheKeys() {
    let blob = Array("key-blob".utf8)
    let body = Data([12, 0, 0, 0, 1] + sshString(blob) + sshString(Array("work laptop".utf8)))
    #expect(SSHAgent.identities(body) == [SSHAgent.fingerprint(Data(blob)): "work laptop"])
    #expect(SSHAgent.fingerprint(Data(blob)).hasPrefix("SHA256:") && !SSHAgent.fingerprint(Data(blob)).hasSuffix("="))
}
