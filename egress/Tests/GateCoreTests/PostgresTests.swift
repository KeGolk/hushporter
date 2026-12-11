import Foundation
import Testing
@testable import GateCore

@Test func scramMatchesTheRFC7677Vector() {
    var s = PG.Scram(nonce: "rOprNGfwEbeRWgbNEkqO")
    let first = s.first(user: "user")
    #expect(String(decoding: first.suffix(from: 18), as: UTF8.self) == "n,,n=user,r=rOprNGfwEbeRWgbNEkqO")
    let sf = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
    let fin = s.final(serverFirst: sf, password: "pencil").map { String(decoding: $0, as: UTF8.self) }
    #expect(fin == "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
    #expect(s.verify(serverFinal: "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="))
    #expect(!s.verify(serverFinal: "v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="))   // a server that does not know the password
}

@Test func scramRefusesAServerThatChangesTheNonceOrAsksForTooMuch() {
    var s = PG.Scram(nonce: "abc")
    _ = s.first()
    #expect(s.final(serverFirst: "r=xyz123,s=AAAA,i=4096", password: "p") == nil)
    #expect(s.final(serverFirst: "r=abc123,s=AAAA,i=999999999", password: "p") == nil)
}

@Test func startupPacketsRoundTrip() {
    let d = [UInt8](PG.startup([("user", "app"), ("database", "shop")]))
    #expect(Int(PG.read32(d, 0)) == d.count)
    #expect(PG.parseStartup(Array(d[4...]))?.map { "\($0.0)=\($0.1)" } == ["user=app", "database=shop"])
    #expect(PG.parseStartup(PG.u32(PG.sslRequest)) == nil)
    #expect(PG.md5Password("secret", user: "app", salt: [1, 2, 3, 4]).hasPrefix("md5") && PG.md5Password("secret", user: "app", salt: [1, 2, 3, 4]).count == 35)
}
