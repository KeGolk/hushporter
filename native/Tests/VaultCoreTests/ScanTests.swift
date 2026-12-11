import Foundation
import Testing
@testable import VaultCore

@Test func scanFindsEveryFormAndNamesOnly() {
    let value = "hpscan-" + String(repeating: "q7", count: 12)
    let scan = Scan(secrets: [(name: "PLANT", value: value), (name: "OTHER", value: "unrelated-" + String(repeating: "z", count: 20))])
    let forms = [value, Data(value.utf8).base64EncodedString(), Data(("user:" + value).utf8).base64EncodedString(),
                 value.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!, Data(value.utf8).map { String(format: "%02x", $0) }.joined()]
    for f in forms {
        #expect(scan.names(in: Data(("config = \"" + f + "\"\n").utf8)) == ["PLANT"], "missed \(f.prefix(6))")
    }
    #expect(scan.names(in: Data("nothing here".utf8)).isEmpty)
    #expect(scan.keyCount == 2)
}

@Test func scanSkipsValuesTooShortToBeKeys() {
    let scan = Scan(secrets: [(name: "PIN", value: "1234")])
    #expect(scan.keyCount == 0)
    #expect(scan.names(in: Data("1234".utf8)).isEmpty)
}

@Test func scanFindsAValueAtTheEdgesOfALargeBuffer() {
    let value = "hpedge-" + String(repeating: "k3", count: 12)
    let scan = Scan(secrets: [(name: "PLANT", value: value)])
    var big = Data(repeating: 0x41, count: 4 << 20)
    #expect(scan.names(in: big).isEmpty)
    big.replaceSubrange(0..<value.utf8.count, with: Data(value.utf8))
    #expect(scan.names(in: big) == ["PLANT"])
    var tail = Data(repeating: 0x41, count: 4 << 20)
    tail.replaceSubrange((tail.count - value.utf8.count)..<tail.count, with: Data(value.utf8))
    #expect(scan.names(in: tail) == ["PLANT"])
    // One byte short of the whole value is not a hit.
    #expect(scan.names(in: Data(value.utf8.dropLast())).isEmpty)
}
