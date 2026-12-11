import Foundation
import Testing
@testable import GateCore

// Published example from the AWS General Reference, "Signature Version 4 signing process" (IAM ListUsers).
let awsSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"

@Test func signingKeyMatchesAWSExample() {
    let k = SigV4.signingKey(secret: awsSecret, date: "20150830", region: "us-east-1", service: "iam")
    #expect(SigV4.hex(k) == "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9")
}

@Test func signatureMatchesAWSExample() {
    let auth = SigV4.authorization(method: "GET", host: "iam.amazonaws.com", path: "/?Action=ListUsers&Version=2010-05-08",
                                   headers: ["Content-Type": "application/x-www-form-urlencoded; charset=utf-8", "X-Amz-Date": "20150830T123600Z"],
                                   signed: ["content-type", "host", "x-amz-date"], body: Data(),
                                   accessKey: "AKIDEXAMPLE", secret: awsSecret, region: "us-east-1", service: "iam")
    #expect(auth == "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7")
}

@Test func streamingAndMissingDateRefused() {
    let base: [String: String] = ["X-Amz-Date": "20150830T123600Z", "x-amz-content-sha256": "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"]
    #expect(SigV4.authorization(method: "PUT", host: "s3.amazonaws.com", path: "/b/k", headers: base, signed: ["host", "x-amz-date"],
                                body: Data(), accessKey: "A", secret: awsSecret, region: "us-east-1", service: "s3") == nil)
    #expect(SigV4.authorization(method: "GET", host: "s3.amazonaws.com", path: "/", headers: [:], signed: ["host"],
                                body: Data(), accessKey: "A", secret: awsSecret, region: "us-east-1", service: "s3") == nil)
}

@Test func gateResignsAWSRequestAndRefusesWrongKeyId() throws {
    var g = Grant(name: "AWS", value: awsSecret, hosts: ["iam.amazonaws.com"])
    g.signer = "sigv4"; g.accessKeyId = "AKIDEXAMPLE"
    let gate = try Gate(grants: [g])
    func r(_ akid: String) -> Request {
        Request(method: "GET", host: "iam.amazonaws.com", path: "/?Action=ListUsers&Version=2010-05-08",
                headers: [("Content-Type", "application/x-www-form-urlencoded; charset=utf-8"), ("X-Amz-Date", "20150830T123600Z"),
                          ("Authorization", "AWS4-HMAC-SHA256 Credential=\(akid)/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=placeholdersigned")],
                body: Data())
    }
    guard case .forward(let h, "AWS") = gate.decide(r("AKIDEXAMPLE")) else { Issue.record("refused"); return }
    #expect(h["Authorization"]!.hasSuffix("Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"))
    guard case .refuse = gate.decide(r("AKIDOTHER")) else { Issue.record("wrong key id forwarded"); return }
}
