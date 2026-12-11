import Foundation
import Testing
@testable import MCPCore

/// Stand-in 5.2 for the MCP server: a SigV4 key's request is signed with the handle as the access key id, in the
/// key's region and service, and the body's hash; nothing else of the key is in it.
@Test func aSigV4RequestIsSignedWithTheHandle() {
    var r = URLRequest(url: URL(string: "http://127.0.0.1:9/s3.eu-central-1.amazonaws.com/my-bucket/m.json")!)
    r.httpMethod = "PUT"
    r.setValue("application/json", forHTTPHeaderField: "Content-Type")
    r.httpBody = Data("{}".utf8)
    let handle = "hp_S3_" + String(repeating: "B", count: 24)
    let at = Date(timeIntervalSince1970: 1_800_000_000)
    SigV4Handle.sign(&r, host: "s3.eu-central-1.amazonaws.com", path: "/my-bucket/m.json", accessKeyId: handle, region: "eu-central-1", service: "s3", now: at)
    let auth = r.value(forHTTPHeaderField: "Authorization") ?? ""
    #expect(auth.hasPrefix("AWS4-HMAC-SHA256 Credential=\(handle)/20270115/eu-central-1/s3/aws4_request, SignedHeaders="))
    #expect(auth.contains("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date"))
    #expect(auth.range(of: #"Signature=[0-9a-f]{64}$"#, options: .regularExpression) != nil)
    #expect(r.value(forHTTPHeaderField: "X-Amz-Date") == "20270115T080000Z")
    #expect(r.value(forHTTPHeaderField: "X-Amz-Content-SHA256") == "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")
    // The same request signs the same way: the signature depends only on what is sent.
    var again = URLRequest(url: r.url!); again.httpMethod = "PUT"; again.setValue("application/json", forHTTPHeaderField: "Content-Type"); again.httpBody = Data("{}".utf8)
    SigV4Handle.sign(&again, host: "s3.eu-central-1.amazonaws.com", path: "/my-bucket/m.json", accessKeyId: handle, region: "eu-central-1", service: "s3", now: at)
    #expect(again.value(forHTTPHeaderField: "Authorization") == auth)
}
