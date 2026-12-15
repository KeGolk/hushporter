import CryptoKit
import Foundation
import Testing
@testable import VaultCore

// RT-13 (3): one fixed HPLIC2 token, minted once from a test seed (bytes 1..32), that both the Swift app and the Go
// cross build must accept. cross/license/hplic2_test.go checks the same token and the same refusal, so the two
// verifiers cannot drift apart on the signed bytes, the key id or the claims encoding.

@Suite struct HPLIC2VectorTests {
    static let publicKeyHex = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
    static let good = "HPLIC2.eyJ2IjoyLCJraWQiOiJocC10ZXN0LXZlYyIsImlkIjoibGljX3ZlY3Rvcl92MiIsInRpZXIiOiJwcm8iLCJob2xkZXIiOiJWZWN0b3IiLCJzZWF0cyI6MSwiaXNzdWVkQXQiOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiIsImV4cGlyZXNBdCI6IjIwOTktMDEtMDFUMDA6MDA6MDBaIiwiZmVhdHVyZXMiOlsibWFuYWdlZC1jbG91ZC1zeW5jIl19.8oFENsxtEMRmjveIR5AvxZGDES4DsEOfw5vNsnevy6e6neeXBDt717ShWCGsEgp1zNBQzhJvkKUKWy8xMdmQDA"
    /// The same payload signed over the bare payload (the HPLIC1 way), not the domain-separated bytes.
    static let v1Signature = "HPLIC2.eyJ2IjoyLCJraWQiOiJocC10ZXN0LXZlYyIsImlkIjoibGljX3ZlY3Rvcl92MiIsInRpZXIiOiJwcm8iLCJob2xkZXIiOiJWZWN0b3IiLCJzZWF0cyI6MSwiaXNzdWVkQXQiOiIyMDI2LTAxLTAxVDAwOjAwOjAwWiIsImV4cGlyZXNBdCI6IjIwOTktMDEtMDFUMDA6MDA6MDBaIiwiZmVhdHVyZXMiOlsibWFuYWdlZC1jbG91ZC1zeW5jIl19.NgKcGiDvdHh0T_hsBqUv4hBYNevpgEdbcJE6gyzMC9mvm0nHlRKsUF_Ibg8eFmqM9F7ekz13UbEoVGlF4_klDg"

    static func keys() throws -> [String: Curve25519.Signing.PublicKey] {
        var raw = Data()
        var hex = Substring(publicKeyHex)
        while !hex.isEmpty { raw.append(UInt8(hex.prefix(2), radix: 16)!); hex = hex.dropFirst(2) }
        return ["hp-test-vec": try Curve25519.Signing.PublicKey(rawRepresentation: raw)]
    }
    static let now = ISO8601DateFormatter().date(from: "2027-01-01T00:00:00Z")!

    @Test func theSharedVectorVerifies() throws {
        let c = try ProLicense.verify(Self.good, keys: Self.keys(), now: Self.now, revoked: [])
        #expect(c.v == 2)
        #expect(c.kid == "hp-test-vec")
        #expect(c.id == "lic_vector_v2")
        #expect(c.features == ["managed-cloud-sync"])
    }

    @Test func aSignatureOverTheBarePayloadIsRefused() throws {
        #expect(throws: ProLicense.Failure.badSignature) {
            try ProLicense.verify(Self.v1Signature, keys: Self.keys(), now: Self.now, revoked: [])
        }
    }

    @Test func theVectorIsRefusedOnceItsIdIsRevoked() throws {
        #expect(throws: (any Error).self) {
            try ProLicense.verify(Self.good, keys: Self.keys(), now: Self.now, revoked: ["lic_vector_v2"])
        }
    }
}
