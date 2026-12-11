import Foundation
import Testing
@testable import VaultCore

@Test func aGeneratedCAKeyIsOneSSHKeygenAccepts() throws {
    let (pem, line) = SSHCA.generate(comment: "hushporter-ca-test")
    #expect(pem.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----\n") && line.hasPrefix("ssh-ed25519 ") && line.hasSuffix(" hushporter-ca-test"))
    // ssh-keygen -y derives the public key from the private one: it must match ours. A throwaway test key in a 0600
    // temp file (ssh-keygen refuses /dev/stdin as too open); no vault value is ever written like this.
    let f = FileManager.default.temporaryDirectory.appendingPathComponent("hp-ca-\(UUID().uuidString)")
    #expect(FileManager.default.createFile(atPath: f.path, contents: Data(pem.utf8), attributes: [.posixPermissions: 0o600]))
    defer { try? FileManager.default.removeItem(at: f) }
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
    p.arguments = ["-y", "-f", f.path]
    let o = Pipe()
    p.standardOutput = o; p.standardError = FileHandle.nullDevice  // a pipe nobody reads can fill and stop ssh-keygen
    try p.run()
    let out = String(decoding: o.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    p.waitUntilExit()
    #expect(p.terminationStatus == 0)
    #expect(out.split(separator: " ").prefix(2) == line.split(separator: " ").prefix(2))
}
