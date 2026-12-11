import Foundation
import Testing
@testable import VaultCore

/// Files Hushporter appends to in its state folder, which an agent can also write in: never through a symbolic or hard
/// link into another of the user's files.
@Suite struct OwnFileTests {
    let dir: URL
    init() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("own-file-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }
    func target() throws -> URL {
        let t = dir.appendingPathComponent("ivans-file.txt"); try Data("untouched\n".utf8).write(to: t); return t
    }

    @Test func aPlainFileIsMadeAndOpened() throws {
        let p = dir.appendingPathComponent("log").path
        let fd = OwnFile.open(p)
        #expect(fd >= 0)
        #expect(OwnFile.isOwnPlain(fd))
        close(fd)
        #expect((try FileManager.default.attributesOfItem(atPath: p)[.posixPermissions] as? Int) == 0o600)
    }

    @Test func aLinkOfEitherKindIsRefused() throws {
        let t = try target()
        let hard = dir.appendingPathComponent("hard").path, sym = dir.appendingPathComponent("sym").path
        #expect(link(t.path, hard) == 0 && symlink(t.path, sym) == 0)
        #expect(OwnFile.open(hard) == -1)
        #expect(OwnFile.open(sym) == -1)
        #expect(try String(contentsOf: t, encoding: .utf8) == "untouched\n")
    }

    @Test func aNameAddedLaterIsSeen() throws {
        let p = dir.appendingPathComponent("log").path, fd = OwnFile.open(p)
        defer { close(fd) }
        #expect(OwnFile.isOwnPlain(fd))
        #expect(link(p, dir.appendingPathComponent("other").path) == 0)
        #expect(!OwnFile.isOwnPlain(fd))
    }
}
