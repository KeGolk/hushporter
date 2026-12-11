import CryptoKit
import Foundation
import Testing
@testable import VaultCore

/// Recovery spec section 6.1, "Format" and the first "Coverage" line.
struct Backup2Tests {
    typealias Fx = RecoveryFixture

    struct Made { let state: RecoveryState; let file: Data; let contents: Contents2; let code: String }

    static func make(chunk: Int = Backup2.chunkSize, contents: Contents2 = Fx.small()) throws -> Made {
        let st = try Fx.state()
        let plain = try Backup2.plistEncoder.encode(contents)
        let file = try Backup2.seal(plaintext: plain, writer: BackupWriter(st), appVersion: "0.0-test", now: Fx.when, chunkSize: chunk)
        return Made(state: st, file: file, contents: contents, code: Fx.code(st))
    }

    static func open(_ m: Made, _ file: Data? = nil, phrase: String = Fx.phrase, code: String? = nil) throws -> Backup2.Opened {
        try Backup2.open(file ?? m.file, passphrase: phrase, kitCode: code ?? m.code, bounds: Fx.cheap)
    }

    /// Where the pieces of a file are.
    struct Frames { var headerRange: Range<Int>; var chunks: [Range<Int>]; var trailer: Range<Int> }
    static func frames(_ f: Data) -> Frames {
        var pos = Backup2.magic.count
        let hl = Backup2.u32(f, at: pos); pos += 4
        let h = pos..<pos + hl; pos += hl
        var cs: [Range<Int>] = []
        while pos < f.count - 64 {
            let n = Backup2.u32(f, at: pos)
            cs.append(pos..<pos + 4 + n)   // the frame including its length
            pos += 4 + n
        }
        return Frames(headerRange: h, chunks: cs, trailer: (f.count - 64)..<f.count)
    }

    /// Signs a (tampered) file again with the real writer key: an attacker who held the writer key but not the code.
    static func resign(_ f: Data, with st: RecoveryState) throws -> Data {
        let fr = frames(f)
        var d = SHA256()
        d.update(data: f[fr.headerRange])
        for c in fr.chunks { d.update(data: f[c.lowerBound + 4..<c.upperBound]) }
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: st.writerPrivateKey)
        return f[0..<fr.trailer.lowerBound] + (try key.signature(for: Data(d.finalize())))
    }

    func fails(_ expected: Backup2.Failure, sourceLocation: SourceLocation = #_sourceLocation, _ body: () throws -> Any) {
        #expect(throws: expected, sourceLocation: sourceLocation) { _ = try body() }
    }

    // MARK: round trips

    @Test func sealAndOpenGiveBackEveryField() throws {
        let st = try Fx.state()
        let c = try Fx.full(recovery: st)
        let file = try Backup2.seal(c, writer: BackupWriter(st), appVersion: "0.4.61", now: Fx.when)
        let o = try Backup2.open(file, passphrase: Fx.phrase, kitCode: Fx.code(st), bounds: Fx.cheap)
        #expect(o.contents == c)
        #expect(o.contents.policy.fingerprints == nil)   // dropped on the way in, never carried
        #expect(o.header.appVersion == "0.4.61" && o.header.created == "2023-11-14T22:13:20Z" && o.header.vaultID == st.vaultID.hex)
        #expect(o.header.format == "hushporter-backup-2" && o.header.hpkeSuite == "X25519-HKDF-SHA256-ChaChaPoly")
        #expect(o.contents.counts == .init(keys: 3, rules: 3, relayConsumers: 1, logins: 1, attachments: 1, decoys: 1))
        #expect(o.contents.recovery == st && o.contents.recovery?.shares == nil)
    }

    @Test func contentsCodableRoundTripWithAllFieldsSet() throws {
        let c = try Fx.full()
        let enc = Backup2.plistEncoder
        #expect(try PropertyListDecoder().decode(Contents2.self, from: enc.encode(c)) == c)
        var withShares = c
        withShares.recovery?.shares = [Data("share-a".utf8), Data("share-b".utf8)]
        #expect(try PropertyListDecoder().decode(Contents2.self, from: enc.encode(withShares)) == withShares)
    }

    @Test func aRealMultiChunkFileWithOneMiBChunks() throws {
        var c = Fx.small()
        var blob = Data(count: 2_621_440)   // 2.5 MiB: three chunks
        blob.withUnsafeMutableBytes { _ = SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }
        c.attachments = [.init(item: "i", id: "a", data: blob)]
        let m = try Self.make(contents: c)
        let fr = Self.frames(m.file)
        #expect(fr.chunks.count == 3)
        #expect(fr.chunks[0].count == 4 + Backup2.chunkSize + 16)
        #expect(try Self.open(m).contents == c)
    }

    @Test func manySmallChunksAndAnEmptyPlaintext() throws {
        let m = try Self.make(chunk: 64, contents: try Fx.full())
        #expect(Self.frames(m.file).chunks.count > 10)
        #expect(try Self.open(m).contents == m.contents)
        // No plaintext at all still makes one (final) chunk.
        let st = try Fx.state()
        let empty = try Backup2.seal(plaintext: Data(), writer: BackupWriter(st), appVersion: "t", now: Fx.when, chunkSize: 64)
        #expect(Self.frames(empty).chunks.count == 1)
    }

    @Test func theHeaderIsCanonicalJsonAndHoldsNoNamesOrCounts() throws {
        var c = Fx.small()
        c.keys["PLANTED_NAME_QQQ"] = Data("planted-value-zzz".utf8)
        let m = try Self.make(contents: c)
        let fr = Self.frames(m.file)
        let headerBytes = m.file[fr.headerRange]
        let header = try #require(Backup2.peek(m.file))
        #expect(try Backup2.headerEncoder.encode(header) == headerBytes)   // sorted keys, no whitespace
        let obj = try #require(JSONSerialization.jsonObject(with: headerBytes) as? [String: Any])
        #expect(Set(obj.keys) == ["format", "created", "vaultID", "appVersion", "kdf", "recipientKeyID", "writerPublicKey", "tag", "hpkeSuite", "encapsulatedKey"])
        #expect(Set((obj["kdf"] as! [String: Any]).keys) == ["alg", "rounds", "salt"])
        for needle in ["PLANTED_NAME_QQQ", "planted-value-zzz", "SMALL_KEY", "fixture-small-value"] {
            #expect(m.file.range(of: Data(needle.utf8)) == nil, "\(needle) is visible in the sealed file")
        }
        #expect(fr.headerRange.lowerBound == 10)
        #expect(m.file.starts(with: Data("HPBK2\n".utf8)))
    }

    @Test func sealingTwiceGivesDifferentFilesThatBothOpen() throws {
        let st = try Fx.state()
        let c = Fx.small()
        let a = try Backup2.seal(c, writer: BackupWriter(st), appVersion: "t", now: Fx.when)
        let b = try Backup2.seal(c, writer: BackupWriter(st), appVersion: "t", now: Fx.when)
        #expect(a != b)
        #expect(try Backup2.open(a, passphrase: Fx.phrase, kitCode: Fx.code(st), bounds: Fx.cheap).contents == c)
        #expect(try Backup2.open(b, passphrase: Fx.phrase, kitCode: Fx.code(st), bounds: Fx.cheap).contents == c)
    }

    @Test func composedAndDecomposedPassphrasesOpenTheSameFile() throws {
        let nfc = "čćžšđ lozinka 12345".precomposedStringWithCanonicalMapping
        let st = try Fx.state(phrase: nfc)
        let file = try Backup2.seal(Fx.small(), writer: BackupWriter(st), appVersion: "t", now: Fx.when)
        for p in [nfc, nfc.decomposedStringWithCanonicalMapping, nfc.decomposedStringWithCompatibilityMapping] {
            let o = try Backup2.open(file, passphrase: p, kitCode: Fx.code(st), bounds: Fx.cheap)
            #expect(o.contents == Fx.small())
        }
    }

    // MARK: the open order and its messages

    @Test func aWrongPassphraseOrKitGivesTheKeyIDMessage() throws {
        let m = try Self.make()
        let otherKit = RecoveryCode.format(RecoveryCode.generate())
        let wrongKey = Backup2.Failure.wrongKey
        fails(wrongKey) { try Self.open(m, code: otherKit) }
        fails(wrongKey) { try Self.open(m, phrase: "correct horse batterz") }
        fails(wrongKey) { try Self.open(m, phrase: "") }
        #expect(wrongKey.description == "wrong passphrase or kit, or the file was changed")
    }

    @Test func aTypoInTheKitIsToldApartFromAWrongKitAtOnce() throws {
        let m = try Self.make()
        var chars = Array(m.code)
        chars[5] = chars[5] == "A" ? "B" : "A"
        fails(.kitCode(.typo)) { try Self.open(m, phrase: "also wrong", code: String(chars)) }
        fails(.kitCode(.wrongVersion)) { try Self.open(m, code: "H2" + m.code.dropFirst(2)) }
        fails(.kitCode(.wrongLength(0))) { try Self.open(m, code: "") }
        #expect(throws: Backup2.Failure.kitMissing) { _ = try BackupFile.open(m.file, passphrase: Fx.phrase, kitCode: nil) }
    }

    @Test func aChangeAfterTheKeyMatchedSaysThePassphraseAndKitAreRight() throws {
        let m = try Self.make()
        var f = m.file
        f[f.count - 100] ^= 1   // inside the last chunk
        fails(.signature) { try Self.open(m, f) }
        #expect(Backup2.Failure.signature.description.contains("passphrase and kit are right"))
        #expect(Backup2.Failure.signature.description == Backup2.Failure.tag.description)
        #expect(Backup2.Failure.tag.description == Backup2.Failure.decrypt.description)
    }

    @Test func roundsOutsideTheBoundsAreRefusedBeforeAnyKitOrKeyWork() throws {
        for rounds in [599_999, 10_000_001, 0, -1, Int.max] {
            var st = try Fx.state()
            st.kdf.rounds = rounds
            let f = try Backup2.seal(Fx.small(), writer: BackupWriter(st), appVersion: "t", now: Fx.when)
            // Default bounds. The kit code is garbage and the passphrase wrong, so only the bounds can be what refuses it.
            #expect(throws: Backup2.Failure.rounds(rounds)) { _ = try Backup2.open(f, passphrase: "wrong", kitCode: "not a code") }
        }
        #expect(Backup2.Failure.rounds(599_999).description.contains("600,000 to 10,000,000"))
        // Just inside: reaches the kit check, which is the next thing.
        var edge = try Fx.state()
        edge.kdf.rounds = 600_000
        let f = try Backup2.seal(Fx.small(), writer: BackupWriter(edge), appVersion: "t", now: Fx.when)
        #expect(throws: Backup2.Failure.kitCode(.wrongVersion)) { _ = try Backup2.open(f, passphrase: "wrong", kitCode: "not a code") }
    }

    @Test func aHeaderWithAnUnknownFormatSuiteOrKdfIsRefusedBeforeDeriving() throws {
        let m = try Self.make()
        func edit(_ from: String, _ to: String) -> Data {
            let fr = Self.frames(m.file)
            let h = String(decoding: m.file[fr.headerRange], as: UTF8.self)
            let new = Data(h.replacingOccurrences(of: from, with: to).utf8)
            return Backup2.magic + Data(be32(new.count)) + new + m.file[fr.headerRange.upperBound...]
        }
        fails(.unsupported("its format")) { try Self.open(m, edit("hushporter-backup-2", "hushporter-backup-9"), code: "x") }
        fails(.unsupported("its cipher suite")) { try Self.open(m, edit("ChaChaPoly", "AESGCM"), code: "x") }
        fails(.unsupported("its key derivation")) { try Self.open(m, edit("pbkdf2-sha256", "argon2id"), code: "x") }
        // A shorter salt is not a header this version wrote.
        let salt = try #require(Backup2.peek(m.file)).kdf.salt.base64EncodedString()
        fails(.damaged("header fields")) { try Self.open(m, edit(salt, Data(count: 8).base64EncodedString()), code: "x") }
    }

    @Test func aHugeOrZeroHeaderLengthIsRefused() throws {
        let m = try Self.make()
        for n in [0, 1 << 20, Int(UInt32.max)] {
            var f = m.file
            f.replaceSubrange(6..<10, with: be32(n))
            fails(.damaged("header size")) { try Self.open(m, f) }
        }
        fails(.notABackup) { try Self.open(m, Data("HPBK1\n".utf8) + m.file.dropFirst(6)) }
        fails(.notABackup) { try Self.open(m, Data()) }
        fails(.damaged("no header")) { try Self.open(m, Backup2.magic) }
    }

    // MARK: tampering

    @Test func changingAnyByteOfTheWholeFileFails() throws {
        let m = try Self.make()
        for mask: UInt8 in [0x01, 0x80, 0xff] {
            for i in 0..<m.file.count {
                var f = m.file
                f[i] ^= mask
                #expect(throws: Backup2.Failure.self, "byte \(i) mask \(mask)") { _ = try Self.open(m, f) }
            }
        }
    }

    @Test func everyHeaderByteIsCoveredByTheSignatureOrAnEarlierCheck() throws {
        let m = try Self.make()
        var reasons = Set<String>()
        for i in Self.frames(m.file).headerRange {
            var f = m.file
            f[i] ^= 0x01
            do { _ = try Self.open(m, f); Issue.record("header byte \(i) changed and the file still opened") }
            catch let e as Backup2.Failure { reasons.insert(String(describing: e).prefix(8).description) }
        }
        // The edits are caught at several different points, not all at the last one.
        #expect(reasons.count >= 3)
    }

    @Test func droppingSwappingDuplicatingAndTruncatingChunksFails() throws {
        let m = try Self.make(chunk: 64, contents: try Fx.full())
        let fr = Self.frames(m.file)
        let n = fr.chunks.count
        #expect(n >= 6)
        func rebuilt(_ order: [Int]) -> Data {
            m.file[0..<fr.chunks[0].lowerBound] + order.reduce(Data()) { $0 + m.file[fr.chunks[$1]] } + m.file[fr.trailer]
        }
        let all = Array(0..<n)
        // The original order, rebuilt, opens: the helper itself is sound.
        #expect(try Self.open(m, rebuilt(all)).contents == m.contents)
        var swapped = all
        swapped.swapAt(1, 2)
        var ends = all
        ends.swapAt(0, n - 1)
        let tampered: [[Int]] = [Array(all.dropFirst()), Array(all.dropLast()), Array(all[0..<2] + all[3...]), swapped, ends,
                                 all + [2], all + [n - 1], [0]]
        for order in tampered {
            // Without the writer key the signature fails ...
            fails(.signature) { try Self.open(m, rebuilt(order)) }
            // ... and with it, the chunk's own AAD and HPKE sequence still fail: a signature alone does not make it open.
            let resigned = try Self.resign(rebuilt(order), with: m.state)
            fails(.decrypt) { try Self.open(m, resigned) }
        }
        fails(.damaged("no chunks")) { try Self.open(m, rebuilt([])) }
        // A file cut short anywhere.
        for cut in [1, 20, 64, 65, 200, m.file.count - fr.chunks[0].lowerBound] {
            #expect(throws: Backup2.Failure.self) { _ = try Self.open(m, m.file.dropLast(cut)) }
        }
        // Bytes added at the end.
        #expect(throws: Backup2.Failure.self) { _ = try Self.open(m, m.file + Data([0])) }
    }

    @Test func truncationIsCaughtByTheFinalFlagEvenWhenReSigned() throws {
        let m = try Self.make(chunk: 64, contents: try Fx.full())
        let fr = Self.frames(m.file)
        let shorter = m.file[0..<fr.chunks.last!.lowerBound] + m.file[fr.trailer]
        let resigned = try Self.resign(shorter, with: m.state)
        fails(.decrypt) { try Self.open(m, resigned) }
    }

    @Test func aBackupMadeWithTheWrongWriterKeyIsRefusedByTheTag() throws {
        var st = try Fx.state()
        st.writerPrivateKey = Curve25519.Signing.PrivateKey().rawRepresentation   // the tag still names the original writer key
        let f = try Backup2.seal(Fx.small(), writer: BackupWriter(st), appVersion: "t", now: Fx.when)
        fails(.tag) { try Backup2.open(f, passphrase: Fx.phrase, kitCode: Fx.code(st), bounds: Fx.cheap) }
    }

    @Test func aForgedBackupToTheRightPublicKeyIsRefusedByTheTag() throws {
        let real = try Fx.state()
        // An attacker has the public header data (recipient key, KDF settings, vault ID) but not the passphrase or kit.
        var tag = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, 32, &tag)
        let forger = BackupWriter(vaultID: real.vaultID, kdf: real.kdf, recipientPublicKey: real.recipientPublicKey,
                                  writerPrivateKey: Curve25519.Signing.PrivateKey().rawRepresentation, tag: Data(tag))
        var evil = Fx.small()
        evil.keys = ["STOLEN_NAME": Data("attacker-value".utf8)]
        let f = try Backup2.seal(evil, writer: forger, appVersion: "t", now: Fx.when)
        // The HPKE part and the signature are valid; only the tag, which needs the kit, is not.
        fails(.tag) { try Backup2.open(f, passphrase: Fx.phrase, kitCode: Fx.code(real), bounds: Fx.cheap) }
    }

    @Test func aTagFromAnotherVaultOrOtherSettingsDoesNotFit() throws {
        let a = try Fx.state(), b = try Fx.state()
        var mixed = a
        mixed.tag = b.tag
        let f = try Backup2.seal(Fx.small(), writer: BackupWriter(mixed), appVersion: "t", now: Fx.when)
        fails(.tag) { try Backup2.open(f, passphrase: Fx.phrase, kitCode: Fx.code(a), bounds: Fx.cheap) }
        // The KDF settings feed the key itself: another round count does not derive the same key at all.
        var otherRounds = a
        otherRounds.kdf.rounds = 1_001
        let g = try Backup2.seal(Fx.small(), writer: BackupWriter(otherRounds), appVersion: "t", now: Fx.when)
        fails(.wrongKey) { try Backup2.open(g, passphrase: Fx.phrase, kitCode: Fx.code(a), bounds: Fx.cheap) }
    }

    @Test func aBackupFromAnotherVaultDoesNotOpenWithThisKit() throws {
        let a = try Fx.state(), b = try Fx.state()
        let f = try Backup2.seal(Fx.small(), writer: BackupWriter(b), appVersion: "t", now: Fx.when)
        fails(.wrongKey) { try Backup2.open(f, passphrase: Fx.phrase, kitCode: Fx.code(a), bounds: Fx.cheap) }
    }

    // MARK: the open at the real floor and format 1

    @Test func oneSealAndOpenAtTheRealFloorOf600000Rounds() throws {
        let st = try RecoverySetup.create(passphrase: Fx.phrase, score: Fx.strong, rounds: 600_000)
        let c = Fx.small()
        let f = try Backup2.seal(c, writer: BackupWriter(st), appVersion: "t")
        #expect(try Backup2.open(f, passphrase: Fx.phrase, kitCode: Fx.code(st)).contents == c)
        #expect(throws: Backup2.Failure.wrongKey) { _ = try Backup2.open(f, passphrase: "wrong horse battery", kitCode: Fx.code(st)) }
    }

    @Test func formatOneFilesStillRestore() throws {
        let contents = Sealing.Contents(keys: ["K": "fixture-value-1234"], policy: Policy())
        let old = try Sealing.seal(contents, passphrase: "an old passphrase")   // today's code, 600,000 rounds
        #expect(BackupFile.format(of: old) == .v1)
        guard case .legacy(let got) = try BackupFile.open(old, passphrase: "an old passphrase", kitCode: nil) else { Issue.record("not legacy"); return }
        #expect(got == contents)
        // A kit code is ignored for a format 1 file (the older file never had one).
        guard case .legacy = try BackupFile.open(old, passphrase: "an old passphrase", kitCode: "H1-whatever") else { Issue.record("not legacy"); return }
        #expect(throws: (any Error).self) { _ = try BackupFile.open(old, passphrase: "wrong passphrase", kitCode: nil) }
        // Its own rounds bound still holds on this path.
        var bad = try Sealing.dec.decode(Sealing.Sealed.self, from: old)
        bad.rounds = 599_999
        #expect(throws: Sealing.Refused.self) { _ = try BackupFile.open(try Sealing.enc.encode(bad), passphrase: "x", kitCode: nil) }
    }

    @Test func fileKindsAreTold() throws {
        let m = try Self.make()
        #expect(BackupFile.format(of: m.file) == .v2)
        #expect(BackupFile.format(of: Data("{}".utf8)) == .unknown && BackupFile.format(of: Data()) == .unknown)
        #expect(throws: Backup2.Failure.notABackup) { _ = try BackupFile.open(Data("hello".utf8), passphrase: "x", kitCode: nil) }
        #expect(Backup2.peek(m.file)?.vaultID == m.state.vaultID.hex && Backup2.peek(Data("hello".utf8)) == nil)
    }
}
