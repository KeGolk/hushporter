import Foundation
import Testing
@testable import VaultCore

/// RT-11 (5): a use pass answers keys, SSH signs and unlocks only for the program it was started for (the agent above
/// the shells, or a person's own shell), named by the kernel's pid, start time and real path.
@Suite struct UsePassOwnerTests {
    typealias Fake = PassDeskTests.Fake
    static let own = "/usr/local/libexec/hushporter/hushporter"
    static let claude = PassProcess(pid: 50, start: 1_000, path: "/Users/u/.local/share/claude/versions/2.4.1/claude")
    static let other = PassProcess(pid: 60, start: 2_000, path: "/opt/homebrew/bin/codex")
    static let terminal = PassProcess(pid: 40, start: 500, path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal")

    static func asker(_ pid: pid_t, shell: pid_t, above: PassProcess...) -> PassAsker {
        PassAsker(pid: pid, chain: [], lineage: [PassProcess(pid: pid, start: 9_000 + UInt64(pid), path: own),
                                                 PassProcess(pid: shell, start: 8_000 + UInt64(shell), path: "/bin/zsh")] + above)
    }

    static func start(_ f: Fake, _ a: PassAsker) -> String? {
        f.answerWrites = true
        if case .started(let id, _) = f.desk.handle(.start(.hour, writes: true), from: a) { return id }
        return nil
    }

    @Test func keysSshAndUnlocksAreCoveredOnlyUnderTheProgramThePassWasStartedFor() throws {
        let f = Fake()
        let id = try #require(Self.start(f, Self.asker(10, shell: 11, above: Self.claude)))
        // Control: the same agent, a fresh hushporter under a fresh shell (how every agent command runs).
        let mine = Self.asker(20, shell: 21, above: Self.claude)
        for use in [UsePass.Use.key, .unlock, .ssh] {
            #expect(f.desk.handle(.covered(use), from: mine) == .covered(pass: id), "\(use)")
        }
        // Another agent, as the same user, at the same time.
        let theirs = Self.asker(30, shell: 31, above: Self.other)
        for use in [UsePass.Use.key, .unlock, .ssh] {
            #expect(f.desk.handle(.covered(use), from: theirs) == .notCovered, "\(use)")
        }
        #expect(f.audit.filter { $0.outcome == "refused" && $0.pass == id && $0.program == Self.other.path }.count == 3)
    }

    @Test func aReusedPidIsNotTheOwner() throws {
        let f = Fake()
        _ = try #require(Self.start(f, Self.asker(10, shell: 11, above: Self.claude)))
        let reused = PassProcess(pid: Self.claude.pid, start: Self.claude.start + 1, path: Self.claude.path)
        #expect(f.desk.handle(.covered(.key), from: Self.asker(20, shell: 21, above: reused)) == .notCovered)
        let renamed = PassProcess(pid: Self.claude.pid, start: Self.claude.start, path: "/tmp/claude")
        #expect(f.desk.handle(.covered(.key), from: Self.asker(20, shell: 21, above: renamed)) == .notCovered)
    }

    @Test func anUnnamedAskerNeverMatchesANamedOwner() throws {
        let f = Fake()
        _ = try #require(Self.start(f, Self.asker(10, shell: 11, above: Self.claude)))
        #expect(f.desk.handle(.covered(.key), from: PassAsker(pid: 10, chain: [])) == .notCovered)
        #expect(f.desk.handle(.covered(.key), from: PassAsker(pid: 20, chain: [])) == .notCovered)
    }

    @Test func aPersonInATerminalOwnsTheShellTheyTypedIn() throws {
        let f = Fake()
        let id = try #require(Self.start(f, Self.asker(10, shell: 11, above: Self.terminal)))
        #expect(f.desk.handle(.covered(.key), from: Self.asker(20, shell: 11, above: Self.terminal)) == .covered(pass: id))
        // Another tab of the same Terminal: another shell.
        #expect(f.desk.handle(.covered(.key), from: Self.asker(30, shell: 31, above: Self.terminal)) == .notCovered)
    }

    @Test func cardsKeepTheirOwnGateBinding() throws {
        let f = Fake()
        let id = try #require(Self.start(f, Self.asker(10, shell: 11, above: Self.claude)))
        #expect(f.desk.handle(.covered(.card(method: "GET", consumer: "c")), from: PassAsker(pid: 41, chain: [])) == .covered(pass: id))
    }

    @Test func anSshSignAskedForAnotherProcessChecksThatProcess() throws {
        let f = Fake()
        // The real kernel lineage of this test process: the pass belongs to it.
        let me = PassAsker(pid: getpid(), chain: [], lineage: PassDesk.kernelLineage(getpid()))
        #expect(!me.lineage.isEmpty)
        let id = try #require(Self.start(f, me))
        #expect(f.desk.handle(.coveredFor(.ssh, pid: getpid()), from: PassAsker(pid: 1, chain: [])) == .covered(pass: id))
        // A process outside this tree (launchd's other children are never under the test runner).
        #expect(f.desk.handle(.coveredFor(.ssh, pid: 99_999), from: PassAsker(pid: getpid(), chain: [], lineage: me.lineage)) == .notCovered)
    }

    @Test func coveredForTravelsOnlyAsAnSshSignForARealPid() {
        #expect(PassRequest.decode(PassRequest.coveredFor(.ssh, pid: 4242).encoded()) == .coveredFor(.ssh, pid: 4242))
        for bad in [#"{"op":"covered","use":"key","for":"5"}"#, #"{"op":"covered","use":"ssh","for":"1"}"#,
                    #"{"op":"covered","use":"ssh","for":"-5"}"#, #"{"op":"covered","use":"ssh","for":"12x"}"#,
                    #"{"op":"covered","use":"unlock","for":"0"}"#] {
            #expect(PassRequest.decode(Data(bad.utf8)) == nil, "\(bad)")
        }
        #expect(PassRequest.decode(PassRequest.coveredFor(.key, pid: 5).encoded()) == nil)
    }
}
