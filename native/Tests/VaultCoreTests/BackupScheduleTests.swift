import Foundation
import Testing
@testable import VaultCore

/// Recovery spec section 3 and 6.1, "Schedule": due rules, state, pruning and missing-file detection.
struct BackupScheduleTests {
    typealias S = BackupSchedule
    static let vault = VaultID(bytes: Data(0xa0..<0xa8))!
    static let other = VaultID(bytes: Data(0xb0..<0xb8))!
    static func date(_ iso: String) -> Date { ISO8601DateFormatter().date(from: iso)! }
    static let now = date("2026-11-10T12:00:00Z")
    static func ago(_ s: TimeInterval) -> Date { now.addingTimeInterval(-s) }
    static let minute: TimeInterval = 60, hour: TimeInterval = 3600, day: TimeInterval = 86_400

    static func place(_ id: String = "p", present: Bool = true, success: TimeInterval? = 3 * hour, digest: String? = "d0", absent: TimeInterval? = nil,
                      failure: String? = nil, failedAgo: TimeInterval? = nil) -> S.Place {
        S.Place(id: id, name: "Place \(id)", present: present, lastSuccess: success.map(ago), lastBackedDigest: digest,
                absentSince: absent.map(ago), failure: failure, lastFailure: failedAgo.map(ago))
    }

    // MARK: due

    @Test func aChangeIsDueFifteenMinutesAfterTheLastChange() {
        let p = Self.place(digest: "d0")
        func due(after: TimeInterval) -> [S.Due] {
            S.due(now: Self.now, cadence: .onChange, digest: "d1", changeSeen: S.ChangeSeen(digest: "d1", at: Self.ago(after)), places: [p])
        }
        #expect(due(after: 14 * Self.minute + 59).isEmpty)
        #expect(due(after: 15 * Self.minute) == [S.Due(place: "p", reason: .change)])
        #expect(due(after: 2 * Self.hour) == [S.Due(place: "p", reason: .change)])
        // Nothing seen yet for this digest: not due, whatever the old digest was.
        #expect(S.due(now: Self.now, cadence: .onChange, digest: "d1", changeSeen: nil, places: [p]).isEmpty)
        #expect(S.due(now: Self.now, cadence: .onChange, digest: "d1", changeSeen: S.ChangeSeen(digest: "d0", at: Self.ago(Self.day)), places: [p]).isEmpty)
        // No change since the last backup: not due.
        #expect(S.due(now: Self.now, cadence: .onChange, digest: "d0", changeSeen: S.ChangeSeen(digest: "d0", at: Self.ago(Self.day)), places: [p]).isEmpty)
    }

    @Test func trackingAChangeStartsTheQuietTimeAgain() {
        let t0 = Self.ago(Self.hour)
        let first = S.trackChange(seen: nil, digest: "d1", now: t0)
        #expect(first == S.ChangeSeen(digest: "d1", at: t0))
        #expect(S.trackChange(seen: first, digest: "d1", now: Self.now) == first)
        #expect(S.trackChange(seen: first, digest: "d2", now: Self.now) == S.ChangeSeen(digest: "d2", at: Self.now))
    }

    @Test func aQuietVaultIsBackedUpWeekly() {
        func due(_ since: TimeInterval, _ cadence: S.Cadence = .onChange) -> [S.Due] {
            S.due(now: Self.now, cadence: cadence, digest: "d0", changeSeen: nil, places: [Self.place(success: since)])
        }
        #expect(due(7 * Self.day - 1).isEmpty)
        #expect(due(7 * Self.day) == [S.Due(place: "p", reason: .weekly)])
        #expect(due(30 * Self.day) == [S.Due(place: "p", reason: .weekly)])
        // Daily is an option for people who want it.
        #expect(due(Self.day - 1, .daily).isEmpty)
        #expect(due(Self.day, .daily) == [S.Due(place: "p", reason: .daily)])
        #expect(due(Self.day, .onChange).isEmpty)
    }

    @Test func aPlaceThatNeverSucceededIsDueAtOnce() {
        let p = Self.place(success: nil, digest: nil)
        #expect(S.due(now: Self.now, cadence: .onChange, digest: "d0", changeSeen: nil, places: [p]) == [S.Due(place: "p", reason: .never)])
    }

    @Test func aDiskThatIsAwayIsNeverDue() {
        let away = Self.place("usb", present: false, success: 30 * Self.day, digest: "old", absent: Self.day)
        let here = Self.place("home", success: 30 * Self.day, digest: "old")
        let due = S.due(now: Self.now, cadence: .onChange, digest: "d1", changeSeen: S.ChangeSeen(digest: "d1", at: Self.ago(Self.hour)), places: [away, here])
        #expect(due == [S.Due(place: "home", reason: .change)])
        #expect(S.due(now: Self.now, cadence: .onChange, digest: "d1", changeSeen: nil, places: [away]).isEmpty)
    }

    @Test func aFailedPlaceIsTriedAgainAfterThirtyMinutes() {
        func due(_ failedAgo: TimeInterval) -> [S.Due] {
            S.due(now: Self.now, cadence: .onChange, digest: "d1", changeSeen: S.ChangeSeen(digest: "d1", at: Self.ago(Self.hour)),
                  places: [Self.place(failure: "disk full", failedAgo: failedAgo)])
        }
        #expect(due(29 * Self.minute).isEmpty)
        #expect(due(30 * Self.minute) == [S.Due(place: "p", reason: .retry)])
    }

    @Test func eachPlaceIsJudgedOnItsOwn() {
        // One place has the newest digest, the other does not.
        let a = Self.place("a", digest: "d1"), b = Self.place("b", digest: "d0")
        let due = S.due(now: Self.now, cadence: .onChange, digest: "d1", changeSeen: S.ChangeSeen(digest: "d1", at: Self.ago(Self.hour)), places: [a, b])
        #expect(due == [S.Due(place: "b", reason: .change)])
    }

    // MARK: state

    @Test func stateOffOkAndLate() {
        #expect(S.status(now: Self.now, places: []) == S.Status(state: .off, last: nil))
        let ok = S.status(now: Self.now, places: [Self.place(success: 2 * Self.hour)])
        #expect(ok.state == .ok && ok.last == Self.ago(2 * Self.hour))
        #expect(S.status(now: Self.now, places: [Self.place(success: 8 * Self.day)]).state == .ok)           // late is MORE than 8 days
        #expect(S.status(now: Self.now, places: [Self.place(success: 8 * Self.day + 1)]).state == .late)
        #expect(S.status(now: Self.now, places: [Self.place(success: nil, digest: nil)]) == S.Status(state: .late, last: nil))
        // The newest success of any place counts.
        #expect(S.status(now: Self.now, places: [Self.place("a", success: 20 * Self.day), Self.place("b", success: Self.hour)]).state == .ok)
    }

    @Test func aDiskThatIsAwayWaitsThreeDaysAndThenFails() {
        func state(_ away: TimeInterval) -> S.State {
            S.status(now: Self.now, places: [Self.place("usb", present: false, absent: away)]).state
        }
        #expect(state(Self.hour) == .waiting("Place usb"))
        #expect(state(3 * Self.day - 1) == .waiting("Place usb"))
        #expect(state(3 * Self.day) == .failing("Place usb has been away for more than 3 days"))
        // Seen away for the first time just now.
        #expect(S.status(now: Self.now, places: [Self.place("usb", present: false, absent: nil)]).state == .waiting("Place usb"))
    }

    @Test func failingBeatsWaitingBeatsLate() {
        let failing = Self.place("a", failure: "permission denied", failedAgo: Self.hour)
        let waiting = Self.place("b", present: false, absent: Self.hour)
        let late = Self.place("c", success: 20 * Self.day)
        #expect(S.status(now: Self.now, places: [late, waiting, failing]).state == .failing("Place a: permission denied"))
        #expect(S.status(now: Self.now, places: [late, waiting]).state == .waiting("Place b"))
        #expect(S.status(now: Self.now, places: [late]).state == .late)
        // A failed write shows at once; it does not wait three days.
        #expect(S.status(now: Self.now, places: [Self.place(failure: "disk full", failedAgo: Self.minute)]).state == .failing("Place p: disk full"))
    }

    @Test func theDrillIsDueOnItsOwnCadence() {
        #expect(!S.drillDue(now: Self.now, lastDrill: nil, everyDays: nil))
        #expect(S.drillDue(now: Self.now, lastDrill: nil, everyDays: 30))
        #expect(!S.drillDue(now: Self.now, lastDrill: Self.ago(30 * Self.day - 1), everyDays: 30))
        #expect(S.drillDue(now: Self.now, lastDrill: Self.ago(30 * Self.day), everyDays: 30))
        #expect(!S.drillDue(now: Self.now, lastDrill: Self.ago(60 * Self.day), everyDays: 90))
        #expect(S.drillDue(now: Self.now, lastDrill: Self.ago(90 * Self.day), everyDays: 90))
    }

    // MARK: names, drift

    @Test func fileNamesRoundTripInUTC() throws {
        let t = Self.date("2026-11-09T21:04:05Z")
        let name = BackupName.make(t, vaultID: Self.vault)
        #expect(name == "hushporter-20261109-210405-A0A1.hpbackup")
        let parsed = try #require(BackupName.parse(name))
        #expect(parsed.date == t && parsed.tag == "A0A1")
        for bad in ["", "notes.txt", "hushporter-20261109-210405-A0A1.hpbackup.tmp", ".hushporter-tmp-ABCDEF", "hushporter-20261109-210405-a0a1.hpbackup",
                    "hushporter-20261109-210405-A0A.hpbackup", "hushporter-20261309-210405-A0A1.hpbackup", "hushporter-20261131-210405-A0A1.hpbackup",
                    "hushporter-20261109-250405-A0A1.hpbackup", "Hushporter-20261109-210405-A0A1.hpbackup", "x/hushporter-20261109-210405-A0A1.hpbackup"] {
            #expect(BackupName.parse(bad) == nil, "\(bad)")
        }
    }

    @Test func missingAndChangedFilesAreReported() {
        let recorded = [S.Recorded(name: "a", size: 10, sha256: "A"), S.Recorded(name: "b", size: 10, sha256: "B"), S.Recorded(name: "c", size: 10, sha256: "C"),
                        S.Recorded(name: "d", size: 10, sha256: "D"), S.Recorded(name: "e", size: 10, sha256: "E")]
        let listing = [S.Listed(name: "a", size: 10, sha256: "A", headerVaultID: nil),     // as written
                       S.Listed(name: "c", size: 11, sha256: nil, headerVaultID: nil),     // size differs
                       S.Listed(name: "d", size: 10, sha256: "X", headerVaultID: nil),     // hash differs
                       S.Listed(name: "e", size: 10, sha256: nil, headerVaultID: nil),     // not hashed this time, same size: unchanged
                       S.Listed(name: "stranger", size: 1, sha256: nil, headerVaultID: nil)]
        let drift = S.drift(recorded: recorded, listing: listing)
        #expect(drift == S.Drift(missing: ["b"], changed: ["c", "d"]))
        #expect(S.drift(recorded: recorded, listing: []).missing == ["a", "b", "c", "d", "e"])
        #expect(S.drift(recorded: [], listing: listing).isEmpty && S.drift(recorded: [], listing: []).isEmpty)
    }

    // MARK: pruning

    static func file(_ iso: String, vault: VaultID = vault, size: Int = 100, sha: String? = nil) -> S.Listed {
        S.Listed(name: BackupName.make(date(iso), vaultID: vault), size: size, sha256: sha, headerVaultID: vault.hex)
    }

    /// 20 daily files up to 9 Nov, then one file mid-month back to Oct 2025.
    static func history() -> [S.Listed] {
        var out: [S.Listed] = []
        for d in 1...9 { out.append(file(String(format: "2026-11-%02dT03:00:00Z", d))) }
        for d in 21...31 { out.append(file(String(format: "2026-10-%02dT03:00:00Z", d))) }
        for m in 1...9 { out.append(file(String(format: "2026-%02d-15T03:00:00Z", m))) }
        out.append(file("2025-12-15T03:00:00Z"))
        out.append(file("2025-11-15T03:00:00Z"))
        out.append(file("2025-10-15T03:00:00Z"))
        return out
    }

    @Test func pruningKeepsFourteenNewestAndTheNewestOfEachMonthForTwelve() {
        let deleted = S.prune(listing: Self.history(), recorded: [], vaultID: Self.vault, now: Self.now)
        // Dropped: Oct 21 to 26 (past the 14 newest, and not the newest of October) and the two months before the window.
        let expected = (21...26).map { BackupName.make(Self.date(String(format: "2026-10-%02dT03:00:00Z", $0)), vaultID: Self.vault) }
            + [BackupName.make(Self.date("2025-11-15T03:00:00Z"), vaultID: Self.vault), BackupName.make(Self.date("2025-10-15T03:00:00Z"), vaultID: Self.vault)]
        #expect(deleted == expected.sorted())
    }

    @Test func pruningNeverDeletesTheNewestFileOrAnythingWhenThereIsLittle() {
        #expect(S.prune(listing: [], recorded: [], vaultID: Self.vault, now: Self.now).isEmpty)
        let one = [Self.file("2020-01-01T00:00:00Z")]
        #expect(S.prune(listing: one, recorded: [], vaultID: Self.vault, now: Self.now).isEmpty)   // very old, but the newest good file
        let many = (1...14).map { Self.file(String(format: "2026-11-%02dT03:00:00Z", $0)) }
        #expect(S.prune(listing: many, recorded: [], vaultID: Self.vault, now: Self.now).isEmpty)
        // Even an absurd keep count keeps the newest.
        #expect(!S.prune(listing: Self.history(), recorded: [], vaultID: Self.vault, now: Self.now, keepNewest: 0, months: 0)
            .contains(BackupName.make(Self.date("2026-11-09T03:00:00Z"), vaultID: Self.vault)))
    }

    @Test func pruningNeverTouchesUnknownNamesOtherVaultsOrFilesThatDoNotParse() {
        var listing = Self.history()
        let ours = Set(listing.map(\.name))
        let strangers: [S.Listed] = [
            S.Listed(name: "notes.txt", size: 1, headerVaultID: nil),
            S.Listed(name: ".hushporter-tmp-ABC123", size: 1, headerVaultID: nil),
            S.Listed(name: "hushporter-20200101-000000-A0A1.hpbackup.bak", size: 1, headerVaultID: Self.vault.hex),
            Self.file("2020-01-01T00:00:00Z", vault: Self.other),                              // another vault's name
            S.Listed(name: BackupName.make(Self.date("2020-02-01T00:00:00Z"), vaultID: Self.vault), size: 1, headerVaultID: Self.other.hex),  // our name, their header
            S.Listed(name: BackupName.make(Self.date("2020-03-01T00:00:00Z"), vaultID: Self.vault), size: 1, headerVaultID: nil),             // header does not parse
        ]
        listing += strangers
        let deleted = S.prune(listing: listing, recorded: [], vaultID: Self.vault, now: Self.now)
        #expect(!deleted.isEmpty && Set(deleted).isSubset(of: ours))
        #expect(Set(deleted).isDisjoint(with: strangers.map(\.name)))
        #expect(deleted == S.prune(listing: Self.history(), recorded: [], vaultID: Self.vault, now: Self.now))
    }

    @Test func aFileThatNoLongerMatchesWhatWasWrittenIsNeitherCountedNorDeleted() {
        // The three newest files were changed after they were written. They do not count as good backups, so the older
        // good ones are kept to the full 14, and the changed ones stay for a person to look at.
        let days = (1...9).map { String(format: "2026-11-%02dT03:00:00Z", $0) }
        var files = days.map { Self.file($0, size: 100, sha: "ok") }
        files += (21...31).map { Self.file(String(format: "2026-10-%02dT03:00:00Z", $0), size: 100, sha: "ok") }
        let newestThree = days.suffix(3).map { BackupName.make(Self.date($0), vaultID: Self.vault) }
        let recorded = files.map { S.Recorded(name: $0.name, size: 100, sha256: newestThree.contains($0.name) ? "was-different" : "ok") }
        let deleted = S.prune(listing: files, recorded: recorded, vaultID: Self.vault, now: Self.now)
        #expect(Set(deleted).isDisjoint(with: newestThree))
        // Good files: 17 (6 days of Nov and 11 of Oct). Keep 14 newest good; Oct 21 to 23 go (3 files, none the newest of its month).
        #expect(deleted == (21...23).map { BackupName.make(Self.date(String(format: "2026-10-%02dT03:00:00Z", $0)), vaultID: Self.vault) }.sorted())
    }

    @Test func ifEveryNewerFileIsBadTheOldGoodOneIsKept() {
        let old = Self.file("2026-01-05T03:00:00Z", sha: "ok")
        let bad = (1...5).map { Self.file(String(format: "2026-11-%02dT03:00:00Z", $0), sha: "ok") }
        let recorded = bad.map { S.Recorded(name: $0.name, size: 100, sha256: "different") } + [S.Recorded(name: old.name, size: 100, sha256: "ok")]
        #expect(S.prune(listing: [old] + bad, recorded: recorded, vaultID: Self.vault, now: Self.now).isEmpty)
    }
}
