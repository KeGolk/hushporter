import Foundation

/// Backup file names: `hushporter-YYYYMMDD-HHMMSS-VAULTID4.hpbackup`, time in UTC. Anything else in a backup folder is
/// not ours and is never touched.
public enum BackupName {
    static var calendar: Calendar { var c = Calendar(identifier: .gregorian); c.timeZone = TimeZone(identifier: "UTC")!; return c }

    public static func make(_ date: Date, vaultID: VaultID) -> String {
        let c = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        return String(format: "hushporter-%04d%02d%02d-%02d%02d%02d-%@.hpbackup", c.year!, c.month!, c.day!, c.hour!, c.minute!, c.second!, vaultID.short)
    }

    /// The time and the four-character vault tag in a name made by `make`; nil for any other name.
    public static func parse(_ name: String) -> (date: Date, tag: String)? {
        // [0-9], not \d: \d matches every Unicode digit, which Int() then refuses.
        guard name.range(of: #"^hushporter-[0-9]{8}-[0-9]{6}-[0-9A-F]{4}\.hpbackup$"#, options: .regularExpression) != nil else { return nil }
        let p = name.dropFirst("hushporter-".count)
        func num(_ from: Int, _ n: Int) -> Int { Int(p.dropFirst(from).prefix(n))! }
        let comps = DateComponents(year: num(0, 4), month: num(4, 2), day: num(6, 2), hour: num(9, 2), minute: num(11, 2), second: num(13, 2))
        // A date that does not exist (month 13, day 31 of June) rolls over in `date(from:)`; reject it instead.
        guard let d = calendar.date(from: comps) else { return nil }
        let back = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: d)
        guard back.year == comps.year, back.month == comps.month, back.day == comps.day, back.hour == comps.hour,
              back.minute == comps.minute, back.second == comps.second else { return nil }
        return (d, String(p.dropFirst(16).prefix(4)))
    }
}

/// Recovery spec section 3: when a backup is due, what state the places are in, what pruning may delete, and which
/// files went missing. Pure functions over dates and listings; reading folders and disks is the caller's job.
public enum BackupSchedule {
    /// After the last change in the vault.
    public static let settle: TimeInterval = 15 * 60
    public static let weekly: TimeInterval = 7 * 86_400
    public static let daily: TimeInterval = 86_400
    /// "Late" is more than this long since the last success.
    public static let lateAfter: TimeInterval = 8 * 86_400
    /// A place whose disk is away is "waiting" for this long, then "failing".
    public static let diskGrace: TimeInterval = 3 * 86_400
    /// After a failed write the place is tried again no sooner than this.
    public static let retryAfterFailure: TimeInterval = 30 * 60

    public enum Cadence: String, Codable, Sendable {
        /// 15 minutes after a change, and weekly when nothing changed.
        case onChange
        /// As onChange, and at least once a day.
        case daily
    }

    /// One backup place as the last run left it, plus whether it can be reached now.
    public struct Place: Equatable, Sendable {
        public var id: String
        /// For the menu line, such as "Samsung T7".
        public var name: String
        /// The folder is there and, for an external disk, it is the disk with the saved volume UUID.
        public var present: Bool
        public var lastSuccess: Date?
        /// The vault digest the last successful backup here was made from.
        public var lastBackedDigest: String?
        /// The first run that found the place absent; nil while it is present.
        public var absentSince: Date?
        /// The last failure of a write (disk full, read-only, permission denied), cleared by the next success.
        public var failure: String?
        public var lastFailure: Date?

        public init(id: String, name: String, present: Bool = true, lastSuccess: Date? = nil, lastBackedDigest: String? = nil,
                    absentSince: Date? = nil, failure: String? = nil, lastFailure: Date? = nil) {
            self.id = id; self.name = name; self.present = present; self.lastSuccess = lastSuccess
            self.lastBackedDigest = lastBackedDigest; self.absentSince = absentSince; self.failure = failure; self.lastFailure = lastFailure
        }
    }

    /// The vault digest and when this run first saw it, kept between runs so "15 minutes since the last change" has an anchor.
    public struct ChangeSeen: Equatable, Sendable {
        public var digest: String
        public var at: Date
        public init(digest: String, at: Date) { self.digest = digest; self.at = at }
    }

    /// Same digest as last time: same anchor. A new digest starts the quiet time again.
    public static func trackChange(seen: ChangeSeen?, digest: String, now: Date) -> ChangeSeen {
        if let seen, seen.digest == digest { return seen }
        return ChangeSeen(digest: digest, at: now)
    }

    public enum Reason: String, Equatable, Sendable { case never, change, weekly, daily, retry }
    public struct Due: Equatable, Sendable {
        public var place: String
        public var reason: Reason
    }

    /// The places to write to now. A place that is away is never due; a place that failed waits 30 minutes first.
    public static func due(now: Date, cadence: Cadence, digest: String, changeSeen: ChangeSeen?, places: [Place]) -> [Due] {
        places.compactMap { p -> Due? in
            guard p.present else { return nil }
            if p.failure != nil, let at = p.lastFailure {
                return now.timeIntervalSince(at) >= retryAfterFailure ? Due(place: p.id, reason: .retry) : nil
            }
            guard let last = p.lastSuccess else { return Due(place: p.id, reason: .never) }
            if p.lastBackedDigest != digest, let seen = changeSeen, seen.digest == digest, now.timeIntervalSince(seen.at) >= settle {
                return Due(place: p.id, reason: .change)
            }
            let since = now.timeIntervalSince(last)
            if cadence == .daily, since >= daily { return Due(place: p.id, reason: .daily) }
            if since >= weekly { return Due(place: p.id, reason: .weekly) }
            return nil
        }
    }

    public enum State: Equatable, Sendable {
        case off
        case ok
        /// More than 8 days since any success. With no success at all, `last` is nil: "No backups yet".
        case late
        case failing(String)
        case waiting(String)
    }

    public struct Status: Equatable, Sendable {
        public var state: State
        public var last: Date?
    }

    /// The state for `backup status`, the menu line and the Overview rows. Failing beats waiting beats late.
    public static func status(now: Date, places: [Place]) -> Status {
        let last = places.compactMap(\.lastSuccess).max()
        guard !places.isEmpty else { return Status(state: .off, last: nil) }
        let ordered = places.sorted { $0.id < $1.id }
        if let p = ordered.first(where: { $0.failure != nil }) { return Status(state: .failing("\(p.name): \(p.failure!)"), last: last) }
        let away = ordered.filter { !$0.present }
        if let p = away.first(where: { now.timeIntervalSince($0.absentSince ?? now) >= diskGrace }) {
            return Status(state: .failing("\(p.name) has been away for more than 3 days"), last: last)
        }
        if let p = away.first { return Status(state: .waiting(p.name), last: last) }
        if let last, now.timeIntervalSince(last) <= lateAfter { return Status(state: .ok, last: last) }
        return Status(state: .late, last: last)
    }

    /// A restore drill is due after 30 or 90 days; nil `days` means drills are off.
    public static func drillDue(now: Date, lastDrill: Date?, everyDays days: Int?) -> Bool {
        guard let days else { return false }
        guard let lastDrill else { return true }
        return now.timeIntervalSince(lastDrill) >= Double(days) * 86_400
    }

    // MARK: files in a place

    /// What the last run recorded about a file it wrote (`_backup_state`).
    public struct Recorded: Codable, Equatable, Sendable {
        public var name: String
        public var size: Int
        public var sha256: String
        public init(name: String, size: Int, sha256: String) { self.name = name; self.size = size; self.sha256 = sha256 }
    }

    /// A file found in a place now. `headerVaultID` is nil when the file's header does not parse as ours; `sha256` is nil
    /// when this run did not hash it.
    public struct Listed: Equatable, Sendable {
        public var name: String
        public var size: Int
        public var sha256: String?
        public var headerVaultID: String?
        public init(name: String, size: Int, sha256: String? = nil, headerVaultID: String?) {
            self.name = name; self.size = size; self.sha256 = sha256; self.headerVaultID = headerVaultID
        }
    }

    public struct Drift: Equatable, Sendable {
        public var missing: [String]
        public var changed: [String]
        public var isEmpty: Bool { missing.isEmpty && changed.isEmpty }
    }

    /// Files written earlier that are gone from the place, or no longer the bytes that were written. A file the
    /// pruning removed is dropped from `recorded` by the caller, so it is not reported.
    public static func drift(recorded: [Recorded], listing: [Listed]) -> Drift {
        let here = Dictionary(listing.map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
        var missing: [String] = [], changed: [String] = []
        for r in recorded {
            guard let f = here[r.name] else { missing.append(r.name); continue }
            if f.size != r.size || (f.sha256 != nil && f.sha256 != r.sha256) { changed.append(r.name) }
        }
        return Drift(missing: missing.sorted(), changed: changed.sorted())
    }

    /// Section 3 "keep": the 14 newest, plus the newest of each month for the last 12 months. Only files that
    /// match our name pattern, carry this vault's tag and ID in the name and header, and are intact (not changed since
    /// they were written) are counted or deleted. The newest intact file is always kept. Unknown names, other vault
    /// IDs and files that no longer match what was written are never in the result.
    public static func prune(listing: [Listed], recorded: [Recorded], vaultID: VaultID, now: Date, keepNewest: Int = 14, months: Int = 12) -> [String] {
        let wrote = Dictionary(recorded.map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
        let cal = BackupName.calendar
        let ours = listing.compactMap { f -> (file: Listed, date: Date)? in
            guard let n = BackupName.parse(f.name), n.tag == vaultID.short, f.headerVaultID == vaultID.hex else { return nil }
            if let r = wrote[f.name], r.size != f.size || (f.sha256 != nil && f.sha256 != r.sha256) { return nil }
            return (f, n.date)
        }.sorted { ($0.date, $0.file.name) > ($1.date, $1.file.name) }
        guard !ours.isEmpty else { return [] }

        func monthIndex(_ d: Date) -> Int { let c = cal.dateComponents([.year, .month], from: d); return c.year! * 12 + c.month! - 1 }
        let thisMonth = monthIndex(now)
        var keep = Set(ours.prefix(max(keepNewest, 1)).map(\.file.name))
        var seenMonth = Set<Int>()
        for o in ours {   // newest first, so the first file of a month is its newest
            let m = monthIndex(o.date)
            if m <= thisMonth, thisMonth - m < months, seenMonth.insert(m).inserted { keep.insert(o.file.name) }
        }
        return ours.map(\.file.name).filter { !keep.contains($0) }.sorted()
    }
}
