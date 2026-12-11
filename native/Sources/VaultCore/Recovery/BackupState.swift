import Foundation

/// What the keychain item `_backup_state` holds (recovery spec section 3): per place, the last success and failure with
/// its reason, the last vault digest, and the name, size and SHA-256 of every file written; plus the last drill.
/// Names, times and hashes of sealed files only: never a value, a passphrase or a kit code. It is also the only thing
/// `hushporter status` and the menu bar read about backups.
public struct BackupStateRecord: Codable, Equatable, Sendable {
    public struct PlaceState: Codable, Equatable, Sendable {
        public var lastSuccess: Date?
        public var lastBackedDigest: String?
        public var absentSince: Date?
        public var failure: String?
        public var lastFailure: Date?
        public var files: [BackupSchedule.Recorded] = []
        public init() {}
    }

    public var places: [String: PlaceState] = [:]
    public var changeSeenDigest: String?
    public var changeSeenAt: Date?
    public var lastRun: Date?
    public var lastDrill: Date?
    public var lastDrillPassed: Bool?
    /// The file name of the backup the last drill opened.
    public var lastDrillFile: String?
    /// Files that went missing or changed since the last run, so the menu can say "3 backups were removed".
    public var drift: [String] = []

    public init() {}

    public var changeSeen: BackupSchedule.ChangeSeen? {
        guard let d = changeSeenDigest, let a = changeSeenAt else { return nil }
        return .init(digest: d, at: a)
    }

    /// The places as the scheduler wants them: `present` comes from the caller's look at the disk now.
    public func schedulePlaces(_ settings: BackupSettings, present: (BackupSettings.Place) -> Bool) -> [BackupSchedule.Place] {
        settings.places.map { p in
            let s = places[p.path] ?? PlaceState()
            return BackupSchedule.Place(id: p.path, name: p.label, present: present(p), lastSuccess: s.lastSuccess,
                                        lastBackedDigest: s.lastBackedDigest, absentSince: s.absentSince, failure: s.failure,
                                        lastFailure: s.lastFailure)
        }
    }

    public static let coder: (enc: JSONEncoder, dec: JSONDecoder) = {
        let e = JSONEncoder(); e.dateEncodingStrategy = .iso8601; e.outputFormatting = [.sortedKeys]
        let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601
        return (e, d)
    }()
    public func encoded() throws -> Data { try Self.coder.enc.encode(self) }
    public static func decode(_ data: Data) -> BackupStateRecord? { try? coder.dec.decode(BackupStateRecord.self, from: data) }
}

/// "2 hours ago", in the plain words the menu and the Overview use.
public enum Age {
    public static func phrase(from: Date, to now: Date) -> String {
        let s = max(0, now.timeIntervalSince(from))
        func n(_ v: Int, _ unit: String) -> String { "\(v) \(unit)\(v == 1 ? "" : "s") ago" }
        if s < 60 { return "just now" }
        if s < 3600 { return n(Int(s / 60), "minute") }
        if s < 86_400 { return n(Int(s / 3600), "hour") }
        return n(Int(s / 86_400), "day")
    }
}

/// What `hushporter status` and `status --json` carry about backups (spec 3.1): `{state, last, places, drillDue}`.
public struct BackupStatus: Codable, Equatable, Sendable {
    public var state: String
    public var last: Date?
    public var places: Int
    public var drillDue: Bool
    /// Plain words for the failing and waiting states: a disk name and a reason, never a path's contents.
    public var detail: String?

    public init(state: String, last: Date?, places: Int, drillDue: Bool, detail: String?) {
        self.state = state; self.last = last; self.places = places; self.drillDue = drillDue; self.detail = detail
    }

    /// `settings` nil means backups were never set up.
    public static func make(settings: BackupSettings?, record: BackupStateRecord?, kitSetUp: Bool, now: Date,
                            present: (BackupSettings.Place) -> Bool) -> BackupStatus {
        guard kitSetUp, let settings, !settings.off, !settings.places.isEmpty else {
            return BackupStatus(state: "off", last: nil, places: settings?.places.count ?? 0, drillDue: false, detail: nil)
        }
        let record = record ?? BackupStateRecord()
        let s = BackupSchedule.status(now: now, places: record.schedulePlaces(settings, present: present))
        var detail: String?
        let name: String
        switch s.state {
        case .off: name = "off"
        case .ok: name = "ok"
        case .late: name = "late"
        case .failing(let why): name = "failing"; detail = why
        case .waiting(let disk): name = "waiting"; detail = disk
        }
        return BackupStatus(state: name, last: s.last, places: settings.places.count,
                            drillDue: BackupSchedule.drillDue(now: now, lastDrill: record.lastDrill, everyDays: settings.drillDays), detail: detail)
    }

    /// The line under the lock state in the menu bar, and in the Overview.
    public func line(now: Date) -> String {
        switch state {
        case "ok": return "Backed up \(last.map { Age.phrase(from: $0, to: now) } ?? "just now")"
        case "waiting": return "Backup waiting for disk \(detail ?? "")"
        case "failing": return "Backup failing: \(detail ?? "see Backups")"
        case "late": return last.map { "Last backup \(Age.phrase(from: $0, to: now))" } ?? "No backups yet"
        default: return "No backups yet"
        }
    }

    /// The dot on the mark: only when failing, or late by more than 14 days (spec 3.1, option A).
    public enum Dot: Equatable, Sendable { case none, orange, red }
    public func markDot(now: Date) -> Dot {
        switch state {
        case "failing": return .red
        case "late": return last.map { now.timeIntervalSince($0) > 14 * 86_400 ? .orange : .none } ?? .none
        default: return .none
        }
    }
}
