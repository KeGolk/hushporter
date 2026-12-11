import CryptoKit
import Foundation

/// A folder a backup goes to. The disk implementation is `DiskPlace`; a test can use another.
public protocol PlaceFolder {
    var setting: BackupSettings.Place { get }
    /// The folder is there and, for an external disk, it is the disk with the saved volume UUID.
    func isPresent() -> Bool
    func list() throws -> [BackupSchedule.Listed]
    /// Temp file, full sync, rename, read back and compare. Returns what was written.
    func write(name: String, data: Data) throws -> BackupSchedule.Recorded
    func remove(name: String) throws
}

/// Why a write failed, in the words the menu and `backup status` use.
public enum WriteFailure {
    public static func reason(_ error: Error) -> String {
        let code = (error as? POSIXError)?.code.rawValue ?? ((error as NSError).domain == NSPOSIXErrorDomain ? Int32((error as NSError).code) : 0)
        switch code {
        case ENOSPC, Int32(EDQUOT): return "disk full"
        case EROFS: return "disk is read-only"
        case EACCES, EPERM: return "permission denied"
        case ENOENT: return "folder is missing"
        case 0:
            if let e = error as? DiskPlace.Failure { return e.description }
            let ns = error as NSError
            if ns.domain == NSCocoaErrorDomain {
                switch ns.code {
                case NSFileWriteOutOfSpaceError: return "disk full"
                case NSFileWriteVolumeReadOnlyError: return "disk is read-only"
                case NSFileWriteNoPermissionError: return "permission denied"
                default: break
                }
            }
            return "could not write the file"
        default: return "could not write the file (error \(code))"
        }
    }
}

public struct DiskPlace: PlaceFolder {
    public enum Failure: Error, CustomStringConvertible {
        case readBackDiffers
        public var description: String { "the file did not read back the same" }
    }

    public let setting: BackupSettings.Place
    public init(_ setting: BackupSettings.Place) { self.setting = setting }

    var dir: URL { URL(fileURLWithPath: (setting.path as NSString).expandingTildeInPath, isDirectory: true) }

    public func isPresent() -> Bool {
        var isDir: ObjCBool = false
        guard FileManager.default.fileExists(atPath: dir.path, isDirectory: &isDir), isDir.boolValue else { return false }
        guard let want = setting.volumeUUID else { return true }
        let have = try? dir.resourceValues(forKeys: [.volumeUUIDStringKey]).volumeUUIDString
        return have == want
    }

    public static func volumeUUID(of path: String) -> String? {
        try? URL(fileURLWithPath: (path as NSString).expandingTildeInPath).resourceValues(forKeys: [.volumeUUIDStringKey]).volumeUUIDString
    }

    public func list() throws -> [BackupSchedule.Listed] {
        let names = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        return names.compactMap { n -> BackupSchedule.Listed? in
            guard BackupName.parse(n) != nil else { return nil }   // only names that are ours are ever looked at
            let url = dir.appendingPathComponent(n)
            // A plain file only: a link or a FIFO with one of our names must not stall or redirect the scheduled job.
            var st = stat()
            guard lstat(url.path, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { return nil }
            guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return nil }
            return BackupSchedule.Listed(name: n, size: data.count, sha256: Self.hex(SHA256.hash(data: data)), headerVaultID: Backup2.peek(data)?.vaultID)
        }
    }

    static func hex<D: Sequence>(_ d: D) -> String where D.Element == UInt8 { d.map { String(format: "%02x", $0) }.joined() }

    public func write(name: String, data: Data) throws -> BackupSchedule.Recorded {
        let tmp = dir.appendingPathComponent(".hushporter-tmp-" + UUID().uuidString.prefix(8))
        let final = dir.appendingPathComponent(name)
        let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        do {
            try data.withUnsafeBytes { buf in
                var off = 0
                while off < buf.count {
                    let n = Darwin.write(fd, buf.baseAddress! + off, buf.count - off)
                    if n < 0 { if errno == EINTR { continue }; throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
                    off += n
                }
            }
            if fcntl(fd, F_FULLFSYNC) != 0 { fsync(fd) }
        } catch {
            close(fd)
            unlink(tmp.path)
            throw error
        }
        close(fd)   // once, on every path: a second close could hit a descriptor another thread has just opened
        guard rename(tmp.path, final.path) == 0 else {
            let e = errno
            unlink(tmp.path)
            throw POSIXError(POSIXErrorCode(rawValue: e) ?? .EIO)
        }
        chmod(final.path, 0o600)
        let back = try Data(contentsOf: final)
        guard back == data else { throw Failure.readBackDiffers }
        return .init(name: name, size: data.count, sha256: Self.hex(SHA256.hash(data: data)))
    }

    public func remove(name: String) throws {
        guard BackupName.parse(name) != nil else { return }   // never a name that is not ours
        try FileManager.default.removeItem(at: dir.appendingPathComponent(name))
    }
}

/// One scheduled or manual run. Only public data and the writer key go in: no passphrase is ever needed.
public struct BackupRunReport: Equatable, Sendable {
    public struct PlaceResult: Equatable, Sendable {
        public var place: String
        public var outcome: Outcome
    }
    public enum Outcome: Equatable, Sendable {
        case wrote(file: String, reason: String)
        case notDue
        case away
        case failed(String)
    }
    public var nothingToDo: Bool
    public var results: [PlaceResult]
    public var pruned: [String]
    public var drift: BackupSchedule.Drift
    /// Why nothing was attempted: backups are off, or have no place yet.
    public var skipped: String?

    public var wroteAny: Bool { results.contains { if case .wrote = $0.outcome { return true } else { return false } } }
    public var failedAny: Bool { results.contains { if case .failed = $0.outcome { return true } else { return false } } }

    /// Plain output for the command: names, counts and reasons.
    public func lines() -> [String] {
        if let skipped { return [skipped] }
        var out: [String] = []
        for r in results {
            switch r.outcome {
            case .wrote(let f, _): out.append("backed up to \(r.place): \(f)")
            case .notDue: out.append("\(r.place): nothing to do")
            case .away: out.append("\(r.place): waiting for the disk")
            case .failed(let why): out.append("\(r.place): failed, \(why)")
            }
        }
        if !pruned.isEmpty { out.append("removed \(pruned.count) older backup\(pruned.count == 1 ? "" : "s") past the keep rule") }
        if !drift.missing.isEmpty { out.append("\(drift.missing.count) backup\(drift.missing.count == 1 ? " was" : "s were") removed from a place since the last run") }
        if !drift.changed.isEmpty { out.append("\(drift.changed.count) backup file\(drift.changed.count == 1 ? " was" : "s were") changed since it was written") }
        return out
    }
}

/// Recovery spec section 3, "Running". Reads the vault in memory, seals one file to the kit's public key and writes it to
/// every place that is due. Pure with respect to the world: the vault, the folders, the clock and the version are given.
public enum BackupJob {
    public enum Mode: Sendable {
        /// The 30-minute check: only places that are due.
        case scheduled
        /// `hushporter backup`: every place that can be reached now.
        case now
    }

    public static func run(vault: RecoverySource, recovery: RecoveryState, settings: BackupSettings?, record: BackupStateRecord,
                           folders: [PlaceFolder], mode: Mode, appVersion: String, now: Date = Date()) throws -> (BackupRunReport, BackupStateRecord) {
        var rec = record
        rec.lastRun = now
        guard let settings, !settings.off, !settings.places.isEmpty else {
            let why = settings?.off == true ? "backups are off" : "no backup place is set: add one with hushporter backup add-place DIR"
            return (BackupRunReport(nothingToDo: true, results: [], pruned: [], drift: .init(missing: [], changed: []), skipped: why), rec)
        }
        let byPath = Dictionary(folders.map { ($0.setting.path, $0) }, uniquingKeysWith: { a, _ in a })
        let digest = try BackupCollector.digest(of: vault)
        let seen = BackupSchedule.trackChange(seen: rec.changeSeen, digest: digest, now: now)
        rec.changeSeenDigest = seen.digest; rec.changeSeenAt = seen.at

        // Presence, and since when a disk has been away.
        var present: [String: Bool] = [:]
        for p in settings.places {
            let here = byPath[p.path]?.isPresent() ?? false
            present[p.path] = here
            var s = rec.places[p.path] ?? .init()
            s.absentSince = here ? nil : (s.absentSince ?? now)
            rec.places[p.path] = s
        }
        let sched = rec.schedulePlaces(settings) { present[$0.path] ?? false }
        var due: [String: BackupSchedule.Reason] = [:]
        switch mode {
        case .scheduled: for d in BackupSchedule.due(now: now, cadence: settings.cadence, digest: digest, changeSeen: seen, places: sched) { due[d.place] = d.reason }
        case .now: for p in sched where p.present { due[p.id] = .change }
        }

        var file: (name: String, data: Data)?
        func sealed() throws -> (name: String, data: Data) {
            if let file { return file }
            let c = try BackupCollector.contents(from: vault)
            let data = try Backup2.seal(c, writer: BackupWriter(recovery), appVersion: appVersion, now: now)
            let f = (BackupName.make(now, vaultID: recovery.vaultID), data)
            file = f
            return f
        }

        var results: [BackupRunReport.PlaceResult] = []
        var pruned: [String] = []
        var drift = BackupSchedule.Drift(missing: [], changed: [])
        for p in settings.places {
            var s = rec.places[p.path] ?? .init()
            let folder = byPath[p.path]
            guard present[p.path] == true, let folder else {
                results.append(.init(place: p.label, outcome: .away)); rec.places[p.path] = s; continue
            }
            // What went missing since the last run is looked at before this run writes anything.
            if let listing = try? folder.list() {
                let d = BackupSchedule.drift(recorded: s.files, listing: listing)
                drift.missing += d.missing.map { "\(p.label): \($0)" }; drift.changed += d.changed.map { "\(p.label): \($0)" }
                s.files.removeAll { r in d.missing.contains(r.name) }
            }
            guard let why = due[p.path] else { results.append(.init(place: p.label, outcome: .notDue)); rec.places[p.path] = s; continue }
            do {
                let f = try sealed()
                let r = try folder.write(name: f.name, data: f.data)
                s.files.removeAll { $0.name == r.name }
                s.files.append(r)
                s.lastSuccess = now; s.lastBackedDigest = digest; s.failure = nil; s.lastFailure = nil
                results.append(.init(place: p.label, outcome: .wrote(file: f.name, reason: why.rawValue)))
                if let listing = try? folder.list() {
                    let doomed = BackupSchedule.prune(listing: listing, recorded: s.files, vaultID: recovery.vaultID, now: now)
                    for n in doomed where (try? folder.remove(name: n)) != nil { pruned.append(n); s.files.removeAll { $0.name == n } }
                }
            } catch {
                s.failure = WriteFailure.reason(error); s.lastFailure = now
                results.append(.init(place: p.label, outcome: .failed(s.failure!)))
            }
            rec.places[p.path] = s
        }
        rec.drift = drift.missing + drift.changed
        return (BackupRunReport(nothingToDo: results.allSatisfy { if case .wrote = $0.outcome { return false } else { return true } },
                                results: results, pruned: pruned, drift: drift, skipped: nil), rec)
    }
}
