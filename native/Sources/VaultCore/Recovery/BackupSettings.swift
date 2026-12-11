import Foundation

/// Recovery spec section 3, "Settings": kept in `_policy.settings.backup`. Paths, a disk ID, a cadence and two plain
/// sentences about where paper is kept. Never a passphrase, a kit code or a value.
public struct BackupSettings: Codable, Equatable, Sendable {
    public struct Place: Codable, Equatable, Sendable {
        public var path: String
        /// For an external disk: the volume UUID, so another disk with the same name is not used.
        public var volumeUUID: String?
        /// For the menu line, such as "Samsung T7". Defaults to the folder's last component.
        public var name: String?
        public init(path: String, volumeUUID: String? = nil, name: String? = nil) { self.path = path; self.volumeUUID = volumeUUID; self.name = name }
        public var label: String { name ?? (path as NSString).lastPathComponent }
    }

    /// One or two folders.
    public var places: [Place] = []
    public var cadence: BackupSchedule.Cadence = .onChange
    /// Restore drill every N days (30 or 90); nil is off.
    public var drillDays: Int? = 30
    /// Turned off by the person (Touch ID): nothing is written until it is turned on again.
    public var off = false
    /// "Where the printed kit is kept" and "Where my passphrase is kept": the place only, never the secret.
    public var kitPlace: String?
    public var passphrasePlace: String?
    public static let maxPlaces = 2

    public init() {}

    /// A place may be added when it is new and there is room.
    public func canAdd(_ path: String) -> Bool {
        places.count < Self.maxPlaces && !places.contains { $0.path == path }
    }

    /// Whether a change from `old` to `new` lowers protection, so it asks for Touch ID in our panel first: turning
    /// backups off, or taking a place away (the last one leaves nothing to write to). Turning them on, adding a place,
    /// the cadence and the drill do not ask.
    public static func lowersProtection(from old: BackupSettings?, to new: BackupSettings) -> Bool {
        let old = old ?? BackupSettings()
        if new.off && !old.off { return true }
        return old.places.contains { p in !new.places.contains { $0.path == p.path } }
    }
}
