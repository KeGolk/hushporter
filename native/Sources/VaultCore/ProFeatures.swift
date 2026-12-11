import Foundation

/// Open core (decided 2026-12-09): the features a Hushporter Pro licence unlocks, and the one way a command refuses
/// one without it. This is the hook only: no feature is listed yet, so every command works as before. The licence
/// check itself (offline, from the vault's own item) comes next and is passed in as `licensed`.
///
/// The refusal is plain: it names the feature, says everything else keeps working, and exits 77, the code every other
/// refusal uses. It never asks for a purchase, opens a page or prints a link.
public enum ProFeatures {
    public struct Feature: Sendable, Equatable {
        /// Lowercase letters, digits and dashes, 1 to 40, starting with a letter: shown in audit lines and help.
        public let id: String
        /// What the refusal calls it.
        public let name: String

        public init(id: String, name: String) { self.id = id; self.name = name }
    }

    /// Commercial Pro/Team capabilities (`HPLIC1` verified offline). All local custody, Stand-in Swap Point,
    /// MCP, 22 OSS integrations, local backups, and DIY folder/git sync remain 100% free in Community Core.
    public static let all: [Feature] = [
        Feature(id: "managed-cloud-sync", name: "Managed Cloud Vault Sync"),
        Feature(id: "managed-cloud-relay", name: "Managed Hushporter Cloud Relay"),
        Feature(id: "team-fleet-seats", name: "Team Fleet Policy Seats"),
        Feature(id: "compliance-siem-export", name: "Signed SIEM Audit Feed"),
    ]

    public static func feature(_ id: String) -> Feature? { all.first { $0.id == id } }

    public static let exitCode: Int32 = 77

    public enum Outcome: Equatable, Sendable {
        case allowed
        case refused(String)
    }

    public static func check(_ f: Feature, licensed: Bool) -> Outcome {
        licensed ? .allowed : .refused(refusal(f))
    }

    public static func refusal(_ f: Feature) -> String {
        "\(f.name) needs a Hushporter Pro licence. Everything else keeps working."
    }

    public static func isID(_ s: String) -> Bool {
        guard (1...40).contains(s.utf8.count), let first = s.utf8.first, (97...122).contains(first) else { return false }
        return s.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
    }
}
