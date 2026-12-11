import Foundation

/// The import catalog (import spec section 15): one row per source the importer knows or plans, compiled in from
/// `importer/catalog/formats.json`. The reader table (`ImportReaders`) is the code side of the same registry: each
/// reader names its catalog row (`catalogID`), and the tests hold the two together, so a source is never known to one
/// and unknown to the other. Only what the Swift side needs is read here; the rest of a row stays in the JSON.
public struct ImportCatalog: Sendable {
    public struct Row: Sendable {
        public var id: String
        /// The `ImportFormat` case name, for the rows Swift already reads.
        public var swift: String?
        public var app: String
        public var status: String
        public var route: String
        /// `detect.csvHeader`: any one of these exact header rows.
        public var csvHeaders: [[String]]
        /// `detect.csvHeaderAll`: a header holding all of these.
        public var csvHeaderAll: [String]?
    }

    public let rows: [Row]
    public func row(_ id: String) -> Row? { rows.first { $0.id == id } }

    public static let shared = ImportCatalog(json: Data(ImportCatalogData.json.utf8))

    init(json: Data) {
        let root = (try? JSONSerialization.jsonObject(with: json)) as? [String: Any]
        rows = ((root?["formats"] as? [[String: Any]]) ?? []).compactMap { f in
            guard let id = f["id"] as? String else { return nil }
            let detect = f["detect"] as? [String: Any]
            return Row(id: id, swift: f["swift"] as? String, app: f["app"] as? String ?? id, status: f["status"] as? String ?? "",
                       route: f["route"] as? String ?? "", csvHeaders: detect?["csvHeader"] as? [[String]] ?? [],
                       csvHeaderAll: detect?["csvHeaderAll"] as? [String])
        }
    }
}
