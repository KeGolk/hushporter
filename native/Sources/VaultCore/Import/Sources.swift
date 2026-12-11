import Foundation

/// Where on this Mac a login source lives (import spec sections 2 and 9). Directory listings only: nothing here
/// opens a password file; the caller reads `loginData` bytes and hands them to the helper.
public struct ImportSource: Equatable, Sendable {
    public enum Method: String, Sendable { case direct, file, cli }
    public var app: String
    public var method: Method
    /// Chromium: each profile's `Login Data` and `Login Data For Account` that exist.
    public var loginData: [URL] = []
    /// Chromium: the keychain item holding the Safe Storage password [verify the account names on the Mac].
    public var safeStorageService: String?
    public var note: String?

    public init(app: String, method: Method, loginData: [URL] = [], safeStorageService: String? = nil, note: String? = nil) {
        self.app = app; self.method = method; self.loginData = loginData; self.safeStorageService = safeStorageService; self.note = note
    }
}

public enum ImportSources {
    /// Chromium browsers: name, folder under Application Support, Safe Storage keychain service [verify].
    public static let chromium: [(String, String, String)] = [
        ("Chrome", "Google/Chrome", "Chrome Safe Storage"),
        ("Brave", "BraveSoftware/Brave-Browser", "Brave Safe Storage"),
        ("Edge", "Microsoft Edge", "Microsoft Edge Safe Storage"),
        ("Vivaldi", "Vivaldi", "Vivaldi Safe Storage"),
        ("Arc", "Arc/User Data", "Arc Safe Storage"),
        ("Opera", "com.operasoftware.Opera", "Opera Safe Storage"),
        ("Chromium", "Chromium", "Chromium Safe Storage"),
    ]

    public static func detect(support: URL, bitwardenCLI: Bool, bitwardenLinked: Bool, onePasswordCLI: Bool) -> [ImportSource] {
        let fm = FileManager.default
        var out: [ImportSource] = []
        for (name, folder, service) in chromium {
            let root = support.appendingPathComponent(folder)
            let files = profiles(root).flatMap { p in
                ["Login Data", "Login Data For Account"].map { root.appendingPathComponent(p).appendingPathComponent($0) }
            }.filter { fm.fileExists(atPath: $0.path) }
            if !files.isEmpty { out.append(ImportSource(app: name, method: .direct, loginData: files, safeStorageService: service)) }
        }
        let ff = support.appendingPathComponent("Firefox/Profiles")
        if let ps = try? fm.contentsOfDirectory(atPath: ff.path), ps.contains(where: { fm.fileExists(atPath: ff.appendingPathComponent($0).appendingPathComponent("logins.json").path) }) {
            out.append(ImportSource(app: "Firefox", method: .file, note: "export from about:logins; direct reading comes later"))
        }
        if bitwardenCLI {
            out.append(ImportSource(app: "Bitwarden", method: bitwardenLinked ? .cli : .file,
                                    note: bitwardenLinked ? nil : "export as .json (Encrypted), Password protected"))
        }
        if onePasswordCLI { out.append(ImportSource(app: "1Password", method: .file, note: "export 1PUX; the op route comes later")) }
        out.append(ImportSource(app: "Apple Passwords", method: .file, note: "File, Export All Passwords to File"))
        return out
    }

    /// Profile folder names from `Local State` (`profile.info_cache`), else the folders named like profiles.
    static func profiles(_ root: URL) -> [String] {
        let fm = FileManager.default
        if let d = fm.contents(atPath: root.appendingPathComponent("Local State").path),
           let j = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
           let cache = (j["profile"] as? [String: Any])?["info_cache"] as? [String: Any], !cache.isEmpty {
            return cache.keys.sorted()
        }
        return ((try? fm.contentsOfDirectory(atPath: root.path)) ?? []).filter { $0 == "Default" || $0.hasPrefix("Profile ") }.sorted()
    }
}
