// The keychain work of a vault handover (Handover.send and receive), timed on a THROWAWAY keychain file: enumerate
// and read every item, encode and decode the base64 JSON the pipe carries, write each into the new vault (delete then
// add, as Keychain.write does), and delete each from the old one. Built and run by scripts/bench/baseline.
// Usage: handover-bench N DIR. Never touches the login keychain's items or the hushporter service: the items are
// made-up values under the service "hushporter-bench" in two keychain files in DIR, whose random password lives only
// in this process. The spawn, code hash and signature checks of a real handover are a fixed cost per handover, timed
// in the baseline's "run" section, not here.
import Foundation
import Security

let n = Int(CommandLine.arguments[1]) ?? 50
let dir = CommandLine.arguments[2]
let service = "hushporter-bench"

func fail(_ s: String) -> Never { FileHandle.standardError.write(Data("handover-bench: \(s)\n".utf8)); exit(1) }
func randomHex(_ bytes: Int) -> String {
    var b = [UInt8](repeating: 0, count: bytes)
    guard SecRandomCopyBytes(kSecRandomDefault, bytes, &b) == errSecSuccess else { fail("no randomness") }
    return b.map { String(format: "%02x", $0) }.joined()
}

@available(macOS, deprecated: 10.10)
func searchList() -> [SecKeychain] {
    var out: CFArray?
    SecKeychainCopySearchList(&out)
    return (out as? [SecKeychain]) ?? []
}
@available(macOS, deprecated: 10.10)
func path(_ k: SecKeychain) -> String {
    var len: UInt32 = 1024
    var buf = [CChar](repeating: 0, count: 1024)
    SecKeychainGetPath(k, &len, &buf)
    return String(cString: buf)
}
@available(macOS, deprecated: 10.10)
func create(_ name: String) -> SecKeychain {
    let before = searchList()
    let pw = Array(randomHex(32).utf8)
    var kc: SecKeychain?
    let s = SecKeychainCreate("\(dir)/\(name).keychain-db", UInt32(pw.count), pw, false, nil, &kc)
    guard s == errSecSuccess, let kc else { fail("create keychain: \(s)") }
    // Keep the user's search list as it was: the throwaway keychains are reached only by reference below.
    if searchList().map(path) != before.map(path) { SecKeychainSetSearchList(before as CFArray) }
    return kc
}
@available(macOS, deprecated: 10.10)
func setInteraction(_ on: Bool) -> Bool {
    var was: DarwinBoolean = true
    SecKeychainGetUserInteractionAllowed(&was)
    SecKeychainSetUserInteractionAllowed(on)
    return was.boolValue
}

func add(_ kc: SecKeychain, _ a: String, _ d: Data) {
    let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                            kSecAttrAccount as String: a, kSecValueData as String: d, kSecUseKeychain as String: kc,
                            kSecAttrLabel as String: "hushporter-bench: \(a)"]
    let s = SecItemAdd(q as CFDictionary, nil)
    guard s == errSecSuccess else { fail("add: \(s)") }
}
func del(_ kc: SecKeychain, _ a: String) -> Bool {
    let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                            kSecAttrAccount as String: a, kSecMatchSearchList as String: [kc]]
    return SecItemDelete(q as CFDictionary) == errSecSuccess
}
func accounts(_ kc: SecKeychain) -> [String] {
    let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                            kSecMatchSearchList as String: [kc], kSecReturnAttributes as String: true,
                            kSecMatchLimit as String: kSecMatchLimitAll]
    var out: CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let rows = out as? [[String: Any]] else { return [] }
    return rows.compactMap { $0[kSecAttrAccount as String] as? String }.sorted()
}
func read(_ kc: SecKeychain, _ a: String) -> Data? {
    let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                            kSecAttrAccount as String: a, kSecMatchSearchList as String: [kc],
                            kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
    var out: CFTypeRef?
    return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
}
func now() -> Double { Double(DispatchTime.now().uptimeNanoseconds) / 1e6 }

@available(macOS, deprecated: 10.10)
func main() {
    let listBefore = searchList().map(path)
    let was = setInteraction(false)
    let old = create("old"), new = create("new")
    defer { SecKeychainDelete(old); SecKeychainDelete(new); _ = setInteraction(was) }
    var planted: [String: Data] = [:]
    for i in 0..<n {
        let a = "BENCH_KEY_\(i)", d = Data(randomHex(20 + i % 24).utf8)
        planted[a] = d; add(old, a, d)
    }
    let t0 = now()
    var items: [String: Data] = [:]
    for a in accounts(old) { if let d = read(old, a) { items[a] = d } }
    let t1 = now()
    guard let wire = try? JSONEncoder().encode(items.mapValues { $0.base64EncodedString() }),
          let back = try? JSONDecoder().decode([String: String].self, from: wire) else { fail("encode") }
    let t2 = now()
    for (a, b64) in back {
        guard let d = Data(base64Encoded: b64) else { fail("decode") }
        _ = del(new, a); add(new, a, d)
    }
    let t3 = now()
    for a in items.keys { _ = del(old, a) }
    let t4 = now()
    // Control: every planted item arrived with its value, and the old keychain is empty.
    let moved = accounts(new)
    let same = moved.count == n && moved.allSatisfy { read(new, $0) == planted[$0] }
    guard same, accounts(old).isEmpty else { fail("the move lost or changed items (\(moved.count) of \(n))") }
    let o: [String: Any] = ["items": n, "read_ms": t1 - t0, "transport_ms": t2 - t1, "write_ms": t3 - t2, "delete_ms": t4 - t3,
                            "total_ms": t4 - t0, "wire_bytes": wire.count, "verified": true]
    SecKeychainDelete(old); SecKeychainDelete(new)
    let restored = searchList().map(path) == listBefore
    var out = o; out["search_list_unchanged"] = restored
    print(String(decoding: try! JSONSerialization.data(withJSONObject: out, options: [.sortedKeys]), as: UTF8.self))
    if !restored { fail("the keychain search list changed") }
}
main()
