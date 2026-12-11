import Foundation
import Security
import VaultCore

/// S22: make a secret straight into the vault, and place a vault value where a deploy reads it, without the agent ever
/// holding it. `generate NAME [LENGTH]` (Touch ID); `put NAME --to github OWNER/REPO [SECRET] | wrangler [WORKER] [SECRET]
/// | fly APP [SECRET] | vercel ENVIRONMENT [SECRET]`. Each sink is the provider's own CLI reading the value on stdin,
/// started through the broker, so the usual binding and approval apply.
@MainActor
enum Place {
    static func generate(_ args: [String]) -> Never {
        guard let name = args.first, KeyName.isValid(name) else { fail("usage: hushporter generate NAME [LENGTH]", code: 64) }
        let length = args.count > 1 ? Int(args[1]) ?? 0 : 40
        guard (16...256).contains(length) else { fail("length is 16 to 256", code: 64) }
        let replacing = Keychain.read(name) != nil
        guard ConfirmFlow.present(symbol: "wand.and.stars", title: replacing ? "Replace \(name) with a new random value?" : "Make \(name)?",
                                  subtitle: "A random \(length)-character value goes straight into your vault. Nobody sees it; place it with hushporter put.",
                                  rows: [("Key", name), ("Length", "\(length) characters, letters and digits")],
                                  action: "Make with Touch ID", reason: "make a random value for \(name)") else { fail("cancelled", code: 77) }
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        var out = ""
        while out.count < length {
            var b: UInt8 = 0
            guard SecRandomCopyBytes(kSecRandomDefault, 1, &b) == errSecSuccess else { fail("no randomness") }
            if Int(b) < 248 { out.append(alphabet[Int(b) % alphabet.count]) }   // 248 = 4 * 62: no modulo bias
        }
        do { try Store.put(name, out) } catch { fail("\(error)") }
        do { _ = try recordStored(name, replacing: replacing, via: "generated") } catch { fail("\(error)") }
        print("\(replacing ? "replaced" : "made") \(name) (\(length) characters, not shown)")
        exit(0)
    }

    static func put(_ args: [String]) -> Never {
        guard let name = args.first, KeyName.isValid(name), let s = Sinks.command(name, Array(args.dropFirst())) else {
            fail("usage: hushporter put NAME --to github OWNER/REPO [SECRET] | wrangler [WORKER] [SECRET] | fly APP [SECRET] | vercel ENVIRONMENT [SECRET]", code: 64)
        }
        Broker.run(["--stdin", s.stdin, name, "--"] + s.argv)
    }
}
