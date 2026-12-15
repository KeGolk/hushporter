import Foundation
import VaultCore

/// `scrub --stdin [--if-unlocked] [--decoys [--where TEXT]]` (S29): stdin back on stdout with every vault value, in every scrubber form,
/// replaced by `[secret NAME]`, and key-shaped text (S30: private key blocks, JWTs, vendor tokens) by its shape mark.
/// The mod runs every tool result through it. With the vault locked and `--if-unlocked` given, the shapes are still
/// removed (they need no vault) and it exits 0 (M6; before 0.4.52 it exited 3 with no output, which the mod still
/// takes as "unchanged"). The Mac and Bitwarden passwords are left out, as in `scan`: replacing them would answer
/// guesses written into a file.
enum ScrubCommand {
    static func run(_ args: [String]) -> Never {
        guard args.contains("--stdin") else { fail("usage: hushporter scrub --stdin [--if-unlocked] [--decoys [--where TEXT]]", code: 64) }
        if Session.current() == nil, !args.contains("--if-unlocked") { fail("the vault is locked", code: 77) }
        let s = Scrubber(secrets: vaultSecrets(), shapes: true)
        let input = FileHandle.standardInput.readDataToEndOfFile()
        // P2: the decoy check in the same call, so the mod starts one helper per tool result, not two. A hit exits 1
        // with the decoy's name, as `honeytoken check` does, and nothing of the input is printed.
        if args.contains("--decoys") {
            let list = HoneyCommand.load()
            let w = args.firstIndex(of: "--where").flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil }
            if !list.isEmpty, let name = HoneyCommand.caught(String(decoding: input, as: UTF8.self), in: list, where: w) { print(name); exit(1) }
        }
        FileHandle.standardOutput.write(s.feed(input) + s.finish())
        exit(0)
    }

    /// The values to scrub: none while the vault is locked; never the Mac or Bitwarden password.
    static func vaultSecrets() -> [(name: String, value: String)] {
        guard Session.current() != nil else { return [] }
        let skip: Set<String> = [MacPassword.account, Sources.bitwardenMaster]
        return Keychain.accounts().filter { !skip.contains($0) }.compactMap { n in Store.value(n).map { (name: n, value: $0) } }
            .filter { !KeyShape.tooShort($0.value) }
    }
}
