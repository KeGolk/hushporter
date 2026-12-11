import Foundation

/// S22: the deploy CLIs a vault value can be placed with, each reading the value on stdin.
public enum Sinks {
    /// The provider CLI, its arguments and the stdin template for one sink.
    public static func command(_ name: String, _ args: [String]) -> (argv: [String], stdin: String)? {
        guard args.count >= 2, args[0] == "--to" else { return nil }
        let rest = Array(args.dropFirst(2))
        switch args[1] {
        case "github" where (1...2).contains(rest.count):
            return (["gh", "secret", "set", rest.count == 2 ? rest[1] : name, "--repo", rest[0]], "{\(name)}")
        case "wrangler" where rest.count <= 2:
            return (["wrangler", "secret", "put", rest.count == 2 ? rest[1] : name] + (rest.first.map { ["--name", $0] } ?? []), "{\(name)}")
        case "fly" where (1...2).contains(rest.count):
            return (["fly", "secrets", "import", "--app", rest[0]], "\(rest.count == 2 ? rest[1] : name)={\(name)}")
        case "vercel" where (1...2).contains(rest.count):
            return (["vercel", "env", "add", rest.count == 2 ? rest[1] : name, rest[0]], "{\(name)}")
        default: return nil
        }
    }

}
