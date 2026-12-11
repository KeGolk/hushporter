import Testing
@testable import VaultCore

@Test func sinksReadTheValueOnStdin() {
    #expect(Sinks.command("NPM_TOKEN", ["--to", "github", "KeGolk/site"])! == (["gh", "secret", "set", "NPM_TOKEN", "--repo", "KeGolk/site"], "{NPM_TOKEN}"))
    #expect(Sinks.command("API", ["--to", "github", "KeGolk/site", "DEPLOY_API"])!.argv == ["gh", "secret", "set", "DEPLOY_API", "--repo", "KeGolk/site"])
    #expect(Sinks.command("API", ["--to", "wrangler", "site-worker"])! == (["wrangler", "secret", "put", "API", "--name", "site-worker"], "{API}"))
    #expect(Sinks.command("API", ["--to", "fly", "my-app", "API_KEY"])! == (["fly", "secrets", "import", "--app", "my-app"], "API_KEY={API}"))
    #expect(Sinks.command("API", ["--to", "vercel", "production"])! == (["vercel", "env", "add", "API", "production"], "{API}"))
    #expect(Sinks.command("API", ["--to", "heroku", "x"]) == nil)
    #expect(Sinks.command("API", ["--to", "github"]) == nil)
}
