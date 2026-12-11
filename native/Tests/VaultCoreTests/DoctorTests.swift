import Testing
@testable import VaultCore

let fakeKey = "sk-" + String(repeating: "f", count: 30)

@Test func weakSettingsAreNamedWithoutValues() {
    let files = [
        "~/.claude/settings.json": #"{"enabledPlugins":{"other@x":true},"env":{"OPENAI_API_KEY":""# + fakeKey + #"","LOG_LEVEL":"debug","GH_TOKEN":"${GH_TOKEN}"}}"#,
        "~/.claude.json": #"{"mcpServers":{"notion":{"env":{"NOTION_TOKEN":""# + fakeKey + #""}}},"projects":{"/u/app":{"mcpServers":{"db":{"headers":{"Authorization":"Bearer "# + fakeKey + #""}}}}}}"#,
        "~/.codex/config.toml": "[shell_environment_policy]\nignore_default_excludes = true\n\n[mcp_servers.stripe.env]\nSTRIPE_SECRET_KEY = \"" + fakeKey + "\"\nSTRIPE_ACCOUNT_ID = \"acct_1234567890\"\n",
        "~/.gemini/settings.json": #"{"security":{}}"#,
        "~/.cursor/mcp.json": #"{"mcpServers":{"gh":{"env":{"GITHUB_PERSONAL_ACCESS_TOKEN":""# + fakeKey + #""}}}}"#,
    ]
    let f = AgentDoctor.findings(files)
    let text = f.map(\.text).joined(separator: "\n")
    #expect(!text.contains(fakeKey))
    #expect(text.contains("Hushporter mod is not enabled"))
    #expect(text.contains("~/.claude/settings.json env holds OPENAI_API_KEY"))
    #expect(!text.contains("LOG_LEVEL") && !text.contains("GH_TOKEN in plain"))   // not a secret name; an env reference
    #expect(text.contains("MCP server notion holds NOTION_TOKEN"))
    #expect(text.contains("(project app): MCP server db headers holds Authorization"))
    #expect(text.contains("ignore_default_excludes = true"))
    #expect(text.contains("MCP server stripe holds STRIPE_SECRET_KEY") && !text.contains("STRIPE_ACCOUNT_ID"))
    #expect(text.contains("environmentVariableRedaction"))
    #expect(text.contains("MCP server gh holds GITHUB_PERSONAL_ACCESS_TOKEN"))
    #expect(Set(f.map(\.agent)) == ["Claude Code", "Codex", "Gemini CLI", "Cursor"])
}

@Test func goodSettingsHaveNothingToSay() {
    let files = [
        "~/.claude/settings.json": #"{"enabledPlugins":{"hushporter@hushporter":true},"env":{"BASH_DEFAULT_TIMEOUT_MS":"600000"}}"#,
        "~/.codex/config.toml": "[shell_environment_policy]\ninherit = \"core\"\n",
        "~/.gemini/settings.json": #"{"security":{"environmentVariableRedaction":{"enabled":true}}}"#,
    ]
    #expect(AgentDoctor.findings(files).isEmpty)
    #expect(AgentDoctor.findings([:]).isEmpty)
}

@Test func secretNamesAreWholeParts() {
    for n in ["OPENAI_API_KEY", "GH_TOKEN", "GITHUB_PERSONAL_ACCESS_TOKEN", "Authorization", "DB_PASSWORD", "X-API-KEY", "SLACK_BOT_TOKEN", "ACCESSTOKEN"] {
        #expect(AgentDoctor.secretName(n), "\(n)")
    }
    for n in ["PATH", "NODE_REPL_TRUSTED_CODE_PATHS", "STRIPE_ACCOUNT_ID", "OPENAI_BASE_URL", "KEY_FILE", "LOG_LEVEL", "PATTERN", "KEYBOARD"] {
        #expect(!AgentDoctor.secretName(n), "\(n)")
    }
}

/// S24: tools write PGPASSWORD and CLIENTSECRET as one word; the last part ends in a secret word, so it counts.
@Test func secretNamesWrittenAsOneWordAreCaught() {
    for n in ["PGPASSWORD", "MYSQLPASSWD", "CLIENTSECRET", "AZURE_CLIENTSECRET", "pgPassword", "ACCESSTOKEN"] {
        #expect(AgentDoctor.secretName(n), "\(n)")
    }
    // The whole-part rule still holds for names that merely contain these letters.
    for n in ["PASSWORD_FILE", "SECRETS_DIR", "PASSWORDLESS", "CLIENTSECRET_URL", "SECRETARY"] {
        #expect(!AgentDoctor.secretName(n), "\(n)")
    }
    let files = ["~/.cursor/mcp.json": #"{"mcpServers":{"db":{"env":{"PGPASSWORD":""# + fakeKey + #"","CLIENTSECRET":""# + fakeKey + #""}}}}"#]
    let text = AgentDoctor.findings(files).map(\.text).joined(separator: "\n")
    #expect(text.contains("holds PGPASSWORD") && text.contains("holds CLIENTSECRET") && !text.contains(fakeKey))
}

/// A gate handle in a config is a reference to the vault, not a key in plain text: either form.
@Test func handlesAreNotLiterals() {
    #expect(!AgentDoctor.literal("sti1_GITHUB_TOKEN_" + String(repeating: "Q", count: 30)))
    #expect(!AgentDoctor.literal("hp_GITHUB_TOKEN_" + String(repeating: "Q", count: 24)))
    #expect(AgentDoctor.literal("ghp_" + String(repeating: "Q", count: 36)))
}
