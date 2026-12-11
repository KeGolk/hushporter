// GENERATED from importer/catalog/formats.json by `python3 -I importer/tools/check.py --swift-catalog` (import
// spec 15.1). Regenerate, never edit by hand: the catalog is data, and `ImportCatalog` only reads it.
enum ImportCatalogData {
    static let json = #"""
{
  "about": "Every source the importer knows or plans (import spec sections 13 to 21). Data only: no value of any kind. `tier` 1 helps the most Hushporter users (Mac developers who run AI agents), 4 the fewest; it is a judgment, not a market number. `route`: direct (we read the app's own store), cli (we run the user's tool and read its stdout into memory), file (the user exports into our import folder), qr (an image or camera), keychain (an item another tool keeps in the login keychain). `status`: built (in the Swift importer today), planned, cannot (no way to read values back). `detect` is the sniff rule; byRoute and byChoice formats are never sniffed, because their bytes alone are ambiguous. `verify` lists facts to confirm on the Mac with checks that print names only.",
  "families": {
    "browser": "Web browsers",
    "password-manager": "Password managers",
    "authenticator": "Two-factor code apps",
    "secret-manager": "Developer secret managers and their CLIs",
    "encrypted-file": "Encrypted secret files in projects",
    "api-client": "API clients and developer tool exports",
    "server-client": "FTP, SSH and database clients",
    "keychain-tool": "Tools that keep secrets in the login keychain"
  },
  "formats": [
    {"id": "apple-csv", "swift": "appleCSV", "app": "Apple Passwords and Safari", "family": "password-manager", "tier": 1, "route": "file", "status": "built", "phase": "I1",
     "detect": {"csvHeader": [["Title", "URL", "Username", "Password", "Notes", "OTPAuth"], ["Title", "URL", "Username", "Password", "Notes"]]},
     "parser": "csv-map", "map": {"title": "title", "url": "url", "username": "username", "password": "password", "notes": "notes", "otp": "otpauth"},
     "fixtures": ["apple-csv"]},

    {"id": "chrome-csv", "swift": "chromeCSV", "app": "Chrome, Edge, Brave, Arc, Opera, Vivaldi and Google Password Manager", "family": "browser", "tier": 1, "route": "file", "status": "built", "phase": "I1",
     "detect": {"csvHeader": [["name", "url", "username", "password", "note"], ["name", "url", "username", "password"]]},
     "parser": "csv-map", "map": {"url": "url", "username": "username", "password": "password", "notes": "note"},
     "fixtures": ["chrome-csv"], "note": "Google Password Manager (passwords.google.com) exports the same CSV."},

    {"id": "chromium-direct", "swift": "chromiumDirect", "app": "Chromium browsers, read in place", "family": "browser", "tier": 1, "route": "direct", "status": "built", "phase": "I1",
     "parser": "swift-only", "note": "Login Data SQLite plus the Safe Storage key; covered by Swift tests that encrypt with a test key. Section 16.4 adds browsers."},

    {"id": "firefox-csv", "swift": "firefoxCSV", "app": "Firefox, Zen, LibreWolf, Waterfox, Floorp", "family": "browser", "tier": 2, "route": "file", "status": "built", "phase": "I1",
     "detect": {"csvHeader": [["url", "username", "password", "httpRealm", "formActionOrigin", "guid", "timeCreated", "timeLastUsed", "timePasswordChanged"]]},
     "parser": "csv-map", "map": {"url": "url", "username": "username", "password": "password"},
     "skipUrl": {"prefix": "chrome://", "why": "Firefox's own logins"}, "fixtures": ["firefox-csv"]},

    {"id": "bitwarden-csv", "swift": "bitwardenCSV", "app": "Bitwarden", "family": "password-manager", "tier": 1, "route": "file", "status": "built", "phase": "I1",
     "detect": {"csvHeader": [["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"]]},
     "parser": "csv-map", "typeColumn": "type", "typeMap": {"login": "login", "note": "note"},
     "map": {"title": "name", "url": "login_uri", "username": "login_username", "password": "login_password", "otp": "login_totp", "notes": "notes", "folder": "folder"},
     "fixtures": ["bitwarden-csv"]},

    {"id": "bitwarden-json", "swift": "bitwardenJSON", "app": "Bitwarden, also Bitwarden Authenticator", "family": "password-manager", "tier": 1, "route": "file", "status": "built", "phase": "I1",
     "detect": {"json": {"keys": ["items"], "equals": {"encrypted": false}, "itemKeys": {"in": "items", "keys": ["type", "name"], "typeOf": {"type": "int"}}}},
     "parser": "bitwarden-json", "fixtures": ["bitwarden-json"],
     "note": "The reader also needs \"encrypted\": false and a numeric item type, so Enpass and Psono exports are not taken for it (section 15.2, fixed in the reader table)."},

    {"id": "bitwarden-encrypted", "app": "Bitwarden, password-protected export", "family": "password-manager", "tier": 1, "route": "file", "status": "built", "phase": "I1",
     "detect": {"json": {"keys": ["encrypted", "passwordProtected", "salt", "data"], "equals": {"encrypted": true, "passwordProtected": true}}},
     "parser": "swift-only", "fixtures": ["bitwarden-encrypted-marker"], "note": "Opened with the typed password in Swift (BitwardenEncrypted.swift); the corpus checks the sniff only."},

    {"id": "onepux", "swift": "onePUX", "app": "1Password (1PUX)", "family": "password-manager", "tier": 1, "route": "file", "status": "built", "phase": "I1",
     "detect": {"zipEntry": "export\\.data"}, "parser": "onepux", "fixtures": ["onepux"]},

    {"id": "onepassword-csv", "swift": "onePasswordCSV", "app": "1Password (CSV)", "family": "password-manager", "tier": 2, "route": "file", "status": "built", "phase": "I2a",
     "detect": {"csvHeader": [["Title", "Url", "Username", "Password", "OTPAuth", "Favorite", "Archived", "Tags", "Notes"]]},
     "parser": "csv-map", "map": {"title": "title", "url": "url", "username": "username", "password": "password", "otp": "otpauth", "notes": "notes", "folder": "tags"},
     "fixtures": ["onepassword-csv"], "verify": ["header and column order of a 1Password 8 CSV export"], "note": "Logins only; 1PUX is the better route and the panel says so."},

    {"id": "onepassword-op", "app": "1Password, through the op CLI", "family": "password-manager", "tier": 1, "route": "cli", "status": "planned", "phase": "I2",
     "detect": {"byRoute": "op item get ID --format json --reveal"}, "parser": "op-item", "fixtures": ["op-item-login", "op-item-api"],
     "verify": ["op item get --reveal output keys (fields[].purpose, type OTP, id credential)", "op Team ID for pinning"]},

    {"id": "onepassword-environment", "app": "1Password Environments", "family": "secret-manager", "tier": 1, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"byRoute": "op environment read ID (beta), or a mounted .env that is a named pipe"}, "parser": "dotenv", "fixtures": ["op-environment"],
     "verify": ["op environment read prints KEY=VALUE lines (beta, CLI 2.33.0-beta.02 or later per a third-party post)"],
     "note": "A mounted .env is a FIFO: read it once, never stat its size, never copy it."},

    {"id": "onepif", "app": "1Password 7 and older (1PIF)", "family": "password-manager", "tier": 4, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"textContains": ["^\\*\\*\\*5642bee8-a5ff-11dc-8314-0800200c9a66\\*\\*\\*$"]}, "parser": "onepif", "fixtures": ["onepif"]},

    {"id": "lastpass-csv", "app": "LastPass", "family": "password-manager", "tier": 2, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"csvHeader": [["url", "username", "password", "totp", "extra", "name", "grouping", "fav"], ["url", "username", "password", "extra", "name", "grouping", "fav"]]},
     "parser": "csv-map", "noteRow": {"column": "url", "equals": "http://sn"}, "folderNone": "(none)", "folderSep": "\\",
     "map": {"title": "name", "url": "url", "username": "username", "password": "password", "otp": "totp", "notes": "extra", "folder": "grouping"},
     "fixtures": ["lastpass-csv"], "verify": ["export steps in the web vault and in the browser extension"],
     "next": "NoteType: Credit Card, Address and other typed notes become cards and identities (section 16.5)."},

    {"id": "dashlane-zip", "app": "Dashlane", "family": "password-manager", "tier": 2, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"zipEntry": "credentials\\.csv"}, "parser": "dashlane-zip", "fixtures": ["dash-lane-zip"],
     "verify": ["names of the CSV files inside the ZIP", "otpSecret or otpUrl column on current exports"]},

    {"id": "dashlane-credentials-csv", "app": "Dashlane, one CSV from the ZIP", "family": "password-manager", "tier": 3, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"csvHeaderAll": ["username", "username2", "username3", "title", "password", "note", "url", "category"]},
     "parser": "csv-map", "map": {"title": "title", "url": "url", "username": "username", "password": "password", "notes": "note", "otp": ["otpurl", "otpsecret"], "folder": "category"},
     "custom": {"Username 2": "username2", "Username 3": "username3"},
     "fixtures": ["dash-lane-credentials"]},

    {"id": "nordpass-csv", "app": "NordPass", "family": "password-manager", "tier": 2, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"csvHeaderAll": ["name", "url", "username", "password", "note", "cardholdername", "cardnumber", "cvc", "type"]},
     "parser": "csv-map", "typeColumn": "type", "typeMap": {"password": "login", "note": "note"},
     "map": {"title": "name", "url": "url", "moreUrls": "additional_urls", "username": "username", "password": "password", "notes": "note", "folder": "folder"},
     "fixtures": ["nordpass-csv"], "verify": ["column order", "credit_card and identity rows (section 16.5)"]},

    {"id": "keeper-json", "app": "Keeper", "family": "password-manager", "tier": 2, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"json": {"keys": ["records"], "itemKeys": {"in": "records", "keys": ["title"]}}}, "parser": "keeper-json", "fixtures": ["keeper-json"],
     "verify": ["custom_fields key names for one-time codes ($oneTimeCode or TFC:Keeper)", "export needs Keeper's web vault or Commander"]},

    {"id": "keeper-csv", "app": "Keeper, CSV without a header", "family": "password-manager", "tier": 4, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"byChoice": "the user picks Keeper; the file has no header row"}, "parser": "keeper-csv", "fixtures": ["keeper-csv"]},

    {"id": "proton-pass-json", "swift": "protonPassJSON", "app": "Proton Pass", "family": "password-manager", "tier": 2, "route": "file", "status": "built", "phase": "I2a",
     "detect": {"json": {"keys": ["vaults", "version"], "equals": {"encrypted": false}}}, "parser": "proton-json", "fixtures": ["proton-vault-json"]},

    {"id": "proton-pass-zip", "app": "Proton Pass, ZIP", "family": "password-manager", "tier": 2, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"zipEntry": "(?:.*/)?data\\.json"}, "parser": "proton-json", "fixtures": ["proton-vault-zip"],
     "verify": ["folder name inside the ZIP", "PGP-encrypted variant (SKESK plus SEIPD) opened with the typed passphrase"]},

    {"id": "roboform-csv", "app": "RoboForm", "family": "password-manager", "tier": 3, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"csvHeaderAll": ["Name", "Url", "MatchUrl", "Login", "Pwd", "Note", "Folder"]},
     "parser": "csv-map", "folderStrip": "^/", "map": {"title": "name", "url": "url", "username": "login", "password": "pwd", "notes": "note", "folder": "folder"},
     "fixtures": ["roboform-csv"], "next": "RfFieldsV2 holds extra form fields: custom fields (section 16.5)."},

    {"id": "enpass-json", "app": "Enpass", "family": "password-manager", "tier": 3, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"json": {"keys": ["items"], "itemKeys": {"in": "items", "keys": ["template_type", "uuid", "title"]}}}, "parser": "enpass-json", "fixtures": ["enpass-json"]},

    {"id": "keepass-kdbx", "app": "KeePassXC, KeePass, MacPass, Strongbox, KeePassium", "family": "password-manager", "tier": 2, "route": "direct", "status": "planned", "phase": "I2",
     "detect": {"magic": "03d9a29a67fb4bb5"}, "parser": "swift-only",
     "note": "Encrypted; Swift tests write KDBX 4 with a test password (section 19.3). The corpus checks the sniff only.", "fixtures": ["kdbx-marker"]},

    {"id": "keepass-xml", "app": "KeePass 2 XML", "family": "password-manager", "tier": 3, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"xmlRoot": "KeePassFile", "xmlHas": ["Root"]}, "parser": "keepass-xml", "fixtures": ["keepass-xml"]},

    {"id": "keepassxc-csv", "swift": "keepassxcCSV", "app": "KeePassXC CSV", "family": "password-manager", "tier": 3, "route": "file", "status": "built", "phase": "I2a",
     "detect": {"csvHeaderAll": ["Group", "Title", "Username", "Password", "URL", "Notes"]},
     "parser": "csv-map", "folderStrip": "^Root/?", "map": {"title": "title", "url": "url", "username": "username", "password": "password", "notes": "notes", "otp": "totp", "folder": "group"},
     "fixtures": ["keepassxc-csv"], "verify": ["full header of KeePassXC 2.7 and 2.8 CSV exports"]},

    {"id": "zoho-vault-csv", "app": "Zoho Vault", "family": "password-manager", "tier": 3, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"csvHeaderAll": ["Password Name", "Password URL", "SecretData"]},
     "parser": "csv-map", "kvColumns": ["secretdata", "customdata"], "map": {"title": "password name", "url": "password url", "notes": "notes", "otp": "totp", "folder": "folder name"},
     "fixtures": ["zoho-vault-csv"]},

    {"id": "psono-json", "app": "Psono", "family": "password-manager", "tier": 4, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"json": {"keys": ["items"], "itemKeys": {"in": "items", "keys": ["type", "name"], "typeOf": {"type": "str"}}}},
     "parser": "psono-json", "fixtures": ["psono-json"]},

    {"id": "safeincloud-xml", "app": "SafeInCloud", "family": "password-manager", "tier": 4, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"xmlRoot": "database", "xmlHas": ["card"]}, "parser": "safeincloud-xml", "fixtures": ["safeincloud-xml"]},

    {"id": "pwsafe-xml", "app": "Password Safe and pwSafe (Mac)", "family": "password-manager", "tier": 4, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"xmlRoot": "passwordsafe"}, "parser": "pwsafe-xml", "fixtures": ["pwsafe-xml"]},

    {"id": "kaspersky-txt", "app": "Kaspersky Password Manager", "family": "password-manager", "tier": 4, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"textContains": ["^(Websites|Applications|Notes)$", "^---$"]}, "parser": "kaspersky-txt", "fixtures": ["kaspersky-txt"]},

    {"id": "msecure-csv", "app": "mSecure", "family": "password-manager", "tier": 4, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"byChoice": "the user picks mSecure; the file has no header row"}, "parser": "msecure-csv", "fixtures": ["msecure-csv"]},

    {"id": "avira-csv", "app": "Avira Password Manager", "family": "password-manager", "tier": 4, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"csvHeaderAll": ["name", "website", "username", "secondary_username", "password"]},
     "parser": "csv-map", "map": {"title": "name", "url": "website", "username": ["username", "secondary_username"], "password": "password"},
     "fixtures": ["avira-csv"]},

    {"id": "codebook-csv", "app": "Codebook", "family": "password-manager", "tier": 4, "route": "file", "status": "planned", "phase": "I2",
     "detect": {"csvHeaderAll": ["Entry", "Category", "Username", "Password", "Website"]},
     "parser": "csv-map", "map": {"title": "entry", "url": "website", "username": ["username", "email"], "password": "password", "otp": "totp", "notes": "note", "folder": "category"},
     "fixtures": ["codebook-csv"]},

    {"id": "generic-csv", "swift": "genericCSV", "app": "Any other app's CSV", "family": "password-manager", "tier": 1, "route": "file", "status": "built", "phase": "I1",
     "detect": {"byChoice": "no other rule matched and a column looks like passwords (ImportColumn.autoMap)"}, "parser": "csv-map",
     "map": {"title": "naziv", "url": "sajt", "username": "korisnik", "password": "lozinka", "notes": "napomena"},
     "fixtures": ["generic-csv-serbian"]},

    {"id": "gauth-migration", "app": "Google Authenticator (transfer QR)", "family": "authenticator", "tier": 2, "route": "qr", "status": "planned", "phase": "I4",
     "detect": {"textLine": "^otpauth-migration://offline\\?data="}, "parser": "gauth-migration", "fixtures": ["gauth-migration"],
     "note": "The QR comes from an image the user drops or Continuity Camera; Vision reads it in our process (section 16.1)."},

    {"id": "otpauth-list", "app": "Ente Auth, and any app that exports otpauth:// lines", "family": "authenticator", "tier": 3, "route": "file", "status": "planned", "phase": "I4",
     "detect": {"textLine": "^otpauth://(totp|hotp)/"}, "parser": "otpauth-list", "fixtures": ["otpauth-list"]},

    {"id": "twofas-json", "app": "2FAS", "family": "authenticator", "tier": 3, "route": "file", "status": "planned", "phase": "I4",
     "detect": {"json": {"keys": ["services", "schemaVersion"]}}, "parser": "twofas", "fixtures": ["twofas-json"],
     "verify": ["schemaVersion of current exports; servicesEncrypted when a backup password is set"]},

    {"id": "aegis-json", "app": "Aegis", "family": "authenticator", "tier": 3, "route": "file", "status": "planned", "phase": "I4",
     "detect": {"json": {"keys": ["version", "header", "db"]}}, "parser": "aegis", "fixtures": ["aegis-json", "aegis-encrypted-marker"],
     "note": "Encrypted vaults: scrypt plus AES-256-GCM with the typed password (section 16.1)."},

    {"id": "doppler-json", "app": "Doppler", "family": "secret-manager", "tier": 2, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"byRoute": "doppler secrets download --no-file --format json --project P --config C"}, "parser": "flat-map",
     "skipNames": ["DOPPLER_PROJECT", "DOPPLER_CONFIG", "DOPPLER_ENVIRONMENT"], "fixtures": ["doppler-json"]},

    {"id": "infisical-json", "app": "Infisical", "family": "secret-manager", "tier": 3, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"byRoute": "infisical export --format=json --env E --path P"}, "parser": "infisical", "fixtures": ["infisical-json"],
     "verify": ["infisical export writes JSON to stdout by default, and its keys (key, value)"]},

    {"id": "vault-kv-json", "app": "HashiCorp Vault and OpenBao (KV v1 and v2)", "family": "secret-manager", "tier": 3, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"byRoute": "vault kv get -format=json PATH"}, "parser": "vault-kv", "fixtures": ["vault-kv2-json", "vault-kv1-json"]},

    {"id": "aws-secretsmanager-json", "app": "AWS Secrets Manager", "family": "secret-manager", "tier": 2, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"byRoute": "aws secretsmanager get-secret-value --secret-id ID --output json"}, "parser": "aws-sm", "fixtures": ["aws-sm-json", "aws-sm-plain"]},

    {"id": "aws-ssm-json", "app": "AWS Systems Manager Parameter Store", "family": "secret-manager", "tier": 3, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"byRoute": "aws ssm get-parameters-by-path --path P --recursive --with-decryption --output json"}, "parser": "aws-ssm", "fixtures": ["aws-ssm-json"]},

    {"id": "gcp-secret-raw", "app": "Google Cloud Secret Manager", "family": "secret-manager", "tier": 3, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"byRoute": "gcloud secrets versions access latest --secret NAME (raw bytes; the name comes from gcloud secrets list --format=json)"}, "parser": "swift-only",
     "note": "One secret per call, value is the whole stdout; no corpus parser needed."},

    {"id": "azure-keyvault-json", "app": "Azure Key Vault", "family": "secret-manager", "tier": 4, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"byRoute": "az keyvault secret show --vault-name V --name N -o json"}, "parser": "azure-kv", "fixtures": ["azure-kv-json"]},

    {"id": "bws-json", "app": "Bitwarden Secrets Manager", "family": "secret-manager", "tier": 3, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"byRoute": "bws secret list PROJECT_ID --output json"}, "parser": "bws", "fixtures": ["bws-json"]},

    {"id": "heroku-config-json", "app": "Heroku config vars", "family": "secret-manager", "tier": 4, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"byRoute": "heroku config --json --app APP"}, "parser": "flat-map", "fixtures": ["heroku-config-json"]},

    {"id": "pass-entry", "app": "pass and gopass", "family": "secret-manager", "tier": 3, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"byRoute": "pass show NAME, or gopass show -o NAME, one entry at a time through the user's gpg-agent"}, "parser": "pass-entry", "fixtures": ["pass-entry"]},

    {"id": "dotenv", "app": ".env files", "family": "encrypted-file", "tier": 1, "route": "file", "status": "built", "phase": "exists",
     "detect": {"byChoice": "hushporter import FILE (main.swift importFiles); the scanner finds them on its own"}, "parser": "dotenv", "fixtures": []},

    {"id": "sops-file", "app": "SOPS-encrypted YAML, JSON or .env", "family": "encrypted-file", "tier": 3, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"textContains": ["(?m)^sops:\\s*$|\"sops\"\\s*:\\s*\\{", "(?m)^\\s+mac:|\"mac\"\\s*:", "lastmodified"]}, "parser": "encrypted-marker", "fixtures": ["sops-yaml"],
     "note": "Recognised, then opened with sops decrypt FILE through the user's own keys; the result goes to the dotenv, JSON or YAML key reader."},

    {"id": "dotenvx-file", "app": "dotenvx-encrypted .env", "family": "encrypted-file", "tier": 3, "route": "cli", "status": "planned", "phase": "I5",
     "detect": {"textContains": ["(?m)^#?\\s*DOTENV_PUBLIC_KEY", "=\\s*\"?encrypted:"]}, "parser": "encrypted-marker", "fixtures": ["dotenvx-env"],
     "verify": ["dotenvx decrypt --stdout, or dotenvx get --format json, with .env.keys beside the file"]},

    {"id": "postman-environment", "app": "Postman environment or globals", "family": "api-client", "tier": 2, "route": "file", "status": "planned", "phase": "I6",
     "detect": {"json": {"keys": ["values", "_postman_variable_scope"]}}, "parser": "postman-env", "fixtures": ["postman-env"]},

    {"id": "postman-collection", "app": "Postman collection v2.1", "family": "api-client", "tier": 2, "route": "file", "status": "planned", "phase": "I6",
     "detect": {"json": {"keys": ["info.schema", "item"], "matches": {"info.schema": "schema\\.getpostman\\.com/json/collection/v2"}}}, "parser": "postman-collection", "fixtures": ["postman-collection"]},

    {"id": "insomnia-v4", "app": "Insomnia export v4", "family": "api-client", "tier": 3, "route": "file", "status": "planned", "phase": "I6",
     "detect": {"json": {"keys": ["resources", "__export_format"], "equals": {"_type": "export"}}}, "parser": "insomnia", "fixtures": ["insomnia-v4"],
     "verify": ["Insomnia v5 YAML export (type: collection.insomnia.rest/5.0) keys"]},

    {"id": "bruno-env", "app": "Bruno environment (.bru)", "family": "api-client", "tier": 3, "route": "file", "status": "planned", "phase": "I6",
     "detect": {"textContains": ["(?m)^vars\\s*\\{\\s*$"]}, "parser": "bruno-env", "fixtures": ["bruno-env"],
     "note": "Values listed under vars:secret live in Bruno's own store, not in the file: counted, never guessed."},

    {"id": "jetbrains-http-env", "app": "JetBrains HTTP Client private env", "family": "api-client", "tier": 4, "route": "file", "status": "planned", "phase": "I6",
     "detect": {"byChoice": "file name http-client.private.env.json"}, "parser": "flat-map", "nested": true, "fixtures": ["jetbrains-http-env"]},

    {"id": "k8s-secret", "app": "Kubernetes Secret manifest", "family": "api-client", "tier": 3, "route": "file", "status": "planned", "phase": "I6",
     "detect": {"yaml": {"equals": {"kind": "Secret"}, "keys": ["apiVersion"]}}, "parser": "k8s-secret", "fixtures": ["k8s-secret"]},

    {"id": "filezilla-xml", "app": "FileZilla sites", "family": "server-client", "tier": 3, "route": "direct", "status": "planned", "phase": "I6",
     "detect": {"xmlRoot": "FileZilla3"}, "parser": "filezilla", "fixtures": ["filezilla-xml"],
     "verify": ["~/.config/filezilla/sitemanager.xml and recentservers.xml on macOS"]},

    {"id": "dbeaver-credentials", "app": "DBeaver", "family": "server-client", "tier": 3, "route": "direct", "status": "planned", "phase": "I6",
     "parser": "swift-only", "note": "credentials-config.json is AES-128-CBC under a fixed key every DBeaver install shares (section 16.3); Swift tests encrypt a fake file the same way."},

    {"id": "envchain", "app": "envchain", "family": "keychain-tool", "tier": 3, "route": "keychain", "status": "planned", "phase": "I6",
     "parser": "swift-only", "note": "Generic passwords with service envchain-NAMESPACE and the variable as account [verify]; one system prompt per item."},

    {"id": "authy", "app": "Twilio Authy", "family": "authenticator", "tier": 2, "route": "file", "status": "cannot", "note": "No export. Codes must be moved one by one: turn 2FA off and on at each site."},
    {"id": "ms-authenticator", "app": "Microsoft Authenticator", "family": "authenticator", "tier": 2, "route": "file", "status": "cannot", "note": "No export of codes."},
    {"id": "github-actions-secrets", "app": "GitHub Actions secrets", "family": "secret-manager", "tier": 2, "route": "cli", "status": "cannot", "note": "Write-only by design."},
    {"id": "cloudflare-secrets", "app": "Cloudflare Workers secrets", "family": "secret-manager", "tier": 2, "route": "cli", "status": "cannot", "note": "Write-only by design."},
    {"id": "fly-secrets", "app": "Fly.io secrets", "family": "secret-manager", "tier": 4, "route": "cli", "status": "cannot", "note": "fly secrets list shows digests only."},
    {"id": "google-passkeys", "app": "Passkeys in Google Password Manager", "family": "browser", "tier": 2, "route": "file", "status": "cannot", "note": "Not exportable today."}
  ]
}
"""#
}
