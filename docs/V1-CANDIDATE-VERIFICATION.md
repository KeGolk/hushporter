# Hushporter private candidate verification

On December 10, 2026 the integrated private candidate was `ab9242065a48735c444aadb200b474aa16d76a10`, tree `1704b111f82deda34386454b253ce92e8b66e5a7`. It is based on rc.6 `602cfdf`. Its three Swift product source directories match the tested application revision `fb1d7e231773b862d3413965ff7873590a430b46`. Subsequent changes updated the PostgreSQL test fixture, standards and release documentation, protocol reference implementations and conformance tests. The official sync matched 108 source blobs and modes in Stand-in `2b55f8ac25eeaeeaca5989411aef35d499b5bf77`. [Private candidate](https://github.com/KeGolk/hushporter/commit/ab9242065a48735c444aadb200b474aa16d76a10) · [Protocol source](https://github.com/KeGolk/stand-in/commit/2b55f8ac25eeaeeaca5989411aef35d499b5bf77)

## Tests and measured source coverage

| Tested module | Passing tests in its package | Lines exercised | Functions exercised |
| --- | ---: | ---: | ---: |
| VaultCore | 781 | 11,466 / 12,263 (93.50%) | 2,835 / 3,186 (88.98%) |
| GateCore | 265 | 3,823 / 4,668 (81.90%) | 906 / 1,145 (79.13%) |
| MCPCore | 27 | 443 / 475 (93.26%) | 75 / 98 (76.53%) |

All 1,073 tests passed. Native coverage used 764 tests under an outer Mac sandbox and 17 original tests with temporary homes, memory-backed keys or the debug helper’s own sandbox. The first all-in-one run on the preceding tree failed those 17 tests. The helper calls macOS sandbox initialization itself and one process-inspection test checks PID 1. Both original receipts are retained. Counts cover test functions. Percentages use executable Swift source lines in the named modules. CLI entry points, UI, and real Keychain integration have separate verification requirements.

The largest remaining line gaps are 310 in GateCore’s PostgresGate.swift, 222 in VaultCore’s ApproverListener.swift and 200 in GateCore’s Server.swift. Gate integration tests may also execute linked VaultCore code. The VaultCore percentage above uses only its own package run.

## Stand-in conformance on the integration build

The synced upstream harness ran against the exact integration candidate’s Swift debug binaries on macOS. HTTP passed 60/60, MCP passed 8/8 and CLI passed 10/10. The MCP binding exercised modern discovery on a fresh stream and legacy initialization. All three processes exited zero. Every leak scan reported zero hits and detected its positive control. The HTTP scan covered 2,070 agent views and 80 receipt/output files. The MCP scan covered 44 lines and the CLI scan covered 308 agent views plus receipts.

## Release checks

On the same tree, eight repository checks passed in isolated state. They covered the CycloneDX SBOM and vendored hashes, checksum generation including its changed-byte control, the security contact and expiry, import format catalog and fixtures, scanner fixtures and generated code, askpass script rules and their positive control, and the generated localization catalog.

The exact candidate also passed the MCP parent lifecycle (three checks), broker-disconnect locking (eight), single gate per state folder (six) and fake Cloudflare response/leak checks (four). The synthetic recovery rehearsal passed all 37 checks, including a wrong passphrase, an unrelated vault, an applied restore, five planted output/backup values and the positive control. The approved localized UI passed 26 tests and all 12 rerendered samples matched the approved pixels. [Approved P23 draft](https://github.com/KeGolk/hushporter/pull/123)

## User-visible fixes

- A legacy notification approval marked always-ask now requires a fresh decision. Three failing fixtures passed after the fix. [Approval draft](https://github.com/KeGolk/hushporter/pull/118)
- Hidden fields marked as usernames previously entered the searchable item projection. Older signed indexes now rebuild from encrypted items. A separate probe verified all 15 item types, zero planted hits across 4,941 artifacts and a detected positive control. [Item index draft](https://github.com/KeGolk/hushporter/pull/119)
- A repeated item update could leave a file behind after rejecting a batch and prevent a retry. Duplicate updates and update/delete conflicts now fail before durable writes. The regression checks the original items, unchanged counter, retry and reopen. [Store draft](https://github.com/KeGolk/hushporter/pull/121)

- Search now recovers from an interrupted commit that leaves a valid older encrypted cache. The original fixture failed before the repair. A separate 15-type projection and 4,940-file planted check passed. [Cache recovery](https://github.com/KeGolk/hushporter/pull/125)
- Restoring an edited item now preserves the ciphertext of an unchanged attachment. Conflicting contents are rejected before key or store writes. The 46-test fixture run included duplicate inputs, repeat restores and crash recovery. [Attachment restore](https://github.com/KeGolk/hushporter/pull/126)

- Client setup now preserves JSON with comments and adjacent TOML tables and explicitly rejects a changed input or unsupported structure. The topic passed 36 tests and four synthetic commands. [Client configuration](https://github.com/KeGolk/hushporter/pull/127)

Debug package testing uses fabricated items and disposable state. Final acceptance requires the signed and notarized distribution, clean install and update, an attended production approval and recovery rehearsal, independent review and owner approval. The full release baseline also invokes the installed broker. The repository still requires an attended release CI run. Cross-process writer correctness remains unverified. Automatic approval review rejected the proposed runtime writer-race investigation before execution. The review identified the proposed workflow for reproducing a potential security flaw. [Roadmap review](https://github.com/KeGolk/hushporter/pull/120)


## Real client configuration

Using empty private home directories, the installed Codex 0.174.0-alpha and Claude Code 2.1.330 clients each added the candidate MCP entry, returned the exact local executable path and removed it. Each returned an expected error when asked to read the removed entry. Cursor Agent 2026.10.22-27dcf5f read its own disposable JSON and listed Hushporter. These checks covered client registration and discovery. They used no account authentication or live vault.

## Performance and build evidence

The original Swift scrub benchmark produced 15 series over five local optimized runs with 50 synthetic keys. Median scrubber construction took 7.46 ms and the 4 MiB one-line JSON test with shape recognition reached 99.3 MB/s. Four complete runs met every internal timing limit. One exceeded a timing limit. The slowest 4 MiB percent-decoding sample was 0.8 MB/s against a three-second budget. These measurements were taken under active workstation load. A fresh-machine signed-release benchmark remains open.

The optimized broker, import helper, gate and MCP server all ran on the M5 Max as native arm64 and translated x86-64. Both brokers reported `0.5.0-rc.5`. On each architecture the import helper returned its expected status 70 on empty input, the gate displayed its help text, and the MCP server answered all three ordinary JSON-RPC requests. Four arm64 signatures passed ad hoc verification. The Intel binaries were unsigned. The reported minimum deployment target was macOS 15. Physical Intel Macs and macOS 26 remain unverified.

## PostgreSQL on macOS

The original plain query passed. Direct TLS failed before the certificate verification callback with OSStatus −9859. LibreSSL 3.3.6 generated an EC key with explicit field parameters. The same fixture generated with the named P-256 curve passed both direct Network.framework probes. The unchanged gate then passed both ordinary SCRAM-authenticated queries. PostgreSQL confirmed encryption for the TLS session. The verified-libpq controls passed with both certificates. The integrated fixture passed both PostgreSQL queries and both password-refusal checks. [PostgreSQL test correction](https://github.com/KeGolk/hushporter/pull/128)

## Client and SDK fixtures

Both optimized MCP programs also handled fresh modern discovery, metadata listing for both fixture keys and a real `http_request` tool call through the debug gate. The loopback service validated the substituted synthetic header for each call. Both returned HTTP 200 and zero planted values appeared in their replies.

The installed Claude Code plugin runner passed all 37 synthetic plugin tests. All ten debug CLI help checks passed. OpenAI Python 2.29.0 and Anthropic Python 0.86.0 each completed a models-list operation with a handle issued by the candidate debug gate. A loopback fixture received the expected synthetic header for each SDK, and both clients parsed the returned model ID. All five output and state files had zero synthetic-value hits. These checks used installed clients, disposable homes and a local fixture. Live provider billing, identity and authorization still require a separate acceptance run.

## Executable size and startup

| Program | arm64 bytes | Intel bytes |
| --- | ---: | ---: |
| hushporter | 14,780,072 | 15,059,784 |
| hushporter-import-helper | 7,056,856 | 7,204,008 |
| hushporter-gate | 8,406,608 | 8,637,928 |
| hushporter-mcp | 312,320 | 308,352 |

Warm broker `--version` startup on this Mac used five batches of 20 executions per architecture. Every run verified the version and exit status. arm64 median 11.24 ms (p95 13.15 ms), x86_64 median 22.41 ms (p95 25.03 ms). Both met the repository’s 40 ms warm-median target under current machine load. The x86-64 numbers include Rosetta translation. This benchmark measures broker command startup. A clean install, reboot-cold GUI launch and the one-hour quiet-host memory run have their own acceptance criteria.

## Platform and release scope

Stand-in Node and Go passed modern MCP discovery and all eight MCP binding cases on macOS, a physical Windows 11 x64 desktop and Alpine on a physical HP t640. The HP also ran host-native Debian Go tests and the rootless container transports. The Windows Go native program-run fixture retained two failures, and the HP Go HTTP timing case failed in the full run before passing an isolated repeat. The macOS Swift app has separate platform and packaging requirements. See the handoff for individual results, the offline VM and the skipped checks. [Stand-in compatibility](https://github.com/KeGolk/stand-in/pull/13) · [Handoff](https://github.com/KeGolk/hushporter/pull/108)

Across physical Windows and HP, Stand-in completed 80 warm-ups and all 400 timed HTTP and MCP calls. The fixed 2 KiB work used 50 timed requests per implementation, transport and host. Native Windows Go p95 was 0.477 ms for HTTP and 0.602 ms for MCP. Native Debian Go p95 was 1.034 ms and 0.959 ms. The highest p95 was 29.253 ms for Node MCP in the one-CPU Alpine container. Every measured response passed payload and synthetic-header checks. These are loopback timings for this workload.

For Hushporter’s own Linux Go code, 15 of 16 original test functions passed on the HP. The remaining end-to-end test invokes a Linux Go compiler to build its command. No compiler was present on the HP, the offline VM or the 19 checked container images. Supplying the already compiled, checksummed command to the same test function passed on rc.6 and the integrated candidate. The source archives for its two locked dependencies were verified against all four entries in `cross/go.sum`. Linux-targeted vet and offline compilation passed. The mini PC exercised test vault creation, unlock, ordinary traffic, synthetic receipts, planted checks and their positive control. The GUI, installed service and real credentials are outside that result.

Ivan selected FSL-1.1-ALv2 for the application. License draft #75 still lists upstream Stand-in notice integration and legal review of the transition and contributor agreement. The private candidate currently ships Apache-2.0 metadata. [License draft](https://github.com/KeGolk/hushporter/pull/75) · [Stand-in notice](https://github.com/KeGolk/stand-in/pull/1)

Private 1.0 requires the accepted release-license text, Developer ID signing and notarization, clean install, upgrade and rollback, attended approval and recovery, independent review and maintainer sign-off. The repository still identifies the product as `0.5.0-rc.5`. The commercial offer and public launch still need owner acceptance. [Release readiness](https://github.com/KeGolk/hushporter/pull/120) · [License change](https://github.com/KeGolk/hushporter/pull/75)

## Additional release regressions

A normal backup and restore exercise covered every one of the 15 item types and all 15 field kinds. Reopening the restored store preserved 30 history entries and 15 attachments. A repeated restore wrote nothing. The synthetic-marker scan found zero matches in 65 durable files and the positive control matched. This test is an independently reviewable topic stacked on the restore fix. [All-item recovery](https://github.com/KeGolk/hushporter/pull/131)

The SBOM generator previously named Apache-2.0 on its seven first-party entries even when the plugin manifest changed. The private correction preserves the exact current SBOM. Using the proposed FSL manifest produced a named license compatible with the pinned CycloneDX 1.6 schema. The existing MIT and other third-party records kept their own terms. [SBOM correction](https://github.com/KeGolk/hushporter/pull/132)
