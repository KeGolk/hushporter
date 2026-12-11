# Benchmarks

How fast Hushporter is, how much memory and CPU it uses, and where the time goes. The numbers below are the
0.5.0-rc.4 baseline. Every later release is measured with the same script and held to the ceilings in
`scripts/bench/ceilings.json`.

- Raw result: `scripts/bench/baseline-0.5.0-rc.4.json` (every run, not only the medians).
- Script: `scripts/bench/baseline`, with `scripts/bench/handover.swift` and `scripts/bench/scrub.swift`.
- The older `scripts/bench/run` stays the quick before-and-after check for one change (MAINTENANCE lesson 10).

## The machine and the build

| | |
|---|---|
| Date | 2026-12-09 |
| Mac | Apple M5 Max, 18 cores, 128 GB, macOS 27.2.1, on power |
| Load | load average about 8 for the whole run (another session's GPU job and two busy apps were running) |
| Installed build | 0.5.0-rc.4, code hash 2180262aa110e41e790b3b54760899c4e7c5a271 |
| Source | cb42a82 (main, the rc.4 release), no local changes |
| Runs | 5, each number is the median, with the lowest and highest run in brackets |

Two builds are measured, and each number says which one it comes from.

1. **The installed build** in `/usr/local/libexec/hushporter`: file sizes, start times, and the memory, CPU and
   wakeups of the menu bar app, broker and gate that were already running.
2. **An optimised build of the same source** (`swift build -c release -Xswiftc -DDEBUG`): the gate, spawn and
   approval numbers. It uses the same optimiser as the installed build. `-DDEBUG` adds the test upstream, which sends
   the gate's requests to a local server instead of the internet, so the numbers measure the gate and not the
   network. The build lives in `~/.cache/hushporter-repo/bench-opt`, which install.sh never reads.

All keys are made-up random values named `BENCH_KEY_n`. No vault item, no Touch ID, no network.

## Results

### Gate, request latency

One keep-alive client connection, requests one after another, 1,000 per run (300 for 1 MB), against a local
upstream. "Direct" is the same request straight to the upstream, without the gate. The gate holds 50 keys.

| Request | Direct p50 | Gate p50 | Gate p95 | Gate p99 |
|---|---|---|---|---|
| GET, small JSON | 0.12 ms | 2.58 ms (2.01 to 2.72) | 3.47 ms | 3.91 ms |
| POST, 1 KB JSON | 0.12 ms | 3.10 ms (2.77 to 3.51) | 3.98 ms | 4.59 ms |
| GET, 1 MB, scrubbed | 0.23 ms | 11.5 ms (11.4 to 11.7) | 12.7 ms | 14.0 ms |

The gate adds about 2.5 ms to a small request and about 11 ms to a 1 MB response (the scrub of 1 MB is part of it).

### Gate, throughput

Small GETs, one keep-alive connection per client process, 10,000 requests per run.

| Connections | Direct | Gate | Gate CPU per 10,000 requests | Gate peak RSS |
|---|---|---|---|---|
| 1 | 8,709/s | 344/s (334 to 346) | 31.0 s | 88 MB |
| 8 | 12,993/s | 596/s (546 to 721) | 29.9 s | 130 MB |
| 32 | 12,873/s | 807/s (715 to 862) | 24.6 s | 144 MB |

"Direct" is the ceiling of the test harness (a Python server), not of the gate. It is 15 to 25 times the gate's rate,
so the harness is not what limits the gate.

### Gate, memory and CPU over time

| | |
|---|---|
| Start to ready (manifest written) | 46 ms |
| Idle after start | 5.5 MB footprint, 14 MB RSS, 0.0% CPU |
| 10 minutes at 300 requests a second (180,008 requests) | 0 failed |
| Footprint during those 10 minutes | 85 MB at the start, 40 to 49 MB from minute 2 to the end, 42 MB after 5 s idle |
| RSS during those 10 minutes | 144 MB at the start, 211 MB at the end, 213 MB after 5 s idle |
| CPU per 10,000 requests in the soak | 25.1 s |
| Exit on SIGTERM | 143, within 1 s |

Footprint is the memory macOS counts against the process under memory pressure (Activity Monitor's "Memory"). It
stayed flat, so the soak shows no leak. RSS also counts pages the process no longer owns alone and that the system can
take back; it grew by about 7 MB a minute and had not levelled off at 10 minutes. See finding 3.

### Approval to first request

A key that asks before each use; a stub approver on loopback allows at once (no Touch ID). 50 requests.

| | p50 | p95 | p99 |
|---|---|---|---|
| Approver's answer sent, until the upstream gets the request | 1.19 ms | 1.66 ms | 4.16 ms |
| The whole held request, as the client sees it | 7.31 ms | 8.86 ms | 13.9 ms |

In real use the person's Touch ID takes seconds; the gate's own part is about 1 ms.

### The installed processes at rest

30 s idle window. Wakeups come from the kernel's own counters (`proc_pid_rusage`). `top`'s IDLEW column read 0 even
for a process that wakes 100 times a second, so it is not used. A 100 Hz sleeper runs alongside as the control.

| Process | Footprint | RSS | CPU | Wakeups a second |
|---|---|---|---|---|
| Menu bar app | 73 MB | 85 MB | 0.03% | 0.43 |
| Broker (`hushporter gate`) | 33 MB | 90 MB | 0.03% | 0.53 |
| Gate (4 keys) | 8.6 MB | 18 MB | 0.0% | 0.03 |
| Control: a 100 Hz sleeper | 8.2 MB | 12 MB | 0.13% | 83.6 |

### Start times (installed build)

| | Median | Range |
|---|---|---|
| `hushporter --version`, warm (p50 of 20) | 17.6 ms | 17.1 to 19.0 |
| `hushporter status`, warm (p50 of 20) | 63.4 ms | 57.8 to 65.8 |
| `hushporter --version`, cold | 178 ms | 158 to 301 |
| `hushporter status`, cold | 220 ms | 206 to 230 |

"Cold" is the first start of a new copy of the signed binary: the kernel checks its code signature and dyld builds
its launch closure again. A cold start after a reboot also reads the file from disk, which a script cannot force
without root.

### Starting a program through Hushporter (`run`)

The spawn path of `hushporter run`: code hash, suspended start, check of the loaded code hash, then resume. Timed with
the optimised build's `check --test-spawn`, p50 of 10 per run.

| Program | Direct | Through the spawn path | Added |
|---|---|---|---|
| `/usr/bin/true` | 4.0 ms | 20.1 ms | 15.8 ms |
| Claude Code, 346 MB, `--version` | 20.2 ms | 36.2 ms | 14.9 ms |

The cost does not grow with the size of the program: the code hash comes from the signature, not from reading the file.
Touch ID for the keys comes on top of this.

### Vault handover (`install.sh`)

The keychain work of a handover, on a throwaway keychain file with made-up values (`scripts/bench/handover.swift`):
read every item, encode and decode the base64 JSON the pipe carries, write each item into the new vault (delete then
add, as `Keychain.write` does), and delete each from the old one. Every run checks that every item arrived with its
value and that the keychain search list is unchanged.

| Items | Read | Pipe (encode, decode) | Write | Delete old | Total |
|---|---|---|---|---|---|
| 50 | 24 ms | 0.2 ms | 194 ms | 174 ms | 386 ms (382 to 452) |
| 500 | 204 ms | 1.1 ms | 3,459 ms | 3,287 ms | 6,945 ms (6,675 to 7,267) |

About 7 ms per item, almost all of it the keychain's own add and delete. The code-signature checks and the start of
the new build are a fixed cost on top (see the spawn numbers above).

### Scrubber (VaultCore, `swiftc -O`, 50 keys)

| Case | Median | Range |
|---|---|---|
| 4 MB one-line JSON, shapes on (what the gate does) | 92 MB/s | 87 to 108 |
| 4 MB text with newlines, shapes on | 116 MB/s | 108 to 133 |
| 4 MB one-line JSON, shapes off | 150 MB/s | 138 to 174 |
| 2 KB tool result, one chunk | 111 MB/s | 101 to 114 |
| Build the scrubber for 50 keys | 9.0 ms | 8.8 to 10.1 |
| 1 MB plain English (Go reference gate's slow case) | 88 MB/s (11 ms) | 82 to 96 |
| 1 MB hex blob, shapes on (worst case) | 3.9 MB/s | 3.8 to 4.2 |
| 1 MB `&amp;a`, one `;` at the end (stand-in worst case) | 1.0 MB/s | 0.9 to 1.0 |
| 4 MB `%41` (escapes that decode to letters) | 2.8 MB/s | 2.6 to 2.8 |

All seven stand-in worst cases stayed under their ceilings in `scrub.swift` in all 5 runs. Values spread with long
runs of NULs (C28): 128 ms for 3.7 MB, 235 ms for 5.6 MB, 25.5 MB peak memory.

### Installed size

| File | Size |
|---|---|
| `hushporter` | 13.4 MB |
| `hushporter-gate` | 7.8 MB |
| `hushporter-import-helper` | 6.4 MB |
| `hushporter-mcp` | 0.3 MB |
| Whole `/usr/local/libexec/hushporter` tree | 27.5 MB on disk, arm64 only |

## Findings

1. **The gate opens a new connection for every request.** It answers every request with `Connection: close`
   (Server.swift, by design: "One request per connection"). This limits throughput to about 350 requests a second
   on one connection and about 800 on many. Each closed connection also holds a local port for 30 s, so above about
   550 requests a second for half a minute a client runs out of ports. For an agent's API calls this is far more than
   enough. For a tool that sends many small requests (a crawler, a sync), keep-alive would give about 10 times the
   rate. Not a bug; a decision for the roadmap.
2. **About 2.5 ms of CPU per request, and the gate does not use all cores.** 800 requests a second at 2.5 ms each is
   about 2 cores of 18. A 5 s `sample` of the optimised gate under 8 connections shows where the busy time goes:
   - Network's per-connection setup (`necp_client_action`), which follows from finding 1.
   - Waits on a mutex (`__psynch_mutexwait`).
   - `Scrubber.holdsSecretIgnoringCase` accounted for the largest share of Hushporter code in the rc.4 profile.
     At rc.6, `ScrubNeedles` folds and deduplicates the table during construction. Header checks reuse that table.
     The regression compares the cached result with a reference fold. Measure again before attributing current CPU
     time to this function. [Scrub table](../native/Sources/VaultCore/Scrub.swift) · [Regression](../native/Tests/VaultCoreTests/ShapesTests.swift)
   - The audit log (Server.swift:753). Every line does a stat, an open, a seek, a write and a close, under one lock,
     which serialises requests.
   The audit measurements above describe the rc.4 run. Separate private candidate measurements cover optimized binary size, startup and the standalone scrubber. [Candidate measurements](V1-CANDIDATE-VERIFICATION.md)
3. **RSS grows under steady load while footprint does not.** In the 10-minute soak, RSS went from 144 to 211 MB and
   footprint stayed at 40 to 49 MB. Nothing points to a leak, but RSS had not levelled off. Next step: a 1-hour soak
   with `vmmap --summary` at the start and the end, to see which region grows.
4. **A handover of 500 keys takes about 7 s**, almost all in the keychain's own add and delete (about 7 ms per
   item). The rc.4 install handed over 57 items (about 0.4 s of keychain work). Fine for now. With many more keys, the handover could update items in
   place instead of delete and add, but the access list must stay this build's alone (`Keychain.write`), so that
   change needs its own design.

## Run it

Build the optimised binaries once (about 3 minutes), outside every path install.sh reads:

```bash
cd egress && swift build -c release -Xswiftc -DDEBUG --scratch-path ~/.cache/hushporter-repo/bench-opt/egress --product hushporter-gate
```

```bash
cd native && swift build -c release -Xswiftc -DDEBUG --scratch-path ~/.cache/hushporter-repo/bench-opt/native --product hushporter
```

Then, on power and with nothing heavy running (about 25 minutes):

```bash
scripts/bench/baseline --check
```

`--quick` (1 run, 30 s soak, about 4 minutes) checks that the script works; its numbers are not a baseline.
`--check-file FILE` compares a saved result with the ceilings without running anything.

A new baseline for a release: run with `--out scripts/bench/baseline-VERSION.json` and update the tables above. Change
a ceiling only with the measurement that justifies it, written here.

## What the numbers do not cover

- **The network.** Every gate number uses a local upstream. Through the internet, the round trip to the API dominates.
- **TLS to the upstream.** The test upstream is plain HTTP, so the gate's TLS handshake to a real API is not in these
  numbers.
- **Touch ID and the panels.** They need a person. The approval number is the gate's own part only.
- **A true cold start after a reboot**, which needs the page cache emptied (root).
- **The gate under memory pressure**, and runs longer than 10 minutes.
- **The installed gate binary itself under load.** It has no test upstream, so its load numbers come from the
  optimised build of the same source.
