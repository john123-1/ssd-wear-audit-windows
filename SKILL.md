---
name: ssd-wear-audit
description: Read-only Windows 10/11 audit of SSD/NVMe endurance, host writes, system physical disk throughput, per-process logical writes, harness SQLite health, and app cache/scratch bloat. No administrator shell is required for the core audit; SMART uses smartmontools or the CIM storage provider.
platforms: [windows]
version: 2.0.0-windows
---

# SSD Wear Audit for Windows (Harnesses & Desktop Apps)

Audit the local Windows machine for flash endurance, write volume, SQLite journal/freelist health, and stale or oversized harness caches. The script is standard-library Python, starts read-only, never kills a process, and never deletes or tunes anything.

This is the Windows-native port of the macOS/Linux skill. The Windows edition audits the **local** machine; the original SSH fleet fan-out and Scrutiny merge are not carried over. See [Windows differences](#windows-differences-vs-the-macos-linux-original).

## Quick Start

Run from the skill folder in PowerShell, Windows Terminal, or cmd:

```powershell
python scripts\audit_ssd_wear.py
```

Active I/O sample for four seconds:

```powershell
python scripts\audit_ssd_wear.py --sample-secs 4
```

Structured JSON that survives PowerShell's default redirection encoding:

```powershell
python scripts\audit_ssd_wear.py --json | Out-File -Encoding utf8 ssd-audit.json
```

Filter harness rows (repeatable, or pass a comma-separated list):

```powershell
python scripts\audit_ssd_wear.py --exclude-harness agy,codex --exclude-harness windsurf
```

Requirements: Windows 10/11, Python 3.9+ (tested on Python 3.13.5, Windows 11 build 22631), and the built-in Windows PowerShell 5.1 used for CIM inventory. `smartctl.exe` is optional but strongly recommended for hardware endurance; the script auto-detects `C:\Program Files\smartmontools\bin\smartctl.exe`, PATH entries, and other common locations.

If smartmontools is not installed:

```powershell
winget install --id smartmontools.smartmontools -e --accept-source-agreements --accept-package-agreements
```

If it lives somewhere unusual, pass `--smartctl "D:\Tools\smartmontools\bin\smartctl.exe"`. On controllers where unprivileged SMART is blocked, run the audit from an elevated terminal; the rest of the audit works without elevation.

## Options

| Option | Meaning |
|---|---|
| `--sample-secs N` | Active I/O sampling window in seconds; default `3`, must be `> 0` and `<= 3600`. |
| `--exclude-harness ID` | Remove a harness from process tables and from the non-harness heavy-writer table. Repeatable and comma-separated. |
| `--hosts local` | Explicit local invocation; only `local` / `localhost` is accepted. |
| `--smartctl PATH` | Explicit path to `smartctl.exe`; overrides auto-discovery. |
| `--json` | Emit one structured JSON document for dashboards or before/after diffs. |
| `--version` | Print the Windows port version. |

Known harness IDs and aliases include `antigravity-cli` (`agy`), `antigravity`, `codex`, `claude-code`, `claude-desktop`, `opencode`, `hermes`, `pi`, `cursor`, `windsurf`, `lm-studio`, `zcode`, `zed`, `aider`, `goose`, `herdr`, `orcherd`, and `unsnooze`.

## What It Checks

### 1. Hardware SSD Wear, Disk Health and Free Space

- **Physical drive inventory:** `Win32_DiskDrive` via CIM gives index, model, serial, firmware, capacity, interface, and fixed-volume letters. `Win32_LogicalDisk` gives capacity/free/used percentage for every fixed volume.
- **SMART/health without elevation:** invokes `smartctl -j -a /dev/pd<N>` for each physical drive index. On Windows, `/dev/pdN` is smartmontools' alias for `\\.\PhysicalDriveN` and works unprivileged on the tested NVMe and SATA/USB-bridged HDDs. Exit status `0` and `4` are accepted when useful health data is present (`4` means an optional log/command was unsupported, not that the disk failed).
- **NVMe endurance:** reports the controller's real `percentage_used`, `available_spare`, spare threshold, `media_errors`, `critical_warning`, `unsafe_shutdowns`, error-log count, and temperature. Host bytes written = `data_units_written * 512000` (NVMe defines one data unit as 1,000 × 512 bytes). Reports host `TBW`, not NAND-level writes.
- **Powered-on host write rate:** `GB/POH-day = host_bytes_written / 1e9 / (power_on_hours / 24)`. This is host data written per 24 hours of powered-on time, not calendar age.
- **SATA SSDs:** reports normalized and raw values for vendor/wear attributes such as `177 Wear_Leveling_Count`, `230/231/233` life indicators, `241/246` LBAs written, plus reallocated/pending/uncorrectable sector counts. Vendor definitions differ; normalized remaining-life is only inferred for attributes with the standard meaning (231/233); otherwise raw/normalized values are shown for interpretation.
- **HDDs:** reports overall SMART health, temperature, power-on hours, reallocated sectors, and other raw attributes. HDDs are not labeled as SSDs merely because they expose LBA-written counters.
- **Fullness warning:** fixed volumes at `>= 90%` used are flagged. Low free space increases garbage-collection pressure on SSDs.

If smartmontools is missing or a bridge/controller refuses the query, the table explicitly says SMART is unavailable for that disk and the audit continues. Windows' native `MSStorageDriver_ATAPISmartData` / `Get-StorageReliabilityCounter` paths generally require elevation, so they are not required for the default non-admin path.

### 2. Windows Disk Throughput and Per-Process Write Attribution

**System-wide physical disk throughput:** Performance Data Helper (PDH) English counters are sampled over the same active window:

```text
\PhysicalDisk(*)\Disk Write Bytes/sec
\PhysicalDisk(*)\Disk Read Bytes/sec
\PhysicalDisk(*)\Disk Writes/sec
\PhysicalDisk(*)\Disk Reads/sec
```

The script uses `PdhAddEnglishCounterW`, so counter names remain valid on non-English Windows. Per-disk rates are mapped to the physical drive index, volume letters, and model; a total row is included.

**Per-process logical write volume:** `EnumProcesses` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `GetProcessIoCounters` + `GetProcessTimes` capture cumulative `WriteTransferCount`, `WriteOperationCount`, process image name, and creation time. Deltas are matched by `(pid, creation_time)`, so PID reuse does not merge unrelated processes. Processes that cannot be opened with limited query rights are skipped.

- Windows' process I/O counters are **logical/requested write-transfer bytes**. They include file, pipe, socket, and device writes, not just disk sectors.
- The table shows cumulative logical bytes written by each living process, bytes written during the window, active logical bytes/s, and write-operation delta. Harness processes are listed separately from top non-harness writers.
- **Heavy non-harness writer threshold:** cumulative logical writes `>= 500 MiB` OR active logical writes `>= 50 KiB/s`; top 10 are shown.
- Harness matching uses executable name/path and, for interpreters/wrappers (`node`, `bun`, `deno`, `cmd`, `python -m aider`, etc.), command-line patterns. Command lines are processed ephemerally for classification and are not included in the report.

**Deliberate measurement boundary — read this before interpreting numbers:**

Windows has no supported unprivileged equivalent of macOS `ri_diskio_byteswritten` / Linux per-PID physical block accounting. `GetProcessIoCounters` alone cannot separate file-backed writes from pipes/sockets, and physical-disk PDH counters cannot be attributed to a PID. Therefore this port emits:

```json
"physical_write_bytes": null,
"write_amp": null,
"physical_attribution": "unavailable_without_privileged_ETW"
```

It does **not** fabricate per-process physical writes or per-process write amplification by dividing unrelated system and process counters. Use the logical writers table to find suspects, PDH to see actual system-level physical throughput, and SQLite journal/freelist flags to spot likely amplification patterns. If strict per-process physical attribution is required, capture a scoped ETW Disk I/O + Process trace with elevated Windows Performance Toolkit (`xperf`/`wpr`) separately and account for the trace file's own writes; that is not part of this read-only script.

### 3. Harness SQLite Health (Read-Only)

Known Windows state roots are scanned to depth 7 for `*.db`, `*.sqlite`, `*.sqlite3`, `*.db3`, and VS Code-style `*.vscdb` files. The walker does not follow symlinks or junctions, skips `node_modules`, `.git`, and browser caches, and validates the `SQLite format 3\0` header before opening anything. Up to 300 candidate databases are inspected, largest first.

Each database is opened with `file:...?mode=ro`, `PRAGMA query_only=ON`, `PRAGMA temp_store=MEMORY`, and a short busy timeout. No schema edits, `VACUUM`, checkpoint, journal-mode change, or other write occurs. If the PRAGMA connection cannot open (protected/locked/live WAL), the script falls back to read-only header fields and labels the source.

Reported per DB:

- apparent file size, last-modified UTC, harness attribution, and path;
- actual `journal_mode` from read-only `PRAGMA journal_mode` (or header fallback);
- `page_size`, `page_count`, `freelist_count`, computed `freelist_pct` and `freelist_bytes`;
- `-wal` and rollback `-journal` sidecar sizes.

Threshold flags:

| Flag | Rule | Why it matters |
|---|---|---|
| `non_wal_journal` | `journal_mode != wal` and DB file `>= 5 MiB` | Rollback-journal databases can rewrite/fsync more pages for small frequent transactions. WAL may reduce amplification for suitable workloads, but it is an application compatibility decision. |
| `large_freelist` | DB file `>= 50 MiB` and `freelist_pct >= 40%` | Deleted rows left free pages inside the file. An offline checkpoint + `VACUUM` can reclaim internal space; never run it against a live DB you do not own. |

The thresholds are deliberate to avoid flagging every tiny default SQLite database. A high freelist percentage on a small file is reported as a number but not flagged; WAL size alone is not treated as waste because active WAL pages may be needed.

### 4. Storage / Reclaim-Candidate Buckets (Inventory Only)

Directory sizes are computed without following symlinks/junctions, using apparent file size, file count, and newest mtime. Nothing is deleted or moved. Buckets are grouped by `kind`: `cache`, `logs`, `scratch`, `conversation_history`, `backup`, `runtime_state`, `updater_cache`, `superseded_version_candidate`, `browser_toolchain`.

Known Windows locations include:

- **Codex:** `%USERPROFILE%\.codex` (`sessions`, `archived_sessions`, `.tmp`, `cache`, logs) plus `%LOCALAPPDATA%\OpenAI\Codex`.
- **Claude Code:** `%USERPROFILE%\.claude`, `%USERPROFILE%\.local\share\claude`, `%LOCALAPPDATA%\claude-cli-nodejs`; older version folders under `.local\share\claude\versions` are listed as superseded-version candidates except the newest by mtime.
- **Claude Desktop:** `%APPDATA%\Claude`, `%LOCALAPPDATA%\AnthropicClaude` / `Claude*`.
- **Antigravity CLI/Desktop:** `%USERPROFILE%\.gemini\antigravity*` (including `brain` scratch), `%APPDATA%\Antigravity`, `%LOCALAPPDATA%\antigravity-updater`.
- **Hermes:** `%USERPROFILE%\.hermes`, `%LOCALAPPDATA%\hermes` (cache, audio/image cache, logs, backups, telemetry), `%APPDATA%\Hermes`.
- **Cursor / Windsurf:** Electron caches (`Cache`, `Code Cache`, `GPUCache`, shader caches, logs, Crashpad), updater folders, `%APPDATA%` and `%USERPROFILE%` state dirs.
- **OpenCode, Pi, LM Studio, ZCode, Zed, Aider, Goose, Herdr, Orcherd, Unsnooze:** common `%USERPROFILE%\.*`, `%APPDATA%`, and `%LOCALAPPDATA%` locations; only existing directories are inspected.
- **Playwright browser toolchains:** `%LOCALAPPDATA%\ms-playwright`, `%USERPROFILE%\.cache\ms-playwright`, `%LOCALAPPDATA%\ms-playwright-go` are listed as reusable toolchains, not necessarily stale.

Every bucket has `automatic_delete: false`. A cache may be in active use, a session folder may be irreplaceable history, and updater payloads may be pending recovery installs. Review before removing anything.

## Output and Findings

Default output is a plain-text report with tables for disks, fixed volumes, PDH throughput, process writes, SQLite, storage buckets, and findings. `--json` emits one document containing the same data plus metadata (`host`, `smart`, `processes.all_processes`, `limitations`, `scan_duration_sec`). Exit status is `0` for a completed audit even when findings exist; invalid CLI usage exits through argparse with status `2`.

Findings currently raised:

- volume `>= 90%` used → warning;
- SMART overall assessment failed → critical;
- NVMe `percentage_used >= 80%` → warning, `>= 90%` → critical;
- NVMe `critical_warning != 0`, `media_errors > 0`, or available spare below threshold → warning;
- ATA normalized remaining-life indicator `< 10%` where available → warning;
- HDD/SSD with reallocated sectors `> 0` → warning to monitor and keep backups;
- SQLite threshold flags above → warning.

Logical process writers are diagnostic, not proof of physical flash wear, so they are not turned into automatic findings.

## Common Findings & Fixes (Windows)

| Symptom | Likely Meaning | Safe Next Step |
|---|---|---|
| NVMe `percentage_used` climbing toward 80–100% | Controller-reported endurance consumed | Keep backups current, plan replacement, reduce unnecessary bulk writes; do not trust a single vendor percentage as a failure date. |
| High host `GB/POH-day` | Sustained host write volume relative to powered-on time | Compare before/after with `--json`; inspect heavy logical writers and app caches. NVMe host TBW is not NAND write amplification. |
| HDD/SSD reallocated sectors `> 0` | Media defects have been remapped | Back up now; monitor the raw count trend and SMART overall status. Rising counts or SMART failure warrant drive replacement. |
| SQLite `non_wal_journal` on a large polling DB | Rollback journal churn is plausible | Read the owning app's guidance first. If WAL is supported, changing mode is an application-owned decision; back up/close the app and test. The audit itself does not change it. On network shares or special filesystems, follow SQLite's own WAL caveats. |
| SQLite `large_freelist` | Deleted rows left internal free pages | With the owning app stopped and a backup available, run `PRAGMA wal_checkpoint(TRUNCATE); VACUUM;` using the app's SQLite version, then restart and re-measure. Do not VACUUM a live DB. |
| Huge harness `cache`/`.tmp` bucket | Large regenerable scratch/cache, or live local models/artifacts | Identify the exact bucket; close the app if needed; delete only items the app documents as safe to regenerate. Never blanket-delete `sessions`, `projects`, `backups`, profiles, or credentials. |
| `updater_cache` hundreds of MiB | Pending/recovery installer payloads | Check for an in-progress or failed update first. Let the app finish updating rather than deleting recovery state blindly. |
| Process logical writes high but PDH physical writes low | Much logical I/O may be pipes/sockets or cached writes | Treat logical counters as a suspect list only; use system PDH and app behavior for confirmation. |
| Fixed volume `>= 90%` full | Low free space; SSD GC efficiency and update headroom shrink | Free space by pruning reviewed caches/old toolchains; keep at least 10–20% free on system SSD. |

After any change, re-run with the same options and compare JSON 15–30 minutes later. Fixing one layer (journal mode/cache) can expose another writer; do not claim improvement from a single short sample.

## Guardrails

- **Read-only by construction:** no delete, move, kill, service restart, registry change, SQLite write, or settings change in `audit_ssd_wear.py`.
- Do not kill an interactive coding session to reduce writes. Report the PID and whether it is actively writing or idle; let the owner decide.
- Do not set Windows apps' private SQLite files to WAL or run VACUUM externally while they may be open. Those are owner-controlled maintenance actions, not audit actions.
- Distinguish host bytes written (`data_units_written` / process write transfers) from NAND-level writes. Only the SSD controller knows true flash-level amplification.
- Directory bucket values are apparent sizes, not guaranteed reclaimable space, and backups/history are not caches.
- Re-measure after fixes; a short 3-second process sample is a screening tool, not a lifetime ranking.

## Windows Differences vs. the macOS/Linux Original

| Original capability | Windows edition |
|---|---|
| Audit local macOS/Linux host | Audits local Windows 10/11 host only; exits with a usage error for non-Windows. |
| `--hosts local mac-mini linux-box` over SSH | `--hosts local` / `localhost` only; no SSH fan-out in this port. |
| macOS `libproc` physical vs logical per-process writes + amp | Logical `GetProcessIoCounters` per process + system-wide PDH physical throughput. Per-process physical/amp explicitly `null`; no fake ratio. |
| Linux `/proc/<pid>/io` logical `wchar`/`write_bytes` | Windows `WriteTransferCount` includes pipes/sockets/devices; same caution about logical counters. |
| Linux `/proc/diskstats`, `/proc/uptime` since-boot GB/day | PDH per-physical-disk live read/write bytes/s and IOPS; NVMe host GB per powered-on 24h from SMART. |
| `cfprefsd`/Spotlight/plist churn | Not applicable; Windows equivalent is not silently substituted. |
| Scrutiny URL merge for Linux NVMe | Not carried over; native Windows smartctl JSON supplies NVMe wear fields. |
| `tmpfs`/Btrfs/chattr advice | Linux-only; not applied to NTFS. VACUUM/WAL guidance above is for SQLite files on Windows. |

The original macOS/Linux text is preserved in `SKILL.original.md` for reference; the runnable Windows contract is this file plus `scripts/audit_ssd_wear.py`.

## Verification

From the package root:

```powershell
python -m unittest discover -s tests -v
python scripts\audit_ssd_wear.py --sample-secs 1 --json | Out-File -Encoding utf8 sample-run.json
python -c "import json; r=json.load(open('sample-run.json',encoding='utf-8-sig')); print(r['summary'], r['physical_io']['available'], len(r['disks']), len(r['sqlite']['databases']))"
```

The included `tests/test_audit.py` covers NVMe/HDD/SATA-SSD SMART parsing, process delta attribution and exclusion, command-line harness matching, SQLite rollback/WAL/freelist behavior, directory accounting, and threshold constants. The audit was exercised non-elevated on Windows 11 with Python 3.13.5 and smartmontools 7.5 against NVMe and ATA/SATA drives.
