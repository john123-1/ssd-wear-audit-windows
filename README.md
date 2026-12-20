# SSD Wear Audit for Windows

A read-only Windows 10/11 diagnostic for SSD endurance, disk write activity, AI coding-harness SQLite health, and oversized app caches.

This is the Windows-native port of the `ssd-wear-audit` skill. It uses only the Python standard library plus optional [smartmontools](https://www.smartmontools.org/) for hardware SMART data, and the built-in Windows PowerShell 5.1 for CIM inventory.

> **Read-only by design:** the audit never deletes files, kills processes, stops services, edits the registry, or changes SQLite journal modes/settings.

## Features

- **NVMe endurance:** Controller-reported endurance used, available spare, media errors, critical warnings, temperature, power-on hours, host bytes written, and host GB per powered-on 24 hours.
- **SATA SSD / HDD health:** SMART overall assessment, ATA wear/endurance attributes, reallocated/pending sectors, temperature, and power-on hours.
- **Windows-native I/O measurement:**
  - system-wide physical disk read/write bytes per second and IOPS through English PDH counters;
  - per-process cumulative and live logical write-transfer bytes through `GetProcessIoCounters`.
- **Harness attribution:** identifies coding-agent processes by executable, image path, and interpreter command line, including Codex, Claude Code/Desktop, Cursor, Windsurf, Antigravity, OpenCode, Hermes, and others.
- **SQLite inspection:** finds harness databases and reports actual `journal_mode`, WAL sidecar size, page count, freelist percentage/bytes, and threshold flags through a read-only connection.
- **Storage inventory:** measures caches, scratch directories, logs, conversation history, backups, updater payloads, old version candidates, and Playwright browser toolchains without deleting them.
- **Structured output:** plain-text tables by default; one JSON document with `--json`.
- **No administrator shell required for the core audit.** Some controllers may require elevation for SMART; the script reports unavailable metrics explicitly and continues.

## Requirements

- Windows 10 or Windows 11
- Python 3.9 or newer (tested with Python 3.13.5)
- Windows PowerShell 5.1 (included with Windows)
- Optional: smartmontools for hardware SMART/endurance fields

Install smartmontools with winget:

```powershell
winget install --id smartmontools.smartmontools -e --accept-source-agreements --accept-package-agreements
```

The script also auto-detects the usual `C:\Program Files\smartmontools\bin\smartctl.exe` and PATH locations. Use `--smartctl PATH` if yours is elsewhere.

## Usage

Clone and run:

```powershell
git clone https://github.com/john123-1/ssd-wear-audit-windows.git
cd ssd-wear-audit-windows
python scripts\audit_ssd_wear.py
```

Sample a four-second I/O window:

```powershell
python scripts\audit_ssd_wear.py --sample-secs 4
```

Save structured JSON:

```powershell
python scripts\audit_ssd_wear.py --json | Out-File -Encoding utf8 ssd-audit.json
```

Filter one or more harnesses from process tables:

```powershell
python scripts\audit_ssd_wear.py --exclude-harness agy,codex --exclude-harness windsurf
```

### Options

| Option | Description |
|---|---|
| `--sample-secs SECONDS` | Active I/O sampling window; default `3`, must be `> 0` and `<= 3600`. |
| `--exclude-harness ID` | Exclude a harness from process tables and the non-harness heavy-writer table. Repeatable or comma-separated. |
| `--hosts local` | Explicit local invocation. Only `local` / `localhost` is accepted. |
| `--smartctl PATH` | Explicit path to `smartctl.exe`. |
| `--json` | Emit structured JSON instead of text tables. |
| `--version` | Print the port version. |

Harness IDs/aliases: `antigravity-cli` (`agy`), `antigravity`, `codex`, `claude-code`, `claude-desktop`, `opencode`, `hermes`, `pi`, `cursor`, `windsurf`, `lm-studio`, `zcode`, `zed`, `aider`, `goose`, `herdr`, `orcherd`, `unsnooze`.

## What Gets Reported

### Hardware

NVMe host bytes written are calculated as:

```text
data_units_written * 512000 bytes
```

Host GB per powered-on 24 hours:

```text
(host bytes written / 1e9) / (power_on_hours / 24)
```

These are **host-level** writes, not NAND-level writes. `percentage_used` and spare availability are controller-reported endurance indicators.

SATA SSD wear attributes vary by vendor. The JSON keeps normalized and raw values for `177`, `230`, `231`, `232`, `233`, `241`, `242`, and `246` where present. HDDs are not misclassified as SSDs just because they expose LBA-written counters.

### Threshold Findings

| Area | Threshold | Severity |
|---|---|---|
| Fixed volume usage | `>= 90%` | warning |
| SMART overall assessment | failed | critical |
| NVMe `percentage_used` | `>= 80%` / `>= 90%` | warning / critical |
| NVMe critical warning, media errors, or spare below threshold | any | warning |
| ATA normalized remaining-life indicator | `< 10%` where available | warning |
| Reallocated sectors (ATA attr 5) | `> 0` | warning |
| SQLite journal mode | non-WAL and DB `>= 5 MiB` | warning |
| SQLite freelist | `>= 40%` and DB `>= 50 MiB` | warning |
| Non-harness heavy writer | logical cumulative `>= 500 MiB` or active `>= 50 KiB/s` | shown in table, not auto-flagged |

## Important Measurement Boundary

Windows does not expose a supported unprivileged per-process physical-write counter comparable to macOS `ri_diskio_byteswritten` or Linux per-PID block accounting.

- `GetProcessIoCounters` returns **logical/requested write-transfer bytes**, including files, pipes, sockets, and devices. It is useful for ranking suspects, not for claiming physical flash writes.
- PDH `PhysicalDisk` counters report **system-wide physical disk throughput**, with no PID attribution.
- The script therefore leaves per-process `physical_write_bytes` and `write_amp` as `null` and marks `physical_attribution: unavailable_without_privileged_ETW`. It does not divide unrelated counters to invent an amplification ratio.

Strict per-process physical attribution requires a separately scoped ETW trace with elevated Windows Performance Toolkit, plus accounting for the trace's own writes. That is outside this read-only script.

## Safety Notes

- The audit itself is read-only. SQLite is opened with `mode=ro` and `PRAGMA query_only=ON`; `VACUUM` and journal-mode changes are never executed.
- Planned cleanup paths are inventory only. `automatic_delete` is `false` for every storage bucket.
- Conversation history, session state, backups, profiles, credentials, and recovery updater payloads are not caches. Review before removing anything.
- Do not kill an interactive coding session to reduce writes; review its activity first.
- After a change, re-measure with the same options 15–30 minutes later. A short sample is a screening tool, not a lifetime ranking.

## Project Layout

```text
.
├── SKILL.md                     # full Windows skill contract and guidance
├── scripts/
│   └── audit_ssd_wear.py       # runnable audit, standard-library Python
├── tests/
│   └── test_audit.py           # unit tests
├── README.md
└── .gitignore
```

`SKILL.md` is also usable directly as an agent skill: it contains frontmatter, quick-start commands, metric definitions, findings/fixes, Windows migrations from the macOS/Linux original, guardrails, and verification steps.

## Tests

```powershell
python -m unittest discover -s tests -v
```

12 unit tests cover NVMe, SATA SSD, and HDD parsing; logical process deltas and exclusion; command-line harness classification; SQLite rollback/WAL/freelist behavior; read-only preservation; directory accounting; and threshold constants.

The real audit has been exercised non-elevated on Windows 11 build 22631 with Python 3.13.5 and smartmontools 7.5 against NVMe and ATA/SATA drives.

## Windows Port Scope

This repository targets the local Windows machine. Remote SSH fleet fan-out and Scrutiny merging from the macOS/Linux original are not implemented. macOS-specific `cfprefsd`/Spotlight checks and Linux-only `tmpfs`/Btrfs guidance are intentionally omitted.
