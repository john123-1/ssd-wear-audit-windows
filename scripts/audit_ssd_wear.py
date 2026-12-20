#!/usr/bin/env python3
"""Read-only SSD wear, I/O, SQLite and app-state audit for Windows.

Windows port of the ssd-wear-audit skill.  Standard library only; run with
Python 3.9+ on Windows 10/11.  The script never deletes files or changes
application / SQLite settings.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SKILL_VERSION = "2.0.0-windows"
IS_WINDOWS = os.name == "nt"

# Thresholds documented in SKILL.md.
ROOT_FULL_PCT = 90.0
HEAVY_CUM_BYTES = 500 * 1024 * 1024
HEAVY_RATE_BYTES_S = 50 * 1024
SQLITE_NONWAL_MIN_BYTES = 5 * 1024 * 1024
SQLITE_FREELIST_MIN_BYTES = 50 * 1024 * 1024
SQLITE_FREELIST_PCT = 40.0
MAX_SQLITE_FILES = 300

if IS_WINDOWS:
    HOME = Path.home()
    APPDATA = Path(os.environ.get("APPDATA") or HOME / "AppData" / "Roaming")
    LOCAL = Path(os.environ.get("LOCALAPPDATA") or HOME / "AppData" / "Local")
else:  # Keeps unit tests that only exercise pure helpers importable elsewhere.
    HOME = Path.home()
    APPDATA = HOME / ".config"
    LOCAL = HOME / ".cache"


# ---------------------------------------------------------------------------
# Formatting / small helpers
# ---------------------------------------------------------------------------

def parse_int(value: Any, default: Optional[int] = 0) -> Optional[int]:
    if value is None:
        return default
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        match = re.match(r"^\s*(0x[0-9a-fA-F]+|\d+)", value)
        if match:
            return int(match.group(1), 0)
    return default


def human_bytes(value: Optional[float], precision: int = 1) -> str:
    if value is None:
        return "n/a"
    n = float(value)
    sign = "-" if n < 0 else ""
    n = abs(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if n < 1024.0 or unit == "PiB":
            if unit == "B":
                return f"{sign}{int(n)} B"
            return f"{sign}{n:.{precision}f} {unit}"
        n /= 1024.0
    return f"{sign}{n:.{precision}f} PiB"


def human_rate(value: Optional[float]) -> str:
    if value is None:
        return "n/a"
    return human_bytes(value, 1) + "/s"


def iso_utc(timestamp: Optional[float]) -> Optional[str]:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds")


def safe_float(value: Any) -> Optional[float]:
    try:
        if value is None:
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def clip(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def is_reparse_or_link(entry: os.DirEntry) -> bool:
    try:
        if entry.is_symlink():
            return True
        junction = getattr(entry, "is_junction", None)
        if junction is not None and junction():
            return True
        # FILE_ATTRIBUTE_REPARSE_POINT; belt-and-braces for older Python.
        if getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0) & 0x400:
            return True
    except OSError:
        return True
    return False


def run_powershell(script: str, timeout: float = 30.0) -> Tuple[Optional[str], Optional[str]]:
    """Run a read-only Windows PowerShell command, returning (stdout, error)."""
    if not IS_WINDOWS:
        return None, "Windows PowerShell is available only on Windows"
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    exe = os.path.join(system_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.isfile(exe):
        exe = shutil.which("powershell.exe") or shutil.which("powershell")
    if not exe:
        return None, "powershell.exe not found"
    command = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + script
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            creationflags=creationflags,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"PowerShell timed out after {timeout:g}s"
    except OSError as exc:
        return None, f"PowerShell launch failed: {exc}"
    stdout = proc.stdout.decode("utf-8-sig", errors="replace").strip()
    stderr = proc.stderr.decode("utf-8-sig", errors="replace").strip()
    if proc.returncode != 0:
        detail = stderr or stdout or f"exit code {proc.returncode}"
        return None, clip(detail.replace("\r", " ").replace("\n", " "), 500)
    return stdout, None


def run_powershell_json(script: str, timeout: float = 30.0) -> Tuple[Optional[Any], Optional[str]]:
    stdout, error = run_powershell(script, timeout)
    if error is not None:
        return None, error
    if not stdout:
        return None, "PowerShell returned no data"
    try:
        return json.loads(stdout), None
    except (json.JSONDecodeError, TypeError) as exc:
        return None, f"invalid JSON from PowerShell: {exc}; output starts {clip(stdout, 160)!r}"


# ---------------------------------------------------------------------------
# Harness catalog (Windows locations)
# ---------------------------------------------------------------------------

CHROMIUM_CACHE_NAMES = (
    "Cache",
    "Code Cache",
    "CachedData",
    "GPUCache",
    "GPUPersistentCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "GrShaderCache",
    "ShaderCache",
    "logs",
)


def build_harness_specs() -> List[Dict[str, Any]]:
    """Known Windows state/cache locations. Missing directories are ignored."""
    specs: List[Dict[str, Any]] = []

    def add(
        hid: str,
        name: str,
        aliases: Sequence[str],
        exe: Dict[str, str],
        state_dirs: Sequence[Path],
        buckets: Sequence[Tuple[Path, str, str]] = (),
        command_patterns: Sequence[str] = (),
        kind: str = "harness",
    ) -> None:
        specs.append(
            {
                "id": hid,
                "name": name,
                "aliases": list(aliases),
                "exe": {k.lower(): v for k, v in exe.items()},
                "state_dirs": list(dict.fromkeys(Path(p) for p in state_dirs)),
                "buckets": list(buckets),
                "command_patterns": list(command_patterns),
                "kind": kind,
            }
        )

    antigravity_state = [HOME / ".gemini" / "antigravity", HOME / ".gemini" / "antigravity-backup", HOME / ".gemini" / "antigravity-ide"]
    add(
        "antigravity-cli", "Antigravity CLI", ["agy", "antigravity-cli", "antigravity"],
        {"agy.exe": "Antigravity CLI", "antigravity-cli.exe": "Antigravity CLI"},
        [HOME / ".gemini" / "antigravity-cli"],
        [(HOME / ".gemini" / "antigravity-cli" / "brain", "scratch", "Antigravity CLI brain scratch")],
        [r"(?i)(?:^|[\s\"'/\\])antigravity-cli(?:\.exe)?(?=$|[\s\"'])", r"(?i)(?:^|[\s\"'/\\])agy(?:\.exe|\.cmd)?(?=$|[\s\"'])"],
    )
    ag_buckets: List[Tuple[Path, str, str]] = []
    for idx, base in enumerate(antigravity_state):
        suffix = "backup" if base.name.endswith("backup") else "brain"
        ag_buckets.append((base / "brain", "backup" if idx == 1 else "scratch", f"Antigravity {base.name} brain"))
    for cache_name in CHROMIUM_CACHE_NAMES:
        ag_buckets.append((APPDATA / "Antigravity" / cache_name, "cache", f"Antigravity Chromium {cache_name}"))
    ag_buckets.extend([
        (LOCAL / "antigravity-updater", "updater_cache", "Antigravity updater cache"),
    ])
    add(
        "antigravity", "Antigravity Desktop", ["antigravity-desktop", "antigravity"],
        {"antigravity.exe": "Antigravity Desktop"},
        antigravity_state + [APPDATA / "Antigravity", LOCAL / "Antigravity"],
        ag_buckets,
    )

    codex_buckets = [
        (HOME / ".codex" / "sessions", "conversation_history", "Codex session rollouts"),
        (HOME / ".codex" / "archived_sessions", "conversation_history", "Codex archived sessions"),
        (HOME / ".codex" / "logs", "logs", "Codex logs"),
        (HOME / ".codex" / "cache", "cache", "Codex cache"),
        (HOME / ".codex" / ".tmp", "scratch", "Codex scratch (.tmp)"),
        (HOME / ".codex" / "tmp", "scratch", "Codex scratch (tmp)"),
    ]
    add(
        "codex", "OpenAI Codex", ["codex", "openai-codex", "codex-cli"],
        {"codex.exe": "Codex", "codex-cli.exe": "Codex CLI", "codex.cmd": "Codex"},
        [HOME / ".codex", APPDATA / "Codex", LOCAL / "OpenAI" / "Codex"],
        codex_buckets,
        [r"(?i)(?:^|[\s\"'/\\])codex(?:\.exe|\.cmd|\.ps1|\.js)?(?=$|[\s\"'])", r"(?i)@openai[\\/]codex"],
    )

    claude_code_buckets: List[Tuple[Path, str, str]] = []
    for sub, kind, label in (
        ("projects", "conversation_history", "Claude Code project transcripts"),
        ("history", "conversation_history", "Claude Code history"),
        ("cache", "cache", "Claude Code cache"),
        ("debug", "logs", "Claude Code debug logs"),
        ("shell-snapshots", "scratch", "Claude Code shell snapshots"),
        ("todos", "scratch", "Claude Code todo state"),
        ("statsig", "cache", "Claude Code statsig cache"),
        ("jobs", "scratch", "Claude Code job state"),
        ("backups", "backup", "Claude Code backups"),
        ("daemon", "runtime_state", "Claude Code daemon state"),
    ):
        claude_code_buckets.append((HOME / ".claude" / sub, kind, label))
    claude_code_buckets.append((LOCAL / "claude-cli-nodejs" / "Cache", "cache", "Claude CLI nodejs Cache"))
    add(
        "claude-code", "Claude Code", ["claude-code", "claude"],
        {"claude.exe": "Claude Code", "claude.cmd": "Claude Code"},
        [HOME / ".claude", HOME / ".local" / "share" / "claude", HOME / ".local" / "state" / "claude", LOCAL / "claude-cli-nodejs"],
        claude_code_buckets,
        [r"(?i)@anthropic-ai[\\/]claude-code", r"(?i)(?:^|[\s\"'/\\])claude(?:\.exe|\.cmd|\.js)?(?=$|[\s\"'])", r"(?i)claude[\\/]local"],
    )
    claude_desktop_buckets: List[Tuple[Path, str, str]] = []
    for cache_name in CHROMIUM_CACHE_NAMES:
        claude_desktop_buckets.append((APPDATA / "Claude" / cache_name, "cache", f"Claude Desktop Chromium {cache_name}"))
    claude_desktop_buckets.append((LOCAL / "Claude" / "Logs", "logs", "Claude Desktop logs"))
    add(
        "claude-desktop", "Claude Desktop", ["claude-desktop"],
        {"claude.exe": "Claude Desktop"},
        [APPDATA / "Claude", LOCAL / "AnthropicClaude", LOCAL / "Claude", LOCAL / "Claude-Data", LOCAL / "Claude-3p"],
        claude_desktop_buckets,
    )

    add(
        "opencode", "OpenCode", ["opencode"],
        {"opencode.exe": "OpenCode", "opencode-cli.exe": "OpenCode"},
        [HOME / ".local" / "share" / "opencode", HOME / ".local" / "state" / "opencode", HOME / ".config" / "opencode", HOME / ".opencode", APPDATA / "opencode", LOCAL / "opencode"],
        [(HOME / ".local" / "share" / "opencode" / "log", "logs", "OpenCode logs"), (HOME / ".local" / "share" / "opencode" / "storage", "runtime_state", "OpenCode storage")],
        [r"(?i)opencode-ai", r"(?i)(?:^|[\s\"'/\\])opencode(?:\.exe|\.cmd|\.js)?(?=$|[\s\"'])"],
    )

    hermes_buckets: List[Tuple[Path, str, str]] = []
    for sub, kind, label in (
        ("cache", "cache", "Hermes cache"),
        ("audio_cache", "cache", "Hermes audio cache"),
        ("image_cache", "cache", "Hermes image cache"),
        ("bootstrap-cache", "cache", "Hermes bootstrap cache"),
        ("logs", "logs", "Hermes logs"),
        (".curator_backups", "backup", "Hermes curator backups"),
        ("backups", "backup", "Hermes backups"),
        ("state-snapshots", "backup", "Hermes state snapshots"),
        ("telemetry", "logs", "Hermes telemetry"),
    ):
        hermes_buckets.append((LOCAL / "hermes" / sub, kind, label))
    for cache_name in CHROMIUM_CACHE_NAMES:
        hermes_buckets.append((APPDATA / "Hermes" / cache_name, "cache", f"Hermes Desktop Chromium {cache_name}"))
    add(
        "hermes", "Hermes", ["hermes"],
        {"hermes.exe": "Hermes", "hermes-agent.exe": "Hermes"},
        [HOME / ".hermes", HOME / ".local" / "state" / "hermes", LOCAL / "hermes", APPDATA / "Hermes"],
        hermes_buckets,
        [r"(?i)(?:^|[\s\"'/\\])hermes(?:\.exe|\.cmd|\.js)?(?=$|[\s\"'])", r"(?i)hermes-agent"],
    )

    add(
        "pi", "Pi", ["pi"],
        {"pi.exe": "Pi", "pi-coding-agent.exe": "Pi"},
        [HOME / ".pi", APPDATA / "pi", LOCAL / "pi"],
        [(HOME / ".pi" / "cache", "cache", "Pi cache"), (HOME / ".pi" / "sessions", "conversation_history", "Pi sessions")],
        [r"(?i)pi-coding-agent", r"(?i)(?:^|[\s\"'/\\])pi(?:\.exe|\.cmd)(?=$|[\s\"'])"],
    )

    for hid, name, aliases, exes, roots in (
        ("zcode", "ZCode", ["zcode"], ["zcode.exe"], [HOME / ".zcode", APPDATA / "ZCode", LOCAL / "ZCode"]),
        ("zed", "Zed", ["zed"], ["zed.exe"], [HOME / ".zed", APPDATA / "Zed", LOCAL / "Zed"]),
        ("aider", "Aider", ["aider"], ["aider.exe"], [HOME / ".aider", APPDATA / "aider", LOCAL / "aider"]),
        ("goose", "Goose", ["goose"], ["goose.exe"], [HOME / ".config" / "goose", APPDATA / "goose", APPDATA / "Block" / "goose", LOCAL / "goose"]),
        ("herdr", "Herdr", ["herdr"], ["herdr.exe"], [HOME / ".herdr", APPDATA / "Herdr", LOCAL / "Herdr"]),
        ("orcherd", "Orcherd", ["orcherd"], ["orcherd.exe"], [HOME / ".orcherd", APPDATA / "Orcherd", LOCAL / "Orcherd"]),
        ("unsnooze", "Unsnooze", ["unsnooze"], ["unsnooze.exe"], [HOME / ".unsnooze", APPDATA / "Unsnooze", LOCAL / "Unsnooze"]),
    ):
        exe_map: Dict[str, str] = {}
        for exe_name in exes:
            exe_map[exe_name] = name
            exe_map[exe_name[:-4] + ".cmd"] = name
        pat = [re.escape(os.path.basename(e)[:-4]).replace(r"\.", r"\.") for e in exes]
        command_pats = [rf"(?i)(?:^|[\s\"'/\\])({p})(?:\.exe|\.cmd|\.js)?(?=$|[\s\"'])" for p in pat]
        if hid == "aider":
            command_pats.append(r"(?i)(?:^|\s)-m\s+aider(?:\s|$)")
        add(hid, name, aliases, exe_map, roots, (), command_pats)

    for hid, name, aliases, exes, appdata_name, local_names, home_names in (
        ("cursor", "Cursor", ["cursor"], ["cursor.exe"], "Cursor", ["Cursor", "cursor-updater"], [".cursor"]),
        ("windsurf", "Windsurf", ["windsurf"], ["windsurf.exe"], "Windsurf", ["Windsurf", "windsurf-updater"], [".windsurf", ".codeium/windsurf"]),
    ):
        exe_map = {e: name for e in exes}
        buckets: List[Tuple[Path, str, str]] = []
        for cache_name in CHROMIUM_CACHE_NAMES:
            buckets.append((APPDATA / appdata_name / cache_name, "cache", f"{name} Chromium {cache_name}"))
            buckets.append((APPDATA / appdata_name / "User" / cache_name, "cache", f"{name} workspace Chromium {cache_name}"))
        buckets.append((APPDATA / appdata_name / "logs", "logs", f"{name} logs"))
        buckets.append((APPDATA / appdata_name / "Crashpad", "logs", f"{name} crash dumps"))
        for lname in local_names:
            if lname.lower().endswith("updater"):
                buckets.append((LOCAL / lname, "updater_cache", f"{name} updater cache"))
        state = [HOME / h for h in home_names] + [APPDATA / appdata_name] + [LOCAL / lname for lname in local_names]
        add(hid, name, aliases, exe_map, state, buckets)

    lm_buckets: List[Tuple[Path, str, str]] = []
    for base in (HOME / ".lmstudio", APPDATA / "LM Studio", LOCAL / "LM-Studio", LOCAL / "LMStudio"):
        for sub in ("cache", "Cache", "logs", "logs", ".internal"):
            lm_buckets.append((base / sub, "cache" if "log" not in sub else "logs", f"LM Studio {sub}"))
    add(
        "lm-studio", "LM Studio", ["lm-studio", "lmstudio"], 
        {"lm studio.exe": "LM Studio", "lmstudio.exe": "LM Studio", "lms.exe": "LM Studio CLI"},
        [HOME / ".lmstudio", HOME / ".cache" / "lm-studio", APPDATA / "LM Studio", LOCAL / "LM-Studio", LOCAL / "LMStudio", LOCAL / "Programs" / "lm-studio"],
        lm_buckets,
    )
    return specs


HARNESS_SPECS = build_harness_specs()
EXE_TO_HARNESS: Dict[str, Tuple[str, str]] = {}
ALIAS_TO_HARNESS_IDS: Dict[str, set] = {}
for _spec in HARNESS_SPECS:
    ALIAS_TO_HARNESS_IDS.setdefault(_spec["id"], set()).add(_spec["id"])
    for _alias in _spec["aliases"]:
        ALIAS_TO_HARNESS_IDS.setdefault(_alias.lower(), set()).add(_spec["id"])
    for _exe, _label in _spec["exe"].items():
        EXE_TO_HARNESS.setdefault(_exe, (_spec["id"], _label))


def classify_process(name: str, image_path: str = "", command_line: str = "") -> Optional[Tuple[str, str]]:
    """Best-effort harness attribution; command lines are never emitted."""
    lname = (name or "").strip().lower()
    image_l = (image_path or "").replace("/", "\\").lower()
    cmd = (command_line or "").replace("/", "\\")
    if lname == "claude.exe":
        if any(token in image_l for token in ("anthropicclaude", "\\claude\\app-", "claude desktop")):
            return "claude-desktop", "Claude Desktop"
        if any(token in cmd.lower() for token in ("anthropicclaude", "\\claude\\app-")):
            return "claude-desktop", "Claude Desktop"
        return "claude-code", "Claude Code"
    if lname == "python.exe" or lname.startswith("python3") or lname in ("pythonw.exe", "py.exe"):
        # Aider is commonly launched as `python -m aider`; other names can be
        # entry-point .exe shims and are already covered by EXE_TO_HARNESS.
        if re.search(r"(?i)(?:^|\s)-m\s+aider(?:\s|$)", cmd):
            return "aider", "Aider"
        return None
    if lname in EXE_TO_HARNESS:
        return EXE_TO_HARNESS[lname]
    # Node/Electron CLIs installed through npm/pnpm/bun wrappers.
    if lname in ("node.exe", "bun.exe", "deno.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "uv.exe", "npx.cmd") or lname.endswith(".cmd"):
        for spec in HARNESS_SPECS:
            if not spec["command_patterns"]:
                continue
            for pattern in spec["command_patterns"]:
                try:
                    if re.search(pattern, cmd):
                        label = next(iter(spec["exe"].values()), spec["name"])
                        return spec["id"], label
                except re.error:
                    continue
    return None


def exclude_ids(values: Iterable[str]) -> Tuple[set, List[str]]:
    ids: set = set()
    unknown: List[str] = []
    for value in values:
        for token in re.split(r"[,\s]+", value.strip()):
            if not token:
                continue
            key = token.lower().replace("_", "-")
            if key in ALIAS_TO_HARNESS_IDS:
                ids.update(ALIAS_TO_HARNESS_IDS[key])
            else:
                unknown.append(token)
    return ids, unknown


# ---------------------------------------------------------------------------
# Disks, volumes, SMART
# ---------------------------------------------------------------------------

def collect_disks_and_volumes() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Optional[str]]:
    script = r"""
$ErrorActionPreference = 'Stop'
$disks = @(Get-CimInstance Win32_DiskDrive | Sort-Object Index | ForEach-Object {
    $d = $_
    $letters = New-Object System.Collections.ArrayList
    foreach ($part in @(Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition)) {
        foreach ($ld in @(Get-CimAssociatedInstance -InputObject $part -ResultClassName Win32_LogicalDisk)) {
            if ($ld.DeviceID) { [void]$letters.Add([string]$ld.DeviceID) }
        }
    }
    [pscustomobject]@{
        index = [int]$d.Index
        model = [string]$d.Model
        serial = [string]$d.SerialNumber
        firmware = [string]$d.FirmwareRevision
        size_bytes = [uint64]$d.Size
        interface = [string]$d.InterfaceType
        media_type = [string]$d.MediaType
        pnp_device_id = [string]$d.PNPDeviceID
        letters = [string[]]$letters.ToArray()
    }
})
$volumes = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Sort-Object DeviceID | ForEach-Object {
    [pscustomobject]@{
        device_id = [string]$_.DeviceID
        label = [string]$_.VolumeName
        filesystem = [string]$_.FileSystem
        size_bytes = [uint64]$_.Size
        free_bytes = [uint64]$_.FreeSpace
    }
})
[pscustomobject]@{ disks = $disks; volumes = $volumes } | ConvertTo-Json -Depth 6 -Compress
"""
    data, error = run_powershell_json(script, timeout=45)
    if error is not None or not isinstance(data, dict):
        return [], [], error or "disk inventory returned an unexpected shape"
    disks_raw = data.get("disks") or []
    volumes_raw = data.get("volumes") or []
    if isinstance(disks_raw, dict):
        disks_raw = [disks_raw]
    if isinstance(volumes_raw, dict):
        volumes_raw = [volumes_raw]
    disks: List[Dict[str, Any]] = []
    for item in disks_raw:
        disks.append(
            {
                "index": parse_int(item.get("index"), 0),
                "model": str(item.get("model") or "unknown"),
                "serial": str(item.get("serial") or "").strip() or None,
                "firmware": str(item.get("firmware") or "").strip() or None,
                "size_bytes": parse_int(item.get("size_bytes"), 0),
                "interface": str(item.get("interface") or ""),
                "media_type": str(item.get("media_type") or ""),
                "pnp_device_id": str(item.get("pnp_device_id") or ""),
                "letters": [str(x) for x in (item.get("letters") or []) if x],
            }
        )
    volumes: List[Dict[str, Any]] = []
    disk_by_letter: Dict[str, int] = {}
    for disk in disks:
        for letter in disk["letters"]:
            disk_by_letter[letter.upper()] = disk["index"]
    for item in volumes_raw:
        size = parse_int(item.get("size_bytes"), 0) or 0
        free = parse_int(item.get("free_bytes"), 0) or 0
        used = max(size - free, 0)
        used_pct = (used / size * 100.0) if size else None
        free_pct = (free / size * 100.0) if size else None
        device = str(item.get("device_id") or "")
        volumes.append(
            {
                "device_id": device,
                "label": str(item.get("label") or ""),
                "filesystem": str(item.get("filesystem") or ""),
                "size_bytes": size,
                "free_bytes": free,
                "used_bytes": used,
                "used_pct": round(used_pct, 2) if used_pct is not None else None,
                "free_pct": round(free_pct, 2) if free_pct is not None else None,
                "disk_index": disk_by_letter.get(device.upper()),
                "full_warning": used_pct is not None and used_pct >= ROOT_FULL_PCT,
            }
        )
    return disks, volumes, None


def find_smartctl(explicit: Optional[str] = None) -> Optional[Path]:
    candidates: List[Path] = []
    if explicit:
        p = Path(explicit).expanduser()
        if p.is_file():
            return p
        which = shutil.which(explicit)
        if which:
            return Path(which)
        return None
    for name in ("smartctl.exe", "smartctl"):
        which = shutil.which(name)
        if which:
            candidates.append(Path(which))
    for env_key in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        base = os.environ.get(env_key)
        if base:
            candidates.append(Path(base) / "smartmontools" / "bin" / "smartctl.exe")
    candidates.append(Path(r"C:\Program Files\smartmontools\bin\smartctl.exe"))
    # winget / portable layouts sometimes use these locations.
    local_programs = os.environ.get("LOCALAPPDATA")
    if local_programs:
        candidates.append(Path(local_programs) / "Programs" / "smartmontools" / "bin" / "smartctl.exe")
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def _attr_map(table: Any) -> Dict[int, Dict[str, Any]]:
    result: Dict[int, Dict[str, Any]] = {}
    if not isinstance(table, list):
        return result
    for attr in table:
        if not isinstance(attr, dict):
            continue
        attr_id = parse_int(attr.get("id"), None)
        if attr_id is not None:
            result[attr_id] = attr
    return result


def parse_smartctl_json(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize `smartctl -j -a` output for NVMe, SATA SSD and HDD."""
    smart = payload.get("smartctl") if isinstance(payload.get("smartctl"), dict) else {}
    device = payload.get("device") if isinstance(payload.get("device"), dict) else {}
    protocol = str(device.get("protocol") or "").upper()
    dev_type = str(device.get("type") or "").lower()
    exit_status = parse_int(smart.get("exit_status"), 0) or 0
    messages: List[str] = []
    raw_messages = smart.get("messages")
    if isinstance(raw_messages, list):
        for msg in raw_messages:
            if isinstance(msg, dict) and msg.get("string"):
                messages.append(str(msg["string"]))
    info: Dict[str, Any] = {
        "available": True,
        "source": "smartctl",
        "protocol": protocol or dev_type or None,
        "model": payload.get("model_name"),
        "serial": payload.get("serial_number"),
        "firmware": payload.get("firmware_version"),
        "smartctl_exit_status": exit_status,
        "messages": messages[:6],
    }
    smart_status = payload.get("smart_status")
    passed = smart_status.get("passed") if isinstance(smart_status, dict) else None
    info["smart_passed"] = passed if isinstance(passed, bool) else None
    info["is_ssd"] = protocol == "NVME"

    temp = payload.get("temperature")
    if isinstance(temp, dict):
        info["temperature_c"] = parse_int(temp.get("current"), None)
    elif isinstance(temp, int):
        info["temperature_c"] = temp
    else:
        info["temperature_c"] = None
    pot = payload.get("power_on_time")
    info["power_on_hours"] = parse_int(pot.get("hours"), None) if isinstance(pot, dict) else None
    info["power_cycles"] = parse_int(payload.get("power_cycle_count"), None)
    info["capacity_bytes"] = parse_int((payload.get("user_capacity") or {}).get("bytes"), None) if isinstance(payload.get("user_capacity"), dict) else None
    info["logical_block_size"] = parse_int(payload.get("logical_block_size"), None)
    info["wear_pct_used"] = None
    info["endurance_remaining_pct"] = None
    info["lifetime_bytes_written"] = None
    info["lifetime_tbw_host"] = None
    info["host_gb_per_poh_day"] = None

    nvme = payload.get("nvme_smart_health_information_log")
    if isinstance(nvme, dict):
        info["is_ssd"] = True
        written_units = parse_int(nvme.get("data_units_written"), None)
        read_units = parse_int(nvme.get("data_units_read"), None)
        info["wear_pct_used"] = parse_int(nvme.get("percentage_used"), None)
        info["available_spare_pct"] = parse_int(nvme.get("available_spare"), None)
        info["available_spare_threshold_pct"] = parse_int(nvme.get("available_spare_threshold"), None)
        info["media_errors"] = parse_int(nvme.get("media_errors"), None)
        info["critical_warning"] = parse_int(nvme.get("critical_warning"), None)
        info["unsafe_shutdowns"] = parse_int(nvme.get("unsafe_shutdowns"), None)
        info["error_log_entries"] = parse_int(nvme.get("num_err_log_entries"), None)
        info["nvme_temperature_c"] = parse_int(nvme.get("temperature"), None)
        info["nvme_temperature_sensors_c"] = nvme.get("temperature_sensors") if isinstance(nvme.get("temperature_sensors"), list) else None
        info["data_units_written"] = written_units
        info["data_units_read"] = read_units
        # NVMe identifies one data unit as 1,000 * 512 bytes (512,000 bytes).
        info["lifetime_bytes_written"] = written_units * 512000 if written_units is not None else None
        info["lifetime_bytes_read"] = read_units * 512000 if read_units is not None else None
        info["lifetime_tbw_host"] = (info["lifetime_bytes_written"] / 1e12) if info["lifetime_bytes_written"] is not None else None
        if info["power_on_hours"] is None:
            info["power_on_hours"] = parse_int(nvme.get("power_on_hours"), None)
        if info["power_on_hours"] is not None and info["power_on_hours"] > 0 and info["lifetime_bytes_written"] is not None:
            info["host_gb_per_poh_day"] = (info["lifetime_bytes_written"] / 1e9) / (info["power_on_hours"] / 24.0)
        else:
            info["host_gb_per_poh_day"] = None
        if info["temperature_c"] is None:
            info["temperature_c"] = info.get("nvme_temperature_c")
        return info

    attrs = _attr_map((payload.get("ata_smart_attributes") or {}).get("table") if isinstance(payload.get("ata_smart_attributes"), dict) else None)
    rotation_rate = parse_int(payload.get("rotation_rate"), None)
    # Attribute 241 (Total_LBAs_Written) also exists on HDDs; only use
    # genuinely SSD-specific attributes when rotation_rate is absent.
    ssd_specific_names = {
        "Wear_Leveling_Count", "SSD_Life_Left", "Media_Wearout_Indicator",
        "Percentage_Used_Endurance_Indicator", "SSD_Life_Left_Min",
    }
    ssd_attr_present = any(str(attrs.get(i, {}).get("name", "")) in ssd_specific_names for i in attrs)
    if rotation_rate == 0:
        info["is_ssd"] = True
    elif rotation_rate is None and protocol == "ATA" and ssd_attr_present:
        info["is_ssd"] = True

    def raw_int(attr_id: int) -> Optional[int]:
        attr = attrs.get(attr_id)
        if not attr:
            return None
        return parse_int((attr.get("raw") or {}).get("value"), None)

    if info["power_on_hours"] is None:
        info["power_on_hours"] = raw_int(9)
    if info["temperature_c"] is None:
        info["temperature_c"] = raw_int(194)
    info["reallocated_sectors"] = raw_int(5)
    info["pending_sectors"] = raw_int(197)
    info["offline_uncorrectable"] = raw_int(198)
    info["reported_uncorrectable"] = raw_int(187)
    info["command_timeouts"] = raw_int(188)
    info["lbas_written_raw"] = raw_int(241)
    if info["lbas_written_raw"] is None:
        info["lbas_written_raw"] = raw_int(246)
    wear_attrs: List[Dict[str, Any]] = []
    for attr_id in (177, 230, 231, 232, 233, 241, 242, 246):
        attr = attrs.get(attr_id)
        if not attr:
            continue
        raw = attr.get("raw") if isinstance(attr.get("raw"), dict) else {}
        wear_attrs.append(
            {
                "id": attr_id,
                "name": attr.get("name"),
                "normalized_value": parse_int(attr.get("value"), None),
                "worst": parse_int(attr.get("worst"), None),
                "threshold": parse_int(attr.get("thresh"), None),
                "raw_value": parse_int(raw.get("value"), None),
                "raw_string": raw.get("string"),
            }
        )
    info["wear_attributes"] = wear_attrs
    # These vendor attributes have a reasonably stable meaning when present.
    if 202 in attrs and "Percentage_Used" in str(attrs[202].get("name", "")):
        info["wear_pct_used"] = raw_int(202)
    elif 231 in attrs:
        info["endurance_remaining_pct"] = parse_int(attrs[231].get("value"), None)
        info["endurance_remaining_source"] = "ATA attribute 231 normalized value (remaining life)"
    elif 233 in attrs:
        info["endurance_remaining_pct"] = parse_int(attrs[233].get("value"), None)
        info["endurance_remaining_source"] = "ATA attribute 233 normalized value (remaining life)"
    if not info["is_ssd"]:
        # HDD firmware does not expose SSD endurance counters.
        info.pop("wear_pct_used", None)
        info.pop("endurance_remaining_pct", None)
    return info


def query_smart_disks(disks: List[Dict[str, Any]], smartctl: Optional[Path]) -> Dict[int, Dict[str, Any]]:
    results: Dict[int, Dict[str, Any]] = {}
    if smartctl is None:
        return results
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    for disk in disks:
        idx = disk["index"]
        cmd = [str(smartctl), "-j", "-a", f"/dev/pd{idx}"]
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25, creationflags=creationflags, check=False)
        except subprocess.TimeoutExpired:
            results[idx] = {"available": False, "source": "smartctl", "error": "smartctl timed out after 25s"}
            continue
        except OSError as exc:
            results[idx] = {"available": False, "source": "smartctl", "error": f"smartctl launch failed: {exc}"}
            continue
        stdout = proc.stdout.decode("utf-8-sig", errors="replace").strip()
        stderr = proc.stderr.decode("utf-8-sig", errors="replace").strip()
        payload: Optional[Dict[str, Any]] = None
        if stdout.startswith("{"):
            try:
                parsed = json.loads(stdout)
                if isinstance(parsed, dict):
                    payload = parsed
            except json.JSONDecodeError:
                payload = None
        if payload is None:
            detail = stderr or stdout or f"exit code {proc.returncode}"
            results[idx] = {"available": False, "source": "smartctl", "error": clip(detail.replace("\r", " ").replace("\n", " "), 400)}
            continue
        try:
            info = parse_smartctl_json(payload)
        except Exception as exc:  # Defensive: a malformed vendor field must not abort the audit.
            results[idx] = {"available": False, "source": "smartctl", "error": f"SMART JSON parse failed: {exc}"}
            continue
        # Exit bits 0/1/2 are command/open/command-not-supported, 4 = prefail
        # threshold, 8 = failing now. Preserve data even when optional logs
        # fail (common on USB/SATA bridges, e.g. exit 4).
        meaningful = info.get("smart_passed") is not None or bool(info.get("wear_attributes")) or info.get("wear_pct_used") is not None
        if not meaningful and proc.returncode not in (0, 4):
            results[idx] = {
                "available": False,
                "source": "smartctl",
                "smartctl_exit_status": proc.returncode,
                "error": "; ".join(info.get("messages") or []) or f"smartctl exit code {proc.returncode}",
            }
        else:
            info["smartctl_returncode"] = proc.returncode
            results[idx] = info
    return results


# ---------------------------------------------------------------------------
# PDH physical-disk throughput (system wide, non-admin)
# ---------------------------------------------------------------------------

PDH_FMT_DOUBLE = 0x00000200
PDH_MORE_DATA = 0x800007D2
PDH_COUNTERS = (
    ("write_bytes_per_sec", r"\PhysicalDisk(*)\Disk Write Bytes/sec"),
    ("read_bytes_per_sec", r"\PhysicalDisk(*)\Disk Read Bytes/sec"),
    ("write_ops_per_sec", r"\PhysicalDisk(*)\Disk Writes/sec"),
    ("read_ops_per_sec", r"\PhysicalDisk(*)\Disk Reads/sec"),
)


class _PDH_FMT_COUNTERVALUE(ctypes.Structure):
    _fields_ = [("CStatus", wintypes.DWORD), ("doubleValue", ctypes.c_double)]


class _PDH_FMT_COUNTERVALUE_ITEM_W(ctypes.Structure):
    _fields_ = [("szName", wintypes.LPWSTR), ("FmtValue", _PDH_FMT_COUNTERVALUE)]


class PhysicalDiskSampler:
    """English PDH counters survive localized Windows; PdhAddEnglishCounterW."""

    def __init__(self) -> None:
        self.pdh: Any = None
        self.query = ctypes.c_void_p()
        self.counters: Dict[str, ctypes.c_void_p] = {}
        self.error: Optional[str] = None
        self.opened = False
        self.collect_error: Optional[str] = None

    @staticmethod
    def _rc(code: Any) -> int:
        return int(code) & 0xFFFFFFFF

    def open(self) -> bool:
        if not IS_WINDOWS:
            self.error = "PDH is available only on Windows"
            return False
        try:
            pdh = ctypes.WinDLL("pdh", use_last_error=True)
            pdh.PdhOpenQueryW.argtypes = [wintypes.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
            pdh.PdhOpenQueryW.restype = ctypes.c_long
            pdh.PdhAddEnglishCounterW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
            pdh.PdhAddEnglishCounterW.restype = ctypes.c_long
            pdh.PdhCollectQueryData.argtypes = [ctypes.c_void_p]
            pdh.PdhCollectQueryData.restype = ctypes.c_long
            pdh.PdhGetFormattedCounterArrayW.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
            pdh.PdhGetFormattedCounterArrayW.restype = ctypes.c_long
            pdh.PdhCloseQuery.argtypes = [ctypes.c_void_p]
            pdh.PdhCloseQuery.restype = ctypes.c_long
        except (OSError, AttributeError) as exc:
            self.error = f"PDH API unavailable: {exc}"
            return False
        self.pdh = pdh
        rc = self._rc(pdh.PdhOpenQueryW(None, 0, ctypes.byref(self.query)))
        if rc != 0:
            self.error = f"PdhOpenQueryW failed: 0x{rc:08X}"
            return False
        for key, path in PDH_COUNTERS:
            handle = ctypes.c_void_p()
            rc = self._rc(pdh.PdhAddEnglishCounterW(self.query, path, 0, ctypes.byref(handle)))
            if rc == 0:
                self.counters[key] = handle
        if not self.counters:
            self.error = "PDH could not add any PhysicalDisk counter (0x%08X)" % rc
            self.close()
            return False
        self.opened = True
        return True

    def collect(self) -> bool:
        if not self.opened or self.pdh is None:
            return False
        rc = self._rc(self.pdh.PdhCollectQueryData(self.query))
        if rc != 0:
            self.collect_error = f"PdhCollectQueryData failed: 0x{rc:08X}"
            return False
        self.collect_error = None
        return True

    def _array(self, handle: ctypes.c_void_p) -> Tuple[Optional[List[Tuple[str, float]]], Optional[str]]:
        size = wintypes.DWORD(0)
        count = wintypes.DWORD(0)
        rc = self._rc(self.pdh.PdhGetFormattedCounterArrayW(handle, PDH_FMT_DOUBLE, ctypes.byref(size), ctypes.byref(count), None))
        if rc not in (0, PDH_MORE_DATA):
            return None, f"0x{rc:08X}"
        if size.value == 0 or count.value == 0:
            return [], None
        buffer = ctypes.create_string_buffer(size.value)
        rc = self._rc(self.pdh.PdhGetFormattedCounterArrayW(handle, PDH_FMT_DOUBLE, ctypes.byref(size), ctypes.byref(count), buffer))
        if rc != 0:
            return None, f"0x{rc:08X}"
        items = (size.value // ctypes.sizeof(_PDH_FMT_COUNTERVALUE_ITEM_W)) + 1
        values: List[Tuple[str, float]] = []
        raw = ctypes.cast(buffer, ctypes.POINTER(_PDH_FMT_COUNTERVALUE_ITEM_W))
        for i in range(min(count.value, items)):
            item = raw[i]
            status = int(item.FmtValue.CStatus) & 0xFFFFFFFF
            if item.szName and status in (0, 1):  # PDH_CSTATUS_VALID_DATA / NEW_DATA
                values.append((item.szName, float(item.FmtValue.doubleValue)))
        return values, None

    def read(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "available": False,
            "source": "PDH English counters (PhysicalDisk)",
            "disks": [],
            "total": {},
            "error": None,
        }
        if not self.opened:
            result["error"] = self.error or "PDH query not opened"
            return result
        by_disk: Dict[int, Dict[str, Any]] = {}
        total: Dict[str, Optional[float]] = {}
        errors: Dict[str, str] = {}
        for key, _path in PDH_COUNTERS:
            handle = self.counters.get(key)
            if handle is None:
                errors[key] = "counter not available"
                continue
            values, error = self._array(handle)
            if error:
                errors[key] = error
                continue
            for instance, value in values:
                name = instance.strip()
                if name.lower() == "_total":
                    total[key] = value
                    continue
                match = re.match(r"^(\d+)(?:\s+(.*))?$", name)
                if not match:
                    continue
                idx = int(match.group(1))
                letters = [tok for tok in (match.group(2) or "").split() if re.match(r"^[A-Za-z]:$", tok)]
                row = by_disk.setdefault(idx, {"disk_index": idx, "letters": letters})
                row[key] = value
        result["disks"] = [by_disk[i] for i in sorted(by_disk)]
        if not any(k in total for k in ("write_bytes_per_sec", "read_bytes_per_sec")):
            for key in ("write_bytes_per_sec", "read_bytes_per_sec", "write_ops_per_sec", "read_ops_per_sec"):
                vals = [d[key] for d in by_disk.values() if key in d]
                if vals:
                    total[key] = sum(vals)
        result["total"] = total
        result["available"] = bool(by_disk) and "write_bytes_per_sec" in total
        if errors:
            result["counter_errors"] = errors
        if not result["available"]:
            result["error"] = self.collect_error or "no PhysicalDisk samples returned"
        return result

    def close(self) -> None:
        if self.opened and self.pdh is not None:
            try:
                self.pdh.PdhCloseQuery(self.query)
            except Exception:
                pass
        self.opened = False
        self.counters = {}


# ---------------------------------------------------------------------------
# Per-process logical write counters (Win32)
# ---------------------------------------------------------------------------

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_IO_COUNTERS_FIELDS = [
    ("ReadOperationCount", ctypes.c_ulonglong),
    ("WriteOperationCount", ctypes.c_ulonglong),
    ("OtherOperationCount", ctypes.c_ulonglong),
    ("ReadTransferCount", ctypes.c_ulonglong),
    ("WriteTransferCount", ctypes.c_ulonglong),
    ("OtherTransferCount", ctypes.c_ulonglong),
]


class PROCESS_IO_COUNTERS(ctypes.Structure):
    _fields_ = PROCESS_IO_COUNTERS_FIELDS


def _load_process_apis() -> Dict[str, Any]:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetProcessIoCounters.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESS_IO_COUNTERS)]
    kernel32.GetProcessIoCounters.restype = wintypes.BOOL
    kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    kernel32.GetProcessTimes.restype = wintypes.BOOL
    kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    psapi.EnumProcesses.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    psapi.EnumProcesses.restype = wintypes.BOOL
    return {"kernel32": kernel32, "psapi": psapi}


def _ft_to_int(ft: wintypes.FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def snapshot_processes(apis: Dict[str, Any]) -> Tuple[Dict[Tuple[int, int], Dict[str, Any]], Dict[str, int]]:
    """Return {(pid, creation_time): counters}; unreadable processes are counted."""
    kernel32 = apis["kernel32"]
    psapi = apis["psapi"]
    capacity = 65536
    while True:
        array_type = wintypes.DWORD * capacity
        pid_array = array_type()
        needed = wintypes.DWORD(0)
        ok = psapi.EnumProcesses(pid_array, ctypes.sizeof(pid_array), ctypes.byref(needed))
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        count = needed.value // ctypes.sizeof(wintypes.DWORD)
        if count < capacity or capacity >= 262144:
            break
        capacity *= 2
    result: Dict[Tuple[int, int], Dict[str, Any]] = {}
    stats = {"enumerated": 0, "open_failed": 0, "counter_failed": 0}
    for i in range(min(count, capacity)):
        pid = int(pid_array[i])
        if pid == 0:
            continue
        stats["enumerated"] += 1
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            stats["open_failed"] += 1
            continue
        try:
            io = PROCESS_IO_COUNTERS()
            if not kernel32.GetProcessIoCounters(handle, ctypes.byref(io)):
                stats["counter_failed"] += 1
                continue
            creation = wintypes.FILETIME()
            exit_time = wintypes.FILETIME()
            kernel_time = wintypes.FILETIME()
            user_time = wintypes.FILETIME()
            if not kernel32.GetProcessTimes(handle, ctypes.byref(creation), ctypes.byref(exit_time), ctypes.byref(kernel_time), ctypes.byref(user_time)):
                creation_id = 0
            else:
                creation_id = _ft_to_int(creation)
            name_buffer = ctypes.create_unicode_buffer(32768)
            name_size = wintypes.DWORD(len(name_buffer))
            image = ""
            if kernel32.QueryFullProcessImageNameW(handle, 0, name_buffer, ctypes.byref(name_size)):
                image = name_buffer.value
            name = os.path.basename(image.replace("/", "\\")) if image else f"pid-{pid}"
            result[(pid, creation_id)] = {
                "pid": pid,
                "name": name,
                "image": image,
                "write_bytes": int(io.WriteTransferCount),
                "write_ops": int(io.WriteOperationCount),
                "write_other_bytes": int(io.OtherTransferCount),
                "read_bytes": int(io.ReadTransferCount),
            }
        finally:
            kernel32.CloseHandle(handle)
    return result, stats


def collect_process_metadata() -> Tuple[Dict[int, Dict[str, str]], Optional[str]]:
    """Win32_Process names/command lines, used only for ephemeral matching."""
    script = r"""
$ErrorActionPreference = 'SilentlyContinue'
$items = @(Get-CimInstance Win32_Process | ForEach-Object {
    [pscustomobject]@{
        pid = [int]$_.ProcessId
        name = [string]$_.Name
        path = [string]$_.ExecutablePath
        cmd = [string]$_.CommandLine
    }
})
@{ items = $items } | ConvertTo-Json -Depth 4 -Compress
"""
    data, error = run_powershell_json(script, timeout=30)
    if error is not None or not isinstance(data, dict):
        return {}, error or "Win32_Process returned an unexpected shape"
    items = data.get("items") or []
    if isinstance(items, dict):
        items = [items]
    meta: Dict[int, Dict[str, str]] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        pid = parse_int(item.get("pid"), None)
        if pid is not None:
            meta[pid] = {
                "name": str(item.get("name") or ""),
                "path": str(item.get("path") or ""),
                "cmd": str(item.get("cmd") or ""),
            }
    return meta, None


def build_process_report(
    before: Dict[Tuple[int, int], Dict[str, Any]],
    after: Dict[Tuple[int, int], Dict[str, Any]],
    elapsed: float,
    metadata: Dict[int, Dict[str, str]],
    excluded_ids: set,
) -> Dict[str, Any]:
    elapsed = max(elapsed, 1e-6)
    rows: List[Dict[str, Any]] = []
    for key, current in after.items():
        old = before.get(key)
        if old is None:
            continue
        pid = current["pid"]
        meta = metadata.get(pid) or {}
        # Prefer kernel image path; fall back to CIM fields for protected or
        # short-lived processes where QueryFullProcessImageName was empty.
        image = current.get("image") or meta.get("path") or ""
        name = current.get("name") or meta.get("name") or f"pid-{pid}"
        if name.lower() in ("pid", "") or name.startswith("pid-"):
            name = meta.get("name") or name
        cmd = meta.get("cmd") or ""
        harness = classify_process(name, image, cmd)
        wrote = max(current["write_bytes"] - old["write_bytes"], 0)
        ops = max(current["write_ops"] - old["write_ops"], 0)
        row: Dict[str, Any] = {
            "pid": pid,
            "name": name,
            "logical_write_bytes": current["write_bytes"],
            "logical_write_ops": current["write_ops"],
            "logical_write_delta_bytes": wrote,
            "logical_write_ops_delta": ops,
            "active_logical_write_bytes_per_sec": wrote / elapsed,
            "active_logical_write_ops_per_sec": ops / elapsed,
            "physical_write_bytes": None,
            "write_amp": None,
            "physical_attribution": "unavailable_without_privileged_ETW",
            "harness_id": harness[0] if harness else None,
            "harness": harness[1] if harness else None,
            "excluded_harness": bool(harness and harness[0] in excluded_ids),
        }
        rows.append(row)
    visible = [r for r in rows if not r["excluded_harness"]]
    harness_rows = [r for r in visible if r["harness_id"]]
    harness_rows.sort(key=lambda r: (-r["active_logical_write_bytes_per_sec"], -r["logical_write_bytes"]))
    heavy = [
        r for r in visible
        if not r["harness_id"] and (r["logical_write_bytes"] >= HEAVY_CUM_BYTES or r["active_logical_write_bytes_per_sec"] >= HEAVY_RATE_BYTES_S)
    ]
    heavy.sort(key=lambda r: (-r["active_logical_write_bytes_per_sec"], -r["logical_write_bytes"]))
    return {
        "sampling_window_sec": round(elapsed, 3),
        "accessible_processes_before": len(before),
        "accessible_processes_after": len(after),
        "harness_processes": harness_rows,
        "heavy_non_harness": heavy[:10],
        "heavy_non_harness_total": len(heavy),
        "all_processes": sorted(visible, key=lambda r: (-r["logical_write_bytes"])),
        "notes": [
            "Windows GetProcessIoCounters reports requested write-transfer bytes for all write I/O (files, pipes, sockets, devices), not physical flash writes.",
            "Windows exposes no supported unprivileged per-process physical write counter; physical_write_bytes and per-process write_amp are null rather than estimated.",
        ],
    }


# ---------------------------------------------------------------------------
# SQLite inspection (read-only)
# ---------------------------------------------------------------------------

SQLITE_EXTENSIONS = {".db", ".sqlite", ".sqlite3", ".vscdb", ".db3"}
SQLITE_SKIP_DIRS = {
    "node_modules", ".git", "__pycache__", "cache", "code cache", "cacheddata",
    "gpucache", "gpupersistentcache", "dawngraphitecache", "dawnwebgpucache",
    "grshadercache", "shadercache", "blob_storage", "local storage",
    "session storage", "service worker", "extensions",
}


def read_sqlite_header(path: Path) -> Optional[Dict[str, Any]]:
    try:
        with open(path, "rb") as handle:
            header = handle.read(100)
    except OSError:
        return None
    if len(header) < 100 or not header.startswith(b"SQLite format 3\x00"):
        return None
    page_size = int.from_bytes(header[16:18], "big")
    if page_size == 1:
        page_size = 65536
    if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        page_size = 4096
    write_version = header[18]
    read_version = header[19]
    page_count = int.from_bytes(header[28:32], "big")
    freelist_count = int.from_bytes(header[36:40], "big")
    return {
        "page_size": page_size,
        "page_count": page_count,
        "freelist_count": freelist_count,
        "write_version": write_version,
        "read_version": read_version,
        "header_journal_mode": "wal" if write_version == 2 and read_version == 2 else "rollback",
    }


def inspect_sqlite(path: Path) -> Optional[Dict[str, Any]]:
    try:
        stat = path.stat()
    except OSError:
        return None
    header = read_sqlite_header(path)
    if header is None:
        return None
    info: Dict[str, Any] = {
        "size_bytes": stat.st_size,
        "size_mb": round(stat.st_size / (1024 * 1024), 2),
        "last_modified_utc": iso_utc(stat.st_mtime),
        "page_size": header["page_size"],
        "page_count": header["page_count"],
        "freelist_count": header["freelist_count"],
        "journal_mode": header["header_journal_mode"],
        "journal_mode_source": "database_header",
        "inspection_method": "header_only",
    }
    conn: Optional[sqlite3.Connection] = None
    try:
        # mode=ro + query_only: no schema changes, no PRAGMA writes, no VACUUM.
        uri = path.absolute().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=0.4)
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-2048")
        jm = conn.execute("PRAGMA journal_mode").fetchone()
        ps = conn.execute("PRAGMA page_size").fetchone()
        pc = conn.execute("PRAGMA page_count").fetchone()
        fc = conn.execute("PRAGMA freelist_count").fetchone()
        if jm and jm[0] is not None:
            info["journal_mode"] = str(jm[0]).lower()
            info["journal_mode_source"] = "PRAGMA_journal_mode"
        if ps and ps[0]:
            info["page_size"] = int(ps[0])
        if pc and pc[0] is not None:
            info["page_count"] = int(pc[0])
        if fc and fc[0] is not None:
            info["freelist_count"] = int(fc[0])
        info["inspection_method"] = "sqlite3_read_only"
    except sqlite3.Error as exc:
        info["pragma_error"] = str(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
    page_size = info["page_size"] or 4096
    pages = info["page_count"] or 0
    free_pages = info["freelist_count"] or 0
    info["freelist_pct"] = round(free_pages / pages * 100.0, 2) if pages > 0 else None
    info["freelist_bytes"] = free_pages * page_size
    info["page_size_effective_bytes"] = page_size
    wal_path = Path(str(path) + "-wal")
    journal_path = Path(str(path) + "-journal")
    try:
        info["wal_bytes"] = wal_path.stat().st_size if wal_path.is_file() else 0
    except OSError:
        info["wal_bytes"] = 0
    try:
        info["rollback_journal_bytes"] = journal_path.stat().st_size if journal_path.is_file() else 0
    except OSError:
        info["rollback_journal_bytes"] = 0
    info["wal_mb"] = round(info["wal_bytes"] / (1024 * 1024), 2)
    flags: List[str] = []
    if info["journal_mode"] != "wal" and stat.st_size >= SQLITE_NONWAL_MIN_BYTES:
        flags.append("non_wal_journal")
    if (
        stat.st_size >= SQLITE_FREELIST_MIN_BYTES
        and info["freelist_pct"] is not None
        and info["freelist_pct"] >= SQLITE_FREELIST_PCT
    ):
        flags.append("large_freelist")
    info["flags"] = flags
    return info


def discover_sqlite_files(state_roots: Sequence[Tuple[Path, str]]) -> List[Tuple[Path, str]]:
    found: Dict[str, Tuple[Path, str]] = {}
    seen_roots: set = set()
    os_isjunction = getattr(os.path, "isjunction", None)
    for root, harness in state_roots:
        try:
            if not root.is_dir():
                continue
            root_key = os.path.normcase(os.path.abspath(str(root)))
        except OSError:
            continue
        if root_key in seen_roots:
            continue
        seen_roots.add(root_key)
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False, onerror=lambda _e: None):
            try:
                rel_parts = Path(dirpath).relative_to(root).parts
            except ValueError:
                rel_parts = ()
            if len(rel_parts) >= 7:
                dirnames[:] = []
                continue
            kept: List[str] = []
            for dirname in dirnames:
                if dirname.lower() in SQLITE_SKIP_DIRS:
                    continue
                full = os.path.join(dirpath, dirname)
                try:
                    if os.path.islink(full) or (os_isjunction is not None and os_isjunction(full)):
                        continue
                except OSError:
                    continue
                kept.append(dirname)
            dirnames[:] = kept
            for filename in filenames:
                ext = os.path.splitext(filename)[1].lower()
                if ext not in SQLITE_EXTENSIONS:
                    continue
                full_path = Path(dirpath) / filename
                key = os.path.normcase(os.path.abspath(str(full_path)))
                if key in found:
                    continue
                try:
                    if os.path.islink(full_path):
                        continue
                    size = full_path.stat().st_size
                except OSError:
                    continue
                if size > 0:
                    found[key] = (full_path, harness)
    return sorted(found.values(), key=lambda item: item[0].stat().st_size if item[0].exists() else 0, reverse=True)


def audit_sqlite(harnesses: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    roots: List[Tuple[Path, str]] = []
    for spec in harnesses:
        for root in spec["state_dirs"]:
            roots.append((root, spec["name"]))
    candidates = discover_sqlite_files(roots)
    databases: List[Dict[str, Any]] = []
    for path, harness in candidates[:MAX_SQLITE_FILES]:
        info = inspect_sqlite(path)
        if info is None:
            continue
        info["path"] = str(path)
        info["harness"] = harness
        info["name"] = path.name
        databases.append(info)
    databases.sort(key=lambda d: d["size_bytes"], reverse=True)
    flagged = [d for d in databases if d["flags"]]
    return {
        "state_roots_examined": len({os.path.normcase(str(p)) for p, _ in roots if p.is_dir()}),
        "candidate_files": len(candidates),
        "inspection_limit": MAX_SQLITE_FILES,
        "databases": databases,
        "flagged_count": len(flagged),
        "non_wal_count": sum(1 for d in databases if "non_wal_journal" in d["flags"]),
        "large_freelist_count": sum(1 for d in databases if "large_freelist" in d["flags"]),
    }


# ---------------------------------------------------------------------------
# Directory usage buckets (read-only, no reparse-point traversal)
# ---------------------------------------------------------------------------

def directory_stats(path: Path) -> Dict[str, Any]:
    total = 0
    files = 0
    errors = 0
    newest: Optional[float] = None
    stack = [str(path)]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as iterator:
                for entry in iterator:
                    try:
                        if is_reparse_or_link(entry):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            stat = entry.stat(follow_symlinks=False)
                            total += stat.st_size
                            files += 1
                            if newest is None or stat.st_mtime > newest:
                                newest = stat.st_mtime
                    except OSError:
                        errors += 1
        except OSError:
            errors += 1
    return {"size_bytes": total, "file_count": files, "errors": errors, "newest_mtime": newest}


def collect_usage_buckets(harnesses: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    buckets: List[Dict[str, Any]] = []
    seen: set = set()
    os_isjunction = getattr(os.path, "isjunction", None)

    def add_bucket(path: Path, kind: str, label: str, harness: Optional[str], note: Optional[str] = None) -> None:
        try:
            if not path.is_dir():
                return
            key = os.path.normcase(os.path.abspath(str(path)))
        except OSError:
            return
        if key in seen:
            return
        seen.add(key)
        stats = directory_stats(path)
        buckets.append(
            {
                "path": str(path),
                "label": label,
                "harness": harness,
                "kind": kind,
                "size_bytes": stats["size_bytes"],
                "size_mb": round(stats["size_bytes"] / (1024 * 1024), 2),
                "file_count": stats["file_count"],
                "newest_utc": iso_utc(stats["newest_mtime"]),
                "read_errors": stats["errors"],
                "automatic_delete": False,
                "note": note or "Review before removing: may contain active sessions, backups or data you want to keep.",
            }
        )

    for spec in harnesses:
        for path, kind, label in spec["buckets"]:
            add_bucket(path, kind, label, spec["name"])

    # Superseded binary versions. Only all-but-newest candidates are marked;
    # the user must confirm the actually running version before any cleanup.
    version_roots = [
        (HOME / ".local" / "share" / "claude" / "versions", "Claude Code"),
        (LOCAL / "Programs" / "claude" / "versions", "Claude Code"),
    ]
    for root, label in version_roots:
        try:
            if not root.is_dir():
                continue
            children: List[Tuple[Path, float]] = []
            for child in root.iterdir():
                try:
                    if child.is_dir() and not child.is_symlink() and not (os_isjunction is not None and os_isjunction(child)):
                        children.append((child, child.stat().st_mtime))
                except OSError:
                    continue
            if len(children) > 1:
                children.sort(key=lambda item: item[1], reverse=True)
                for child, _mtime in children[1:]:
                    add_bucket(
                        child, "superseded_version_candidate", f"{label} older version {child.name}", label,
                        "Older than the newest version folder by mtime; verify the active binary/symlink target before pruning.",
                    )
        except OSError:
            continue

    # Reusable browser automation runtimes are not stale by definition, but
    # they are often the largest reclaimable harness-adjacent toolchain.
    for path in (LOCAL / "ms-playwright", HOME / ".cache" / "ms-playwright", LOCAL / "ms-playwright-go"):
        add_bucket(
            path, "browser_toolchain", "Playwright browser toolchain", None,
            "Reusable automation runtime, not necessarily stale. Remove only unused browser revisions.",
        )
    buckets.sort(key=lambda b: b["size_bytes"], reverse=True)
    return buckets


# ---------------------------------------------------------------------------
# Report assembly and findings
# ---------------------------------------------------------------------------

def is_elevated() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def derive_findings(
    disks: Sequence[Dict[str, Any]],
    volumes: Sequence[Dict[str, Any]],
    sqlite_report: Dict[str, Any],
) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    def add(severity: str, area: str, message: str) -> None:
        findings.append({"severity": severity, "area": area, "message": message})

    for volume in volumes:
        if volume.get("full_warning"):
            add(
                "warning", "volume",
                f"{volume['device_id']} is {volume['used_pct']:.1f}% full "
                f"({human_bytes(volume['free_bytes'])} free of {human_bytes(volume['size_bytes'])}); "
                f"threshold is {ROOT_FULL_PCT:.0f}%. Low free space increases flash garbage-collection pressure.",
            )
    for disk in disks:
        smart = disk.get("smart") or {}
        label = f"Disk {disk['index']} ({disk['model']})"
        if not smart.get("available"):
            continue
        if smart.get("smart_passed") is False:
            add("critical", "smart", f"{label}: SMART overall health assessment FAILED.")
        warning_bits = parse_int(smart.get("critical_warning"), 0) or 0
        if warning_bits:
            add("warning", "smart", f"{label}: NVMe critical_warning bitmask is 0x{warning_bits:X}.")
        media_errors = parse_int(smart.get("media_errors"), 0) or 0
        if media_errors > 0:
            add("warning", "smart", f"{label}: NVMe media_errors = {media_errors}.")
        wear = smart.get("wear_pct_used")
        if wear is not None:
            if wear >= 90:
                add("critical", "endurance", f"{label}: controller reports {wear}% endurance used.")
            elif wear >= 80:
                add("warning", "endurance", f"{label}: controller reports {wear}% endurance used.")
        spare = smart.get("available_spare_pct")
        threshold = smart.get("available_spare_threshold_pct")
        if spare is not None and threshold is not None and spare < threshold:
            add("warning", "endurance", f"{label}: available spare {spare}% is below threshold {threshold}%.")
        remaining = smart.get("endurance_remaining_pct")
        if remaining is not None and remaining < 10:
            add("warning", "endurance", f"{label}: ATA normalized remaining-life indicator is {remaining}%.")
        reallocated = parse_int(smart.get("reallocated_sectors"), 0) or 0
        if reallocated > 0:
            kind = "SSD" if smart.get("is_ssd") else "HDD"
            add(
                "warning", "smart",
                f"{label}: {kind} reports {reallocated} reallocated sector(s) (ATA attribute 5). Monitor and keep backups.",
            )
    for db in sqlite_report.get("databases", []):
        if "non_wal_journal" in db["flags"]:
            add(
                "warning", "sqlite",
                f"{db['name']} ({human_bytes(db['size_bytes'])}, {db['harness']}): journal_mode={db['journal_mode']} "
                f"on a DB >= 5 MiB; rollback journals can amplify small random writes. Confirm app compatibility before changing mode.",
            )
        if "large_freelist" in db["flags"]:
            add(
                "warning", "sqlite",
                f"{db['name']} ({human_bytes(db['size_bytes'])}, {db['harness']}): {db['freelist_pct']:.1f}% freelist "
                f"(~{human_bytes(db['freelist_bytes'])} internal free pages); consider an offline checkpoint + VACUUM.",
            )
    return findings


def build_report(sample_secs: float, smartctl_arg: Optional[str]) -> Dict[str, Any]:
    started = time.time()
    disks, volumes, inventory_error = collect_disks_and_volumes()
    smartctl_path = find_smartctl(smartctl_arg)
    smart_results = query_smart_disks(disks, smartctl_path)
    for disk in disks:
        result = smart_results.get(disk["index"])
        if result is None:
            result = {
                "available": False,
                "source": "smartctl",
                "error": (
                    "smartctl not found; install smartmontools or pass --smartctl PATH"
                    if smartctl_path is None
                    else "no SMART result returned for this disk"
                ),
            }
        disk["smart"] = result

    metadata, metadata_error = collect_process_metadata()
    apis = _load_process_apis()
    sampler = PhysicalDiskSampler()
    pdh_opened = sampler.open()
    if pdh_opened:
        sampler.collect()  # prime rate counters
    before, before_stats = snapshot_processes(apis)
    t0 = time.perf_counter()
    time.sleep(sample_secs)
    after, after_stats = snapshot_processes(apis)
    t1 = time.perf_counter()
    if pdh_opened:
        sampler.collect()
        physical = sampler.read()
        sampler.close()
    else:
        physical = sampler.read()
    physical["sampling_window_sec"] = round(t1 - t0, 3)
    for row in physical.get("disks", []):
        disk = next((d for d in disks if d["index"] == row["disk_index"]), None)
        row["model"] = disk["model"] if disk else None

    report = {
        "schema_version": 1,
        "skill": "ssd-wear-audit",
        "skill_version": SKILL_VERSION,
        "generated_at_utc": iso_utc(started),
        "host": {
            "hostname": platform.node(),
            "os": sys.platform,
            "windows_release": None,
            "windows_version": None,
            "elevated": is_elevated(),
            "python": sys.version.split()[0],
        },
        "inventory_error": inventory_error,
        "smart": {
            "tool_available": smartctl_path is not None,
            "smartctl_path": str(smartctl_path) if smartctl_path else None,
            "queried": len(smart_results),
            "available_for_disks": sum(1 for d in disks if d["smart"].get("available")),
        },
        "disks": disks,
        "volumes": volumes,
        "physical_io": physical,
        # Populated below after report-level assembly.
        "processes": {},
        "sqlite": {},
        "storage_buckets": [],
        "findings": [],
        "summary": {},
        "limitations": [
            "All checks are read-only. Nothing is deleted, no service is stopped and no SQLite PRAGMA is changed.",
            "Windows does not expose a supported unprivileged per-process physical-write counter. Logical write bytes are requested write transfers and include pipes/sockets; do not treat their ratio to another layer as per-process write amplification.",
            "PDH PhysicalDisk throughput is system-wide. SMART availability depends on controller/driver/bridge support and smartmontools.",
            "Directory sizes are apparent file sizes and exclude reparse points/junctions. Buckets and backups need review; they are not an automatic deletion list.",
        ],
    }
    report["_process_before"] = before
    report["_process_after"] = after
    report["_process_elapsed"] = t1 - t0
    report["_process_metadata"] = metadata
    report["_process_metadata_error"] = metadata_error
    report["_started_epoch"] = started
    return report


def finalize_report(report: Dict[str, Any], before: Dict[Tuple[int, int], Dict[str, Any]], after: Dict[Tuple[int, int], Dict[str, Any]], elapsed: float, metadata: Dict[int, Dict[str, str]], metadata_error: Optional[str], excluded: set) -> Dict[str, Any]:
    process_report = build_process_report(before, after, elapsed, metadata, excluded)
    if metadata_error:
        process_report["metadata_warning"] = metadata_error
    report["processes"] = process_report
    report["sqlite"] = audit_sqlite(HARNESS_SPECS)
    report["storage_buckets"] = collect_usage_buckets(HARNESS_SPECS)
    report["findings"] = derive_findings(report["disks"], report["volumes"], report["sqlite"])
    counts = {"critical": 0, "warning": 0, "info": 0}
    for finding in report["findings"]:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    counts["total"] = len(report["findings"])
    report["summary"] = counts
    started_epoch = report.pop("_started_epoch", None)
    report["scan_duration_sec"] = round(time.time() - started_epoch, 2) if started_epoch is not None else None
    return report


# ---------------------------------------------------------------------------
# Human-readable output
# ---------------------------------------------------------------------------

def render_table(headers: Sequence[str], rows: Sequence[Sequence[Any]], right: Sequence[int] = ()) -> List[str]:
    text_rows = [[str(c) if c is not None else "" for c in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in text_rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    def fmt(cells: Sequence[str]) -> str:
        out = []
        for i, cell in enumerate(cells):
            out.append(cell.rjust(widths[i]) if i in right else cell.ljust(widths[i]))
        return "  ".join(out).rstrip()
    lines = [fmt(headers), "  ".join("-" * w for w in widths)]
    lines.extend(fmt(row) for row in text_rows)
    return lines


def render_human(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    host = report.get("host") or {}
    lines.append(f"SSD Wear Audit {report.get('skill_version', '')} - Windows read-only report")
    lines.append(
        f"Host: {host.get('hostname')} | {host.get('os') or 'Windows'} (build {host.get('windows_version') or 'n/a'}) | "
        f"elevated={host.get('elevated')} | Python {host.get('python')} | UTC {report.get('generated_at_utc')}"
    )
    physical = report.get("physical_io") or {}
    lines.append(f"Active I/O sampling window: {physical.get('sampling_window_sec', report.get('processes', {}).get('sampling_window_sec', 'n/a'))} s")
    if report.get("inventory_error"):
        lines.append(f"DISK INVENTORY ERROR: {report['inventory_error']}")
    lines.append("")

    lines.append("== Hardware disks / SMART ==")
    rows = []
    for disk in report.get("disks", []):
        smart = disk.get("smart") or {}
        if smart.get("available"):
            kind = "NVMe SSD" if str(smart.get("protocol") or "").upper() == "NVME" else ("SSD" if smart.get("is_ssd") else "HDD/other")
            health = "PASS" if smart.get("smart_passed") is True else ("FAIL" if smart.get("smart_passed") is False else "n/a")
            temp = smart.get("temperature_c")
            temp_s = f"{temp}C" if temp is not None else "n/a"
            poh = smart.get("power_on_hours")
            poh_s = f"{poh}h" if poh is not None else "n/a"
            wear = smart.get("wear_pct_used")
            wear_s = f"{wear}% used" if wear is not None else (
                f"{smart.get('endurance_remaining_pct')}% left" if smart.get("endurance_remaining_pct") is not None else "n/a"
            )
            tbw = smart.get("lifetime_tbw_host")
            tbw_s = f"{tbw:.2f} TB host" if tbw is not None else "n/a"
            per_day = smart.get("host_gb_per_poh_day")
            per_day_s = f"{per_day:.2f}" if per_day is not None else "n/a"
        else:
            kind = health = wear_s = tbw_s = per_day_s = temp_s = poh_s = "n/a"
        letters = ",".join(disk.get("letters") or []) or "-"
        rows.append([
            disk["index"], clip(str(disk.get("model") or ""), 30), letters, kind,
            human_bytes(disk.get("size_bytes")), health, temp_s, poh_s, wear_s, tbw_s, per_day_s,
        ])
    if rows:
        lines.extend(render_table(
            ["Disk", "Model", "Letters", "Type", "Capacity", "SMART", "Temp", "POH", "Endurance", "Host written", "GB/POH-day"],
            rows,
        ))
    else:
        lines.append("No physical disk inventory available.")
    lines.append("GB/POH-day = host bytes written per 24h powered-on (NVMe data_units_written * 512000 bytes; not NAND-level wear).")
    for disk in report.get("disks", []):
        smart = disk.get("smart") or {}
        if smart.get("available"):
            if smart.get("wear_attributes"):
                attrs = ", ".join(
                    f"ID {a['id']} {a['name']} norm={a.get('normalized_value')} raw={a.get('raw_string') or a.get('raw_value')}"
                    for a in smart["wear_attributes"]
                )
                lines.append(f"  Disk {disk['index']} ATA wear/count attributes: {attrs}")
            if smart.get("smartctl_returncode") not in (None, 0):
                lines.append(f"  Disk {disk['index']} smartctl return code {smart.get('smartctl_returncode')} (data retained when optional logs were unavailable).")
        else:
            lines.append(f"  Disk {disk['index']} SMART unavailable: {smart.get('error')}")
    if not report.get("smart", {}).get("tool_available"):
        lines.append("  Install smartmontools (e.g. `winget install smartmontools.smartmontools`) or pass `--smartctl PATH` for hardware wear data.")
    lines.append("")

    lines.append("== Fixed volumes ==")
    rows = []
    for vol in report.get("volumes", []):
        rows.append([
            vol["device_id"], clip(vol.get("label") or "", 18), vol.get("filesystem") or "",
            human_bytes(vol.get("size_bytes")), human_bytes(vol.get("free_bytes")),
            f"{vol['used_pct']:.1f}%" if vol.get("used_pct") is not None else "n/a",
            "FULL WARNING" if vol.get("full_warning") else "ok",
        ])
    lines.extend(render_table(["Drive", "Label", "FS", "Size", "Free", "Used", "Status"], rows) if rows else ["No fixed volumes available."])
    lines.append("")

    lines.append("== Physical disk throughput (system-wide, PDH) ==")
    if physical.get("available"):
        rows = []
        for row in physical.get("disks", []):
            rows.append([
                row.get("disk_index"), clip(row.get("model") or "unknown", 30), ",".join(row.get("letters") or []) or "-",
                human_rate(row.get("write_bytes_per_sec")), human_rate(row.get("read_bytes_per_sec")),
                f"{row.get('write_ops_per_sec', 0):.1f}" if row.get("write_ops_per_sec") is not None else "n/a",
            ])
        total = physical.get("total") or {}
        rows.append(["ALL", "Total", "-", human_rate(total.get("write_bytes_per_sec")), human_rate(total.get("read_bytes_per_sec")), f"{total.get('write_ops_per_sec', 0):.1f}" if total.get("write_ops_per_sec") is not None else "n/a"])
        lines.extend(render_table(["Disk", "Model", "Letters", "Write", "Read", "Write IOPS"], rows))
    else:
        lines.append(f"Unavailable: {physical.get('error')}")
    lines.append("")

    lines.append("== Per-process writes ==")
    processes = report.get("processes") or {}
    lines.append("Metric: logical write-transfer bytes delta over the sampling window (requested bytes; includes pipes/sockets/devices).")
    lines.append("Per-process physical writes and write amplification: n/a on Windows without privileged ETW attribution.")
    lines.append("Harness-associated processes:")
    rows = []
    for row in processes.get("harness_processes", []):
        rows.append([
            row["pid"], clip(row["name"], 24), row.get("harness") or "", human_bytes(row["logical_write_bytes"]),
            human_bytes(row["logical_write_delta_bytes"]), human_rate(row["active_logical_write_bytes_per_sec"]),
            str(row.get("logical_write_ops_delta", 0)),
        ])
    if rows:
        lines.extend(render_table(["PID", "Process", "Harness", "Written (logical)", "Delta", "Active", "Write ops delta"], rows, right=(0, 6)))
    else:
        lines.append("  (none accessible or detected in this sample; use --exclude-harness only to filter detected rows)")
    lines.append(f"Non-harness heavy writers (cumulative >= 500 MiB or active >= 50 KiB/s): {processes.get('heavy_non_harness_total', 0)}")
    rows = []
    for row in processes.get("heavy_non_harness", []):
        rows.append([
            row["pid"], clip(row["name"], 28), human_bytes(row["logical_write_bytes"]),
            human_rate(row["active_logical_write_bytes_per_sec"]), str(row.get("logical_write_ops_delta", 0)),
        ])
    if rows:
        lines.extend(render_table(["PID", "Process", "Written (logical)", "Active", "Write ops delta"], rows, right=(0, 4)))
    lines.append("")

    lines.append("== Harness SQLite health (read-only) ==")
    sqlite_report = report.get("sqlite") or {}
    dbs = sqlite_report.get("databases", [])
    lines.append(
        f"Inspected {len(dbs)} SQLite DBs from {sqlite_report.get('state_roots_examined', 0)} existing state roots; "
        f"flagged: {sqlite_report.get('flagged_count', 0)} (non-WAL >=5 MiB: {sqlite_report.get('non_wal_count', 0)}; "
        f"freelist >=40% on >=50 MiB: {sqlite_report.get('large_freelist_count', 0)})."
    )
    shown = [d for d in dbs if d["size_bytes"] >= 1024 * 1024 or d["flags"]][:20]
    rows = []
    for db in shown:
        rows.append([
            clip(str(db["name"]), 28), db.get("harness") or "", human_bytes(db["size_bytes"]),
            human_bytes(db.get("wal_bytes", 0)), f"{db['freelist_pct']:.1f}%" if db.get("freelist_pct") is not None else "n/a",
            db.get("journal_mode") or "n/a", ",".join(db["flags"]) or "ok", clip(db["path"], 58),
        ])
    if rows:
        lines.extend(render_table(["DB", "Harness", "Size", "WAL", "Freelist", "Journal", "Flags", "Path"], rows, right=(2, 3, 4)))
    else:
        lines.append("  No SQLite databases found in known harness state roots.")
    lines.append("")

    lines.append("== Storage buckets / reclaim candidates (read-only inventory) ==")
    buckets = report.get("storage_buckets", [])
    shown_buckets = [b for b in buckets if b["size_bytes"] >= 1024 * 1024][:18]
    if shown_buckets:
        rows = []
        for bucket in shown_buckets:
            rows.append([
                human_bytes(bucket["size_bytes"]), bucket["kind"], clip(bucket["label"], 38),
                str(bucket.get("file_count", 0)), clip(bucket["path"], 62),
            ])
        lines.extend(render_table(["Size", "Kind", "Bucket", "Files", "Path"], rows, right=(0, 3)))
    else:
        lines.append("  No buckets >= 1 MiB found.")
    lines.append(f"  {len(buckets)} existing buckets inventoried; sizes are apparent bytes and overlapping/active data may be present. Nothing was deleted.")
    lines.append("")

    lines.append("== Findings ==")
    findings = report.get("findings", [])
    if findings:
        for finding in findings:
            lines.append(f"[{finding['severity'].upper()}] ({finding['area']}) {finding['message']}")
    else:
        lines.append("No threshold-based findings.")
    summary = report.get("summary") or {}
    lines.append(f"Summary: {summary.get('critical', 0)} critical, {summary.get('warning', 0)} warning, {summary.get('info', 0)} info.")
    lines.append("")
    lines.append("Notes:")
    for note in report.get("limitations", []):
        lines.append(f"- {note}")
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    parser = argparse.ArgumentParser(
        prog="audit_ssd_wear.py",
        description="Read-only Windows SSD/app-harness wear and write audit (no admin required for I/O and SQLite checks).",
    )
    parser.add_argument("--sample-secs", type=float, default=3.0, metavar="SECONDS", help="active I/O sampling window in seconds (default: 3)")
    parser.add_argument("--exclude-harness", action="append", default=[], metavar="ID", help="exclude a harness from process tables (repeatable or comma-separated; e.g. agy, codex)")
    parser.add_argument("--hosts", nargs="+", default=["local"], metavar="HOST", help="local only on Windows (default: local)")
    parser.add_argument("--smartctl", metavar="PATH", help="explicit path to smartctl.exe (auto-detected by default)")
    parser.add_argument("--json", action="store_true", help="emit structured JSON")
    parser.add_argument("--version", action="version", version=f"ssd-wear-audit {SKILL_VERSION}")
    args = parser.parse_args(argv)
    if not IS_WINDOWS:
        parser.error("this Windows port runs on Windows 10/11 only")
    if not (args.sample_secs > 0):
        parser.error("--sample-secs must be greater than zero")
    if args.sample_secs > 3600:
        parser.error("--sample-secs is capped at 3600 seconds")
    if any(h.lower() not in ("local", "localhost", ".") for h in args.hosts):
        parser.error("this Windows edition audits the local machine only; use --hosts local (remote SSH fan-out is not implemented)")
    excluded, unknown = exclude_ids(args.exclude_harness)
    if unknown:
        parser.error(
            "unknown --exclude-harness value(s): " + ", ".join(unknown)
            + "; known ids/aliases: " + ", ".join(sorted(ALIAS_TO_HARNESS_IDS))
        )

    report = build_report(args.sample_secs, args.smartctl)
    # active sampling already happened in build_report; rebuild the delta from
    # values attached there to keep report assembly straightforward.
    before = report.pop("_process_before")
    after = report.pop("_process_after")
    elapsed = report.pop("_process_elapsed")
    metadata = report.pop("_process_metadata")
    metadata_error = report.pop("_process_metadata_error")

    # Host metadata via platform (called late; it is not in the sample path).
    report["host"]["windows_release"] = platform.release()
    report["host"]["windows_version"] = platform.version()
    report["host"]["os"] = f"{platform.system()} {platform.release()}"

    report = finalize_report(report, before, after, elapsed, metadata, metadata_error, excluded)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_human(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
