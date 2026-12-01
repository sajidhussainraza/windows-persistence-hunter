#!/usr/bin/env python3
"""Windows Persistence Hunter.

Read a Windows persistence inventory - a Registry Editor (.reg)
export, a JSON array of autorun entries, or an Autoruns-style CSV -
and audit it against a built-in baseline of persistence checks, each
mapped to MITRE ATT&CK. The inventory is only read, never executed
and never modified. This tool does not read the live registry, does
not remove anything, and does not change any setting on the machine
it runs on.

A persistence entry is one thing that runs automatically when a
machine starts or a user signs in: a Run key value, a service, a
Winlogon value, a Startup folder shortcut, a WMI subscription, and
so on. Attackers love these locations because one write buys them
a foothold that survives a reboot. Defenders audit them for the
same reason: an unknown entry in a Run key is often the first
visible sign of a compromise.

Usage:
    python windows_persistence_hunter.py --json inventory.json
    python windows_persistence_hunter.py --reg export.reg
    python windows_persistence_hunter.py --csv autoruns.csv
    python windows_persistence_hunter.py --json inventory.json --format json
    python windows_persistence_hunter.py --json inventory.json --fail-on high
    python windows_persistence_hunter.py --json inventory.json --check-files

Exit codes: 0 = pass, 1 = findings at or above --fail-on, 2 = usage/input
error. Exit code 1 is the audit gate firing, not a crash.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, field

__version__ = "1.0.0"

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}
SEVERITY_COST = {"high": 25, "medium": 10, "low": 3}

# Persistence locations this tool knows, in coverage-check order.
# BHO has no coverage check: a machine with no browser helper
# objects is normal, so its absence is not a gap.
COVERAGE_LOCATIONS = (
    "Run", "RunOnce", "Winlogon", "Services", "IFEO", "AppInit_DLLs",
    "Startup", "WMI", "LSA", "BootExecute",
)

# Locations a Registry Editor export cannot express. A .reg file
# holds registry keys only, so the Startup folder and WMI
# subscriptions are not assessable from .reg input alone, and the
# tool does not penalise their absence there.
REG_NOT_ASSESSABLE = ("Startup", "WMI")

# Living-off-the-land binaries routinely abused to run code, fetch
# payloads, or hide a command line behind a signed Microsoft binary.
LOLBIN_NAMES = (
    "rundll32", "mshta", "regsvr32", "wscript", "cscript",
    "powershell", "pwsh", "cmd", "msiexec", "control",
)

# Argument tokens that make a LOLBin command line suspicious. A bare
# "powershell.exe" with no arguments is odd but not evidence; these
# tokens are what turns it into something worth flagging.
SUSPICIOUS_ARG_TOKENS = (
    "-enc", "-encodedcommand", "frombase64string", "downloadstring",
    "invoke-expression", "iex", "bypass", "-windowstyle", "hidden",
    "http://", "https://", "javascript:", "vbscript:", ".dll", ".vbs",
    ".js", ".ps1", ".hta", ".bat", ".scr", "/i:", "/c", "-c ",
    "shell:", "-noprofile", "curl", "wget", "bitsadmin",
    "net.webclient", "start-process", "-executionpolicy",
)

# A long run of base64 characters is the shape of an encoded payload.
BASE64_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
ENCODED_COMMAND_PATTERN = re.compile(
    r"-e(?:ncodedcommand)?\s+[A-Za-z0-9+/=]{8,}", re.IGNORECASE)

# System binaries and the one directory each one legitimately lives
# in. explorer.exe is the exception: it lives in C:\Windows, not
# System32.
SYSTEM_BINARIES = {
    "svchost.exe": r"c:\windows\system32",
    "lsass.exe": r"c:\windows\system32",
    "csrss.exe": r"c:\windows\system32",
    "smss.exe": r"c:\windows\system32",
    "winlogon.exe": r"c:\windows\system32",
    "services.exe": r"c:\windows\system32",
    "spoolsv.exe": r"c:\windows\system32",
    "explorer.exe": r"c:\windows",
}

# LSA packages Windows ships with. Anything else registered as an
# authentication, security, or notification package is worth a look.
DEFAULT_LSA_PACKAGES = (
    "msv1_0", "kerberos", "schannel", "wdigest", "tspkg", "pku2u",
    "cloudap", "negotiate", "livessp",
)

DEFAULT_WINLOGON_SHELL = ("explorer.exe", r"c:\windows\explorer.exe")
DEFAULT_WINLOGON_USERINIT = (
    "userinit.exe", r"c:\windows\system32\userinit.exe")

SCRIPT_EXTENSIONS = (
    ".vbs", ".js", ".ps1", ".bat", ".cmd", ".hta", ".scr", ".jse", ".wsh",
)

# Path fragments that mark a location a normal user can write to.
# Anything launched from here runs with the user's rights and can
# be replaced by anything the user (or malware running as the user)
# drops there.
USER_WRITABLE_MARKERS = (
    "c:\\users\\public",
    "\\appdata\\",
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\desktop\\",
    "c:\\programdata\\",
    "\\public\\",
)

# Environment variables expanded when normalising a path for checks.
# "%USERPROFILE%" maps to a placeholder user, which is enough for
# the path-shape checks this tool makes.
ENV_EXPANSIONS = (
    ("%systemroot%", r"c:\windows"),
    ("%windir%", r"c:\windows"),
    ("%systemdrive%", "c:"),
    ("%programfiles%", r"c:\program files"),
    ("%programfiles(x86)%", r"c:\program files (x86)"),
    ("%programw6432%", r"c:\program files"),
    ("%userprofile%", r"c:\users\user"),
    ("%appdata%", r"c:\users\user\appdata\roaming"),
    ("%localappdata%", r"c:\users\user\appdata\local"),
    ("%temp%", r"c:\users\user\appdata\local\temp"),
    ("%tmp%", r"c:\users\user\appdata\local\temp"),
    ("%public%", r"c:\users\public"),
    ("%allusersprofile%", r"c:\programdata"),
)


# ---------------------------------------------------------------------------
# Inventory model
# ---------------------------------------------------------------------------

@dataclass
class Entry:
    """One persistence entry: one thing that runs automatically."""

    location: str = ""       # canonical location, see normalize_location
    name: str = ""           # entry name (Run value name, service name, ...)
    image_path: str = ""     # executable or DLL the entry points at
    command: str = ""        # full command line (defaults to image_path)
    publisher: str | None = None   # None = unknown, "" = known to be empty
    signed: bool | None = None     # True / False / None (unknown)
    enabled: bool = True

    def label(self) -> str:
        """A one-line human-readable description of the entry."""
        shown = self.command or self.image_path or "(no target recorded)"
        return f'{self.location} "{self.name}": {shown}'

    def to_dict(self) -> dict:
        return {
            "location": self.location,
            "name": self.name,
            "image_path": self.image_path,
            "command": self.command,
            "publisher": self.publisher,
            "signed": self.signed,
            "enabled": self.enabled,
        }


@dataclass
class Inventory:
    """A parsed persistence inventory from one or more inputs."""

    entries: list[Entry] = field(default_factory=list)
    covered: set[str] = field(default_factory=set)
    input_kinds: set[str] = field(default_factory=set)
    check_files: bool = False

    @property
    def not_assessable(self) -> set[str]:
        """Locations no input kind in this inventory can express."""
        if self.input_kinds and self.input_kinds <= {"reg"}:
            return set(REG_NOT_ASSESSABLE)
        return set()

    @property
    def enabled_entries(self) -> list[Entry]:
        return [entry for entry in self.entries if entry.enabled]

    @property
    def disabled_entries(self) -> list[Entry]:
        return [entry for entry in self.entries if not entry.enabled]


def normalize_location(raw: str) -> str:
    """Map a free-text location to a canonical location name."""
    text = (raw or "").strip().lower().replace("/", "\\")
    if not text:
        return "Unknown"
    if "runonce" in text:
        return "RunOnce"
    if "runservices" in text:
        return "RunServices"
    if text == "run" or text.endswith("\\run") or "\\run" in text:
        return "Run"
    if "winlogon" in text:
        return "Winlogon"
    if "image file execution options" in text or text == "ifeo":
        return "IFEO"
    if "appinit" in text:
        return "AppInit_DLLs"
    if "startup" in text:
        return "Startup"
    if "wmi" in text:
        return "WMI"
    if "bootexecute" in text:
        return "BootExecute"
    if "browser helper" in text or text == "bho":
        return "BHO"
    if text == "lsa" or "\\lsa" in text or text.endswith("lsa"):
        return "LSA"
    if "service" in text:
        return "Services"
    return (raw or "").strip()


# ---------------------------------------------------------------------------
# Path helpers
# ---------------------------------------------------------------------------

def normalize_path(path: str) -> str:
    """Lowercase a path, unify slashes, expand common %variables%."""
    text = (path or "").strip().strip('"').strip().rstrip(",").lower()
    text = text.replace("/", "\\")
    for variable, replacement in ENV_EXPANSIONS:
        text = text.replace(variable, replacement)
    return text


def extract_image_path(command: str) -> str:
    """Pull the executable path out of a command line.

    Handles a quoted path ("C:\\Program Files\\app.exe" /arg), an
    unquoted path ending in a known extension, and a bare first
    token. Returns "" when there is nothing to extract.
    """
    text = (command or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 1:
            return text[1:end]
        return text.strip('"')
    match = re.match(
        r"^(.*?\.(?:exe|dll|vbs|js|ps1|bat|cmd|hta|scr|msi|com|sys))\b",
        text, re.IGNORECASE)
    if match:
        return match.group(1).rstrip(",")
    return text.split()[0].rstrip(",") if text.split() else ""


def _basename(path: str) -> str:
    """The file name at the end of a path, lowercased."""
    text = normalize_path(path)
    return text.rsplit("\\", 1)[-1].strip()


def _dirname(path: str) -> str:
    """The directory part of a path, lowercased, or ""."""
    text = normalize_path(path)
    if "\\" not in text:
        return ""
    return text.rsplit("\\", 1)[0]


def is_user_writable(entry: Entry) -> bool:
    """True when the entry points at a user-writable location."""
    path = normalize_path(entry.image_path or entry.command)
    if not path:
        return False
    if path.startswith("c:\\users\\"):
        return True
    return any(marker in path for marker in USER_WRITABLE_MARKERS)


def has_script_extension(entry: Entry) -> bool:
    """True when the entry target is a script file."""
    name = _basename(entry.image_path or entry.command)
    return any(name.endswith(ext) for ext in SCRIPT_EXTENSIONS)


def first_token_basename(command: str) -> str:
    """The file name of the program a command line launches."""
    token = extract_image_path(command)
    return _basename(token)


def looks_encoded(command: str) -> bool:
    """True when a command line looks encoded or obfuscated."""
    text = (command or "").lower()
    if not text:
        return False
    if "-enc" in text or "-encodedcommand" in text:
        return True
    if "frombase64string" in text:
        return True
    if ENCODED_COMMAND_PATTERN.search(command or ""):
        return True
    if "-windowstyle hidden" in text or "-w hidden" in text:
        return True
    if text.count("^") >= 2:
        return True
    # A long unbroken base64-looking token, ignoring the tokens
    # that are plain words or paths (paths contain backslashes,
    # which break the match).
    for token in re.split(r"\s+", command or ""):
        cleaned = token.strip('"').strip(",")
        if len(cleaned) >= 20 and BASE64_TOKEN_PATTERN.fullmatch(cleaned):
            return True
    return False


def lolbin_with_suspicious_args(entry: Entry) -> bool:
    """True when a LOLBin is launched with suspicious arguments."""
    command = entry.command or entry.image_path
    launcher = first_token_basename(command).removesuffix(".exe")
    if launcher not in LOLBIN_NAMES:
        return False
    text = (command or "").lower()
    return any(token in text for token in SUSPICIOUS_ARG_TOKENS)


def entry_is_suspicious_consumer(entry: Entry) -> bool:
    """True when a WMI consumer command looks suspicious.

    A signed binary in a system directory is a normal consumer.
    A script, a user-writable binary, an encoded command, a LOLBin
    with suspicious arguments, or an unsigned binary is not.
    """
    if entry.signed is False:
        return True
    if is_user_writable(entry):
        return True
    if has_script_extension(entry):
        return True
    if looks_encoded(entry.command or entry.image_path):
        return True
    if lolbin_with_suspicious_args(entry):
        return True
    return False


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def _join_continuations(lines: list[str]) -> list[str]:
    """Join .reg hex lines that continue with a trailing backslash."""
    joined: list[str] = []
    buffer = ""
    for line in lines:
        stripped = line.rstrip()
        if stripped.endswith("\\") and not stripped.endswith('\\"'):
            buffer += stripped[:-1]
            continue
        joined.append(buffer + line)
        buffer = ""
    if buffer:
        joined.append(buffer)
    return joined


def _unescape_reg_string(raw: str) -> str:
    """Unescape a quoted .reg string value (\" and \\)."""
    if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        raw = raw[1:-1]
    return raw.replace('\\"', '"').replace("\\\\", "\\")


def _decode_hex_bytes(hex_text: str) -> bytes:
    """Decode a comma-separated hex byte list into bytes."""
    parts = [part.strip() for part in hex_text.split(",") if part.strip()]
    return bytes(int(part, 16) for part in parts)


def _decode_utf16(data: bytes) -> str:
    """Decode UTF-16LE bytes, stopping at the first null terminator."""
    text = data.decode("utf-16-le", errors="replace")
    return text.split("\x00")[0]


def _decode_multi_sz(data: bytes) -> list[str]:
    """Decode a REG_MULTI_SZ value into a list of strings."""
    text = data.decode("utf-16-le", errors="replace")
    return [part for part in text.split("\x00") if part]


def parse_reg_value(raw: str) -> tuple[str, object] | None:
    """Parse one .reg value body into (kind, value).

    Returns None for a deletion marker ("name"=-), which means the
    value is being removed, not set.
    """
    text = raw.strip()
    if text == "-":
        return None
    if text.startswith('"'):
        return ("str", _unescape_reg_string(text))
    if text.startswith("dword:"):
        try:
            return ("dword", int(text[len("dword:"):], 16))
        except ValueError as exc:
            raise ValueError(f"bad dword value {text!r}") from exc
    if text.startswith("hex(2):"):
        return ("expand", _decode_utf16(_decode_hex_bytes(text[7:])))
    if text.startswith("hex(7):"):
        return ("multi", _decode_multi_sz(_decode_hex_bytes(text[7:])))
    if text.startswith("hex(b):"):
        raw_bytes = _decode_hex_bytes(text[7:])
        return ("qword", int.from_bytes(raw_bytes[:8], "little"))
    if text.startswith("hex:"):
        return ("binary", _decode_hex_bytes(text[4:]))
    if text.startswith("hex("):
        return ("binary", b"")
    raise ValueError(f"unsupported registry value {text!r}")


_KEY_RE = re.compile(r"^\[(.+)\]$")
_VALUE_RE = re.compile(r'^("(?:[^"\\]|\\.)*"|@)\s*=\s*(.+)$')


def _reg_key_location(key: str) -> str | None:
    """The persistence location a registry key belongs to, or None."""
    text = key.lower().replace("/", "\\")
    if "image file execution options" in text:
        return "IFEO"
    if "\\windows nt\\currentversion\\windows" in text:
        return "AppInit_DLLs"
    if text.endswith("\\lsa") or "\\lsa" in text:
        return "LSA"
    if text.endswith("\\session manager"):
        return "BootExecute"
    if "\\currentcontrolset\\services\\" in text:
        rest = text.split("\\currentcontrolset\\services\\", 1)[1]
        if "\\" not in rest.strip("\\"):
            return "Services"
        return None
    if "browser helper objects" in text:
        return "BHO"
    if "\\winlogon" in text:
        return "Winlogon"
    if "currentversion\\runonce" in text:
        return "RunOnce"
    if "currentversion\\runservices" in text:
        return "RunServices"
    if "currentversion\\run" in text:
        return "Run"
    return None


def _reg_entries_for_key(key: str, location: str,
                         values: dict[str | None, tuple[str, object]]
                         ) -> list[Entry]:
    """Build entries from the values of one registry key."""
    entries: list[Entry] = []
    leaf = key.rsplit("\\", 1)[-1]

    def string_value(name: str) -> str | None:
        found = values.get(name)
        if found is None:
            return None
        kind, value = found
        if kind in ("str", "expand"):
            return str(value)
        return None

    if location in ("Run", "RunOnce", "RunServices"):
        for name, (kind, value) in values.items():
            if name is None or kind not in ("str", "expand"):
                continue
            command = str(value)
            entries.append(Entry(
                location=location, name=name, command=command,
                image_path=extract_image_path(command)))
    elif location == "Winlogon":
        for name in ("Shell", "Userinit"):
            command = string_value(name)
            if command is None:
                continue
            entries.append(Entry(
                location="Winlogon", name=name, command=command,
                image_path=extract_image_path(command)))
    elif location == "IFEO":
        debugger = string_value("Debugger")
        if debugger:
            entries.append(Entry(
                location="IFEO", name=leaf, command=debugger,
                image_path=extract_image_path(debugger)))
    elif location == "AppInit_DLLs":
        dlls = string_value("AppInit_DLLs")
        load = values.get("LoadAppInit_DLLs")
        enabled = bool(load and load[0] == "dword" and load[1] == 1)
        if dlls is not None:
            entries.append(Entry(
                location="AppInit_DLLs", name="AppInit_DLLs",
                command=dlls, image_path=dlls, enabled=enabled))
    elif location == "Services":
        image_path = string_value("ImagePath")
        if image_path:
            entries.append(Entry(
                location="Services", name=leaf, command=image_path,
                image_path=extract_image_path(image_path)))
    elif location == "LSA":
        for name in ("Authentication Packages", "Security Packages",
                     "Notification Packages"):
            found = values.get(name)
            if found is None:
                continue
            kind, value = found
            packages = value if kind == "multi" else [str(value)]
            for package in packages:
                package = str(package).strip()
                if not package:
                    continue
                entries.append(Entry(
                    location="LSA", name=package, command=package,
                    image_path=(package if ("\\" in package
                               or package.lower().endswith(".dll"))
                               else "")))
    elif location == "BootExecute":
        found = values.get("BootExecute")
        if found is not None:
            kind, value = found
            commands = value if kind == "multi" else [str(value)]
            command = "; ".join(str(item) for item in commands if item)
            entries.append(Entry(
                location="BootExecute", name="BootExecute",
                command=command, image_path=""))
    elif location == "BHO":
        default = string_value(None)
        entries.append(Entry(
            location="BHO", name=leaf, command=default or "",
            image_path=extract_image_path(default) if default else ""))
    return entries


def parse_reg(text: str) -> Inventory:
    """Parse a Windows Registry Editor (.reg) export.

    Raises ValueError when the text holds no registry keys at all,
    or when a value line cannot be parsed.
    """
    if not text.strip():
        raise ValueError("input is empty")
    lines = _join_continuations(text.splitlines())
    inventory = Inventory(input_kinds={"reg"})
    current_key: str | None = None
    current_values: dict[str | None, tuple[str, object]] = {}
    seen_key = False

    def flush() -> None:
        if current_key is None:
            return
        location = _reg_key_location(current_key)
        if location is not None:
            inventory.covered.add(location)
            inventory.entries.extend(
                _reg_entries_for_key(current_key, location,
                                     current_values))

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(";"):
            continue
        if stripped.startswith("Windows Registry Editor Version"):
            continue
        key_match = _KEY_RE.match(stripped)
        if key_match:
            flush()
            seen_key = True
            current_key = key_match.group(1)
            current_values = {}
            continue
        value_match = _VALUE_RE.match(stripped)
        if value_match and current_key is not None:
            raw_name = value_match.group(1)
            name = None if raw_name == "@" else _unescape_reg_string(raw_name)
            parsed = parse_reg_value(value_match.group(2))
            if parsed is not None:
                current_values[name] = parsed
            continue
        if current_key is not None:
            raise ValueError(f"cannot parse line: {stripped!r}")
    flush()
    if not seen_key:
        raise ValueError("not a registry export: no keys found")
    return inventory


def _signed_from_json(value: object) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    raise ValueError(f"signed must be true, false, or null, got {value!r}")


def parse_json(text: str) -> Inventory:
    """Parse a JSON array of autorun entries.

    Each entry is an object with location, name, image_path,
    publisher, signed (bool or null), and enabled (bool). The
    optional "command" field holds the full command line; it
    defaults to image_path.
    """
    if not text.strip():
        raise ValueError("input is empty")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"not valid JSON ({exc})") from exc
    if not isinstance(data, list):
        raise ValueError("JSON inventory must be an array of entries")
    inventory = Inventory(input_kinds={"json"})
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"entry {index} is not an object")
        image_path = str(item.get("image_path") or "")
        command = str(item.get("command") or image_path)
        publisher = item.get("publisher")
        if publisher is not None:
            publisher = str(publisher)
        inventory.entries.append(Entry(
            location=normalize_location(str(item.get("location") or "")),
            name=str(item.get("name") or ""),
            image_path=extract_image_path(image_path) if image_path else "",
            command=command,
            publisher=publisher,
            signed=_signed_from_json(item.get("signed")),
            enabled=bool(item.get("enabled", True)),
        ))
    inventory.covered = {entry.location for entry in inventory.entries
                         if entry.location in COVERAGE_LOCATIONS
                         or entry.location == "RunServices"}
    return inventory


def _parse_signed_csv(raw: str) -> bool | None:
    text = (raw or "").strip().lower()
    if not text:
        return None
    if text.startswith("(verified)") or text in (
            "verified", "signed", "yes", "true", "1"):
        return True
    if text.startswith("(not verified)") or text in (
            "not verified", "unsigned", "no", "false", "0"):
        return False
    if text.startswith("(verified"):
        return True
    return None


def _parse_enabled_csv(raw: str) -> bool:
    text = (raw or "").strip().lower()
    if text in ("disabled", "no", "false", "0"):
        return False
    return True


def parse_csv(text: str) -> Inventory:
    """Parse an Autoruns-style CSV inventory.

    Expected columns: Location, Entry, Image Path, Publisher,
    Signed, Enabled. Column names match case-insensitively, and
    extra columns are ignored.
    """
    if not text.strip():
        raise ValueError("input is empty")
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise ValueError("CSV has no header row")
    header = {name.strip().lower(): name for name in reader.fieldnames
              if name is not None}
    for required in ("location", "entry", "image path"):
        if required not in header:
            raise ValueError(
                f"CSV is missing the {required!r} column")
    inventory = Inventory(input_kinds={"csv"})

    def cell(row: dict, column: str) -> str:
        key = header.get(column)
        if key is None:
            return ""
        return str(row.get(key) or "")

    for row in reader:
        image_path_raw = cell(row, "image path")
        publisher_raw = cell(row, "publisher")
        publisher = None if "publisher" not in header else publisher_raw
        signed_raw = cell(row, "signed")
        inventory.entries.append(Entry(
            location=normalize_location(cell(row, "location")),
            name=cell(row, "entry"),
            image_path=extract_image_path(image_path_raw),
            command=image_path_raw,
            publisher=publisher,
            signed=_parse_signed_csv(signed_raw),
            enabled=_parse_enabled_csv(cell(row, "enabled")),
        ))
    inventory.covered = {entry.location for entry in inventory.entries
                         if entry.location in COVERAGE_LOCATIONS
                         or entry.location == "RunServices"}
    return inventory


def load_input(path: str, kind: str) -> Inventory:
    """Read and parse one inventory input, or stdin when path is '-'."""
    if path == "-":
        text = sys.stdin.read()
    else:
        with open(path, encoding="utf-8-sig") as handle:
            text = handle.read()
    if kind == "reg":
        return parse_reg(text)
    if kind == "json":
        return parse_json(text)
    if kind == "csv":
        return parse_csv(text)
    raise ValueError(f"unknown input kind {kind!r}")


def merge_inventories(inventories: list[Inventory]) -> Inventory:
    """Combine inventories from several inputs into one."""
    merged = Inventory()
    for inventory in inventories:
        merged.entries.extend(inventory.entries)
        merged.covered |= inventory.covered
        merged.input_kinds |= inventory.input_kinds
    return merged


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str                    # low | medium | high
    category: str
    mitre: str = ""
    locations: list[str] = field(default_factory=list)
    explanation: str = ""
    fix: str = ""
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "mitre_attck": self.mitre,
            "locations": self.locations,
            "explanation": self.explanation,
            "fix": self.fix,
            "evidence": self.evidence,
        }


def _coverage_finding(rule_id: str, title: str, severity: str,
                      location: str, mitre: str, explanation: str,
                      fix: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        category="coverage",
        mitre=mitre,
        locations=[location],
        explanation=explanation,
        fix=fix,
        evidence=[f"{location} does not appear in the inventory: no"
                  " entry was found for this persistence location"],
    )


def _entry_finding(rule_id: str, title: str, severity: str,
                   category: str, mitre: str, offenders: list[Entry],
                   explanation: str, fix: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        category=category,
        mitre=mitre,
        locations=sorted({entry.location for entry in offenders}),
        explanation=explanation,
        fix=fix,
        evidence=[entry.label() for entry in offenders],
    )


# ---------------------------------------------------------------------------
# Coverage checks: one per persistence location
# ---------------------------------------------------------------------------

def check_run_keys(inventory: Inventory) -> Finding | None:
    """No Run key entry in the inventory (T1547.001)."""
    if "Run" in inventory.not_assessable:
        return None
    if "Run" in inventory.covered or "RunServices" in inventory.covered:
        return None
    return _coverage_finding(
        "P-01", "Run keys are not covered", "high", "Run", "T1547.001",
        "No Run key entry appears in the inventory, so the most common"
        " persistence location on Windows is unexamined. Run keys are"
        " where most commodity malware and many red-team implants"
        " start, because they run at every user sign-in with no"
        " prompt.",
        "Inventory the Run keys (HKCU and HKLM, Software\\Microsoft\\"
        "Windows\\CurrentVersion\\Run) with Autoruns or a registry"
        " export, then re-run the audit.",
    )


def check_run_once_keys(inventory: Inventory) -> Finding | None:
    """No RunOnce key entry in the inventory (T1547.001)."""
    if "RunOnce" in inventory.not_assessable:
        return None
    if "RunOnce" in inventory.covered:
        return None
    return _coverage_finding(
        "P-02", "RunOnce keys are not covered", "medium", "RunOnce",
        "T1547.001",
        "No RunOnce key entry appears in the inventory. RunOnce values"
        " run a single time at the next sign-in, which is exactly how"
        " an installer-stage payload or a one-shot persistence"
        " mechanism hides.",
        "Inventory the RunOnce keys (HKCU and HKLM) with Autoruns or"
        " a registry export, then re-run the audit.",
    )


def check_winlogon(inventory: Inventory) -> Finding | None:
    """No Winlogon entry in the inventory (T1547.004)."""
    if "Winlogon" in inventory.not_assessable:
        return None
    if "Winlogon" in inventory.covered:
        return None
    return _coverage_finding(
        "P-03", "Winlogon values are not covered", "high", "Winlogon",
        "T1547.004",
        "No Winlogon entry appears in the inventory, so the Shell and"
        " Userinit values are unexamined. Replacing either one runs"
        " attacker code at every sign-in, before the desktop even"
        " loads.",
        "Inventory the Winlogon key (HKLM\\Software\\Microsoft\\"
        "Windows NT\\CurrentVersion\\Winlogon) with Autoruns or a"
        " registry export, then re-run the audit.",
    )


def check_services(inventory: Inventory) -> Finding | None:
    """No service entry in the inventory (T1543.003)."""
    if "Services" in inventory.not_assessable:
        return None
    if "Services" in inventory.covered:
        return None
    return _coverage_finding(
        "P-04", "Services are not covered", "high", "Services",
        "T1543.003",
        "No service entry appears in the inventory, so service"
        " ImagePath values are unexamined. A malicious or tampered"
        " service starts at boot with SYSTEM rights, which is the"
        " highest privilege a persistence mechanism can buy.",
        "Inventory the services (HKLM\\System\\CurrentControlSet\\"
        "Services) with Autoruns or a registry export, then re-run"
        " the audit.",
    )


def check_ifeo(inventory: Inventory) -> Finding | None:
    """No IFEO key in the inventory (T1546.012)."""
    if "IFEO" in inventory.not_assessable:
        return None
    if "IFEO" in inventory.covered:
        return None
    return _coverage_finding(
        "P-05", "Image File Execution Options are not covered",
        "medium", "IFEO", "T1546.012",
        "No Image File Execution Options (IFEO) entry appears in the"
        " inventory. An IFEO Debugger value silently replaces a"
        " legitimate program with attacker code every time that"
        " program is launched.",
        "Inventory the IFEO keys (HKLM\\Software\\Microsoft\\Windows"
        " NT\\CurrentVersion\\Image File Execution Options) with"
        " Autoruns or a registry export, then re-run the audit.",
    )


def check_appinit(inventory: Inventory) -> Finding | None:
    """No AppInit_DLLs entry in the inventory (T1546.010)."""
    if "AppInit_DLLs" in inventory.not_assessable:
        return None
    if "AppInit_DLLs" in inventory.covered:
        return None
    return _coverage_finding(
        "P-06", "AppInit_DLLs are not covered", "medium", "AppInit_DLLs",
        "T1546.010",
        "No AppInit_DLLs entry appears in the inventory, so it is"
        " unknown whether any DLL is injected into every process"
        " that loads User32. AppInit DLLs are a classic persistence"
        " and injection mechanism.",
        "Inventory the AppInit_DLLs value (HKLM\\Software\\Microsoft"
        "\\Windows NT\\CurrentVersion\\Windows) with Autoruns or a"
        " registry export, then re-run the audit.",
    )


def check_startup_folder(inventory: Inventory) -> Finding | None:
    """No Startup folder entry in the inventory (T1547.001)."""
    if "Startup" in inventory.not_assessable:
        return None
    if "Startup" in inventory.covered:
        return None
    return _coverage_finding(
        "P-07", "Startup folder is not covered", "medium", "Startup",
        "T1547.001",
        "No Startup folder entry appears in the inventory. Anything"
        " dropped into a user's Startup folder runs at sign-in with"
        " no registry change at all, so registry-only checks miss it"
        " entirely. A registry export cannot show this location: use"
        " a JSON or CSV inventory from Autoruns.",
        "Inventory the Startup folders (per-user and All Users)"
        " with Autoruns, export as JSON or CSV, then re-run the"
        " audit.",
    )


def check_wmi(inventory: Inventory) -> Finding | None:
    """No WMI subscription in the inventory (T1546.003)."""
    if "WMI" in inventory.not_assessable:
        return None
    if "WMI" in inventory.covered:
        return None
    return _coverage_finding(
        "P-08", "WMI subscriptions are not covered", "medium", "WMI",
        "T1546.003",
        "No WMI subscription appears in the inventory. A WMI event"
        " subscription can trigger code on a schedule, at logon, or"
        " on any system event, with nothing in the Run keys to show"
        " for it. A registry export cannot show this location: use a"
        " JSON or CSV inventory from Autoruns.",
        "Inventory WMI subscriptions with Autoruns, export as JSON"
        " or CSV, then re-run the audit.",
    )


def check_lsa(inventory: Inventory) -> Finding | None:
    """No LSA package entry in the inventory (T1547.008)."""
    if "LSA" in inventory.not_assessable:
        return None
    if "LSA" in inventory.covered:
        return None
    return _coverage_finding(
        "P-09", "LSA packages are not covered", "high", "LSA",
        "T1547.008",
        "No LSA package entry appears in the inventory, so the"
        " authentication, security, and notification packages loaded"
        " by LSASS are unexamined. A rogue package here runs inside"
        " LSASS itself, the process that holds credentials.",
        "Inventory the LSA key (HKLM\\System\\CurrentControlSet\\"
        "Control\\Lsa) with Autoruns or a registry export, then"
        " re-run the audit.",
    )


def check_boot_execute(inventory: Inventory) -> Finding | None:
    """No BootExecute entry in the inventory (T1547.001)."""
    if "BootExecute" in inventory.not_assessable:
        return None
    if "BootExecute" in inventory.covered:
        return None
    return _coverage_finding(
        "P-10", "BootExecute is not covered", "low", "BootExecute",
        "T1547.001",
        "No BootExecute entry appears in the inventory, so the"
        " programs Windows runs at boot time, before sign-in, are"
        " unexamined. The default value runs autocheck only; anything"
        " else here deserves a question.",
        "Inventory the BootExecute value (HKLM\\System\\"
        "CurrentControlSet\\Control\\Session Manager) with Autoruns"
        " or a registry export, then re-run the audit.",
    )


COVERAGE_CHECKS = (
    check_run_keys,
    check_run_once_keys,
    check_winlogon,
    check_services,
    check_ifeo,
    check_appinit,
    check_startup_folder,
    check_wmi,
    check_lsa,
    check_boot_execute,
)


# ---------------------------------------------------------------------------
# Per-entry checks: what the entries themselves look like
# ---------------------------------------------------------------------------

def check_unsigned_binary(inventory: Inventory) -> Finding | None:
    """An enabled entry points at an unsigned binary (T1547.001)."""
    offenders = [entry for entry in inventory.enabled_entries
                 if entry.signed is False and entry.image_path]
    if not offenders:
        return None
    return _entry_finding(
        "P-11", "Unsigned binary in a persistence location", "high",
        "persistence", "T1547.001", offenders,
        "An enabled persistence entry points at a binary with no"
        " valid digital signature. Legitimate software that"
        " auto-starts is almost always signed; an unsigned binary"
        " here is either sloppy software or something that was never"
        " meant to be trusted. Registry exports cannot show signing,"
        " so this check only fires for JSON and CSV inventories.",
        "Check who published the binary and why it auto-starts. If"
        " it is not needed, remove the entry. If it is needed, get a"
        " signed build from the vendor.",
    )


def check_user_writable_path(inventory: Inventory) -> Finding | None:
    """An enabled entry points into a user-writable path (T1547.001)."""
    offenders = [entry for entry in inventory.enabled_entries
                 if entry.image_path and is_user_writable(entry)]
    if not offenders:
        return None
    return _entry_finding(
        "P-12", "Binary in a user-writable path", "high",
        "persistence", "T1547.001", offenders,
        "An enabled persistence entry launches a binary from a"
        " folder a normal user can write to: a user profile, AppData,"
        " Temp, Downloads, Desktop, ProgramData, or the Public"
        " folder. Anything in such a folder can be replaced by"
        " malware running as that user, so the entry is one file"
        " swap away from running attacker code at sign-in.",
        "Move the binary to Program Files or System32, or remove"
        " the entry if the program does not need to auto-start.",
    )


def check_lolbin_launcher(inventory: Inventory) -> Finding | None:
    """A LOLBin is launched with suspicious arguments (T1218)."""
    offenders = [entry for entry in inventory.enabled_entries
                 if lolbin_with_suspicious_args(entry)]
    if not offenders:
        return None
    return _entry_finding(
        "P-13", "Living-off-the-land binary with suspicious arguments",
        "high", "execution", "T1218", offenders,
        "An enabled persistence entry launches a signed Windows tool"
        " (rundll32, mshta, regsvr32, wscript, powershell, cmd, and"
        " friends) with arguments that fetch, decode, or execute"
        " code. Attackers use these tools precisely because they are"
        " signed and trusted, so the signature proves nothing here:"
        " the arguments are the payload.",
        "Read the full command line. If the arguments download,"
        " decode, or run code from outside the machine, treat the"
        " entry as hostile, remove it, and investigate the host.",
    )


def check_encoded_command(inventory: Inventory) -> Finding | None:
    """An enabled entry runs an encoded or obfuscated command (T1140)."""
    offenders = [entry for entry in inventory.enabled_entries
                 if looks_encoded(entry.command or entry.image_path)]
    if not offenders:
        return None
    return _entry_finding(
        "P-14", "Encoded or obfuscated command line", "high",
        "defense-evasion", "T1140", offenders,
        "An enabled persistence entry runs an encoded PowerShell"
        " command, a base64 payload, a hidden window, or a command"
        " line full of caret obfuscation. Encoding hides what the"
        " code actually does from anyone reading the entry, which is"
        " why legitimate software almost never auto-starts this way.",
        "Decode the command (base64-decode the payload in a lab,"
        " never on the suspect host) and read what it does. If it is"
        " not plainly legitimate, remove the entry and investigate"
        " the host.",
    )


def check_unquoted_service_path(inventory: Inventory) -> Finding | None:
    """A service ImagePath is unquoted and contains spaces (T1574.009)."""
    offenders = []
    for entry in inventory.enabled_entries:
        if entry.location != "Services":
            continue
        command = (entry.command or "").strip()
        if not command or command.startswith('"'):
            continue
        match = re.search(r"\.exe", command, re.IGNORECASE)
        if not match:
            continue
        path_part = command[:match.end()]
        if " " in path_part.strip() and "\\" in path_part:
            offenders.append(entry)
    if not offenders:
        return None
    return _entry_finding(
        "P-15", "Unquoted service path with spaces", "medium",
        "persistence", "T1574.009", offenders,
        "A service ImagePath contains spaces but is not wrapped in"
        " quotes, so Windows resolves it by trying each space-split"
        " prefix in turn. An attacker who can write to an earlier"
        " prefix (for example C:\\Program.exe) gets their binary run"
        " as SYSTEM at boot instead of the real service.",
        "Wrap the ImagePath in double quotes in the service"
        " definition, for example \"C:\\Program Files\\Vendor\\"
        "service.exe\", then restart the service.",
    )


def _path_is_checkable(path: str) -> bool:
    """True when a path can be checked on this machine.

    Windows drive paths (C:\\...) cannot be verified from Linux or
    macOS, so they are skipped there instead of reported missing.
    """
    if re.match(r"^[A-Za-z]:[\\/]", path) or path.startswith("\\\\"):
        return sys.platform == "win32"
    return True


def check_orphan_entry(inventory: Inventory) -> Finding | None:
    """An enabled entry points at a file that does not exist (T1547.001).

    Only runs when --check-files is passed. Paths in an inventory
    often come from another machine, so checking them against this
    machine's disk is off by default.
    """
    if not inventory.check_files:
        return None
    offenders = []
    for entry in inventory.enabled_entries:
        path = entry.image_path
        if not path or "*" in path:
            continue
        if "." not in _basename(path):
            continue
        if not _path_is_checkable(path):
            continue
        # Check the path as written: normalising slashes would turn
        # a POSIX path into a Windows one and break the check.
        candidate = os.path.expandvars(path.strip().strip('"'))
        if not os.path.exists(candidate):
            offenders.append(entry)
    if not offenders:
        return None
    return _entry_finding(
        "P-16", "Persistence entry points at a missing file", "medium",
        "persistence", "T1547.001", offenders,
        "An enabled persistence entry points at a file that does not"
        " exist on this machine. That is either a leftover from"
        " uninstalled software, or a payload that was deleted after"
        " it ran, or an entry copied from another machine. Either"
        " way the entry does nothing today but still needs cleaning.",
        "Remove the entry if the program is gone. If the program"
        " should exist, find out why its file is missing before you"
        " trust the host.",
    )


def check_fake_system_binary(inventory: Inventory) -> Finding | None:
    """A system binary name runs from the wrong directory (T1036.005)."""
    offenders = []
    for entry in inventory.enabled_entries:
        name = _basename(entry.image_path or entry.command)
        expected = SYSTEM_BINARIES.get(name)
        if expected is None:
            continue
        directory = _dirname(entry.image_path or entry.command)
        if directory and directory != expected:
            offenders.append(entry)
    if not offenders:
        return None
    return _entry_finding(
        "P-17", "System binary name in the wrong directory", "high",
        "defense-evasion", "T1036.005", offenders,
        "An enabled persistence entry runs a file named like a"
        " Windows system binary (svchost.exe, lsass.exe, csrss.exe,"
        " explorer.exe, and friends) from somewhere other than the"
        " directory that binary legitimately lives in. Real"
        " svchost.exe lives in System32; a svchost.exe in AppData is"
        " masquerading, and masquerading is what malware does.",
        "Treat the entry as hostile until proven otherwise: remove"
        " it, quarantine the file, and investigate the host. Do not"
        " trust the file name.",
    )


def check_ifeo_debugger(inventory: Inventory) -> Finding | None:
    """An IFEO Debugger hijack points at a suspicious binary (T1546.012)."""
    offenders = []
    for entry in inventory.enabled_entries:
        if entry.location != "IFEO":
            continue
        if not entry.image_path:
            continue
        if entry.signed is False:
            offenders.append(entry)
            continue
        if is_user_writable(entry) or has_script_extension(entry):
            offenders.append(entry)
            continue
        if lolbin_with_suspicious_args(entry):
            offenders.append(entry)
            continue
        path = normalize_path(entry.image_path)
        if not (path.startswith("c:\\windows\\")
                or path.startswith("c:\\program files\\")
                or path.startswith("c:\\program files (x86)\\")):
            offenders.append(entry)
    if not offenders:
        return None
    return _entry_finding(
        "P-18", "Image File Execution Options debugger hijack", "high",
        "persistence", "T1546.012", offenders,
        "An Image File Execution Options Debugger value redirects a"
        " legitimate program to a suspicious binary: a debugger in a"
        " user-writable folder, a script, a LOLBin with suspicious"
        " arguments, an unsigned binary, or a binary outside the"
        " system and Program Files directories. Every launch of the"
        " target program runs the debugger instead.",
        "Remove the Debugger value from the IFEO key for the affected"
        " program, unless it is a debugging tool you installed"
        " yourself and can name. Then investigate the host.",
    )


def check_appinit_dll(inventory: Inventory) -> Finding | None:
    """AppInit_DLLs is enabled with a DLL listed (T1546.010)."""
    offenders = [entry for entry in inventory.enabled_entries
                 if entry.location == "AppInit_DLLs" and entry.image_path]
    if not offenders:
        return None
    return _entry_finding(
        "P-19", "AppInit_DLLs enabled with a DLL listed", "high",
        "persistence", "T1546.010", offenders,
        "AppInit_DLLs is enabled and names at least one DLL, which"
        " means that DLL is loaded into every process that loads"
        " User32. That is system-wide code injection by design, and"
        " it is a persistence mechanism that survives reinstalling"
        " the affected application.",
        "Clear the AppInit_DLLs value and set LoadAppInit_DLLs to 0"
        " unless the DLL belongs to software you installed and can"
        " name. Then investigate why it was registered.",
    )


def check_winlogon_values(inventory: Inventory) -> Finding | None:
    """Winlogon Shell or Userinit is not the Windows default (T1547.004)."""
    offenders = []
    for entry in inventory.enabled_entries:
        if entry.location != "Winlogon":
            continue
        value = normalize_path(entry.command or entry.image_path)
        name = entry.name.lower()
        if name == "shell" and value not in DEFAULT_WINLOGON_SHELL:
            offenders.append(entry)
        elif name == "userinit" and value not in DEFAULT_WINLOGON_USERINIT:
            offenders.append(entry)
    if not offenders:
        return None
    return _entry_finding(
        "P-20", "Winlogon Shell or Userinit is not the Windows default",
        "high", "persistence", "T1547.004", offenders,
        "The Winlogon Shell or Userinit value is not the Windows"
        " default (explorer.exe for Shell, System32\\userinit.exe"
        " for Userinit). Whatever is named here runs at every"
        " sign-in, before the desktop loads, so a changed value is"
        " a foothold, not a setting.",
        "Restore Shell to explorer.exe and Userinit to"
        " C:\\Windows\\system32\\userinit.exe, then investigate the"
        " host: find out what the replaced value was running.",
    )


def check_wmi_subscription(inventory: Inventory) -> Finding | None:
    """A WMI event subscription runs a suspicious consumer (T1546.003)."""
    offenders = [entry for entry in inventory.enabled_entries
                 if entry.location == "WMI"
                 and entry_is_suspicious_consumer(entry)]
    if not offenders:
        return None
    return _entry_finding(
        "P-21", "WMI event subscription with a suspicious consumer",
        "high", "persistence", "T1546.003", offenders,
        "A WMI event subscription triggers a suspicious consumer: a"
        " script, a binary in a user-writable folder, an encoded"
        " command, a LOLBin with suspicious arguments, or an unsigned"
        " binary. WMI subscriptions are fileless persistence: they"
        " live in the WMI repository, not in the registry, so they"
        " survive a registry clean-up.",
        "Remove the WMI filter, consumer, and binding for this"
        " subscription (Get-WMIObject and Remove-WmiObject in"
        " PowerShell), then investigate the host.",
    )


def check_script_persistence(inventory: Inventory) -> Finding | None:
    """A Run or Startup entry launches a script file (T1059.001)."""
    offenders = [entry for entry in inventory.enabled_entries
                 if entry.location in ("Run", "RunOnce", "RunServices",
                                       "Startup")
                 and has_script_extension(entry)]
    if not offenders:
        return None
    return _entry_finding(
        "P-22", "Script file in a Run key or Startup folder", "medium",
        "execution", "T1059.001", offenders,
        "A Run key or Startup folder entry launches a script file"
        " (.vbs, .js, .ps1, .bat, and friends) instead of a compiled"
        " program. Scripts are trivial to edit in place, so an"
        " attacker who can write to the script owns the persistence"
        " without touching the registry again.",
        "Replace the script with a signed executable if the task is"
        " legitimate, or remove the entry. Read the script first: it"
        " is plain text, and it will tell you what it does.",
    )


def check_lsa_package(inventory: Inventory) -> Finding | None:
    """A non-default LSA package is registered (T1547.008)."""
    offenders = []
    for entry in inventory.enabled_entries:
        if entry.location != "LSA":
            continue
        package = _basename(entry.image_path or entry.name)
        package = package.removesuffix(".dll")
        if package not in DEFAULT_LSA_PACKAGES:
            offenders.append(entry)
        elif entry.signed is False:
            offenders.append(entry)
        elif entry.image_path and is_user_writable(entry):
            offenders.append(entry)
    if not offenders:
        return None
    return _entry_finding(
        "P-23", "Non-default LSA authentication package", "high",
        "credential-access", "T1547.008", offenders,
        "An LSA package is registered that Windows does not ship"
        " with, or a shipped package is unsigned or loads from a"
        " user-writable folder. LSA packages load inside LSASS, the"
        " process that holds credentials, so a rogue package can"
        " read passwords as users sign in.",
        "Remove the package from the LSA key and restart the host,"
        " unless it belongs to software you installed and can name."
        " Then investigate: check whether credentials were harvested.",
    )


def check_bho_no_publisher(inventory: Inventory) -> Finding | None:
    """A browser helper object has no publisher (T1176)."""
    offenders = [entry for entry in inventory.enabled_entries
                 if entry.location == "BHO" and entry.publisher == ""]
    if not offenders:
        return None
    return _entry_finding(
        "P-24", "Browser helper object with no publisher", "medium",
        "persistence", "T1176", offenders,
        "A browser helper object (BHO) is registered with no"
        " publisher recorded. BHOs load into Internet Explorer (and"
        " applications that host its engine) at start-up, and a"
        " publisher-less BHO is either abandoned software or"
        " something that never wanted to be identified.",
        "Remove the BHO unless you can name the software it belongs"
        " to. Registry exports cannot show a publisher, so this"
        " check only fires for JSON and CSV inventories.",
    )


PER_ENTRY_CHECKS = (
    check_unsigned_binary,
    check_user_writable_path,
    check_lolbin_launcher,
    check_encoded_command,
    check_unquoted_service_path,
    check_orphan_entry,
    check_fake_system_binary,
    check_ifeo_debugger,
    check_appinit_dll,
    check_winlogon_values,
    check_wmi_subscription,
    check_script_persistence,
    check_lsa_package,
    check_bho_no_publisher,
)

ALL_CHECKS = COVERAGE_CHECKS + PER_ENTRY_CHECKS


# ---------------------------------------------------------------------------
# Analysis and scoring
# ---------------------------------------------------------------------------

@dataclass
class Report:
    entries_total: int
    entries_enabled: int
    entries_disabled: int
    disabled_entries: list[Entry]
    locations_covered: list[str]
    locations_total: int
    locations_not_assessable: list[str]
    findings: list[Finding]
    score: int
    grade: str
    categories: Counter = field(default_factory=Counter)
    severities: Counter = field(default_factory=Counter)

    def to_dict(self) -> dict:
        return {
            "tool": "windows-persistence-hunter",
            "version": __version__,
            "entries_total": self.entries_total,
            "entries_enabled": self.entries_enabled,
            "entries_disabled": self.entries_disabled,
            "disabled_entries": [entry.to_dict()
                                 for entry in self.disabled_entries],
            "locations_covered": self.locations_covered,
            "locations_total": self.locations_total,
            "locations_assessable": (
                self.locations_total
                - len(self.locations_not_assessable)),
            "locations_not_assessable": self.locations_not_assessable,
            "score": self.score,
            "grade": self.grade,
            "findings": [finding.to_dict() for finding in self.findings],
            "summary": {
                "by_severity": dict(self.severities),
                "by_category": dict(self.categories),
            },
        }


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def analyse(inventory: Inventory,
            min_severity: str = "low") -> Report:
    """Run every check over the inventory and build the report."""
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        finding = check(inventory)
        if finding is not None:
            findings.append(finding)

    min_level = SEVERITY_ORDER[min_severity]
    findings = [finding for finding in findings
                if SEVERITY_ORDER[finding.severity] >= min_level]

    # Highest severity first, then rule id.
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.rule_id))

    total_cost = sum(SEVERITY_COST[f.severity] for f in findings)
    score = max(0, 100 - total_cost)
    covered = sorted(inventory.covered & set(COVERAGE_LOCATIONS))
    return Report(
        entries_total=len(inventory.entries),
        entries_enabled=len(inventory.enabled_entries),
        entries_disabled=len(inventory.disabled_entries),
        disabled_entries=inventory.disabled_entries,
        locations_covered=covered,
        locations_total=len(COVERAGE_LOCATIONS),
        locations_not_assessable=sorted(inventory.not_assessable),
        findings=findings,
        score=score,
        grade=grade_for(score),
        categories=Counter(f.category for f in findings),
        severities=Counter(f.severity for f in findings),
    )


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

GRADE_VERDICT = {
    "A": "Clean inventory. Every persistence location is covered and"
         " no entry looks suspicious.",
    "B": "Mostly clean. Review the findings below and check the"
         " flagged entries.",
    "C": "Gaps or suspicious entries. An attacker may already have a"
         " foothold.",
    "D": "Weak posture. Several persistence locations are uncovered"
         " or suspicious.",
    "F": "Compromised-looking inventory. Treat the host as suspect"
         " and investigate every finding.",
}


def render_text(report: Report) -> str:
    lines = [
        "Windows Persistence Hunter",
        "=" * 26,
        "",
        f"Entries: {report.entries_total}"
        f" ({report.entries_enabled} enabled,"
        f" {report.entries_disabled} disabled)",
        f"Locations covered: {len(report.locations_covered)}"
        f" of {report.locations_total}",
        f"Score: {report.score}/100  Grade: {report.grade}",
        GRADE_VERDICT[report.grade],
        "",
    ]
    if report.locations_not_assessable:
        lines.append(
            "Not assessable from this input:"
            f" {', '.join(report.locations_not_assessable)}"
            " (a registry export cannot show these locations;"
            " use a JSON or CSV inventory from Autoruns)")
        lines.append("")
    if report.locations_covered:
        lines.append("Covered: " + ", ".join(report.locations_covered))
        lines.append("")
    if report.disabled_entries:
        lines.append("Disabled entries (informational, not scored):")
        for entry in report.disabled_entries:
            lines.append(f"  - {entry.label()}")
        lines.append("")
    if not report.findings:
        lines.append("No findings. Every persistence location is"
                     " covered and no enabled entry looks suspicious.")
        return "\n".join(lines) + "\n"
    for finding in report.findings:
        lines.append(f"[{finding.severity.upper()}] {finding.title}")
        lines.append(f"  Rule: {finding.rule_id}"
                     + (f"  MITRE ATT&CK: {finding.mitre}"
                        if finding.mitre else ""))
        lines.append(f"  Category: {finding.category}"
                     + (f"  Locations: {', '.join(finding.locations)}"
                        if finding.locations else ""))
        lines.append(f"  What it means: {finding.explanation}")
        lines.append(f"  What to do: {finding.fix}")
        for evidence in finding.evidence:
            lines.append(f"  Evidence: {evidence}")
        lines.append("")
    return "\n".join(lines)


def render_csv(report: Report) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["rule_id", "title", "severity", "category",
                     "mitre_attck", "locations", "explanation", "fix",
                     "evidence"])
    for finding in report.findings:
        writer.writerow([
            finding.rule_id, finding.title, finding.severity,
            finding.category, finding.mitre,
            ";".join(finding.locations),
            finding.explanation, finding.fix,
            " | ".join(finding.evidence),
        ])
    return buffer.getvalue()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="windows_persistence_hunter.py",
        description="Audit a Windows persistence inventory (.reg export,"
                    " JSON array, or Autoruns CSV) against a baseline of"
                    " persistence checks mapped to MITRE ATT&CK. The"
                    " inventory is only read, never executed or modified.",
    )
    parser.add_argument("input", nargs="?", default=None,
                        help="inventory file (.reg, .json, or .csv;"
                             " detected by extension)")
    parser.add_argument("--reg", action="append", default=[],
                        metavar="FILE",
                        help="registry export (.reg) to audit"
                             " (repeatable)")
    parser.add_argument("--json", action="append", default=[],
                        metavar="FILE",
                        help="JSON inventory file to audit (repeatable)")
    parser.add_argument("--csv", action="append", default=[],
                        metavar="FILE",
                        help="Autoruns-style CSV file to audit (repeatable)")
    parser.add_argument("--format", choices=["text", "json", "csv"],
                        default="text",
                        help="output format (default: text)")
    parser.add_argument("--output", default=None, metavar="FILE",
                        help="write the report to this file instead of"
                             " printing it")
    parser.add_argument("--min-severity", choices=["low", "medium", "high"],
                        default="low",
                        help="lowest severity to report")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "none"],
                        default="none",
                        help="exit 1 when findings at or above this severity"
                             " are found (default: none)")
    parser.add_argument("--check-files", action="store_true",
                        help="also flag enabled entries whose target file"
                             " does not exist on this machine (off by"
                             " default: inventories often come from"
                             " another machine)")
    parser.add_argument("--quiet", action="store_true",
                        help="in text mode, print only the one-line score"
                             " summary")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    return parser


def _kind_for_path(path: str) -> str:
    lowered = path.lower()
    if lowered.endswith(".reg"):
        return "reg"
    if lowered.endswith(".json"):
        return "json"
    if lowered.endswith(".csv"):
        return "csv"
    raise ValueError(
        f"cannot detect the format of {path!r}: use --reg, --json,"
        " or --csv")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    inputs: list[tuple[str, str]] = []
    for path in args.reg:
        inputs.append((path, "reg"))
    for path in args.json:
        inputs.append((path, "json"))
    for path in args.csv:
        inputs.append((path, "csv"))
    if args.input is not None:
        if args.input == "-":
            print("error: reading stdin needs --reg -, --json -, or"
                  " --csv - so the format is known", file=sys.stderr)
            return 2
        try:
            inputs.append((args.input, _kind_for_path(args.input)))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if not inputs:
        print("error: no input given: pass a file, or --reg, --json, or"
              " --csv", file=sys.stderr)
        return 2

    inventories: list[Inventory] = []
    for path, kind in inputs:
        try:
            inventories.append(load_input(path, kind))
        except OSError as exc:
            print(f"error: cannot read input {path}: {exc}",
                  file=sys.stderr)
            return 2
        except ValueError as exc:
            print(f"error: {path}: {exc}", file=sys.stderr)
            return 2
    inventory = merge_inventories(inventories)
    inventory.check_files = args.check_files

    report = analyse(inventory, min_severity=args.min_severity)
    if args.format == "json":
        rendered = json.dumps(report.to_dict(), indent=2) + "\n"
    elif args.format == "csv":
        rendered = render_csv(report)
    elif args.quiet:
        rendered = (
            f"Score: {report.score}/100  Grade: {report.grade}"
            f"  Findings: {len(report.findings)}"
            f" ({report.severities.get('high', 0)} high,"
            f" {report.severities.get('medium', 0)} medium,"
            f" {report.severities.get('low', 0)} low)\n")
    else:
        rendered = render_text(report)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(rendered)
        except OSError as exc:
            print(f"error: cannot write output: {exc}", file=sys.stderr)
            return 2
        if not args.quiet:
            print(f"Wrote {args.format} report to {args.output}")
    else:
        print(rendered, end="")

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold
               for f in report.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
