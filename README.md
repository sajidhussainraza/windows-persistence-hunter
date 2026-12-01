<p align="center">
  <img src="assets/banner.svg" alt="Windows Persistence Hunter banner: a shield with a magnifier, the project name, and the tagline 'Attackers don't break in every day. They persist once.'" width="1280">
</p>

<h1 align="center">Windows Persistence Hunter</h1>

<p align="center"><strong>Audit a Windows persistence inventory against a detection baseline, and get a plain-language explanation and fix for every suspicious entry. The inventory is only read, never executed and never modified.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <a href="https://github.com/sajidhussainraza/windows-persistence-hunter/releases"><img src="https://img.shields.io/github/v/release/sajidhussainraza/windows-persistence-hunter" alt="Latest release: v1.0.0"></a>
  <a href="https://github.com/sajidhussainraza/windows-persistence-hunter/stargazers"><img src="https://img.shields.io/github/stars/sajidhussainraza/windows-persistence-hunter" alt="GitHub stars"></a>
  <a href="https://github.com/sajidhussainraza/windows-persistence-hunter/network/members"><img src="https://img.shields.io/github/forks/sajidhussainraza/windows-persistence-hunter" alt="GitHub forks"></a>
  <a href="https://github.com/sajidhussainraza/windows-persistence-hunter/issues"><img src="https://img.shields.io/github/issues/sajidhussainraza/windows-persistence-hunter" alt="Open issues"></a>
  <a href="https://github.com/sajidhussainraza/windows-persistence-hunter/commits/main"><img src="https://img.shields.io/github/last-commit/sajidhussainraza/windows-persistence-hunter" alt="Last commit"></a>
  <a href="https://github.com/sajidhussainraza/windows-persistence-hunter/actions/workflows/ci.yml"><img src="https://github.com/sajidhussainraza/windows-persistence-hunter/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer"></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg" alt="Pull requests welcome"></a>
</p>

<p align="center">
  <a href="#demo">Demo</a> |
  <a href="#quick-start">Quick Start</a> |
  <a href="#installation">Install</a> |
  <a href="#getting-the-data">Getting the Data</a> |
  <a href="#checks">Checks</a> |
  <a href="#lab-exercise">Lab Exercise</a> |
  <a href="docs/demo-capture.md">Docs</a> |
  <a href="https://github.com/sajidhussainraza/windows-persistence-hunter/issues/new?template=bug_report.yml">Report Bug</a> |
  <a href="https://github.com/sajidhussainraza/windows-persistence-hunter/issues/new?template=feature_request.yml">Request Feature</a>
</p>

## Why this exists

**Problem:** attackers do not break in every day. They break in
once, then persist: a Run key value, a service, a Winlogon change,
a WMI subscription, an IFEO debugger. One write buys them a
foothold that survives a reboot, a password change, and a patched
vulnerability. The persistence is usually visible in plain sight,
in Autoruns or a registry export, but nobody reads a 200-line
autorun list line by line. The entries that matter hide among the
entries that do not.

**Solution:** this dependency-free Python CLI reads a Windows
persistence inventory - a Registry Editor (.reg) export, a JSON
array of autorun entries, or an Autoruns-style CSV - and audits it
against 24 checks covering persistence coverage and suspicious
entry traits, each mapped to MITRE ATT&CK. It checks every major
persistence location, flags unsigned binaries, user-writable paths,
LOLBin launchers with suspicious arguments, encoded command lines,
unquoted service paths, fake system binaries, IFEO hijacks,
AppInit DLLs, non-default Winlogon values, WMI subscriptions, script
persistence, rogue LSA packages, and publisher-less browser helper
objects.

**Result:** you get a score out of 100, a grade A-F, and a plain
English explanation and fix for every finding, with the entry and
location named so you can investigate the host directly.

> Only audit inventories you are authorised to handle. A persistence
> inventory can name internal hostnames, paths and usernames: treat
> it as sensitive data and do not share it publicly. This tool only
> reads the file you give it. It never reads the live registry,
> never removes anything, and never changes any setting on the
> machine it runs on.

## Demo

<p align="center">
  <img src="assets/demo.svg" alt="Terminal preview of Windows Persistence Hunter grading the infected sample 0 out of 100, grade F, with 13 findings: 10 high, 3 medium" width="1000">
</p>

> No `demo.gif` yet. `assets/demo.svg` is a static preview of the
> real output below. To record the real GIF, follow
> [docs/demo-capture.md](docs/demo-capture.md). Do not fake a demo.

The outputs below are the real output of the tool on the shipped
samples, pasted unchanged.

<details>
<summary>Clean sample: 100/100, grade A, 0 findings</summary>

```
Windows Persistence Hunter
==========================

Entries: 15 (13 enabled, 2 disabled)
Locations covered: 10 of 10
Score: 100/100  Grade: A
Clean inventory. Every persistence location is covered and no entry looks suspicious.

Covered: AppInit_DLLs, BootExecute, IFEO, LSA, Run, RunOnce, Services, Startup, WMI, Winlogon

Disabled entries (informational, not scored):
  - Run "OldUpdater": C:\Program Files\OldApp\updater.exe
  - AppInit_DLLs "AppInit_DLLs": (no target recorded)

No findings. Every persistence location is covered and no enabled entry looks suspicious.```
</details>

<details>
<summary>Infected sample: 0/100, grade F, 13 findings (10 high, 3 medium)</summary>

```
Windows Persistence Hunter
==========================

Entries: 18 (18 enabled, 0 disabled)
Locations covered: 10 of 10
Score: 0/100  Grade: F
Compromised-looking inventory. Treat the host as suspect and investigate every finding.

Covered: AppInit_DLLs, BootExecute, IFEO, LSA, Run, RunOnce, Services, Startup, WMI, Winlogon

[HIGH] Unsigned binary in a persistence location
  Rule: P-11  MITRE ATT&CK: T1547.001
  Category: persistence  Locations: AppInit_DLLs, BHO, IFEO, LSA, Run, Services, Startup, Winlogon
  What it means: An enabled persistence entry points at a binary with no valid digital signature. Legitimate software that auto-starts is almost always signed; an unsigned binary here is either sloppy software or something that was never meant to be trusted. Registry exports cannot show signing, so this check only fires for JSON and CSV inventories.
  What to do: Check who published the binary and why it auto-starts. If it is not needed, remove the entry. If it is needed, get a signed build from the vendor.
  Evidence: Run "Updater": C:\Users\Victim\AppData\Roaming\update.exe
  Evidence: Run "Windows Host": C:\Users\Victim\AppData\Local\svchost.exe
  Evidence: Run "Invoice": C:\Users\Victim\AppData\Roaming\invoice.vbs
  Evidence: Winlogon "Shell": C:\Users\Victim\AppData\Roaming\shell.exe
  Evidence: Services "WinUpdaterSvc": C:\Program Files\Fake Updater\updater.exe
  Evidence: IFEO "notepad.exe": C:\Users\Victim\AppData\Local\evil.exe
  Evidence: AppInit_DLLs "AppInit_DLLs": C:\Users\Victim\AppData\Local\evil.dll
  Evidence: Startup "invoice": C:\Users\Victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\invoice.vbs
  Evidence: LSA "C:\Users\Victim\AppData\Local\evilssp.dll": C:\Users\Victim\AppData\Local\evilssp.dll
  Evidence: BHO "{00000000-0000-0000-0000-000000000001}": C:\Program Files\FakeHelper\helper.dll

[HIGH] Binary in a user-writable path
  Rule: P-12  MITRE ATT&CK: T1547.001
  Category: persistence  Locations: AppInit_DLLs, IFEO, LSA, Run, Startup, Winlogon
  What it means: An enabled persistence entry launches a binary from a folder a normal user can write to: a user profile, AppData, Temp, Downloads, Desktop, ProgramData, or the Public folder. Anything in such a folder can be replaced by malware running as that user, so the entry is one file swap away from running attacker code at sign-in.
  What to do: Move the binary to Program Files or System32, or remove the entry if the program does not need to auto-start.
  Evidence: Run "Updater": C:\Users\Victim\AppData\Roaming\update.exe
  Evidence: Run "Windows Host": C:\Users\Victim\AppData\Local\svchost.exe
  Evidence: Run "Invoice": C:\Users\Victim\AppData\Roaming\invoice.vbs
  Evidence: Winlogon "Shell": C:\Users\Victim\AppData\Roaming\shell.exe
  Evidence: IFEO "notepad.exe": C:\Users\Victim\AppData\Local\evil.exe
  Evidence: AppInit_DLLs "AppInit_DLLs": C:\Users\Victim\AppData\Local\evil.dll
  Evidence: Startup "invoice": C:\Users\Victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\invoice.vbs
  Evidence: LSA "C:\Users\Victim\AppData\Local\evilssp.dll": C:\Users\Victim\AppData\Local\evilssp.dll

[HIGH] Living-off-the-land binary with suspicious arguments
  Rule: P-13  MITRE ATT&CK: T1218
  Category: execution  Locations: Run, WMI
  What it means: An enabled persistence entry launches a signed Windows tool (rundll32, mshta, regsvr32, wscript, powershell, cmd, and friends) with arguments that fetch, decode, or execute code. Attackers use these tools precisely because they are signed and trusted, so the signature proves nothing here: the arguments are the payload.
  What to do: Read the full command line. If the arguments download, decode, or run code from outside the machine, treat the entry as hostile, remove it, and investigate the host.
  Evidence: Run "SysCheck": powershell.exe -WindowStyle Hidden -EncodedCommand V3JpdGUtSG9zdCAnaGVsbG8gd29ybGQn
  Evidence: WMI "SystemCheck subscription": powershell.exe -EncodedCommand V3JpdGUtSG9zdCAnaGVsbG8gd29ybGQn

[HIGH] Encoded or obfuscated command line
  Rule: P-14  MITRE ATT&CK: T1140
  Category: defense-evasion  Locations: Run, WMI
  What it means: An enabled persistence entry runs an encoded PowerShell command, a base64 payload, a hidden window, or a command line full of caret obfuscation. Encoding hides what the code actually does from anyone reading the entry, which is why legitimate software almost never auto-starts this way.
  What to do: Decode the command (base64-decode the payload in a lab, never on the suspect host) and read what it does. If it is not plainly legitimate, remove the entry and investigate the host.
  Evidence: Run "SysCheck": powershell.exe -WindowStyle Hidden -EncodedCommand V3JpdGUtSG9zdCAnaGVsbG8gd29ybGQn
  Evidence: WMI "SystemCheck subscription": powershell.exe -EncodedCommand V3JpdGUtSG9zdCAnaGVsbG8gd29ybGQn

[HIGH] System binary name in the wrong directory
  Rule: P-17  MITRE ATT&CK: T1036.005
  Category: defense-evasion  Locations: Run
  What it means: An enabled persistence entry runs a file named like a Windows system binary (svchost.exe, lsass.exe, csrss.exe, explorer.exe, and friends) from somewhere other than the directory that binary legitimately lives in. Real svchost.exe lives in System32; a svchost.exe in AppData is masquerading, and masquerading is what malware does.
  What to do: Treat the entry as hostile until proven otherwise: remove it, quarantine the file, and investigate the host. Do not trust the file name.
  Evidence: Run "Windows Host": C:\Users\Victim\AppData\Local\svchost.exe

[HIGH] Image File Execution Options debugger hijack
  Rule: P-18  MITRE ATT&CK: T1546.012
  Category: persistence  Locations: IFEO
  What it means: An Image File Execution Options Debugger value redirects a legitimate program to a suspicious binary: a debugger in a user-writable folder, a script, a LOLBin with suspicious arguments, an unsigned binary, or a binary outside the system and Program Files directories. Every launch of the target program runs the debugger instead.
  What to do: Remove the Debugger value from the IFEO key for the affected program, unless it is a debugging tool you installed yourself and can name. Then investigate the host.
  Evidence: IFEO "notepad.exe": C:\Users\Victim\AppData\Local\evil.exe

[HIGH] AppInit_DLLs enabled with a DLL listed
  Rule: P-19  MITRE ATT&CK: T1546.010
  Category: persistence  Locations: AppInit_DLLs
  What it means: AppInit_DLLs is enabled and names at least one DLL, which means that DLL is loaded into every process that loads User32. That is system-wide code injection by design, and it is a persistence mechanism that survives reinstalling the affected application.
  What to do: Clear the AppInit_DLLs value and set LoadAppInit_DLLs to 0 unless the DLL belongs to software you installed and can name. Then investigate why it was registered.
  Evidence: AppInit_DLLs "AppInit_DLLs": C:\Users\Victim\AppData\Local\evil.dll

[HIGH] Winlogon Shell or Userinit is not the Windows default
  Rule: P-20  MITRE ATT&CK: T1547.004
  Category: persistence  Locations: Winlogon
  What it means: The Winlogon Shell or Userinit value is not the Windows default (explorer.exe for Shell, System32\userinit.exe for Userinit). Whatever is named here runs at every sign-in, before the desktop loads, so a changed value is a foothold, not a setting.
  What to do: Restore Shell to explorer.exe and Userinit to C:\Windows\system32\userinit.exe, then investigate the host: find out what the replaced value was running.
  Evidence: Winlogon "Shell": C:\Users\Victim\AppData\Roaming\shell.exe

[HIGH] WMI event subscription with a suspicious consumer
  Rule: P-21  MITRE ATT&CK: T1546.003
  Category: persistence  Locations: WMI
  What it means: A WMI event subscription triggers a suspicious consumer: a script, a binary in a user-writable folder, an encoded command, a LOLBin with suspicious arguments, or an unsigned binary. WMI subscriptions are fileless persistence: they live in the WMI repository, not in the registry, so they survive a registry clean-up.
  What to do: Remove the WMI filter, consumer, and binding for this subscription (Get-WMIObject and Remove-WmiObject in PowerShell), then investigate the host.
  Evidence: WMI "SystemCheck subscription": powershell.exe -EncodedCommand V3JpdGUtSG9zdCAnaGVsbG8gd29ybGQn

[HIGH] Non-default LSA authentication package
  Rule: P-23  MITRE ATT&CK: T1547.008
  Category: credential-access  Locations: LSA
  What it means: An LSA package is registered that Windows does not ship with, or a shipped package is unsigned or loads from a user-writable folder. LSA packages load inside LSASS, the process that holds credentials, so a rogue package can read passwords as users sign in.
  What to do: Remove the package from the LSA key and restart the host, unless it belongs to software you installed and can name. Then investigate: check whether credentials were harvested.
  Evidence: LSA "C:\Users\Victim\AppData\Local\evilssp.dll": C:\Users\Victim\AppData\Local\evilssp.dll

[MEDIUM] Unquoted service path with spaces
  Rule: P-15  MITRE ATT&CK: T1574.009
  Category: persistence  Locations: Services
  What it means: A service ImagePath contains spaces but is not wrapped in quotes, so Windows resolves it by trying each space-split prefix in turn. An attacker who can write to an earlier prefix (for example C:\Program.exe) gets their binary run as SYSTEM at boot instead of the real service.
  What to do: Wrap the ImagePath in double quotes in the service definition, for example "C:\Program Files\Vendor\service.exe", then restart the service.
  Evidence: Services "WinUpdaterSvc": C:\Program Files\Fake Updater\updater.exe

[MEDIUM] Script file in a Run key or Startup folder
  Rule: P-22  MITRE ATT&CK: T1059.001
  Category: execution  Locations: Run, Startup
  What it means: A Run key or Startup folder entry launches a script file (.vbs, .js, .ps1, .bat, and friends) instead of a compiled program. Scripts are trivial to edit in place, so an attacker who can write to the script owns the persistence without touching the registry again.
  What to do: Replace the script with a signed executable if the task is legitimate, or remove the entry. Read the script first: it is plain text, and it will tell you what it does.
  Evidence: Run "Invoice": C:\Users\Victim\AppData\Roaming\invoice.vbs
  Evidence: Startup "invoice": C:\Users\Victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\invoice.vbs

[MEDIUM] Browser helper object with no publisher
  Rule: P-24  MITRE ATT&CK: T1176
  Category: persistence  Locations: BHO
  What it means: A browser helper object (BHO) is registered with no publisher recorded. BHOs load into Internet Explorer (and applications that host its engine) at start-up, and a publisher-less BHO is either abandoned software or something that never wanted to be identified.
  What to do: Remove the BHO unless you can name the software it belongs to. Registry exports cannot show a publisher, so this check only fires for JSON and CSV inventories.
  Evidence: BHO "{00000000-0000-0000-0000-000000000001}": C:\Program Files\FakeHelper\helper.dll```
</details>

## Quick Start

No installation needed. Python 3.10 or newer, nothing else.

```bash
# Grade the infected sample (expect 0/100, grade F, 13 findings)
python3 windows_persistence_hunter.py --json examples/sample-infected.json

# Grade the clean sample (expect 100/100, grade A, no findings)
python3 windows_persistence_hunter.py --json examples/sample-clean.json

# Grade a registry export instead
python3 windows_persistence_hunter.py --reg examples/sample-infected.reg

# Machine-readable output for a ticket or a pipeline
python3 windows_persistence_hunter.py --json inventory.json --format json > report.json
python3 windows_persistence_hunter.py --json inventory.json --format csv > report.csv

# Use it as a gate in a pipeline: exit 1 when a high finding appears
python3 windows_persistence_hunter.py --json inventory.json --fail-on high
```

## Installation

```bash
git clone https://github.com/sajidhussainraza/windows-persistence-hunter.git
cd windows-persistence-hunter
python3 windows_persistence_hunter.py --help
```

There are no dependencies to install: the tool uses only the Python
standard library, so it runs on Windows, macOS and Linux exactly as
cloned. Windows itself is not required to run the hunter: it reads
an inventory file, not the live registry, so you can audit an export
on any machine.

## Getting the Data

The tool reads an inventory file. Three formats are supported, and
several inputs can be combined in one run (for example a .reg export
plus a CSV from Autoruns).

### Registry export (.reg)

Export the persistence keys from the host (run as administrator in
a terminal on that host). Exporting the whole Run key family at once
is the fastest route:

```powershell
reg export "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" run.reg
reg export "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" run-hklm.reg
reg export "HKLM\SYSTEM\CurrentControlSet\Services" services.reg
reg export "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" winlogon.reg
reg export "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" lsa.reg
```

Or export a whole hive from Registry Editor (File, Export) and let
the tool ignore the keys it does not check. The parser reads string
values, DWORDs, REG_EXPAND_SZ, and REG_MULTI_SZ values, including
multi-line hex values and quoted strings.

A registry export cannot show the Startup folder or WMI
subscriptions, because neither lives in the registry. From a .reg
input those two locations are reported as not assessable, and their
absence is not scored. Use a JSON or CSV inventory for them.

### Autoruns CSV

Sysinternals Autoruns is the standard way to collect a full
inventory. Run it as administrator on the host, then File, Save,
and save as CSV (keep the Microsoft entries visible, or coverage
will look worse than it is):

```bash
python3 windows_persistence_hunter.py --csv autoruns.csv
```

The CSV columns are Location, Entry, Image Path, Publisher, Signed,
and Enabled. The Signed column understands Autoruns values such as
`(Verified) Microsoft Corporation` and `(Not verified) Vendor`.

### JSON inventory

A JSON inventory is an array of autorun entries:

```json
[
  {
    "location": "Run",
    "name": "OneDrive",
    "image_path": "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe",
    "publisher": "Microsoft Corporation",
    "signed": true,
    "enabled": true
  }
]
```

Fields: `location` (Run, RunOnce, RunServices, Winlogon, Services,
IFEO, AppInit_DLLs, Startup, WMI, LSA, BootExecute, BHO),
`name`, `image_path`, `publisher` (null when unknown, "" when known
to be empty), `signed` (true, false, or null when unknown), and
`enabled` (default true). The optional `command` field holds the
full command line and defaults to `image_path`. Disabled entries
are reported as informational and are never scored.

## Checks

24 checks across 6 categories. Every check carries a severity, a
MITRE ATT&CK technique where one applies, a plain-language
explanation, a concrete fix, and the entries that triggered it.
Disabled entries never trigger a check: they are listed separately
as informational, not scored.

### Coverage checks (fires when the location is missing from the inventory)

| Rule | Severity | MITRE | What it catches |
| --- | --- | --- | --- |
| `P-01` | High | T1547.001 | Run keys not covered |
| `P-02` | Medium | T1547.001 | RunOnce keys not covered |
| `P-03` | High | T1547.004 | Winlogon values not covered |
| `P-04` | High | T1543.003 | Services not covered |
| `P-05` | Medium | T1546.012 | Image File Execution Options not covered |
| `P-06` | Medium | T1546.010 | AppInit_DLLs not covered |
| `P-07` | Medium | T1547.001 | Startup folder not covered |
| `P-08` | Medium | T1546.003 | WMI subscriptions not covered |
| `P-09` | High | T1547.008 | LSA packages not covered |
| `P-10` | Low | T1547.001 | BootExecute not covered |

RunServices entries count toward Run coverage (P-01). The Startup
folder and WMI subscriptions are not assessable from a .reg input,
so P-07 and P-08 never fire for registry-only inventories.

### Per-entry checks (fires when an enabled entry looks suspicious)

| Rule | Severity | MITRE | What it catches |
| --- | --- | --- | --- |
| `P-11` | High | T1547.001 | Unsigned binary in a persistence location |
| `P-12` | High | T1547.001 | Binary in a user-writable path (profile, AppData, Temp, Downloads, Desktop, ProgramData, Public) |
| `P-13` | High | T1218 | LOLBin launcher (rundll32, mshta, regsvr32, wscript, cscript, powershell, cmd, msiexec, control) with suspicious arguments |
| `P-14` | High | T1140 | Encoded or obfuscated command line (-enc, base64 payload, hidden window, caret obfuscation) |
| `P-15` | Medium | T1574.009 | Unquoted service path with spaces |
| `P-16` | Medium | T1547.001 | Entry points at a missing file (only with `--check-files`) |
| `P-17` | High | T1036.005 | System binary name (svchost, lsass, csrss, explorer, and friends) in the wrong directory |
| `P-18` | High | T1546.012 | IFEO Debugger hijack pointing at a suspicious binary |
| `P-19` | High | T1546.010 | AppInit_DLLs enabled with a DLL listed |
| `P-20` | High | T1547.004 | Winlogon Shell or Userinit is not the Windows default |
| `P-21` | High | T1546.003 | WMI event subscription with a suspicious consumer |
| `P-22` | Medium | T1059.001 | Script file (.vbs, .js, .ps1, .bat, and friends) in a Run key or Startup folder |
| `P-23` | High | T1547.008 | Non-default LSA authentication package |
| `P-24` | Medium | T1176 | Browser helper object with no publisher |

P-11 and P-24 only fire for JSON and CSV inventories: a registry
export cannot show signing or a publisher, so the tool does not
guess. P-16 only runs with `--check-files`, because inventories
often come from another machine and their paths will not exist on
the machine running the audit.

### Scoring

The inventory starts at 100. Each high finding costs 25 points,
each medium 10, each low 3; the score never drops below 0.

| Grade | Score | Meaning |
| --- | --- | --- |
| A | 90-100 | Clean inventory. Every persistence location is covered and no entry looks suspicious. |
| B | 80-89 | Mostly clean. Review the findings and check the flagged entries. |
| C | 70-79 | Gaps or suspicious entries. An attacker may already have a foothold. |
| D | 50-69 | Weak posture. Several persistence locations are uncovered or suspicious. |
| F | 0-49 | Compromised-looking inventory. Treat the host as suspect and investigate every finding. |

## Usage

```
python3 windows_persistence_hunter.py [--reg FILE] [--json FILE] [--csv FILE]
    [--format {text,json,csv}] [--output FILE]
    [--min-severity {low,medium,high}] [--fail-on {high,medium,low,none}]
    [--check-files] [--quiet] [--version] [input]
```

- `input` - an inventory file; the format is detected from the
  extension (.reg, .json, or .csv).
- `--reg FILE` - a Registry Editor export to audit (repeatable).
- `--json FILE` - a JSON inventory file to audit (repeatable).
- `--csv FILE` - an Autoruns-style CSV file to audit (repeatable).
- `--format` - output format: `text` (default), `json`, or `csv`.
- `--output FILE` - write the report to this file instead of
  printing it.
- `--min-severity` - only report findings at or above this severity.
- `--fail-on` - exit 1 when findings at or above this severity are
  found, so the tool works as a gate in a script or pipeline.
  Default `none` (always exit 0 on a successful run).
- `--check-files` - also flag enabled entries whose target file
  does not exist on this machine. Off by default: inventories
  often come from another machine.
- `--quiet` - in text mode, print only the one-line score summary.
- `--version` - print the version and exit.

Exit codes: `0` pass, `1` findings at or above `--fail-on`,
`2` usage or input error (missing file, empty input, malformed
JSON/CSV/.reg, or an input with no usable format).

### Examples

```bash
# Combine a registry export with an Autoruns CSV in one audit
python3 windows_persistence_hunter.py --reg export.reg --csv autoruns.csv

# Only high findings, as JSON
python3 windows_persistence_hunter.py --json inventory.json \
  --min-severity high --format json

# Check which entries point at files missing from this machine
python3 windows_persistence_hunter.py --json inventory.json --check-files

# Pipe an inventory straight in (the format flag tells it what it is)
type inventory.json | python3 windows_persistence_hunter.py --json -

# Save the report and gate on it
python3 windows_persistence_hunter.py --json inventory.json \
  --format json --output report.json --fail-on high
```

## Samples

Four realistic samples ship in `examples/`, each with the real saved
text, JSON and CSV output so you can check the tool's answers:

- **Clean JSON** (`sample-clean.json`): signed Microsoft entries in
  system and Program Files paths, quoted service paths, default
  Winlogon values, default LSA packages, an empty IFEO key and
  disabled AppInit_DLLs, plus one disabled unsigned entry reported
  as informational. Scores **100/100, grade A, 0 findings**,
  15 entries (13 enabled, 2 disabled), 10 of 10 locations covered.
- **Infected JSON** (`sample-infected.json`): a Run-key AppData
  payload, an encoded PowerShell Run entry, a fake svchost.exe in
  AppData, a Run-key VBS, an IFEO debugger hijack, an AppInit DLL,
  a replaced Winlogon shell, an unsigned service with an unquoted
  path, a WMI subscription running encoded PowerShell, a rogue LSA
  package, a Startup folder VBS, and a publisher-less BHO. Scores
  **0/100, grade F, 13 findings: 10 high, 3 medium**, 18 entries,
  10 of 10 locations covered.
- **Clean .reg** (`sample-clean.reg`): the same healthy machine as a
  registry export. Scores **100/100, grade A, 0 findings**,
  12 entries (11 enabled, 1 disabled), 8 of 10 locations covered;
  Startup and WMI are not assessable from a registry export.
- **Infected .reg** (`sample-infected.reg`): the same compromised
  machine as a registry export. Scores **0/100, grade F,
  11 findings: 8 high, 2 medium, 1 low**, 14 entries, 7 of 10
  locations covered (BootExecute is missing, and Startup and WMI
  are not assessable).

The samples are synthetic teaching inventories. The encoded
PowerShell payload in the infected samples is the base64 of the
words "Write-Host 'hello world'" and does nothing.

## How the Audit Works

1. **Parse:** the input is parsed by format. A .reg export is read
   key by key (string, DWORD, REG_EXPAND_SZ, and REG_MULTI_SZ
   values, including multi-line hex and quoted strings); a JSON
   file must be an array of entries; a CSV file must have Location,
   Entry, and Image Path columns. Unknown registry keys and extra
   CSV columns are ignored.
2. **Coverage:** each persistence location counts as covered when
   an entry (or, for .reg input, a key) exists for it. RunServices
   counts toward Run coverage. A registry export cannot show the
   Startup folder or WMI subscriptions, so those two are reported
   as not assessable instead of missing.
3. **Per-entry checks:** every enabled entry is checked for
   signing, path, launcher, encoding, quoting, file existence
   (only with `--check-files`), masquerading, hijack markers,
   Winlogon defaults, WMI consumers, scripts, LSA packages, and
   BHO publishers. Disabled entries are listed as informational
   and never scored.
4. **Score:** high findings cost 25, medium 10, low 3, floored at
   0, then graded A-F.

## Lab Exercise

This tool was built for a classroom as much as for a SOC. If you
teach cybersecurity, use it as a one-hour lab on a virtual machine
that students are allowed to change.

1. **Collect a clean inventory.** On the lab VM, run Autoruns as
   administrator, save the CSV, and audit it. The class should see
   a high score. Ask each student to name one entry and explain
   what program it belongs to and why it auto-starts.
2. **Plant the infection.** Using only the lab VM, add the entries
   from `examples/sample-infected.json` by hand (a Run key value,
   a fake svchost.exe path, an IFEO Debugger value, and the rest).
   Nothing in this step runs code: the entries point at files that
   do not exist, so they are inert.
3. **Audit the infected inventory.** Export the keys again (or use
   the shipped `sample-infected.json`) and run the tool. Compare
   the score with step 1.
4. **Triage, do not just read the grade.** For each finding, ask:
   which entry triggered it, what would it do on a real host, and
   what is the first thing you would check next? The score is a
   summary; the investigation is the skill.
5. **Write the fix list.** For every finding, write the exact
   registry value or Autoruns entry to remove or correct, in order
   of severity. High findings first.
6. **Discuss the misses.** The tool cannot see everything: it does
   not check scheduled tasks, it does not judge BootExecute
   contents, and it trusts signatures. Ask the class what else
   they would check on a host they suspected was compromised.

## Limitations

- The tool audits an inventory file, not the live machine: it
  cannot tell you whether an entry is still present, whether a
  service is running, or whether a file on the host matches the
  inventory. Use Autoruns on the host for that.
- Detection is heuristic, not behavioural: a legitimate program
  installed per-user in AppData (Chrome, Teams, Slack) will trip
  the user-writable path check, and a signed LOLBin with odd
  arguments may be legitimate admin tooling. Read the findings,
  do not just chase the score.
- A registry export cannot show signing, publishers, the Startup
  folder, or WMI subscriptions. Those checks need a JSON or CSV
  inventory from Autoruns.
- The orphan check (`--check-files`) only works for paths that
  exist on the machine running the audit. Windows drive paths
  cannot be verified from Linux or macOS and are skipped there.
- Scheduled tasks, COM hijacking, DLL search-order hijacking, and
  BootExecute contents are not checked yet. BootExecute is only
  checked for coverage.
- The baseline is 24 checks. A persistence technique outside the
  baseline will not be reported, so a clean score is not proof a
  host is clean.

## Tests

141 tests, standard library `unittest` only, no pytest needed:

```bash
python3 tests/run_tests.py
```

The suite covers .reg parsing (values, hex, quoted strings,
multi-line values, DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, deletion
markers, empty keys), JSON and CSV parsing, every check and its
quiet case, scoring and grade boundaries, the JSON/CSV output
shapes and round-trip, the CLI exit codes, `--fail-on`, `--quiet`,
`--output`, `--check-files`, and stdin input. Four tests pin the
shipped samples: the clean JSON sample must score exactly 100 with
0 findings, the infected JSON sample exactly 0 with 13 findings
(10 high, 3 medium), the clean .reg sample exactly 100 with 0
findings, and the infected .reg sample exactly 0 with 11 findings
(8 high, 2 medium, 1 low).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports and feature
requests use the templates in `.github/ISSUE_TEMPLATE/`. Please do
not paste real inventories into issues: redact hostnames, usernames,
paths and IP addresses first, or reproduce the problem with the
synthetic samples.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.
Persistence inventories are sensitive data: this tool never sends
anything anywhere, it only reads the file you point it at.

## License

MIT. See [LICENSE](LICENSE).

## About the author

**Sajid Hussain Raza** - University Cyber Security Lecturer, AI
Security Engineer and AI Red Teamer, Director and Co-founder of
[Cyber Legends](https://cyberlegends.org), Lahore. This tool grew
out of SOC triage work: investigating hosts where the question was
not how the attacker got in, but how they kept coming back - and
finding the answer in a Run key nobody had ever read.
