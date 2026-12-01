# Changelog

All notable changes to Windows Persistence Hunter are documented
here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-30

### Added

- Persistence audit CLI (`windows_persistence_hunter.py`,
  dependency-free, Python standard library only). The inventory is
  only read, never executed or modified.
- 24 checks across 6 categories (coverage, persistence,
  defense-evasion, execution, credential-access), each with a
  severity, a MITRE ATT&CK technique where one applies, a
  plain-language explanation, a concrete fix, and the entries that
  triggered it.
- 10 coverage checks, one per persistence location (Run, RunOnce,
  Winlogon, Services, IFEO, AppInit_DLLs, Startup folder, WMI,
  LSA, BootExecute). A location counts as covered when an entry
  (or, for .reg input, a key) exists for it. RunServices entries
  count toward Run coverage.
- 14 per-entry checks: unsigned binary, binary in a user-writable
  path, LOLBin launcher with suspicious arguments, encoded or
  obfuscated command line, unquoted service path with spaces,
  orphan entry pointing at a missing file (only with
  `--check-files`), system binary name in the wrong directory,
  IFEO debugger hijack, AppInit_DLLs enabled with a DLL listed,
  Winlogon Shell/Userinit not the Windows defaults, WMI event
  subscription with a suspicious consumer, script persistence in a
  Run key or Startup folder, non-default LSA package, and browser
  helper object with no publisher.
- Three input formats, combinable in one run: Registry Editor
  (.reg) exports (string, DWORD, REG_EXPAND_SZ, and REG_MULTI_SZ
  values, including multi-line hex and quoted strings), JSON
  arrays of autorun entries, and Autoruns-style CSV files.
  Disabled entries are reported as informational and never scored.
- Registry-only limitation handled explicitly: a .reg export
  cannot show the Startup folder or WMI subscriptions, so those
  two locations are reported as not assessable instead of missing,
  and signing and publisher checks do not fire for .reg input.
- Scoring 0-100 with grades A-F: high findings cost 25 points,
  medium 10, low 3.
- Machine-readable output: `--format text|json|csv`, plus
  `--output` to write the report to a file.
- Triage gate: `--fail-on {high,medium,low,none}` (default `none`)
  exits 1 when findings at or above that severity are found.
- Filters and modes: `--min-severity {low,medium,high}`,
  `--check-files` (orphan detection, off by default), `--quiet`
  (one-line score summary in text mode).
- Exit codes 0 (pass), 1 (findings at or above `--fail-on`),
  2 (usage or input error).
- Four sample inventories with real saved text, JSON and CSV
  output: a clean JSON inventory
  (`examples/sample-clean.json`, 100/100, grade A, 0 findings),
  an infected JSON inventory
  (`examples/sample-infected.json`, 0/100, grade F, 13 findings:
  10 high, 3 medium), a clean registry export
  (`examples/sample-clean.reg`, 100/100, grade A, 0 findings),
  and an infected registry export
  (`examples/sample-infected.reg`, 0/100, grade F, 11 findings:
  8 high, 2 medium, 1 low).
- 141 tests (stdlib `unittest`, no pytest needed), including tests
  that pin all four shipped samples to their exact scores and
  finding counts.
- Lab exercise for cybersecurity students (README): collect a
  clean inventory, plant the infected entries on a lab VM, audit,
  triage, and write the fix list.
