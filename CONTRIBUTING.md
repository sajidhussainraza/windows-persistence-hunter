# Contributing to Windows Persistence Hunter

Thanks for helping make Windows Persistence Hunter better. This is a
small, dependency-free tool, and contributions that keep it that way
are especially welcome.

## Quick steps

1. Fork the repository and clone your fork.
2. Create a branch for your change:
   `git checkout -b fix/describe-the-change`
3. Make the change. Keep the tool Python standard library only; do not
   add third-party dependencies.
4. Add or update tests in `tests/` for any behaviour you change.
5. Run the full suite and make sure all tests pass:
   `python3 tests/run_tests.py`
6. Run a smoke check of the CLI:
   `python3 windows_persistence_hunter.py --json examples/sample-infected.json`
7. Open a pull request describing the change and why it helps. Fill in
   the pull request template.

## What to work on

- A new audit check, with a severity, tests, and a README entry in
  the checks table. Do not add a check you have not verified against
  a real persistence inventory: a loose pattern turns ordinary admin
  machines into false alarms, and a triage queue built on false
  alarms gets ignored.
- A corrected pattern for a check that misses or over-fires, with the
  inventory excerpt that shows it (redacted, with synthetic
  examples).
- Better plain-language wording for a finding or its next step.
- Documentation fixes, typo corrections, and clearer examples.
- Bug reports: include the command you ran, the report excerpt
  involved (use the synthetic samples, never a live inventory from
  a production host), and the output you got versus what you expected.

## Ground rules

- Only audit inventories you are authorised to handle. This tool is
  for reviewing your own hosts' persistence data, not for harvesting
  other people's inventories.
- Never include a live production inventory in an issue or a pull
  request. Use synthetic examples (invented paths, the sample files'
  fixtures) in examples, as the sample files do.
- Keep the tool dependency-free (Python standard library only).
- Do not claim MITRE techniques that do not apply. The techniques
  in the checks table are the real ATT&CK IDs for the behaviour
  each check catches (T1547.001, T1547.004, T1547.008, T1543.003,
  T1546.003, T1546.010, T1546.012, T1218, T1140, T1574.009,
  T1036.005, T1059.001, T1176).
