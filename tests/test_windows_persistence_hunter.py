#!/usr/bin/env python3
"""Tests for windows_persistence_hunter.py (stdlib unittest only).

Run:  python3 tests/run_tests.py
"""

import contextlib
import csv
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import windows_persistence_hunter as hunter  # noqa: E402

EXAMPLES = os.path.join(ROOT, "examples")


def entry(location="Run", name="Test", image_path="", command="",
          publisher="Microsoft Corporation", signed=True, enabled=True):
    """Build one Entry with sensible defaults for tests."""
    return hunter.Entry(
        location=location, name=name,
        image_path=image_path or command,
        command=command or image_path,
        publisher=publisher, signed=signed, enabled=enabled)


def inventory(entries, covered=None, kinds=None):
    """Build an Inventory from entries, covering their locations."""
    if covered is None:
        covered = {item.location for item in entries}
    inv = hunter.Inventory(entries=list(entries), covered=set(covered),
                           input_kinds=set(kinds or {"json"}))
    return inv


def clean_inventory():
    with open(os.path.join(EXAMPLES, "sample-clean.json"),
              encoding="utf-8") as handle:
        return hunter.parse_json(handle.read())


def infected_inventory():
    with open(os.path.join(EXAMPLES, "sample-infected.json"),
              encoding="utf-8") as handle:
        return hunter.parse_json(handle.read())


def clean_reg_inventory():
    with open(os.path.join(EXAMPLES, "sample-clean.reg"),
              encoding="utf-8") as handle:
        return hunter.parse_reg(handle.read())


def infected_reg_inventory():
    with open(os.path.join(EXAMPLES, "sample-infected.reg"),
              encoding="utf-8") as handle:
        return hunter.parse_reg(handle.read())


# (check function, location it covers, rule id)
COVERAGE_CASES = (
    (hunter.check_run_keys, "Run", "P-01"),
    (hunter.check_run_once_keys, "RunOnce", "P-02"),
    (hunter.check_winlogon, "Winlogon", "P-03"),
    (hunter.check_services, "Services", "P-04"),
    (hunter.check_ifeo, "IFEO", "P-05"),
    (hunter.check_appinit, "AppInit_DLLs", "P-06"),
    (hunter.check_startup_folder, "Startup", "P-07"),
    (hunter.check_wmi, "WMI", "P-08"),
    (hunter.check_lsa, "LSA", "P-09"),
    (hunter.check_boot_execute, "BootExecute", "P-10"),
)


class TestRegParsing(unittest.TestCase):
    def test_valid_reg_parses_run_values(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\"
            "CurrentVersion\\Run]\n"
            '"OneDrive"="\\"C:\\\\Program Files\\\\OneDrive\\\\'
            'OneDrive.exe\\" /background"\n')
        inv = hunter.parse_reg(text)
        self.assertEqual(len(inv.entries), 1)
        self.assertEqual(inv.entries[0].location, "Run")
        self.assertEqual(inv.entries[0].name, "OneDrive")
        self.assertEqual(inv.entries[0].image_path,
                         "C:\\Program Files\\OneDrive\\OneDrive.exe")
        self.assertIn("Run", inv.covered)

    def test_quoted_string_unescapes(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\"
            "CurrentVersion\\Run]\n"
            '"App"="C:\\\\Path\\\\With \\"Quotes\\"\\\\app.exe"\n')
        inv = hunter.parse_reg(text)
        self.assertIn('"Quotes"', inv.entries[0].command)

    def test_dword_parses(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\"
            "CurrentVersion\\Windows]\n"
            '"AppInit_DLLs"="C:\\\\evil.dll"\n'
            '"LoadAppInit_DLLs"=dword:00000001\n')
        inv = hunter.parse_reg(text)
        self.assertEqual(len(inv.entries), 1)
        self.assertTrue(inv.entries[0].enabled)

    def test_dword_zero_means_disabled(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\"
            "CurrentVersion\\Windows]\n"
            '"AppInit_DLLs"="C:\\\\evil.dll"\n'
            '"LoadAppInit_DLLs"=dword:00000000\n')
        inv = hunter.parse_reg(text)
        self.assertFalse(inv.entries[0].enabled)

    def test_hex_multi_sz_decodes(self):
        # hex(7) for "msv1_0" then "kerberos", UTF-16LE.
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa]\n"
            '"Authentication Packages"=hex(7):6d,00,73,00,76,00,31,00,'
            "5f,00,30,00,00,00,6b,00,65,00,72,00,62,00,65,00,72,00,6f,"
            "00,73,00,00,00,00,00\n")
        inv = hunter.parse_reg(text)
        names = [item.name for item in inv.entries]
        self.assertEqual(names, ["msv1_0", "kerberos"])

    def test_hex_expand_sz_decodes(self):
        # hex(2) for "%SystemRoot%\system32\userinit.exe" is long;
        # use a short value instead: "C:\x.exe" in UTF-16LE.
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\"
            "Services\\Svc]\n"
            '"ImagePath"=hex(2):43,00,3a,00,5c,00,78,00,2e,00,65,00,'
            "78,00,65,00,00,00\n")
        inv = hunter.parse_reg(text)
        self.assertEqual(inv.entries[0].command, "C:\\x.exe")

    def test_multiline_hex_continuation_joins(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa]\n"
            '"Authentication Packages"=hex(7):6d,00,73,00,76,00,31,00,\\\n'
            "  5f,00,30,00,00,00,00,00\n")
        inv = hunter.parse_reg(text)
        self.assertEqual([item.name for item in inv.entries], ["msv1_0"])

    def test_deletion_marker_is_skipped(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\"
            "CurrentVersion\\Run]\n"
            '"Gone"=-\n')
        inv = hunter.parse_reg(text)
        self.assertEqual(inv.entries, [])
        self.assertIn("Run", inv.covered)


    def test_empty_key_counts_as_covered(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\"
            "CurrentVersion\\Image File Execution Options\\notepad.exe]\n")
        inv = hunter.parse_reg(text)
        self.assertEqual(inv.entries, [])
        self.assertIn("IFEO", inv.covered)

    def test_empty_input_raises(self):
        with self.assertRaises(ValueError):
            hunter.parse_reg("")
        with self.assertRaises(ValueError):
            hunter.parse_reg("   \n")

    def test_no_keys_raises(self):
        with self.assertRaises(ValueError):
            hunter.parse_reg("Windows Registry Editor Version 5.00\n")

    def test_bad_value_line_raises(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\"
            "CurrentVersion\\Run]\n"
            "this is not a value line\n")
        with self.assertRaises(ValueError):
            hunter.parse_reg(text)

    def test_unknown_keys_are_ignored(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_CURRENT_USER\\Software\\SomeVendor\\Settings]\n"
            '"Theme"="dark"\n\n'
            "[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\"
            "CurrentVersion\\Run]\n"
            '"App"="C:\\\\app.exe"\n')
        inv = hunter.parse_reg(text)
        self.assertEqual(len(inv.entries), 1)
        self.assertEqual(inv.entries[0].location, "Run")

    def test_deep_service_subkey_is_ignored(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\"
            "Svc\\Parameters]\n"
            '"ImagePath"="C:\\\\evil.exe"\n')
        inv = hunter.parse_reg(text)
        self.assertEqual(inv.entries, [])
        self.assertNotIn("Services", inv.covered)

    def test_winlogon_values_parse(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\"
            "CurrentVersion\\Winlogon]\n"
            '"Shell"="explorer.exe"\n'
            '"Userinit"="C:\\\\Windows\\\\system32\\\\userinit.exe,"\n')
        inv = hunter.parse_reg(text)
        names = {item.name for item in inv.entries}
        self.assertEqual(names, {"Shell", "Userinit"})

    def test_ifeo_debugger_parses(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\"
            "CurrentVersion\\Image File Execution Options\\notepad.exe]\n"
            '"Debugger"="C:\\\\evil.exe"\n')
        inv = hunter.parse_reg(text)
        self.assertEqual(len(inv.entries), 1)
        self.assertEqual(inv.entries[0].location, "IFEO")
        self.assertEqual(inv.entries[0].name, "notepad.exe")

    def test_boot_execute_multi_sz_parses(self):
        text = (
            "Windows Registry Editor Version 5.00\n\n"
            "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\"
            "Control\\Session Manager]\n"
            '"BootExecute"=hex(7):61,00,75,00,74,00,6f,00,63,00,68,00,'
            "65,00,63,00,6b,00,20,00,61,00,75,00,74,00,6f,00,63,00,68,"
            "00,6b,00,20,00,2a,00,00,00,00,00\n")
        inv = hunter.parse_reg(text)
        self.assertEqual(len(inv.entries), 1)
        self.assertEqual(inv.entries[0].command, "autocheck autochk *")


class TestJsonParsing(unittest.TestCase):
    def test_valid_json_parses(self):
        text = json.dumps([{
            "location": "Run", "name": "App",
            "image_path": "C:\\Program Files\\App\\app.exe",
            "publisher": "Vendor", "signed": True, "enabled": True}])
        inv = hunter.parse_json(text)
        self.assertEqual(len(inv.entries), 1)
        self.assertEqual(inv.entries[0].location, "Run")
        self.assertIn("Run", inv.covered)

    def test_malformed_json_raises(self):
        with self.assertRaises(ValueError):
            hunter.parse_json('[{"location": "Run"')

    def test_non_array_raises(self):
        with self.assertRaises(ValueError):
            hunter.parse_json('{"location": "Run"}')

    def test_entry_not_object_raises(self):
        with self.assertRaises(ValueError):
            hunter.parse_json('["Run"]')

    def test_empty_input_raises(self):
        with self.assertRaises(ValueError):
            hunter.parse_json("")

    def test_defaults(self):
        inv = hunter.parse_json(json.dumps([{
            "location": "Run", "name": "App",
            "image_path": "C:\\app.exe"}]))
        item = inv.entries[0]
        self.assertTrue(item.enabled)
        self.assertIsNone(item.signed)
        self.assertIsNone(item.publisher)
        self.assertEqual(item.command, "C:\\app.exe")

    def test_bad_signed_value_raises(self):
        with self.assertRaises(ValueError):
            hunter.parse_json(json.dumps([{
                "location": "Run", "name": "App",
                "image_path": "C:\\app.exe", "signed": "yes"}]))

    def test_location_normalisation(self):
        cases = {
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run":
                "Run",
            "RunOnce": "RunOnce",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services": "Services",
            "Image File Execution Options": "IFEO",
            "Startup": "Startup",
            "WMI": "WMI",
            "LSA": "LSA",
            "BootExecute": "BootExecute",
            "Browser Helper Objects": "BHO",
            "Winlogon": "Winlogon",
            "AppInit_DLLs": "AppInit_DLLs",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(hunter.normalize_location(raw), expected)


class TestCsvParsing(unittest.TestCase):
    def test_valid_csv_parses(self):
        text = (
            "Location,Entry,Image Path,Publisher,Signed,Enabled\n"
            'Run,OneDrive,"C:\\Program Files\\OneDrive\\OneDrive.exe",'
            "Microsoft Corporation,(Verified) Microsoft Corporation,Enabled\n")
        inv = hunter.parse_csv(text)
        self.assertEqual(len(inv.entries), 1)
        self.assertTrue(inv.entries[0].signed)
        self.assertTrue(inv.entries[0].enabled)

    def test_signed_variants(self):
        self.assertTrue(hunter._parse_signed_csv("(Verified) Vendor"))
        self.assertTrue(hunter._parse_signed_csv("Verified"))
        self.assertFalse(hunter._parse_signed_csv("(Not verified) Vendor"))
        self.assertFalse(hunter._parse_signed_csv("Unsigned"))
        self.assertIsNone(hunter._parse_signed_csv(""))

    def test_enabled_variants(self):
        self.assertFalse(hunter._parse_enabled_csv("Disabled"))
        self.assertTrue(hunter._parse_enabled_csv("Enabled"))
        self.assertTrue(hunter._parse_enabled_csv(""))

    def test_missing_column_raises(self):
        text = "Location,Entry\nRun,App\n"
        with self.assertRaises(ValueError):
            hunter.parse_csv(text)

    def test_empty_input_raises(self):
        with self.assertRaises(ValueError):
            hunter.parse_csv("")

    def test_case_insensitive_headers(self):
        text = ("location,entry,image path,publisher,signed,enabled\n"
                "Run,App,C:\\app.exe,Vendor,Unsigned,Enabled\n")
        inv = hunter.parse_csv(text)
        self.assertEqual(len(inv.entries), 1)
        self.assertFalse(inv.entries[0].signed)


class TestPathHelpers(unittest.TestCase):
    def test_extract_quoted_path(self):
        self.assertEqual(
            hunter.extract_image_path(
                '"C:\\Program Files\\App\\app.exe" /background'),
            "C:\\Program Files\\App\\app.exe")

    def test_extract_unquoted_path_with_args(self):
        self.assertEqual(
            hunter.extract_image_path(
                "C:\\Windows\\System32\\cmd.exe /c whoami"),
            "C:\\Windows\\System32\\cmd.exe")

    def test_extract_bare_token(self):
        self.assertEqual(hunter.extract_image_path("powershell.exe -enc AAAA"),
                         "powershell.exe")

    def test_extract_empty(self):
        self.assertEqual(hunter.extract_image_path(""), "")

    def test_user_writable_appdata(self):
        item = entry(image_path="C:\\Users\\Victim\\AppData\\Roaming\\x.exe")
        self.assertTrue(hunter.is_user_writable(item))

    def test_user_writable_env_var(self):
        item = entry(image_path="%APPDATA%\\x.exe")
        self.assertTrue(hunter.is_user_writable(item))

    def test_program_files_not_user_writable(self):
        item = entry(image_path="C:\\Program Files\\App\\app.exe")
        self.assertFalse(hunter.is_user_writable(item))

    def test_looks_encoded_variants(self):
        self.assertTrue(hunter.looks_encoded(
            "powershell.exe -enc V3JpdGUtSG9zdA=="))
        self.assertTrue(hunter.looks_encoded(
            "powershell.exe -EncodedCommand aGVsbG8="))
        self.assertTrue(hunter.looks_encoded(
            "powershell -e V3JpdGUtSG9zdCAnaGVsbG8gd29ybGQn"))
        self.assertTrue(hunter.looks_encoded(
            "cmd.exe /c echo ^h^e^l^l^o"))
        self.assertFalse(hunter.looks_encoded(
            "C:\\Program Files\\App\\app.exe /background"))
        self.assertFalse(hunter.looks_encoded(""))


class TestCoverageChecks(unittest.TestCase):
    """Every coverage check fires when its location is missing and
    stays quiet when the location is covered."""


def _make_coverage_tests():
    for check, location, rule_id in COVERAGE_CASES:
        def fire(self, check=check, rule_id=rule_id):
            inv = inventory([], covered=set())
            finding = check(inv)
            self.assertIsNotNone(finding)
            self.assertEqual(finding.rule_id, rule_id)

        def quiet(self, check=check, location=location):
            inv = inventory([], covered={location})
            self.assertIsNone(check(inv))

        setattr(TestCoverageChecks,
                f"test_{rule_id.lower()}_fires_when_missing", fire)
        setattr(TestCoverageChecks,
                f"test_{rule_id.lower()}_quiet_when_covered", quiet)


_make_coverage_tests()


class TestCoverageChecksExtra(unittest.TestCase):
    def test_run_services_counts_toward_run_coverage(self):
        inv = inventory([], covered={"RunServices"})
        self.assertIsNone(hunter.check_run_keys(inv))

    def test_startup_not_assessable_from_reg_only(self):
        inv = inventory([], covered=set(), kinds={"reg"})
        self.assertIsNone(hunter.check_startup_folder(inv))
        self.assertIsNone(hunter.check_wmi(inv))

    def test_startup_assessable_from_json(self):
        inv = inventory([], covered=set(), kinds={"json"})
        self.assertIsNotNone(hunter.check_startup_folder(inv))
        self.assertIsNotNone(hunter.check_wmi(inv))

    def test_run_keys_severity_and_mitre(self):
        finding = hunter.check_run_keys(inventory([], covered=set()))
        assert finding is not None
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.mitre, "T1547.001")
        self.assertEqual(finding.category, "coverage")


class TestPerEntryChecks(unittest.TestCase):
    def test_p11_unsigned_fires(self):
        inv = inventory([entry(image_path="C:\\Program Files\\App\\app.exe",
                               signed=False)])
        finding = hunter.check_unsigned_binary(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-11")
        self.assertEqual(finding.severity, "high")

    def test_p11_quiet_when_signed(self):
        inv = inventory([entry(image_path="C:\\Program Files\\App\\app.exe",
                               signed=True)])
        self.assertIsNone(hunter.check_unsigned_binary(inv))

    def test_p11_quiet_when_signing_unknown(self):
        inv = inventory([entry(image_path="C:\\Program Files\\App\\app.exe",
                               signed=None)])
        self.assertIsNone(hunter.check_unsigned_binary(inv))

    def test_p11_quiet_when_disabled(self):
        inv = inventory([entry(image_path="C:\\Program Files\\App\\app.exe",
                               signed=False, enabled=False)])
        self.assertIsNone(hunter.check_unsigned_binary(inv))

    def test_p12_appdata_fires(self):
        inv = inventory([entry(
            image_path="C:\\Users\\Victim\\AppData\\Roaming\\update.exe")])
        finding = hunter.check_user_writable_path(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-12")

    def test_p12_program_files_quiet(self):
        inv = inventory([entry(
            image_path="C:\\Program Files\\App\\app.exe")])
        self.assertIsNone(hunter.check_user_writable_path(inv))

    def test_p13_powershell_encoded_fires(self):
        inv = inventory([entry(
            command="powershell.exe -EncodedCommand aGVsbG8gd29ybGQ=")])
        finding = hunter.check_lolbin_launcher(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-13")
        self.assertEqual(finding.mitre, "T1218")

    def test_p13_bare_powershell_quiet(self):
        inv = inventory([entry(command="powershell.exe")])
        self.assertIsNone(hunter.check_lolbin_launcher(inv))

    def test_p13_notepad_with_args_quiet(self):
        inv = inventory([entry(
            command="C:\\Windows\\System32\\notepad.exe file.txt")])
        self.assertIsNone(hunter.check_lolbin_launcher(inv))

    def test_p14_encoded_fires(self):
        inv = inventory([entry(
            command="powershell.exe -enc V3JpdGUtSG9zdCAnaGVsbG8gd29ybGQn")])
        finding = hunter.check_encoded_command(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-14")

    def test_p14_plain_command_quiet(self):
        inv = inventory([entry(
            command="C:\\Program Files\\App\\app.exe /background")])
        self.assertIsNone(hunter.check_encoded_command(inv))

    def test_p15_unquoted_service_path_fires(self):
        inv = inventory([entry(
            location="Services", name="Svc",
            command="C:\\Program Files\\Fake Updater\\updater.exe")])
        finding = hunter.check_unquoted_service_path(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-15")
        self.assertEqual(finding.severity, "medium")

    def test_p15_quoted_service_path_quiet(self):
        inv = inventory([entry(
            location="Services", name="Svc",
            command='"C:\\Program Files\\Fake Updater\\updater.exe"')])
        self.assertIsNone(hunter.check_unquoted_service_path(inv))

    def test_p15_no_spaces_quiet(self):
        inv = inventory([entry(
            location="Services", name="Svc",
            command="C:\\Windows\\System32\\spoolsv.exe")])
        self.assertIsNone(hunter.check_unquoted_service_path(inv))

    def test_p15_non_service_quiet(self):
        inv = inventory([entry(
            location="Run", name="App",
            command="C:\\Program Files\\Fake Updater\\updater.exe")])
        self.assertIsNone(hunter.check_unquoted_service_path(inv))

    def test_p16_off_by_default(self):
        inv = inventory([entry(image_path="C:\\does\\not\\exist.exe")])
        self.assertIsNone(hunter.check_orphan_entry(inv))

    def test_p16_missing_file_fires_with_check_files(self):
        inv = inventory([entry(
            image_path="/tmp/definitely-not-here-12345.exe")])
        inv.check_files = True
        finding = hunter.check_orphan_entry(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-16")

    def test_p16_existing_file_quiet(self):
        with tempfile.NamedTemporaryFile(suffix=".exe",
                                        delete=False) as handle:
            path = handle.name
        try:
            inv = inventory([entry(image_path=path)])
            inv.check_files = True
            self.assertIsNone(hunter.check_orphan_entry(inv))
        finally:
            os.remove(path)

    def test_p16_windows_path_skipped_on_linux(self):
        if sys.platform == "win32":
            self.skipTest("Windows-only behaviour differs")
        inv = inventory([entry(
            image_path="C:\\Windows\\System32\\doesnotexist.exe")])
        inv.check_files = True
        self.assertIsNone(hunter.check_orphan_entry(inv))

    def test_p17_fake_svchost_fires(self):
        inv = inventory([entry(
            image_path="C:\\Users\\Victim\\AppData\\Local\\svchost.exe")])
        finding = hunter.check_fake_system_binary(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-17")
        self.assertEqual(finding.mitre, "T1036.005")

    def test_p17_real_svchost_quiet(self):
        inv = inventory([entry(
            image_path="C:\\Windows\\System32\\svchost.exe")])
        self.assertIsNone(hunter.check_fake_system_binary(inv))

    def test_p17_explorer_in_windows_quiet(self):
        inv = inventory([entry(image_path="C:\\Windows\\explorer.exe")])
        self.assertIsNone(hunter.check_fake_system_binary(inv))

    def test_p17_explorer_in_appdata_fires(self):
        inv = inventory([entry(
            image_path="C:\\Users\\Victim\\AppData\\explorer.exe")])
        self.assertIsNotNone(hunter.check_fake_system_binary(inv))

    def test_p18_ifeo_debugger_fires(self):
        inv = inventory([entry(
            location="IFEO", name="notepad.exe",
            image_path="C:\\Users\\Victim\\AppData\\Local\\evil.exe",
            signed=False)])
        finding = hunter.check_ifeo_debugger(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-18")

    def test_p18_ifeo_without_debugger_quiet(self):
        inv = inventory([entry(location="IFEO", name="notepad.exe",
                               image_path="", signed=None)])
        self.assertIsNone(hunter.check_ifeo_debugger(inv))

    def test_p18_signed_system32_debugger_quiet(self):
        inv = inventory([entry(
            location="IFEO", name="notepad.exe",
            image_path="C:\\Windows\\System32\\vsjitdebugger.exe",
            signed=True)])
        self.assertIsNone(hunter.check_ifeo_debugger(inv))

    def test_p19_appinit_enabled_fires(self):
        inv = inventory([entry(
            location="AppInit_DLLs", name="AppInit_DLLs",
            image_path="C:\\Users\\Victim\\AppData\\Local\\evil.dll")])
        finding = hunter.check_appinit_dll(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-19")

    def test_p19_appinit_disabled_quiet(self):
        inv = inventory([entry(
            location="AppInit_DLLs", name="AppInit_DLLs",
            image_path="C:\\evil.dll", enabled=False)])
        self.assertIsNone(hunter.check_appinit_dll(inv))

    def test_p19_appinit_empty_quiet(self):
        inv = inventory([entry(
            location="AppInit_DLLs", name="AppInit_DLLs", image_path="")])
        self.assertIsNone(hunter.check_appinit_dll(inv))

    def test_p20_winlogon_shell_replaced_fires(self):
        inv = inventory([entry(
            location="Winlogon", name="Shell",
            command="C:\\Users\\Victim\\AppData\\Roaming\\shell.exe")])
        finding = hunter.check_winlogon_values(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-20")

    def test_p20_winlogon_defaults_quiet(self):
        inv = inventory([
            entry(location="Winlogon", name="Shell",
                  command="explorer.exe"),
            entry(location="Winlogon", name="Userinit",
                  command="C:\\Windows\\system32\\userinit.exe,"),
        ])
        self.assertIsNone(hunter.check_winlogon_values(inv))

    def test_p20_winlogon_userinit_replaced_fires(self):
        inv = inventory([entry(
            location="Winlogon", name="Userinit",
            command="C:\\Users\\Victim\\evil.exe")])
        self.assertIsNotNone(hunter.check_winlogon_values(inv))

    def test_p21_wmi_suspicious_consumer_fires(self):
        inv = inventory([entry(
            location="WMI", name="Sub",
            command="powershell.exe -EncodedCommand aGVsbG8=",
            image_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\"
                       "powershell.exe")])
        finding = hunter.check_wmi_subscription(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-21")

    def test_p21_wmi_signed_system_consumer_quiet(self):
        inv = inventory([entry(
            location="WMI", name="Sub",
            image_path="C:\\Windows\\System32\\wbem\\unsecapp.exe",
            signed=True)])
        self.assertIsNone(hunter.check_wmi_subscription(inv))

    def test_p22_run_script_fires(self):
        inv = inventory([entry(
            location="Run", name="Invoice",
            image_path="C:\\Users\\Victim\\invoice.vbs")])
        finding = hunter.check_script_persistence(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-22")
        self.assertEqual(finding.severity, "medium")

    def test_p22_run_exe_quiet(self):
        inv = inventory([entry(
            location="Run", name="App",
            image_path="C:\\Program Files\\App\\app.exe")])
        self.assertIsNone(hunter.check_script_persistence(inv))

    def test_p22_service_script_not_covered(self):
        inv = inventory([entry(
            location="Services", name="Svc",
            image_path="C:\\Scripts\\svc.bat")])
        self.assertIsNone(hunter.check_script_persistence(inv))

    def test_p23_rogue_lsa_package_fires(self):
        inv = inventory([entry(
            location="LSA", name="evilssp",
            image_path="C:\\Users\\Victim\\AppData\\Local\\evilssp.dll",
            signed=False)])
        finding = hunter.check_lsa_package(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-23")

    def test_p23_default_lsa_package_quiet(self):
        inv = inventory([entry(
            location="LSA", name="msv1_0",
            image_path="C:\\Windows\\System32\\msv1_0.dll",
            signed=True)])
        self.assertIsNone(hunter.check_lsa_package(inv))

    def test_p23_default_name_in_appdata_fires(self):
        inv = inventory([entry(
            location="LSA", name="msv1_0",
            image_path="C:\\Users\\Victim\\AppData\\msv1_0.dll",
            signed=True)])
        self.assertIsNotNone(hunter.check_lsa_package(inv))

    def test_p24_bho_no_publisher_fires(self):
        inv = inventory([entry(
            location="BHO", name="{00000000-0000-0000-0000-000000000001}",
            image_path="C:\\Program Files\\FakeHelper\\helper.dll",
            publisher="", signed=False)])
        finding = hunter.check_bho_no_publisher(inv)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.rule_id, "P-24")

    def test_p24_bho_with_publisher_quiet(self):
        inv = inventory([entry(
            location="BHO", name="{00000000-0000-0000-0000-000000000001}",
            image_path="C:\\Program Files\\Helper\\helper.dll",
            publisher="Vendor Inc", signed=True)])
        self.assertIsNone(hunter.check_bho_no_publisher(inv))

    def test_p24_bho_unknown_publisher_quiet(self):
        inv = inventory([entry(
            location="BHO", name="{00000000-0000-0000-0000-000000000001}",
            image_path="C:\\Program Files\\Helper\\helper.dll",
            publisher=None, signed=None)])
        self.assertIsNone(hunter.check_bho_no_publisher(inv))


class TestScoring(unittest.TestCase):
    def test_grade_boundaries(self):
        cases = [(100, "A"), (90, "A"), (89, "B"), (80, "B"), (79, "C"),
                 (70, "C"), (69, "D"), (50, "D"), (49, "F"), (0, "F")]
        for score, grade in cases:
            with self.subTest(score=score):
                self.assertEqual(hunter.grade_for(score), grade)

    def test_check_count(self):
        self.assertEqual(len(hunter.ALL_CHECKS), 24)
        self.assertEqual(len(hunter.COVERAGE_CHECKS), 10)
        self.assertEqual(len(hunter.PER_ENTRY_CHECKS), 14)

    def test_score_floors_at_zero(self):
        report = hunter.analyse(infected_inventory())
        self.assertEqual(report.score, 0)

    def test_min_severity_filter(self):
        report = hunter.analyse(infected_inventory(), min_severity="high")
        self.assertEqual(len(report.findings), 10)
        self.assertTrue(all(f.severity == "high" for f in report.findings))

    def test_findings_sorted_high_first(self):
        report = hunter.analyse(infected_inventory())
        severities = [hunter.SEVERITY_ORDER[f.severity]
                      for f in report.findings]
        self.assertEqual(severities, sorted(severities, reverse=True))

    def test_disabled_entries_not_scored(self):
        report = hunter.analyse(clean_inventory())
        self.assertEqual(report.score, 100)
        self.assertEqual(report.entries_disabled, 2)
        self.assertEqual(len(report.disabled_entries), 2)

    def test_one_high_finding_costs_25(self):
        # An inventory with full coverage and a single unsigned entry:
        # only P-11 fires, so the score is 75. Each location gets a
        # location-appropriate clean entry, so no other check fires.
        entries = [
            entry(location="Run", name="Legit",
                  image_path="C:\\Program Files\\App\\app.exe"),
            entry(location="RunOnce", name="Legit",
                  image_path="C:\\Program Files\\App\\app.exe"),
            entry(location="Winlogon", name="Shell",
                  command="explorer.exe"),
            entry(location="Services", name="Legit",
                  command='"C:\\Program Files\\App\\app.exe"'),
            entry(location="IFEO", name="notepad.exe", image_path="",
                  signed=None, publisher=""),
            entry(location="AppInit_DLLs", name="AppInit_DLLs",
                  image_path="", enabled=False, signed=None,
                  publisher=""),
            entry(location="Startup", name="Legit",
                  image_path="C:\\Program Files\\App\\app.exe"),
            entry(location="WMI", name="Legit",
                  image_path="C:\\Windows\\System32\\wbem\\unsecapp.exe"),
            entry(location="LSA", name="msv1_0",
                  image_path="C:\\Windows\\System32\\msv1_0.dll"),
            entry(location="BootExecute", name="BootExecute",
                  command="autocheck autochk *", image_path=""),
        ]
        entries.append(entry(location="Run", name="Bad",
                             image_path="C:\\Program Files\\App\\bad.exe",
                             signed=False))
        report = hunter.analyse(inventory(entries))
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].rule_id, "P-11")
        self.assertEqual(report.score, 75)
        self.assertEqual(report.grade, "C")


class TestOutputShapes(unittest.TestCase):
    def test_json_shape(self):
        report = hunter.analyse(infected_inventory())
        data = report.to_dict()
        self.assertEqual(data["tool"], "windows-persistence-hunter")
        self.assertEqual(data["version"], hunter.__version__)
        self.assertEqual(data["score"], 0)
        self.assertEqual(data["grade"], "F")
        self.assertEqual(len(data["findings"]), 13)
        self.assertEqual(data["entries_total"], 18)
        self.assertEqual(data["locations_total"], 10)
        finding = data["findings"][0]
        for key in ("rule_id", "title", "severity", "category",
                    "mitre_attck", "locations", "explanation", "fix",
                    "evidence"):
            self.assertIn(key, finding)

    def test_csv_shape(self):
        report = hunter.analyse(infected_inventory())
        rows = list(csv.reader(io.StringIO(hunter.render_csv(report))))
        self.assertEqual(rows[0], ["rule_id", "title", "severity",
                                   "category", "mitre_attck", "locations",
                                   "explanation", "fix", "evidence"])
        self.assertEqual(len(rows), 14)  # header + 13 findings

    def test_csv_round_trip(self):
        report = hunter.analyse(infected_inventory())
        rendered = hunter.render_csv(report)
        rows = list(csv.reader(io.StringIO(rendered)))
        rule_ids = {row[0] for row in rows[1:]}
        self.assertEqual(rule_ids, {f.rule_id for f in report.findings})

    def test_json_round_trip(self):
        report = hunter.analyse(infected_inventory())
        data = json.loads(json.dumps(report.to_dict()))
        self.assertEqual(data["score"], 0)
        self.assertEqual(len(data["findings"]), 13)

    def test_text_output_mentions_score_and_grade(self):
        report = hunter.analyse(clean_inventory())
        text = hunter.render_text(report)
        self.assertIn("Score: 100/100", text)
        self.assertIn("Grade: A", text)
        self.assertIn("No findings", text)
        self.assertIn("Disabled entries", text)

    def test_text_output_lists_not_assessable_for_reg(self):
        report = hunter.analyse(clean_reg_inventory())
        text = hunter.render_text(report)
        self.assertIn("Not assessable from this input", text)
        self.assertIn("Startup, WMI", text)


class TestCli(unittest.TestCase):
    def run_main(self, args):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = hunter.main(args)
        return code, buffer.getvalue()

    def test_missing_file_exits_2(self):
        self.assertEqual(hunter.main(["/nonexistent/inventory.json"]), 2)

    def test_malformed_json_exits_2(self):
        path = os.path.join(HERE, "bad-inventory.json")
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write('[{"location": "Run"')
            self.assertEqual(hunter.main(["--json", path]), 2)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_empty_file_exits_2(self):
        path = os.path.join(HERE, "empty-inventory.json")
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("")
            self.assertEqual(hunter.main(["--json", path]), 2)
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_no_input_exits_2(self):
        self.assertEqual(hunter.main([]), 2)

    def test_unknown_extension_exits_2(self):
        self.assertEqual(hunter.main(["inventory.txt"]), 2)

    def test_clean_sample_exits_0(self):
        path = os.path.join(EXAMPLES, "sample-clean.json")
        self.assertEqual(hunter.main(["--json", path]), 0)

    def test_infected_sample_fails_on_high(self):
        path = os.path.join(EXAMPLES, "sample-infected.json")
        self.assertEqual(hunter.main(["--json", path, "--fail-on", "high"]),
                         1)

    def test_infected_sample_fails_on_medium(self):
        path = os.path.join(EXAMPLES, "sample-infected.json")
        self.assertEqual(hunter.main(["--json", path, "--fail-on", "medium"]),
                         1)

    def test_infected_sample_passes_without_fail_on(self):
        path = os.path.join(EXAMPLES, "sample-infected.json")
        self.assertEqual(hunter.main(["--json", path]), 0)

    def test_clean_sample_passes_fail_on_high(self):
        path = os.path.join(EXAMPLES, "sample-clean.json")
        self.assertEqual(hunter.main(["--json", path, "--fail-on", "high"]),
                         0)

    def test_positional_input_autodetects(self):
        path = os.path.join(EXAMPLES, "sample-clean.json")
        code, _ = self.run_main([path])
        self.assertEqual(code, 0)

    def test_stdin_json_input(self):
        path = os.path.join(EXAMPLES, "sample-clean.json")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        old_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO(text)
            code, _ = self.run_main(["--json", "-"])
            self.assertEqual(code, 0)
        finally:
            sys.stdin = old_stdin

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as caught:
            hunter.main(["--version"])
        self.assertEqual(caught.exception.code, 0)

    def test_quiet_prints_one_line(self):
        path = os.path.join(EXAMPLES, "sample-infected.json")
        code, output = self.run_main(["--json", path, "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(output.strip().splitlines()), 1)
        self.assertIn("Score: 0/100", output)
        self.assertIn("Findings: 13", output)

    def test_output_file_written(self):
        path = os.path.join(EXAMPLES, "sample-clean.json")
        out = os.path.join(HERE, "out-report.json")
        try:
            code, _ = self.run_main(
                ["--json", path, "--format", "json", "--output", out])
            self.assertEqual(code, 0)
            with open(out, encoding="utf-8") as handle:
                data = json.load(handle)
            self.assertEqual(data["score"], 100)
        finally:
            if os.path.exists(out):
                os.remove(out)

    def test_format_csv_output(self):
        path = os.path.join(EXAMPLES, "sample-infected.json")
        code, output = self.run_main(["--json", path, "--format", "csv"])
        self.assertEqual(code, 0)
        rows = list(csv.reader(io.StringIO(output)))
        self.assertEqual(len(rows), 14)

    def test_multiple_inputs_merge(self):
        clean = os.path.join(EXAMPLES, "sample-clean.json")
        infected = os.path.join(EXAMPLES, "sample-infected.json")
        code, output = self.run_main(["--json", clean, "--json", infected])
        self.assertEqual(code, 0)
        self.assertIn("Entries: 33", output)

    def test_check_files_flag(self):
        path = os.path.join(EXAMPLES, "sample-clean.json")
        code, _ = self.run_main(["--json", path, "--check-files"])
        self.assertEqual(code, 0)


class TestSamplePinning(unittest.TestCase):
    def test_clean_json_scores_100_with_no_findings(self):
        report = hunter.analyse(clean_inventory())
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")
        self.assertEqual(len(report.findings), 0)
        self.assertEqual(report.entries_total, 15)
        self.assertEqual(len(report.locations_covered), 10)

    def test_infected_json_scores_0_with_13_findings(self):
        report = hunter.analyse(infected_inventory())
        self.assertEqual(report.score, 0)
        self.assertEqual(report.grade, "F")
        self.assertEqual(len(report.findings), 13)
        self.assertEqual(report.severities["high"], 10)
        self.assertEqual(report.severities["medium"], 3)
        self.assertEqual(report.entries_total, 18)
        self.assertEqual(len(report.locations_covered), 10)

    def test_clean_reg_scores_100_with_no_findings(self):
        report = hunter.analyse(clean_reg_inventory())
        self.assertEqual(report.score, 100)
        self.assertEqual(report.grade, "A")
        self.assertEqual(len(report.findings), 0)
        self.assertEqual(len(report.locations_covered), 8)
        self.assertEqual(report.locations_not_assessable,
                         ["Startup", "WMI"])

    def test_infected_reg_scores_0_with_11_findings(self):
        report = hunter.analyse(infected_reg_inventory())
        self.assertEqual(report.score, 0)
        self.assertEqual(report.grade, "F")
        self.assertEqual(len(report.findings), 11)
        self.assertEqual(report.severities["high"], 8)
        self.assertEqual(report.severities["medium"], 2)
        self.assertEqual(report.severities["low"], 1)
        self.assertEqual(len(report.locations_covered), 7)


if __name__ == "__main__":
    unittest.main()
