"""Unit tests for byovd-guard."""
from __future__ import annotations

import contextlib
import io
import json
import unittest
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

from byovdguard import catalog, export, scan
from byovdguard.cli import main

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
NS = "{urn:schemas-microsoft-com:si-policy:0.1}"

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

TRUE_SIGHT_HASH = "1db3ff6e4c3a22a8c34c05328de28e076564166d06fc8cb8ba00d2276c414f3a"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestNormalizePath(unittest.TestCase):
    def test_system_root(self):
        self.assertEqual(
            scan.normalize_path(r'"\SystemRoot\System32\drivers\disk.sys"'),
            r"c:\windows\system32\drivers\disk.sys",
        )

    def test_nt_prefix_and_quotes(self):
        self.assertEqual(
            scan.normalize_path(r"\??\C:\Windows\Temp\ranchserv.jpg"),
            r"c:\windows\temp\ranchserv.jpg",
        )

    def test_env_vars(self):
        self.assertEqual(
            scan.normalize_path(r"%SystemRoot%\System32\drivers\a.sys"),
            r"c:\windows\system32\drivers\a.sys",
        )

    def test_forward_slashes(self):
        self.assertEqual(
            scan.normalize_path("C:/Windows/Temp/x.jpg"), r"c:\windows\temp\x.jpg"
        )


class TestSuspiciousImage(unittest.TestCase):
    def test_temp_jpg_driver_is_suspicious(self):
        bad, reason = scan.suspicious_driver_image(r"C:\Windows\Temp\ranchserv.jpg")
        self.assertTrue(bad)
        self.assertIn("non-driver extension", reason)

    def test_normal_driver_is_clean(self):
        bad, reason = scan.suspicious_driver_image(r"\SystemRoot\System32\drivers\disk.sys")
        self.assertFalse(bad)
        self.assertEqual(reason, "")

    def test_temp_sys_driver_is_suspicious(self):
        bad, _ = scan.suspicious_driver_image(r"C:\Windows\Temp\clean.sys")
        self.assertTrue(bad)

    def test_extension_helper(self):
        self.assertEqual(scan.extension_of(r"C:\x\a.SYS"), ".sys")
        self.assertEqual(scan.extension_of(r"C:\x\a"), "")


class TestScanSnapshot(unittest.TestCase):
    def setUp(self):
        self.hit = scan.load_snapshot(FIX / "snapshot_hit.json")
        self.clean = scan.load_snapshot(FIX / "snapshot_clean.json")

    def test_hit_findings(self):
        ids = {f.id for f in scan.scan_snapshot(self.hit)}
        self.assertEqual(
            ids,
            {
                "BYOVD-SVC-001",
                "BYOVD-SVC-002",
                "BYOVD-SVC-003",
                "BYOVD-FILE-001",
                "BYOVD-FILE-002",
                "BYOVD-DEV-001",
                "BYOVD-EVT-001",
                "BYOVD-EVT-002",
            },
        )

    def test_clean_findings(self):
        self.assertEqual(scan.scan_snapshot(self.clean), [])

    def test_findings_sorted_high_first(self):
        findings = scan.scan_snapshot(self.hit)
        ranks = [scan.SEVERITY_RANK[f.severity] for f in findings]
        self.assertEqual(ranks, sorted(ranks, reverse=True))
        self.assertEqual(findings[0].severity, "high")

    def test_counts(self):
        c = scan.counts(scan.scan_snapshot(self.hit))
        self.assertEqual(c["total"], 8)
        self.assertEqual(c["high"], 6)
        self.assertEqual(c["medium"], 2)

    def test_device_open_match(self):
        snap = {"device_opens": [{"device": r"\Device\TrueSight", "process": "x.exe", "pid": 1}]}
        findings = scan.scan_snapshot(snap)
        self.assertEqual([f.id for f in findings], ["BYOVD-DEV-001"])

    def test_other_device_ignored(self):
        snap = {"device_opens": [{"device": r"\\.\PhysicalDrive0"}]}
        self.assertEqual(scan.scan_snapshot(snap), [])

    def test_7045_only(self):
        snap = {
            "events": [
                {
                    "event_id": 7045,
                    "event_data": {"ServiceFileName": r"C:\Windows\Temp\svc.exe"},
                }
            ]
        }
        self.assertEqual([f.id for f in scan.scan_snapshot(snap)], ["BYOVD-EVT-002"])

    def test_scan_tolerates_missing_sections(self):
        self.assertEqual(scan.scan_snapshot({}), [])


class TestCatalog(unittest.TestCase):
    def test_av_list_bundled(self):
        names = catalog.av_process_names()
        self.assertEqual(len(names), 212)
        self.assertEqual(catalog.av_process_entries(), 215)
        self.assertIn("usysdiag.exe", names)
        self.assertIn("kxemain.exe", names)

    def test_ioctls(self):
        self.assertEqual(len(catalog.IOCTLS), 9)
        self.assertIn(0x22E044, catalog.IOCTLS)
        self.assertEqual(catalog.IOCTLS[0x22E044], "0x811")

    def test_driver_hash_shape(self):
        self.assertEqual(len(TRUE_SIGHT_HASH), 64)
        self.assertIn(TRUE_SIGHT_HASH, catalog.DRIVER_HASHES)
        self.assertEqual(len(catalog.DRIVER_HASHES[TRUE_SIGHT_HASH]["authenticode_p7b_sha256"]), 64)

    def test_devices(self):
        self.assertIn(r"\\.\TrueSight", catalog.DEVICE_PATHS)

    def test_catalog_dict(self):
        d = catalog.catalog_dict()
        self.assertEqual(d["av_process_count"], 212)
        self.assertEqual(d["av_process_entries"], 215)
        self.assertEqual(len(d["ioctls"]), 9)
        self.assertTrue(d["ioctls"]["0x22E044"].startswith("0x8"))


class TestWdac(unittest.TestCase):
    def test_xml_parses_and_denies_name(self):
        xml = export.wdac_policy(deny_names=["ranchserv.jpg"])
        root = ET.fromstring(xml)
        self.assertTrue(root.tag.startswith(NS))
        pid = root.find(f"{NS}PolicyID").text
        self.assertEqual(pid, root.find(f"{NS}BasePolicyID").text)
        uuid.UUID(pid.strip("{}"))

        rules = root.find(f"{NS}FileRules").findall(f"{NS}FileRule")
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].get("Type"), "Deny")
        self.assertEqual(rules[0].find(f"{NS}FileName").text, "ranchserv.jpg")

        scenarios = root.find(f"{NS}SigningScenarios").findall(f"{NS}SigningScenario")
        by_value = {s.get("Value"): s for s in scenarios}
        self.assertIn("12", by_value)
        self.assertIn("131", by_value)
        refs = by_value["131"].findall(f"{NS}ProductSigners/{NS}FileRulesRef/{NS}FileRuleRef")
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0].get("RuleID"), rules[0].get("Id"))
        self.assertEqual(by_value["12"].find(f"{NS}ProductSigners/{NS}FileRulesRef"), None)

    def test_hash_rule_and_determinism(self):
        a = export.wdac_policy(deny_hashes=[TRUE_SIGHT_HASH])
        b = export.wdac_policy(deny_hashes=[TRUE_SIGHT_HASH.upper()])
        self.assertEqual(a, b)
        self.assertIn(f"<Hash>{TRUE_SIGHT_HASH.upper()}</Hash>", a)

    def test_audit_and_unsigned_options(self):
        xml = export.wdac_policy(deny_names=["a.sys"], audit=True, unsigned_ok=True)
        self.assertIn("Enabled:Audit Mode", xml)
        self.assertIn("Enabled:Unsigned System Integrity Policy", xml)
        plain = export.wdac_policy(deny_names=["a.sys"])
        self.assertNotIn("Enabled:Audit Mode", plain)
        self.assertNotIn("Unsigned System Integrity Policy", plain)
        self.assertNotEqual(
            export.policy_id_for(["a.sys"], [], audit=True),
            export.policy_id_for(["a.sys"], []),
        )

    def test_empty_and_bad_hash(self):
        with self.assertRaises(ValueError):
            export.wdac_policy()
        with self.assertRaises(ValueError):
            export.wdac_policy(deny_hashes=["zz"])

    def test_default_profile_name(self):
        self.assertIn("ranchserv.jpg", export.DEFAULT_DENY_NAMES)


class TestCli(unittest.TestCase):
    def test_scan_hit_exit_1(self):
        code, out, _ = run_cli(["scan", str(FIX / "snapshot_hit.json"), "--json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["tool"], "byovdguard")
        self.assertEqual(payload["counts"]["total"], 8)

    def test_scan_hit_out_file(self):
        tmp = ROOT / "out_test_scan.json"
        try:
            code, out, _ = run_cli(
                ["scan", str(FIX / "snapshot_hit.json"), "--out", str(tmp)]
            )
            self.assertEqual(code, 1)
            text = tmp.read_text(encoding="utf-8")
            self.assertIn("BYOVD-SVC-001", text)
        finally:
            tmp.unlink(missing_ok=True)

    def test_scan_clean_exit_0(self):
        code, out, _ = run_cli(["scan", str(FIX / "snapshot_clean.json")])
        self.assertEqual(code, 0)
        self.assertIn("No BYOVD indicators found", out)

    def test_fail_on_never(self):
        code, _, _ = run_cli(
            ["scan", str(FIX / "snapshot_hit.json"), "--fail-on", "never"]
        )
        self.assertEqual(code, 0)

    def test_catalog_json(self):
        code, out, _ = run_cli(["catalog", "--json"])
        self.assertEqual(code, 0)
        d = json.loads(out)
        self.assertEqual(d["av_process_count"], 212)
        self.assertEqual(d["av_process_entries"], 215)

    def test_wdac_out(self):
        tmp = ROOT / "out_test_policy.xml"
        try:
            code, out, _ = run_cli(["wdac", "--out", str(tmp), "--audit"])
            self.assertEqual(code, 0)
            text = tmp.read_text(encoding="utf-8")
            ET.fromstring(text)
            self.assertIn("ranchserv.jpg", text)
            self.assertIn("Enabled:Audit Mode", text)
        finally:
            tmp.unlink(missing_ok=True)

    def test_missing_snapshot(self):
        code, _, err = run_cli(["scan", str(ROOT / "does-not-exist.json")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read snapshot", err)

    def test_wdac_bad_hash_exit_2(self):
        code, _, err = run_cli(["wdac", "--deny-hash", "nothex"])
        self.assertEqual(code, 2)
        self.assertIn("64 hex", err)


@unittest.skipUnless(yaml is not None, "PyYAML not installed")
class TestSigmaRules(unittest.TestCase):
    def test_rules_load(self):
        files = sorted((ROOT / "rules" / "sigma").glob("*.yml"))
        self.assertGreaterEqual(len(files), 3)
        for path in files:
            with self.subTest(rule=path.name):
                doc = yaml.safe_load(path.read_text(encoding="utf-8"))
                self.assertIsInstance(doc, dict)
                for key in ("title", "id", "logsource", "detection", "level"):
                    self.assertIn(key, doc)
                uuid.UUID(str(doc["id"]))
                self.assertIn("condition", doc["detection"])
                self.assertIn(doc["level"], ("informational", "low", "medium", "high", "critical"))

    def test_rules_cover_silverfox_chain(self):
        text = "\n".join(
            p.read_text(encoding="utf-8") for p in (ROOT / "rules" / "sigma").glob("*.yml")
        )
        self.assertIn("t1543.003", text.lower())
        self.assertIn("t1068", text.lower())


if __name__ == "__main__":
    unittest.main()
