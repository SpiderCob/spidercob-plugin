from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[1] / "skills" / "dlp-deep-scan" / "scripts" / "deep_scan.py"


class DeepScanTest(unittest.TestCase):
    def setUp(self):
        self.sdk = SimpleNamespace(Client=Mock())
        self.client = self.sdk.Client.return_value

    def run_wrapper(self, *args, key="fixture"):
        env = {} if key is None else {"SPIDERCOB_API_KEY": key}
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()
        with (
            patch.dict(os.environ, env, clear=True),
            patch.dict(sys.modules, {"spidercob": self.sdk}),
            patch.object(sys, "argv", [str(SCRIPT), *args]),
            redirect_stdout(self.stdout),
            redirect_stderr(self.stderr),
            self.assertRaises(SystemExit) as exit_status,
        ):
            runpy.run_path(str(SCRIPT), run_name="__main__")
        return exit_status.exception.code

    def test_populated_metadata_and_severity_buckets(self):
        critical = {"type": "fixture", "remediation": "fixture remediation"}
        high = {"type": "other fixture", "remediation": "other remediation"}
        for severity, buckets, exit_code in (
            ("HIGH", {"HIGH": [high]}, 0),
            ("CRITICAL", {"HIGH": [high], "CRITICAL": [critical]}, 1),
        ):
            with self.subTest(severity=severity):
                expected = {
                    **buckets,
                    "highest_severity": severity,
                    "ai_insight": "fixture insight",
                    "compliance_alerts": ["fixture framework"],
                }
                self.client.scan.return_value = SimpleNamespace(
                    highest_severity=severity,
                    ai_insight="fixture insight",
                    compliance_alerts=["fixture framework"],
                    to_dict=lambda: deepcopy(buckets),
                )
                self.assertEqual(self.run_wrapper("--text", "synthetic text"), exit_code)
                self.assertEqual(json.loads(self.stdout.getvalue()), expected)
                self.client.scan.assert_called_with("synthetic text")
                self.sdk.Client.assert_called_with(api_key="fixture")
                self.client.scan_file.assert_not_called()

    def test_empty_optional_metadata_with_findings(self):
        self.client.scan_file.return_value = SimpleNamespace(
            highest_severity="LOW",
            ai_insight="",
            compliance_alerts=[],
            to_dict=lambda: {
                "LOW": [{"type": "first"}, {"type": "second", "remediation": None}],
            },
        )
        self.assertEqual(self.run_wrapper("fixture.txt"), 0)
        self.assertEqual(json.loads(self.stdout.getvalue()), {
            "LOW": [{"type": "first", "remediation": ""}, {"type": "second", "remediation": ""}],
            "highest_severity": "LOW",
            "ai_insight": None,
            "compliance_alerts": [],
        })
        self.client.scan_file.assert_called_once_with("fixture.txt")
        self.client.scan.assert_not_called()

    def test_clean_scan_with_absent_metadata(self):
        self.client.scan.return_value = SimpleNamespace(
            highest_severity=None, ai_insight=None, compliance_alerts=None, to_dict=dict,
        )
        self.assertEqual(self.run_wrapper("--text", "synthetic text"), 0)
        self.assertEqual(json.loads(self.stdout.getvalue()), {
            "highest_severity": None, "ai_insight": None, "compliance_alerts": [],
        })

    def test_missing_key_exits_without_scan_output(self):
        self.assertEqual(self.run_wrapper("--text", "synthetic text", key=None), 1)
        self.assertIn("SPIDERCOB_API_KEY not set.", self.stderr.getvalue())
        self.assertEqual(self.stdout.getvalue(), "")
        self.sdk.Client.assert_not_called()

    def test_scan_error_propagates_without_scan_output(self):
        self.client.scan_file.side_effect = FileNotFoundError("missing fixture")
        with self.assertRaisesRegex(FileNotFoundError, "missing fixture"):
            self.run_wrapper("missing.txt")
        self.assertEqual(self.stdout.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
