import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


HOOK = Path(__file__).resolve().parents[1] / "hooks" / "pre_commit_scan.sh"
COMMIT = '{"tool_input":{"command":"git commit -m example"}}'
BASH = shutil.which("bash")


class PreCommitScanTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.repo = root / "repo"
        self.repo.mkdir()
        self.bin = root / "bin"
        self.bin.mkdir()
        self.env = {
            "PATH": str(self.bin),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
        for tool in ("git", "jq", "grep", "basename", "sed", "mktemp", "rm"):
            source = shutil.which(tool)
            self.assertIsNotNone(source, f"Tests require {tool}")
            (self.bin / tool).symlink_to(source)
        scanner = self.bin / "dlp-scan"
        scanner.write_text(
            f"#!{BASH}\n"
            'if [[ "$1" == --help ]]; then\n'
            '  [[ "${SCANNER_MODE:-}" == legacy ]] || printf "%s\\n" --min-confidence\n'
            "  exit 0\n"
            "fi\n"
            'input=$(< /dev/stdin)\n'
            'if [[ "${SCANNER_MODE:-}" == crash ]]; then exit 1; fi\n'
            'if [[ "${SCANNER_MODE:-}" == legacy ]]; then\n'
            "  printf '\\n'\n"
            "  exit 0\n"
            "fi\n"
            "if [[ \"$input\" == *synthetic-secret-marker* ]]; then\n"
            "  printf 'Synthetic secret finding\\n'\n"
            "  exit 1\n"
            "fi\n"
        )
        scanner.chmod(0o755)
        self.git("init", "-q")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True)

    def run_hook(self, payload=COMMIT):
        result = subprocess.run(
            [BASH, str(HOOK)],
            input=payload,
            text=True,
            capture_output=True,
            cwd=self.repo,
            env=self.env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def assert_denial(self, output, reason):
        decision = json.loads(output)["hookSpecificOutput"]
        self.assertEqual(decision["hookEventName"], "PreToolUse")
        self.assertEqual(decision["permissionDecision"], "deny")
        self.assertIn(reason, decision["permissionDecisionReason"])

    def stage(self, content):
        (self.repo / "staged.txt").write_text(content + "\n")
        self.git("add", "staged.txt")

    def test_missing_dependencies(self):
        for tool in ("dlp-scan", "jq", "git"):
            with self.subTest(tool=tool):
                available = self.bin / tool
                hidden = self.bin / "hidden"
                available.rename(hidden)
                try:
                    self.assert_denial(self.run_hook(), f"{tool} is missing")
                finally:
                    hidden.rename(available)

    def test_bad_payloads(self):
        for payload in ("", "{bad json", "[]", "{}", '{"tool_input":{"command":7}}', COMMIT + COMMIT):
            with self.subTest(payload=payload):
                self.assert_denial(self.run_hook(payload), "expected a single JSON object")

    def test_non_commit(self):
        payload = '{"tool_input":{"command":"git status"}}'
        self.assertEqual(self.run_hook(payload), "")
        (self.bin / "dlp-scan").unlink()
        (self.bin / "git").unlink()
        self.assertEqual(self.run_hook(payload), "")

    def test_empty_staging_area(self):
        self.assertEqual(self.run_hook(), "")

    def test_staged_empty_file(self):
        (self.repo / "empty.txt").touch()
        self.git("add", "empty.txt")
        self.assertEqual(self.run_hook(), "")

        self.stage("synthetic-secret-marker")
        self.assert_denial(self.run_hook(), "Synthetic secret finding")

    def test_clean_commit(self):
        self.stage("normal text")
        self.assertEqual(self.run_hook(), "")

    def test_secret_in_commit(self):
        self.stage("synthetic-secret-marker")
        self.assert_denial(self.run_hook(), "Synthetic secret finding")

    def test_secret_in_staged_file_with_unusual_name(self):
        name = ":(glob)odd\né name.txt"
        path = self.repo / name
        path.write_text("synthetic-secret-marker\n", encoding="utf-8")
        self.git("--literal-pathspecs", "add", "--", name)
        path.unlink()
        self.assert_denial(self.run_hook(), "Synthetic secret finding")

    def test_scanner_crash(self):
        self.stage("normal text")
        self.env["SCANNER_MODE"] = "crash"
        self.assert_denial(self.run_hook(), "dlp-scan failed to scan")

    def test_empty_legacy_scan_result(self):
        self.stage("normal text")
        self.env["SCANNER_MODE"] = "legacy"
        self.assert_denial(self.run_hook(), "dlp-scan did not return a valid JSON result")


if __name__ == "__main__":
    unittest.main()
