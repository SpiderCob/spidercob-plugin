import json
import os
from pathlib import Path
import shlex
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

    def run_command(self, command):
        return self.run_hook(json.dumps({"tool_input": {"command": command}}))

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

    def test_commit_named_subcommands_are_not_scanned(self):
        self.stage("synthetic-secret-marker")
        for command in (
            "git commit-graph verify",
            "git -C . --no-pager commit-graph verify",
            "git commit-tree HEAD^{tree}",
            "git -C commit status",
            "git -c commit status",
            'echo "nothing; git commit -m example"',
            "true # git commit -m example",
        ):
            with self.subTest(command=command):
                self.assertEqual(self.run_command(command), "")

    def test_commit_in_other_repository(self):
        target = self.repo.parent / "parent dir" / "repo; name"
        target.mkdir(parents=True)
        relative = shlex.quote(str(target.relative_to(self.repo.parent)))
        quoted = shlex.quote(str(target))
        self.git("-C", str(target), "init", "-q")
        self.assertEqual(self.run_command(f"git -C {quoted} commit -m example"), "")

        self.stage("synthetic-secret-marker")
        self.assertEqual(self.run_command(f"git -C {quoted} commit -m example"), "")
        self.stage("normal text")
        (target / "secret.txt").write_text("synthetic-secret-marker\n")
        self.git("-C", str(target), "add", "secret.txt")
        (target / "subdir").mkdir()

        for command in (
            f"git -C {quoted} commit -m example",
            f"git -C{quoted} commit -m example",
            f"git -C .. -C {relative} -C '' -C subdir commit -m example",
            f"true && git --no-pager -C {quoted} -c 'user.name=Example User' commit -m example",
            f"git --git-dir={quoted}/.git --work-tree {quoted} commit -m example",
            f"git commit -m 'first message'\ngit -C {quoted} commit -m 'second; message'",
        ):
            with self.subTest(command=command):
                self.assert_denial(self.run_command(command), "=== secret.txt ===")

    def test_commit_with_invalid_target(self):
        self.assert_denial(
            self.run_command("git -C missing commit -m example"),
            "Git could not list staged changes.",
        )
        self.assert_denial(
            self.run_command('git -C "$TARGET" commit -m example'),
            "Cannot resolve the Git repository",
        )

    def test_commit_after_cd_uses_the_new_directory(self):
        parent = self.repo.parent
        target = parent / "other repo"
        target.mkdir()
        quoted = shlex.quote(str(target))
        self.git("-C", str(target), "init", "-q")
        self.stage("synthetic-secret-marker")
        self.assertEqual(self.run_command(f"cd {quoted} && git commit -m example"), "")

        self.stage("normal text")
        (target / "secret.txt").write_text("synthetic-secret-marker\n")
        self.git("-C", str(target), "add", "secret.txt")
        for command in (
            f"cd -- {quoted} && git commit -m example",
            "cd .. && cd 'other repo'; git commit -m example",
            "cd .. &&\n git -C 'other repo' commit -m example",
        ):
            with self.subTest(command=command):
                self.assert_denial(self.run_command(command), "=== secret.txt ===")

    def test_commit_after_unresolved_cd(self):
        for cd in ('cd "$TARGET"', "cd -", "cd", "cd --", "cd -P somewhere"):
            with self.subTest(cd=cd):
                self.assert_denial(
                    self.run_command(f"{cd} && git commit -m example"),
                    "Cannot resolve the Git repository after a cd command.",
                )

    def test_safe_directory_config_is_forwarded_to_both_git_diffs(self):
        self.stage("synthetic-secret-marker")
        git = self.bin / "git"
        real_git = shlex.quote(str(git.readlink()))
        git.unlink()
        git.write_text(
            f"#!{BASH}\n"
            '[[ "$1" == -c && "$2" == "safe.directory=$PWD" ]] || exit 91\n'
            'shift 2\n'
            '[[ "$1" == diff || "$1" == --no-literal-pathspecs ]] || exit 92\n'
            f'exec {real_git} "$@"\n'
        )
        git.chmod(0o755)
        config = shlex.quote(f"safe.directory={self.repo}")
        for option in (f"-c {config}", f"-c{config}"):
            with self.subTest(option=option):
                output = self.run_command(f"git {option} -c diff.external=false commit -m example")
                self.assert_denial(output, "Synthetic secret finding")
        self.assert_denial(
            self.run_command('git -c "safe.directory=$TARGET" commit -m example'),
            "Cannot resolve the Git repository from shell expansions in Git options.",
        )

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
