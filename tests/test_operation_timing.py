"""Timing logs stay private, record failures, and omit cloud arguments."""

import json
from contextlib import redirect_stderr, redirect_stdout
import importlib
import io
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from hashbox.operation import state, timing
from hashbox.providers.azure.cli import AzureCLI

cli = importlib.import_module("hashbox.cli.main")


class TimingTests(unittest.TestCase):
    def test_command_and_cloud_operation_are_timed_without_arguments(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with timing.command(root, "run") as journal:
                journal.start_run(builder_size="Standard_D8ds_v5", region="centralindia")
                journal.bind_run("0123456789abcdef")
                with patch("hashbox.providers.azure.cli.subprocess.run",
                           return_value=subprocess.CompletedProcess([], 0, '{"ok": true}', "")):
                    AzureCLI("subscription-secret").call("vm", "show", "--name", "resource-secret")
                journal.phase("builder-ready")
                path = journal.path
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            body = path.read_text()
            self.assertNotIn("subscription-secret", body)
            self.assertNotIn("resource-secret", body)
            entries = [json.loads(line) for line in body.splitlines()]
            self.assertEqual(entries[-1]["kind"], "command")
            self.assertEqual(entries[-1]["status"], "ok")
            self.assertGreaterEqual(entries[-1]["run_duration_seconds"], 0)
            cloud = [row for row in entries if row["kind"] == "operation" and row["event"] == "end"]
            self.assertEqual(cloud[0]["name"], "vm-show")
            self.assertGreaterEqual(cloud[0]["duration_seconds"], 0)
            self.assertEqual([row["name"] for row in entries if row["kind"] == "phase"],
                             ["builder-ready"])
            summary = timing.summaries(root)
            self.assertEqual(summary[0]["run_id"], "0123456789abcdef")
            self.assertEqual(summary[0]["builder_size"], "Standard_D8ds_v5")
            self.assertGreaterEqual(summary[0]["run_seconds"], 0)

    def test_state_changes_mark_run_phases(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with timing.command(root, "run") as journal:
                journal.start_run(builder_size="Standard_D8ds_v5", region="centralindia")
                record = state.create(root, subscription_id="00000000-0000-0000-0000-000000000000",
                                      location="centralindia", profile="dev")
                state.advance(root, record, "builder-ready")
                path = journal.path
            phases = [json.loads(line) for line in path.read_text().splitlines()
                      if json.loads(line)["kind"] == "phase"]
            self.assertEqual([row["name"] for row in phases], ["allocated", "builder-ready"])
            self.assertTrue(all(row["run_id"] == record["run_id"] for row in phases))

    def test_failure_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, "secret-error"):
                with timing.command(Path(directory), "run") as journal:
                    path = journal.path
                    with timing.operation("ssh", "upload"):
                        raise RuntimeError("secret-error")
            entries = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(entries[-2]["status"], "failed")
            self.assertEqual(entries[-1]["status"], "failed")
            self.assertNotIn("secret-error", path.read_text())

    def test_json_command_keeps_stdout_machine_readable(self):
        with tempfile.TemporaryDirectory() as directory:
            out, err = io.StringIO(), io.StringIO()
            with patch.object(cli, "repository_root", return_value=Path(directory)), \
                    patch.object(cli.demo, "status", return_value={"status": "ok"}), \
                    redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(cli.main(["status", "0123456789abcdef", "--json"]), 0)
            self.assertEqual(json.loads(out.getvalue()), {"status": "ok"})
            self.assertIn("Operation log:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
