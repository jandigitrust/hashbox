"""Cloud progress is informative without changing command or timing output."""

from contextlib import redirect_stdout
import importlib
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from hashbox.operation import progress, timing


cli = importlib.import_module("hashbox.cli.main")


class Terminal(io.StringIO):
    def __init__(self):
        super().__init__()
        self.reported = threading.Event()

    def isatty(self):
        return True

    def write(self, value):
        if "elapsed" in value:
            self.reported.set()
        return super().write(value)


class ProgressTests(unittest.TestCase):
    def test_cloud_status_keeps_json_stdout_and_operation_journal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            terminal = Terminal()
            view = progress.Progress("HashBox status", stream=terminal,
                                     initial_delay=0.01, interval=0.01)
            stdout = io.StringIO()

            def observe(_root, _run_id):
                self.assertTrue(terminal.reported.wait(1))
                return {"status": "ok"}

            with patch.object(progress, "Progress", return_value=view), \
                    patch.object(cli, "repository_root", return_value=root), \
                    patch.object(cli.demo, "status", side_effect=observe), \
                    redirect_stdout(stdout):
                self.assertEqual(cli.main(["status", "0123456789abcdef"]), 0)

            self.assertEqual(json.loads(stdout.getvalue()), {"status": "ok"})
            self.assertIn("HashBox status: completed after", terminal.getvalue())
            self.assertEqual(timing.summaries(root)[0]["status"], "ok")

    def test_confirmed_stage_and_active_cloud_operation_share_timing(self):
        with tempfile.TemporaryDirectory() as directory:
            terminal = Terminal()
            view = progress.Progress("HashBox cleanup", stream=terminal,
                                     initial_delay=0.01, interval=0.01)
            with timing.command(Path(directory), "cleanup") as journal, view:
                progress.stage("deleting image group", completed=1, total=3)
                with timing.operation("azure-cli", "group-wait"):
                    self.assertTrue(terminal.reported.wait(1))
                progress.stage("image group deletion verified", completed=2, total=3)
            self.assertIn("1/3 steps; deleting image group; azure-cli group-wait",
                          terminal.getvalue())
            self.assertIn("2/3 steps; image group deletion verified", terminal.getvalue())
            rows = [json.loads(line) for line in journal.path.read_text().splitlines()]
            self.assertTrue(any(row.get("name") == "group-wait" and
                                row.get("duration_seconds") is not None for row in rows))

    def test_prompt_suspends_heartbeat_and_local_commands_skip_progress(self):
        terminal = Terminal()
        view = progress.Progress("HashBox run", stream=terminal,
                                 initial_delay=0.01, interval=0.01)
        with view:
            self.assertTrue(terminal.reported.wait(1))
            with progress.suspend():
                before = terminal.getvalue()
                time.sleep(0.03)
                self.assertEqual(terminal.getvalue(), before)
        self.assertFalse(cli._cloud_progress(cli._parser().parse_args(["timings"])))
        self.assertTrue(cli._cloud_progress(cli._parser().parse_args(["regions", "--profile", "dev"])))


if __name__ == "__main__":
    unittest.main()
