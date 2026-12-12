"""A live builder view must stay bounded and leave completion to unit readback."""

from contextlib import redirect_stderr
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hashbox.build import live_log
from hashbox.build.remote import RemoteError, RemoteSSH
from hashbox.operation.log_panel import LogPanel


UNIT = "hashbox-image-0123456789abcdef-a1.service"


class FinishedProcess:
    def __init__(self, output: str):
        self.stdout = io.StringIO(output)

    def poll(self):
        return 0

    def wait(self, timeout=None):
        return 0


class Remote:
    def __init__(self, output="kernel built\nimage ready\n"):
        self.output = output
        self.calls = []

    def follow_journal(self, unit, *, from_start):
        self.calls.append((unit, from_start))
        return FinishedProcess(self.output)


class LiveLogTests(unittest.TestCase):
    def test_saves_private_stream_and_attaches_to_existing_log(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "builder-live.log"
            remote = Remote()
            stderr = io.StringIO()
            with patch.object(live_log, "LogPanel", return_value=LogPanel(enabled=False)), \
                    redirect_stderr(stderr):
                with live_log.follow_image_log(remote, UNIT, path):
                    pass
                with live_log.follow_image_log(remote, UNIT, path):
                    pass
            self.assertEqual(remote.calls, [(UNIT, True), (UNIT, False)])
            self.assertEqual(path.read_text(), remote.output * 2)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("kernel built", stderr.getvalue())

    def test_rejects_symlinked_log_without_touching_target(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            target = parent / "target"
            target.write_text("original")
            path = parent / "builder-live.log"
            path.symlink_to(target)
            remote = Remote()
            with redirect_stderr(io.StringIO()):
                with live_log.follow_image_log(remote, UNIT, path):
                    pass
            self.assertEqual(target.read_text(), "original")
            self.assertFalse(remote.calls)

    def test_readback_failure_propagates_and_still_closes_stream(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "builder-live.log"
            remote = Remote("part received\n")
            with patch.object(live_log, "LogPanel", return_value=LogPanel(enabled=False)), \
                    redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, "readback failed"):
                    with live_log.follow_image_log(remote, UNIT, path):
                        raise RuntimeError("readback failed")
            self.assertEqual(path.read_text(), "part received\n")

    def test_view_retains_only_recent_safe_lines(self):
        stream = io.StringIO()
        view = LogPanel(stream=stream, enabled=True, interval=60)
        view.rows = 2
        from collections import deque
        view.lines = deque(maxlen=2)
        for line in ("old\n", "new\x1b[31m\n", "latest\n"):
            view.append(line)
        self.assertEqual(len(view.lines), 2)
        self.assertNotIn("\x1b", "".join(view.lines))
        self.assertEqual(view.count, 3)

    def test_kernel_status_does_not_fill_view_with_repeated_guix_messages(self):
        view = LogPanel(stream=io.StringIO(), enabled=False)
        for _ in range(3):
            view.append("The following build is still in progress:\n")
            view.append("/gnu/store/example-linux-libre-hashbox-coco-6.17.12.drv\n")
        self.assertEqual(view.status, "kernel derivation active")
        self.assertFalse(view.lines)
        self.assertEqual(view.count, 6)
        view.append("successfully built /gnu/store/example-linux-libre-hashbox-coco-6.17.12.drv\n")
        self.assertEqual(view.status, "kernel derivation built")
        self.assertEqual(len(view.lines), 1)

    def test_ssh_follows_only_exact_image_unit_with_pinned_host(self):
        remote = object.__new__(RemoteSSH)
        remote.public_ip = "203.0.113.4"
        remote.private_key = Path("/tmp/key")
        remote.known_hosts = Path("/tmp/known-hosts")
        remote.user = "hashbox-builder"
        with patch("hashbox.build.remote.subprocess.Popen", return_value=FinishedProcess("")) as start:
            remote.follow_journal(UNIT, from_start=True)
            command = start.call_args.args[0]
            self.assertIn("StrictHostKeyChecking=yes", command)
            self.assertIn("--lines=all", command[-1])
            self.assertIn(UNIT, command[-1])
            with self.assertRaises(RemoteError):
                remote.follow_journal("other.service", from_start=True)
            self.assertEqual(start.call_count, 1)


if __name__ == "__main__":
    unittest.main()
