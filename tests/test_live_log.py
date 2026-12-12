"""A live builder view must stay bounded and leave completion to unit readback."""

from contextlib import redirect_stderr
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from hashbox.build import live_log, metrics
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


class ReportedPanel(LogPanel):
    def __init__(self):
        super().__init__(stream=io.StringIO(), enabled=True)
        self.metrics_reported = threading.Event()

    def set_metrics(self, value):
        super().set_metrics(value)
        self.metrics_reported.set()


SAMPLE = {
    "cpu_busy": 78, "cpu_cores": 8, "io_wait": 2, "mem_total": 32 * 1024 ** 3,
    "mem_available": 20 * 1024 ** 3, "disk_total": 250 * 1024 ** 3,
    "disk_free": 140 * 1024 ** 3, "disk_read": 5 * 1024 ** 2,
    "disk_write": 9 * 1024 ** 2,
}


class LiveLogTests(unittest.TestCase):
    def test_remote_sample_uses_guix_filesystem_and_one_second_deltas(self):
        cpu = iter(("cpu 100 0 50 100 10 0 0 0\n",
                    "cpu 160 0 70 130 15 0 0 0\n"))
        disk = iter(("0 0 100 0 0 0 200 0 0 0 0\n",
                     "0 0 300 0 0 0 500 0 0 0 0\n"))

        def fake_open(path, *_args, **_kwargs):
            if path == "/proc/stat":
                return io.StringIO(next(cpu))
            if path == "/proc/meminfo":
                return io.StringIO("MemTotal: 32768000 kB\nMemAvailable: 16384000 kB\n")
            if path == "/sys/dev/block/8:1/stat":
                return io.StringIO(next(disk))
            raise AssertionError(path)

        output = io.StringIO()
        space = SimpleNamespace(f_blocks=256 * 1024 * 1024,
                                f_bavail=128 * 1024 * 1024, f_frsize=1024)
        with patch("builtins.open", side_effect=fake_open), \
                patch.object(os, "stat", return_value=SimpleNamespace(st_dev=os.makedev(8, 1))), \
                patch.object(os, "statvfs", return_value=space), \
                patch("time.sleep"), patch("time.monotonic", side_effect=[100.0, 101.0]), \
                redirect_stdout(output):
            exec(metrics._REMOTE_SAMPLE, {"__name__": "__main__"})
        sampled = json.loads(output.getvalue())
        self.assertAlmostEqual(sampled["cpu_busy"], 100 * 80 / 115)
        self.assertEqual(sampled["cpu_cores"], os.sysconf("SC_NPROCESSORS_ONLN"))
        self.assertAlmostEqual(sampled["io_wait"], 100 * 5 / 115)
        self.assertEqual(sampled["mem_available"], 16384000 * 1024)
        self.assertEqual(sampled["disk_total"], 256 * 1024 ** 3)
        self.assertEqual(sampled["disk_free"], 128 * 1024 ** 3)
        self.assertEqual(sampled["disk_read"], 200 * 512)
        self.assertEqual(sampled["disk_write"], 300 * 512)

    def test_bounded_remote_snapshot_reports_cpu_memory_and_guix_disk(self):
        # The collector sends fixed code through the existing pinned SSH transport.
        remote = unittest.mock.Mock()
        remote.run_bounded.return_value = json.dumps(SAMPLE)
        snapshot = metrics.collect(remote)
        command = remote.run_bounded.call_args.args[0]
        self.assertEqual(command[:4], ["python3", "-I", "-B", "-c"])
        self.assertIn("/gnu/store", command[4])
        self.assertEqual(remote.run_bounded.call_args.kwargs,
                         {"max_output_bytes": 2048, "timeout": 15})
        first, second = snapshot.display()
        self.assertIn("CPU 78% (6.2/8 vCPU busy)", first)
        self.assertIn("RAM 20.0/32.0 GiB available", first)
        self.assertIn("140.0/250.0 GiB free", second)
        self.assertIn("R 5.0 W 9.0 MiB/s", second)

    def test_metric_payload_outside_expected_range_is_rejected(self):
        remote = unittest.mock.Mock()
        remote.run_bounded.return_value = json.dumps({**SAMPLE, "disk_free": SAMPLE["disk_total"] + 1})
        with self.assertRaisesRegex(ValueError, "outside expected range"):
            metrics.collect(remote)

    def test_invalid_vcpu_count_is_rejected(self):
        remote = unittest.mock.Mock()
        remote.run_bounded.return_value = json.dumps({**SAMPLE, "cpu_cores": 0})
        with self.assertRaisesRegex(ValueError, "vCPU count"):
            metrics.collect(remote)

    def test_metric_failure_does_not_fail_journal_follow(self):
        with tempfile.TemporaryDirectory() as directory:
            panel = ReportedPanel()
            remote = Remote("build line\n")
            path = Path(directory) / "builder-live.log"
            with patch.object(live_log, "LogPanel", return_value=panel), \
                    patch.object(live_log, "collect", side_effect=RuntimeError("unavailable")), \
                    redirect_stderr(io.StringIO()):
                with live_log.follow_image_log(remote, UNIT, path):
                    self.assertTrue(panel.metrics_reported.wait(1))
            self.assertTrue(panel.metrics_unavailable)
            self.assertEqual(path.read_text(), "build line\n")

    def test_metric_sample_is_shown_without_counting_as_build_output(self):
        snapshot = metrics.BuilderMetrics(**SAMPLE)
        with tempfile.TemporaryDirectory() as directory:
            panel = ReportedPanel()
            remote = Remote("build line\n")
            path = Path(directory) / "builder-live.log"
            with patch.object(live_log, "LogPanel", return_value=panel), \
                    patch.object(live_log, "collect", return_value=snapshot) as collect, \
                    redirect_stderr(io.StringIO()):
                with live_log.follow_image_log(remote, UNIT, path):
                    self.assertTrue(panel.metrics_reported.wait(1))
            collect.assert_called_once_with(remote)
            self.assertEqual(panel.count, 1)
            shown = panel.stream.getvalue()
            self.assertIn("CPU 78% (6.2/8 vCPU busy)", shown)
            self.assertIn("Guix disk 140.0/250.0 GiB free", shown)
            self.assertIn("MiB/s", shown)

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
        view.append("building /gnu/store/example-linux-libre-hashbox-coco-6.17.12.drv...\n")
        self.assertEqual(view.status, "kernel derivation active")
        self.assertEqual(list(view.lines),
                         ["building /gnu/store/example-linux-libre-hashbox-coco-6.17.12.drv..."])
        for _ in range(3):
            view.append("The following build is still in progress:\n")
            view.append("/gnu/store/example-linux-libre-hashbox-coco-6.17.12.drv\n")
        self.assertEqual(view.status, "kernel derivation active")
        self.assertEqual(len(view.lines), 1)
        self.assertEqual(view.count, 7)
        view.append("successfully built /gnu/store/example-linux-libre-hashbox-coco-6.17.12.drv\n")
        self.assertEqual(view.status, "kernel derivation built")
        self.assertEqual(len(view.lines), 2)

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
