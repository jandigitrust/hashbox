"""Measurement export boundaries; no Azure resources, TPM or registry required."""

from contextlib import contextmanager, redirect_stdout
import base64
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hashbox.providers.azure import measurements
from hashbox.providers.azure.errors import DemoError


class MeasurementsTests(unittest.TestCase):
    def setUp(self):
        self.nonce = bytes(range(32))
        self.report = ('{ "profile": "azure-snp-vtpm-ima/1",\n'
                       '"wireVersion": 1, "synthetic": "transport only" }\n').encode()
        self.guest = {"boot_id": "boot", "kernel_release": "test-kernel", "os": "test-os",
                      "guix_system": None, "kernel_package": "test-kernel"}
        self.reply = {"report_base64": base64.b64encode(self.report).decode(), "guest": self.guest}
        self.record = {
            "run_id": "1" * 16,
            "instances": {"test": {"vm_id": "/subscriptions/test/vm"}},
            "resources": {"gallery_version_id": "/subscriptions/test/image"},
            "artifacts": {
                "attestor_oci": {"commit": "a" * 40, "tree": "b" * 40,
                                 "archive_sha256": "c" * 64,
                                 "manifest_digest": "sha256:" + "d" * 64},
                "source_archive_sha256": "e" * 64, "derived_vhd_sha256": "f" * 64,
                "uefi_db_certificate_sha256": "0" * 64, "private_key": "DO_NOT_EXPORT",
            },
            "credentials": "DO_NOT_EXPORT",
        }

    def bundle(self, reply=None, **times):
        return measurements.create_bundle(
            self.record, "test", {"observation": {"guest_boot_id": "boot"}},
            json.dumps(self.reply if reply is None else reply), self.nonce,
            100, times.get("completed", 101), times.get("elapsed", 1000))

    def test_exact_report_bytes_and_private_metadata_projection(self):
        bundle = self.bundle()
        self.assertEqual(base64.b64decode(bundle["report"]["data"]), self.report)
        self.assertEqual(bundle["assessment"], "unappraised")
        self.assertEqual(base64.b64decode(bundle["context"]["nonce_base64"]), self.nonce)
        self.assertNotIn("DO_NOT_EXPORT", json.dumps(bundle))

    def test_invalid_collection_and_deadlines_are_rejected(self):
        variants = []
        for field, value in [("boot_id", "reboot"), ("os", "x" * 513),
                             ("guix_system", "/tmp/untrusted")]:
            reply = copy.deepcopy(self.reply)
            reply["guest"][field] = value
            variants.append(reply)
        variants.extend([{**self.reply, "report_base64": "?"}, {**self.reply, "extra": True}])
        for report in [b'{"profile":"unsupported","wireVersion":1}',
                       b'{"profile":"azure-snp-vtpm-ima/1","wireVersion":true}',
                       b'{"profile":"azure-snp-vtpm-ima/1","wireVersion":1,"wireVersion":2}']:
            variants.append({**self.reply, "report_base64": base64.b64encode(report).decode()})
        for index, reply in enumerate(variants):
            with self.subTest(case=index), self.assertRaises(DemoError):
                self.bundle(reply)
        for times in [{"completed": 99}, {"completed": 222}, {"elapsed": 120001}]:
            with self.subTest(times=times), self.assertRaises(DemoError):
                self.bundle(**times)

    @contextmanager
    def checked_guest(self, callback):
        record = self.record

        class Guest:
            def run_bounded(self, arguments, **limits):
                return callback(arguments, limits)

        with patch.object(measurements, "checked_attestor_guest") as checked:
            @contextmanager
            def context(*_):
                yield record, "test", Guest(), {"observation": {"guest_boot_id": "boot"}}
            checked.side_effect = context
            yield checked

    def test_export_uses_fresh_challenge_and_writes_private_unappraised_file(self):
        def collect(arguments, limits):
            self.assertEqual(arguments[:3], ["python3", "-c", measurements.COLLECT_SCRIPT])
            self.assertEqual(base64.b64decode(arguments[3]), self.nonce)
            self.assertEqual(arguments[4], "boot")
            self.assertEqual(limits, {"max_output_bytes": 6 * 1024 * 1024, "timeout": 60})
            return json.dumps(self.reply)

        with tempfile.TemporaryDirectory() as directory, self.checked_guest(collect), \
                patch.object(measurements.secrets, "token_bytes", return_value=self.nonce) as random:
            output = Path(directory) / "bundle.json"
            receipt = measurements.export(Path(directory), "1" * 16, output)
            random.assert_called_once_with(32)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(output.read_text())["assessment"], "unappraised")
            self.assertEqual(receipt["assessment"], "unappraised")
            self.assertNotIn("report", receipt)
            self.assertNotIn("nonce_base64", receipt)

    def test_failed_export_leaves_no_output(self):
        def fail(*_):
            raise RuntimeError("synthetic collection failure")

        with tempfile.TemporaryDirectory() as directory, self.checked_guest(fail):
            output = Path(directory) / "absent" / "bundle.json"
            with self.assertRaises(RuntimeError):
                measurements.export(Path(directory), "1" * 16, output)
            self.assertFalse(output.parent.exists())

    def test_existing_file_or_dangling_symlink_is_rejected_before_collection(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(measurements, "checked_attestor_guest") as checked:
            output = Path(directory) / "bundle.json"
            output.write_bytes(b"keep")
            with self.assertRaises(DemoError):
                measurements.export(Path(directory), "1" * 16, output)
            self.assertEqual(output.read_bytes(), b"keep")
            output.unlink()
            output.symlink_to(Path(directory) / "absent")
            with self.assertRaises(DemoError):
                measurements.export(Path(directory), "1" * 16, output)
            checked.assert_not_called()

    def test_concurrent_output_is_preserved_and_temporary_file_is_removed(self):
        with tempfile.TemporaryDirectory() as directory, \
                self.checked_guest(lambda *_: json.dumps(self.reply)):
            output = Path(directory) / "bundle.json"
            original_link = os.link

            def publish(source, destination, **options):
                output.write_bytes(b"concurrent writer")
                original_link(source, destination, **options)

            with patch.object(measurements.os, "link", side_effect=publish), \
                    self.assertRaises(FileExistsError):
                measurements.export(Path(directory), "1" * 16, output)
            self.assertEqual(output.read_bytes(), b"concurrent writer")
            self.assertEqual(list(Path(directory).glob(".measurements-*")), [])

    def collect_script(self, boot_ids, *, status=200, cache="no-store"):
        """Execute the real guest program with only its I/O boundaries replaced."""
        body = self.report

        class Response:
            def getheader(self, *_):
                return cache

            def read(self, limit):
                return body[:limit]

        response = Response()
        response.status = status
        output = io.StringIO()
        with patch("sys.argv", ["collector", base64.b64encode(self.nonce).decode(), "boot"]), \
                patch("pathlib.Path.read_text", side_effect=boot_ids), \
                patch("pathlib.Path.exists", return_value=False), \
                patch("platform.freedesktop_os_release", return_value={"NAME": "test-os"}), \
                patch("platform.release", return_value="test-kernel"), \
                patch("http.client.HTTPConnection") as connection, redirect_stdout(output):
            connection.return_value.getresponse.return_value = response
            exec(compile(measurements.COLLECT_SCRIPT, "guest-collection", "exec"), {})
            connection.assert_called_once_with("127.0.0.1", 18001, timeout=25)
            sent = connection.return_value.request.call_args
            self.assertEqual(sent.args[:2], ("POST", "/tee-report"))
            self.assertEqual(json.loads(sent.args[2])["nonce"], base64.b64encode(self.nonce).decode())
        return json.loads(output.getvalue())

    def test_guest_program_preserves_response_and_rejects_reboot_or_cached_reply(self):
        result = self.collect_script(["boot", "boot"])
        self.assertEqual(base64.b64decode(result["report_base64"]), self.report)
        for boot_ids, options in [(["reboot"], {}), (["boot", "reboot"], {}),
                                  (["boot"], {"status": 503}), (["boot"], {"cache": "public"})]:
            with self.subTest(boot_ids=boot_ids, options=options), self.assertRaises(RuntimeError):
                self.collect_script(boot_ids, **options)

    def test_guest_program_rejects_oversized_report(self):
        self.report = b"x" * (4 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(RuntimeError, "report size limit exceeded"):
            self.collect_script(["boot"])


if __name__ == "__main__":
    unittest.main()
