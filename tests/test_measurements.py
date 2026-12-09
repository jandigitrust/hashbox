"""Measurement export boundaries; no Azure resources, TPM or registry required."""

from contextlib import contextmanager, redirect_stdout
import base64
import copy
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import stat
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
        # An exact contract assertion also rejects extra credential fields
        # whose values have been encoded or renamed rather than copied literally.
        self.assertEqual(bundle, {
            "schema": "hashbox.measurements/v1", "profile": "azure-snp-vtpm-ima/1",
            "assessment": "unappraised",
            "context": {"nonce_base64": base64.b64encode(self.nonce).decode(),
                        "requested_at": 100, "completed_at": 101, "elapsed_milliseconds": 1000},
            "deployment": {
                "run_id": "1" * 16, "instance_name": "test", "vm_id": "/subscriptions/test/vm",
                "image_version_id": "/subscriptions/test/image",
                "source_archive_sha256": "e" * 64, "vhd_sha256": "f" * 64,
                "uefi_db_certificate_sha256": "0" * 64,
                "attestor": {"commit": "a" * 40, "tree": "b" * 40,
                             "archive_sha256": "c" * 64, "manifest_digest": "sha256:" + "d" * 64}},
            "guest": {"boot_id": "boot", "kernel_release": "test-kernel", "os": "test-os",
                      "guix_system": None, "kernel_package": "test-kernel"},
            "report": {"encoding": "base64", "sha256": hashlib.sha256(self.report).hexdigest(),
                       "data": base64.b64encode(self.report).decode()},
        })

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
            bundle = json.loads(output.read_text())
            self.assertEqual(bundle["assessment"], "unappraised")
            self.assertEqual(base64.b64decode(bundle["context"]["nonce_base64"], validate=True), self.nonce)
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

    def test_export_syncs_directory_after_publication_and_temporary_cleanup(self):
        with tempfile.TemporaryDirectory() as directory, \
                self.checked_guest(lambda *_: json.dumps(self.reply)):
            output = Path(directory) / "bundle.json"
            original_fsync = os.fsync
            directory_syncs = []

            def sync(descriptor):
                if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                    self.assertEqual(json.loads(output.read_bytes())["assessment"], "unappraised")
                    self.assertEqual(list(Path(directory).glob(".measurements-*")), [])
                    directory_syncs.append(descriptor)
                original_fsync(descriptor)

            with patch.object(measurements.os, "fsync", side_effect=sync):
                measurements.export(Path(directory), "1" * 16, output)
            self.assertEqual(len(directory_syncs), 1)

    def collect_script(self, boot_ids, *, status=200, cache="no-store", content_length=None, wire=None):
        """Execute the real guest program with only its I/O boundaries replaced."""
        body = self.report

        if wire is None:
            length = len(body) if content_length is None else content_length
            wire = (f"HTTP/1.1 {status} Test\r\nCache-Control: {cache}\r\n"
                    f"Content-Length: {length}\r\n\r\n").encode() + body

        class Socket:
            def makefile(self, *_):
                return io.BytesIO(wire)

        # Keep the actual HTTP framing parser: a complete JSON prefix can
        # still be an incomplete HTTP message and must not be exported.
        response = http.client.HTTPResponse(Socket())
        response.begin()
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
        result = self.collect_script(["boot", "boot", "boot"])
        self.assertEqual(base64.b64decode(result["report_base64"]), self.report)
        for boot_ids, options in [(["reboot"], {}), (["boot", "reboot"], {}),
                                  (["boot", "boot", "reboot"], {}),
                                  (["boot"], {"status": 503}), (["boot"], {"cache": "public"})]:
            with self.subTest(boot_ids=boot_ids, options=options), self.assertRaises(RuntimeError):
                self.collect_script(boot_ids, **options)

    def test_guest_program_rejects_incomplete_content_length_or_chunks(self):
        with self.assertRaisesRegex(RuntimeError, "incomplete Attestor response"):
            self.collect_script(["boot"], content_length=len(self.report) + 1)
        wire = (b"HTTP/1.1 200 OK\r\nCache-Control: no-store\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n" +
                f"{len(self.report) + 1:x}\r\n".encode() + self.report)
        with self.assertRaises(http.client.IncompleteRead):
            self.collect_script(["boot"], wire=wire)

    def test_guest_program_preserves_large_complete_response(self):
        self.report += b" " * (2 * 65536)
        result = self.collect_script(["boot", "boot", "boot"])
        self.assertEqual(base64.b64decode(result["report_base64"]), self.report)

    def test_guest_program_rejects_oversized_report(self):
        self.report = b"x" * (4 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(RuntimeError, "report size limit exceeded"):
            self.collect_script(["boot"])


if __name__ == "__main__":
    unittest.main()
