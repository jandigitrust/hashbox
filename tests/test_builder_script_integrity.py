"""The builder script must stay bound to the saved run source."""

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

from hashbox.build import script_integrity
from hashbox.operation import state
from hashbox.providers.azure.errors import DemoError


RUN_ID = "0123456789abcdef"
OLD_SCRIPT = b"#!/bin/sh\nexec guix system image --cores=0\n"
NEW_SCRIPT = b"#!/bin/sh\nexec guix system image --cores=0 --verbosity=3\n"


class Remote:
    def __init__(self, digest=None, *, status="regular"):
        self.digest = digest
        self.status = status
        self.uploads = []
        self.restores = []

    def run(self, arguments, *, timeout):
        if arguments[:4] == ["python3", "-I", "-B", "-c"]:
            if arguments[4] == script_integrity._INSPECT:
                return json.dumps({"status": self.status, "sha256": self.digest})
            if arguments[4] == script_integrity._RESTORE:
                self.restores.append(arguments)
                self.digest = arguments[-1]
                self.status = "regular"
                return json.dumps({"backup": arguments[5] + ".unexpected-test"})
        if arguments[:3] == ["rm", "-f", "--"]:
            return ""
        raise AssertionError(arguments)

    def upload(self, source, remote_name, *, timeout):
        self.uploads.append((remote_name, Path(source).read_bytes()))


class BuilderScriptIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.directory = state.run_path(self.root, RUN_ID)
        self.directory.mkdir(parents=True)
        self.workdir = "/home/hashbox-builder/project-" + RUN_ID

    def saved(self, contents=NEW_SCRIPT):
        archive = self.directory / "source.tar.gz"
        with tarfile.open(archive, "w:gz") as source:
            member = tarfile.TarInfo(script_integrity.SCRIPT)
            member.size = len(contents)
            member.mode = 0o755
            source.addfile(member, io.BytesIO(contents))
        return {"run_id": RUN_ID, "artifacts": {
            "source_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}}

    def test_matching_script_needs_no_upload(self):
        saved = self.saved()
        remote = Remote(hashlib.sha256(NEW_SCRIPT).hexdigest())
        notices = []
        script_integrity.check(self.root, saved, remote, workdir=self.workdir,
                               may_restore=False, announce=notices.append)
        self.assertEqual(remote.uploads, [])
        self.assertEqual(notices, [])

    def test_modified_stopped_script_is_restored_from_pinned_archive(self):
        saved = self.saved()
        remote = Remote(hashlib.sha256(b"unexpected").hexdigest())
        notices = []
        script_integrity.check(self.root, saved, remote, workdir=self.workdir,
                               may_restore=True, announce=notices.append)
        self.assertEqual(remote.uploads[0][1], NEW_SCRIPT)
        self.assertEqual(remote.digest, hashlib.sha256(NEW_SCRIPT).hexdigest())
        self.assertTrue(any("modified" in item for item in notices))
        self.assertTrue(any("Preserved" in item for item in notices))

    def test_running_job_mismatch_is_left_untouched(self):
        saved = self.saved()
        remote = Remote(hashlib.sha256(b"unexpected").hexdigest())
        with self.assertRaisesRegex(DemoError, "leaving the builder unchanged"):
            script_integrity.check(self.root, saved, remote, workdir=self.workdir,
                                   may_restore=False, announce=lambda _message: None)
        self.assertEqual(remote.uploads, [])

    def test_unsafe_remote_script_is_never_replaced(self):
        saved = self.saved()
        remote = Remote(status="unsafe")
        with self.assertRaisesRegex(DemoError, "not a safe regular file"):
            script_integrity.check(self.root, saved, remote, workdir=self.workdir,
                                   may_restore=True, announce=lambda _message: None)
        self.assertEqual(remote.uploads, [])

    def test_old_pinned_script_is_reported_and_not_upgraded(self):
        saved = self.saved(OLD_SCRIPT)
        remote = Remote(hashlib.sha256(OLD_SCRIPT).hexdigest())
        notices = []
        script_integrity.check(self.root, saved, remote, workdir=self.workdir,
                               may_restore=False, announce=notices.append)
        self.assertTrue(any("older builder script" in item for item in notices))
        self.assertEqual(remote.uploads, [])

    def test_changed_local_archive_is_rejected_before_ssh(self):
        saved = self.saved()
        (self.directory / "source.tar.gz").write_bytes(b"tampered")
        remote = Remote()
        with self.assertRaisesRegex(DemoError, "saved source archive differs"):
            script_integrity.check(self.root, saved, remote, workdir=self.workdir,
                                   may_restore=True, announce=lambda _message: None)
        self.assertEqual(remote.uploads, [])

    def test_remote_restore_preserves_previous_file(self):
        target = self.root / "build-raw.sh"
        staged = self.root / "uploaded.tmp"
        target.write_bytes(b"unexpected")
        staged.write_bytes(NEW_SCRIPT)
        digest = hashlib.sha256(NEW_SCRIPT).hexdigest()
        result = subprocess.run([sys.executable, "-I", "-B", "-c", script_integrity._RESTORE,
                                 str(target), str(staged), digest], text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        backup = Path(json.loads(result.stdout)["backup"])
        self.assertEqual(backup.read_bytes(), b"unexpected")
        self.assertEqual(target.read_bytes(), NEW_SCRIPT)
        self.assertFalse(staged.exists())

    def test_remote_restore_rejects_symlink(self):
        target = self.root / "build-raw.sh"
        other = self.root / "other"
        staged = self.root / "uploaded.tmp"
        other.write_bytes(b"untouched")
        target.symlink_to(other)
        staged.write_bytes(NEW_SCRIPT)
        result = subprocess.run([sys.executable, "-I", "-B", "-c", script_integrity._RESTORE,
                                 str(target), str(staged), hashlib.sha256(NEW_SCRIPT).hexdigest()],
                                text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(other.read_bytes(), b"untouched")

    def test_remote_inspection_hashes_regular_file_and_rejects_symlink(self):
        target = self.root / "build-raw.sh"
        target.write_bytes(NEW_SCRIPT)
        command = [sys.executable, "-I", "-B", "-c", script_integrity._INSPECT, str(target)]
        regular = subprocess.run(command, text=True, capture_output=True)
        self.assertEqual(regular.returncode, 0, regular.stderr)
        self.assertEqual(json.loads(regular.stdout), {
            "status": "regular", "sha256": hashlib.sha256(NEW_SCRIPT).hexdigest()})
        target.unlink()
        target.symlink_to(self.root / "elsewhere")
        linked = subprocess.run(command, text=True, capture_output=True)
        self.assertEqual(linked.returncode, 0, linked.stderr)
        self.assertEqual(json.loads(linked.stdout), {"status": "unsafe"})


if __name__ == "__main__":
    unittest.main()
