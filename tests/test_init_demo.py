"""Exercise the local bootstrap without touching an operator's home or checkout."""

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1]
AVAILABLE = bool(shutil.which("ssh-keygen") and shutil.which("openssl"))


@unittest.skipUnless(AVAILABLE, "ssh-keygen and openssl are required")
class InitDemoTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        base = Path(self.temporary.name)
        self.root = base / "checkout"
        self.home = base / "home"
        (self.root / "bin").mkdir(parents=True)
        (self.root / "examples").mkdir()
        self.home.mkdir()
        shutil.copy2(SOURCE / "bin/init-demo", self.root / "bin/init-demo")
        shutil.copy2(SOURCE / "examples/dev.toml", self.root / "examples/dev.toml")

    def run_init(self, home=None):
        return subprocess.run(
            [str(self.root / "bin/init-demo")],
            env={**os.environ, "HOME": str(home or self.home)},
            cwd=self.root, capture_output=True, text=True, timeout=45,
        )

    def test_creates_private_files_and_preserves_them_on_repeat(self):
        first = self.run_init()
        self.assertEqual(first.returncode, 0, first.stderr)
        paths = [
            self.home / ".ssh/hashbox-demo",
            self.home / ".ssh/hashbox-demo.pub",
            self.home / ".config/hashbox/secure-boot/db.key",
            self.home / ".config/hashbox/secure-boot/db.pem",
            self.root / ".local/profiles/dev.toml",
        ]
        for path in paths:
            self.assertTrue(path.is_file(), path)
        for path in (paths[0], paths[2], paths[4]):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        before = {path: path.read_bytes() for path in paths}
        second = self.run_init()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(before, {path: path.read_bytes() for path in paths})
        self.assertIn("Using existing profile", second.stdout)

    def test_incomplete_ssh_pair_stops_without_overwriting_it(self):
        key = self.home / ".ssh/hashbox-demo"
        key.parent.mkdir()
        key.write_text("existing private bytes", encoding="utf-8")
        result = self.run_init()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SSH key pair is incomplete", result.stderr)
        self.assertEqual(key.read_text(encoding="utf-8"), "existing private bytes")
        self.assertFalse((self.root / ".local/profiles/dev.toml").exists())

    def test_incomplete_signing_identity_stops_before_creating_ssh_key(self):
        key = self.home / ".config/hashbox/secure-boot/db.key"
        key.parent.mkdir(parents=True)
        key.write_text("existing signing bytes", encoding="utf-8")
        result = self.run_init()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Secure Boot identity is incomplete", result.stderr)
        self.assertEqual(key.read_text(encoding="utf-8"), "existing signing bytes")
        self.assertFalse((self.home / ".ssh/hashbox-demo").exists())

    def test_home_inside_checkout_is_rejected_before_writes(self):
        result = self.run_init(home=self.root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HOME must be outside", result.stderr)
        self.assertFalse((self.root / ".ssh").exists())
        self.assertFalse((self.root / ".local").exists())

    def test_symlink_profile_stops_before_creating_keys(self):
        profile = self.root / ".local/profiles/dev.toml"
        profile.parent.mkdir(parents=True)
        target = Path(self.temporary.name) / "outside.toml"
        target.write_text("keep", encoding="utf-8")
        profile.symlink_to(target)
        result = self.run_init()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing a symbolic link", result.stderr)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")
        self.assertFalse((self.home / ".ssh/hashbox-demo").exists())


if __name__ == "__main__":
    unittest.main()
