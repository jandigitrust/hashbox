"""Exercise the local bootstrap without touching an operator's home or checkout."""

import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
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

    def run_init(self, home=None, extra_env=None):
        env = {**os.environ, "HOME": str(home or self.home)}
        env.update(extra_env or {})
        return subprocess.run(
            [str(self.root / "bin/init-demo")],
            env=env,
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
            self.assertTrue(stat.S_ISREG(path.lstat().st_mode), path)
            self.assertFalse(path.is_symlink(), path)
        for path in (paths[0], paths[2], paths[4]):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        derived_public = subprocess.check_output(
            ["ssh-keygen", "-y", "-P", "", "-f", str(paths[0])], text=True,
        )
        self.assertEqual(derived_public.split()[:2], paths[1].read_text().split()[:2])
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
        self.assertFalse((self.home / ".config/hashbox/secure-boot/db.key").exists())
        self.assertFalse((self.home / ".config/hashbox/secure-boot/db.pem").exists())

    @unittest.skipUnless(sys.platform == "darwin", "macOS ACL test")
    def test_ssh_directory_with_inheritable_acl_is_rejected(self):
        ssh_dir = self.home / ".ssh"
        ssh_dir.mkdir()
        subprocess.run(
            ["chmod", "+a", "everyone allow read,file_inherit,directory_inherit", str(ssh_dir)],
            check=True,
        )
        result = self.run_init()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SSH directory has an extended ACL", result.stderr)
        self.assertFalse((ssh_dir / "hashbox-demo").exists())

    @unittest.skipUnless(sys.platform == "darwin", "macOS ACL test")
    def test_existing_ssh_key_with_acl_is_rejected(self):
        initial = self.run_init()
        self.assertEqual(initial.returncode, 0, initial.stderr)
        key = self.home / ".ssh/hashbox-demo"
        subprocess.run(["chmod", "+a", "everyone allow read", str(key)], check=True)
        result = self.run_init()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SSH private key has an extended ACL", result.stderr)

    @unittest.skipUnless(sys.platform == "darwin", "macOS ACL test")
    def test_inherited_profile_directory_acl_is_rejected_before_keys(self):
        profile_dir = self.root / ".local/profiles"
        profile_dir.mkdir(parents=True)
        subprocess.run(
            ["chmod", "+a", "everyone allow read,file_inherit,directory_inherit",
             str(profile_dir)], check=True,
        )
        result = self.run_init()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("profile directory has an extended ACL", result.stderr)
        self.assertFalse((profile_dir / "dev.toml").exists())
        self.assertFalse((self.home / ".ssh/hashbox-demo").exists())
        self.assertFalse((self.home / ".config/hashbox/secure-boot/db.key").exists())

    @unittest.skipUnless(sys.platform == "darwin", "macOS ACL test")
    def test_existing_profile_with_acl_is_rejected(self):
        initial = self.run_init()
        self.assertEqual(initial.returncode, 0, initial.stderr)
        profile = self.root / ".local/profiles/dev.toml"
        original = profile.read_bytes()
        subprocess.run(["chmod", "+a", "everyone allow read", str(profile)], check=True)
        result = self.run_init()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("profile has an extended ACL", result.stderr)
        self.assertEqual(profile.read_bytes(), original)

    def test_failed_profile_copy_leaves_no_partial_profile(self):
        tools = Path(self.temporary.name) / "tools"
        tools.mkdir()
        copy = tools / "cp"
        copy.write_text("#!/bin/sh\nprintf 'partial\\n' > \"$2\"\nexit 17\n", encoding="utf-8")
        copy.chmod(0o700)
        result = self.run_init(extra_env={"PATH": f"{tools}:{os.environ['PATH']}"})
        self.assertNotEqual(result.returncode, 0)
        profile = self.root / ".local/profiles/dev.toml"
        self.assertFalse(profile.exists())
        self.assertFalse((self.home / ".config/hashbox/.init-demo.lock").exists())
        retried = self.run_init()
        self.assertEqual(retried.returncode, 0, retried.stderr)
        self.assertEqual(profile.read_bytes(), (SOURCE / "examples/dev.toml").read_bytes())

    def test_failed_signing_publish_leaves_no_incomplete_identity(self):
        tools = Path(self.temporary.name) / "tools"
        tools.mkdir()
        move = tools / "mv"
        move.write_text("#!/bin/sh\nexit 17\n", encoding="utf-8")
        move.chmod(0o700)
        result = self.run_init(extra_env={"PATH": f"{tools}:{os.environ['PATH']}"})
        self.assertNotEqual(result.returncode, 0)
        sign_dir = self.home / ".config/hashbox/secure-boot"
        self.assertFalse(sign_dir.exists())
        self.assertFalse((self.home / ".config/hashbox/.init-demo.lock").exists())
        retried = self.run_init()
        self.assertEqual(retried.returncode, 0, retried.stderr)
        self.assertTrue((sign_dir / "db.key").is_file())
        self.assertTrue((sign_dir / "db.pem").is_file())

    @unittest.skipUnless(sys.platform == "darwin", "macOS ACL inheritance test")
    def test_generated_signing_key_has_no_inherited_acl(self):
        config_dir = self.home / ".config/hashbox"
        config_dir.mkdir(parents=True)
        subprocess.run(
            ["chmod", "+a", "everyone allow read,file_inherit,directory_inherit", str(config_dir)],
            check=True,
        )
        result = self.run_init()
        self.assertEqual(result.returncode, 0, result.stderr)
        key = config_dir / "secure-boot/db.key"
        acl_listing = subprocess.check_output(["ls", "-le", str(key)], text=True)
        self.assertEqual(len(acl_listing.splitlines()), 1, acl_listing)

    def test_overlapping_setups_cannot_generate_different_signing_pairs(self):
        initial = self.run_init()
        self.assertEqual(initial.returncode, 0, initial.stderr)
        sign_dir = self.home / ".config/hashbox/secure-boot"
        (sign_dir / "db.key").unlink()
        (sign_dir / "db.pem").unlink()

        tools = Path(self.temporary.name) / "tools"
        tools.mkdir()
        started = Path(self.temporary.name) / "openssl-started"
        release = Path(self.temporary.name) / "openssl-release"
        openssl = tools / "openssl"
        openssl.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = req ]; then\n"
            f"    : > {shlex.quote(str(started))}\n"
            f"    while [ ! -e {shlex.quote(str(release))} ]; do sleep 0.1; done\n"
            "fi\n"
            f"exec {shlex.quote(shutil.which('openssl'))} \"$@\"\n",
            encoding="utf-8",
        )
        openssl.chmod(0o700)
        env = {**os.environ, "HOME": str(self.home), "PATH": f"{tools}:{os.environ['PATH']}"}
        first = subprocess.Popen(
            [str(self.root / "bin/init-demo")], cwd=self.root, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            deadline = time.monotonic() + 10
            while not started.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(started.exists(), "first setup did not reach signing")
            second = self.run_init(extra_env={"PATH": env["PATH"]})
            self.assertNotEqual(second.returncode, 0)
            self.assertIn("another init-demo may be running", second.stderr)
        finally:
            release.touch()
            output, errors = first.communicate(timeout=45)
        self.assertEqual(first.returncode, 0, output + errors)
        key_public = subprocess.check_output(
            [shutil.which("openssl"), "pkey", "-in", str(sign_dir / "db.key"), "-pubout"],
            text=True,
        )
        cert_public = subprocess.check_output(
            [shutil.which("openssl"), "x509", "-in", str(sign_dir / "db.pem"), "-pubkey", "-noout"],
            text=True,
        )
        self.assertEqual(key_public, cert_public)
        self.assertFalse((self.home / ".config/hashbox/.init-demo.lock").exists())


if __name__ == "__main__":
    unittest.main()
