"""Files with macOS ACLs must be rejected before Azure use."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from hashbox.project.config import ConfigError, load_azure_profile


SOURCE = Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform == "darwin" and shutil.which("ssh-keygen"),
                     "macOS and ssh-keygen are required")
class ProfileACLTests(unittest.TestCase):
    def test_acl_readable_ssh_private_key_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "checkout"
            root.mkdir()
            (root / "hashbox.toml").touch()
            (root / "Makefile").touch()
            ssh_dir = Path(temporary) / "home/.ssh"
            ssh_dir.mkdir(parents=True)
            key = ssh_dir / "hashbox-demo"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                           check=True)
            profile = root / ".local/profiles/dev.toml"
            profile.parent.mkdir(parents=True)
            sample = (SOURCE / "examples/dev.toml").read_text(encoding="utf-8")
            sample = sample.replace("REPLACE_WITH_SUBSCRIPTION_UUID",
                                    "00000000-0000-0000-0000-000000000001")
            sample = sample.replace("REPLACE_WITH_YOUR_PUBLIC_IPV4/32", "203.0.113.10/32")
            sample = sample.replace("~/.ssh/hashbox-demo.pub", str(key) + ".pub")
            profile.write_text(sample, encoding="utf-8")
            profile.chmod(0o600)
            with patch.dict(os.environ, {"PATH": os.environ.get("PATH", "")}, clear=True):
                self.assertEqual(load_azure_profile("dev", root).ssh_private_key, key)
                subprocess.run(["chmod", "+a", "everyone allow read", str(profile)], check=True)
                with self.assertRaisesRegex(ConfigError, "configuration file has an extended ACL"):
                    load_azure_profile("dev", root)
                replacement = profile.with_name("safe.toml")
                shutil.copyfile(profile, replacement)
                replacement.chmod(0o600)
                original_fstat = os.fstat
                swapped = False

                def swap_after_open(descriptor):
                    nonlocal swapped
                    metadata = original_fstat(descriptor)
                    if not swapped:
                        os.replace(replacement, profile)
                        swapped = True
                    return metadata

                with patch("hashbox.project.config.os.fstat", side_effect=swap_after_open):
                    with self.assertRaisesRegex(ConfigError, "configuration file has an extended ACL"):
                        load_azure_profile("dev", root)
                self.assertTrue(swapped)
                self.assertEqual(load_azure_profile("dev", root).ssh_private_key, key)
                subprocess.run(["chmod", "+a", "everyone allow read", str(key)], check=True)
                with self.assertRaisesRegex(ConfigError, "SSH private key has an extended ACL"):
                    load_azure_profile("dev", root)

    def test_option_like_relative_key_path_cannot_bypass_acl_check(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "hashbox.toml").touch()
            (root / "Makefile").touch()
            key = root / "-f"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                           check=True)
            profile = root / ".local/profiles/dev.toml"
            profile.parent.mkdir(parents=True)
            sample = (SOURCE / "examples/dev.toml").read_text(encoding="utf-8")
            sample = sample.replace("REPLACE_WITH_SUBSCRIPTION_UUID",
                                    "00000000-0000-0000-0000-000000000001")
            sample = sample.replace("REPLACE_WITH_YOUR_PUBLIC_IPV4/32", "203.0.113.10/32")
            sample = sample.replace("~/.ssh/hashbox-demo.pub", "-f.pub")
            profile.write_text(sample, encoding="utf-8")
            profile.chmod(0o600)
            env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(SOURCE / "src")}
            code = "from pathlib import Path; from hashbox.project.config import load_azure_profile; load_azure_profile('dev', Path('.'))"
            plain = subprocess.run([sys.executable, "-c", code], cwd=root, env=env,
                                   capture_output=True, text=True, timeout=20)
            self.assertEqual(plain.returncode, 0, plain.stderr)
            subprocess.run(["chmod", "+a", "everyone allow read", str(key)], check=True)
            exposed = subprocess.run([sys.executable, "-c", code], cwd=root, env=env,
                                     capture_output=True, text=True, timeout=20)
            self.assertNotEqual(exposed.returncode, 0)
            self.assertIn("SSH private key has an extended ACL", exposed.stderr)


if __name__ == "__main__":
    unittest.main()
