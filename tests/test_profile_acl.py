"""An SSH key with a macOS ACL must be rejected before Azure use."""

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
                subprocess.run(["chmod", "+a", "everyone allow read", str(key)], check=True)
                with self.assertRaisesRegex(ConfigError, "SSH private key has an extended ACL"):
                    load_azure_profile("dev", root)


if __name__ == "__main__":
    unittest.main()
