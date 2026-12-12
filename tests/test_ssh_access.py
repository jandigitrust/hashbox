"""Offline checks for first-run repair and SSH ingress reconciliation."""

from contextlib import redirect_stdout
import importlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hashbox.operation import state
from hashbox.project.config import AzureProfile, ConfigError, load_region_profile
from hashbox.project import setup
from hashbox.providers.azure import access, cvm, demo

cli = importlib.import_module("hashbox.cli.main")
SOURCE = Path(__file__).resolve().parents[1]
OLD = "198.51.100.10/32"
NEW = "198.51.100.11/32"
SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"


class TerminalInput(io.StringIO):
    def isatty(self):
        return True


class AccessTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "hashbox.toml").touch()
        (self.root / "Makefile").touch()
        directory = self.root / ".local/profiles"
        directory.mkdir(parents=True)
        self.profile_path = directory / "dev.toml"
        self.profile_path.write_text((SOURCE / "examples/dev.toml").read_text(), encoding="utf-8")
        self.profile_path.chmod(0o600)

    def configure_profile(self, source=OLD):
        text = self.profile_path.read_text().replace("REPLACE_WITH_SUBSCRIPTION_UUID", SUBSCRIPTION)
        text = text.replace("REPLACE_WITH_YOUR_PUBLIC_IPV4/32", source)
        self.profile_path.write_text(text)
        self.profile_path.chmod(0o600)

    def test_regions_only_requires_subscription_and_skus(self):
        self.configure_profile("REPLACE_WITH_YOUR_PUBLIC_IPV4/32")
        (self.root / ".local/profiles/dev.toml").write_text(
            self.profile_path.read_text().replace("~/.ssh/hashbox-demo.pub", "missing.pub"))
        self.profile_path.chmod(0o600)
        with patch.object(demo, "available_regions", return_value={"regions": []}) as scan:
            self.assertEqual(demo.regions(self.root, "dev"), {"regions": []})
        self.assertEqual(scan.call_args.args[1].builder_size, "Standard_D8ds_v5")
        self.assertEqual(load_region_profile("dev", self.root).subscription_id, SUBSCRIPTION)

    def test_unfilled_subscription_names_the_repair_step(self):
        with self.assertRaisesRegex(ConfigError, "hashbox setup --profile dev"):
            load_region_profile("dev", self.root)

    def test_setup_repairs_placeholders_only_after_confirmation(self):
        with patch.object(setup, "selected_subscription", return_value=SUBSCRIPTION), \
                patch.object(setup, "current_ssh_source", return_value=OLD), \
                patch.object(setup.sys, "stdin", TerminalInput("y\ny\n")), \
                patch("builtins.input", side_effect=["y", "y"]), \
                redirect_stdout(io.StringIO()):
            setup.configure(self.root, "dev")
        data = self.profile_path.read_text()
        self.assertIn(f'subscription_id = "{SUBSCRIPTION}"', data)
        self.assertIn(f'ssh_source = "{OLD}"', data)
        self.assertEqual(self.profile_path.stat().st_mode & 0o777, 0o600)
        with patch.object(setup, "selected_subscription", side_effect=AssertionError("overwritten")), \
                redirect_stdout(io.StringIO()):
            setup.configure(self.root, "dev")
        self.assertEqual(self.profile_path.read_text(), data)

    def test_setup_requires_terminal_for_missing_values(self):
        with patch.object(setup.sys, "stdin", io.StringIO()):
            with self.assertRaisesRegex(ConfigError, "hashbox setup"):
                setup.configure(self.root, "dev")
        self.assertIn("REPLACE_WITH_SUBSCRIPTION_UUID", self.profile_path.read_text())

    def test_setup_rejects_non_32_and_cannot_overwrite_changed_profile(self):
        self.assertFalse(setup.valid_ssh_source("198.51.100.11"))
        self.assertFalse(setup.valid_ssh_source("0.0.0.0/0"))
        self.assertTrue(setup.valid_ssh_source(NEW))
        self.configure_profile()
        with self.assertRaisesRegex(ConfigError, "changed"):
            setup.replace_profile_fields(self.profile_path, {"ssh_source": "192.0.2.1/32"},
                                         {"ssh_source": NEW})
        self.assertIn(f'ssh_source = "{OLD}"', self.profile_path.read_text())

    def completed_run(self):
        record = state.create(self.root, subscription_id=SUBSCRIPTION,
                              location="westeurope", profile="dev")
        record["phase"] = "complete"
        record["builder_disposition"] = "retain"
        record["groups"]["builder"]["observed"] = True
        record["groups"]["cvm"]["observed"] = True
        record["resources"].update(builder_vm_name="hashbox-builder-example",
                                    builder_ssh_source_cidr=OLD)
        vm = record["resources"]["cvm_name"]
        record["instances"][vm].update(status="verified", deployment_ssh_source_cidr=OLD)
        state.save(self.root, record)
        return record

    def test_sync_updates_builder_then_cvm_then_profile(self):
        self.configure_profile()
        record = self.completed_run()
        profile = AzureProfile("dev", SUBSCRIPTION, "westeurope", "Standard_D8ds_v5",
                               "Standard_DC2as_v5", "auto", "unused", Path("/unused"),
                               OLD, None, None)
        events = []
        azure = type("FakeAzure", (), {"json": lambda self, *args, **kwargs: {"id": SUBSCRIPTION}})()
        real_replace = setup.replace_profile_fields

        def replace_profile(path, old, new):
            events.append("profile")
            real_replace(path, old, new)

        with patch.dict(os.environ, {"HASHBOX_DEMO_PROFILE_FILE": "",
                                  "HASHBOX_DEMO_SSH_SOURCE_CIDR": ""}), \
                patch.object(access, "load_azure_profile", return_value=profile), \
                patch.object(access, "AzureCLI", return_value=azure), \
                patch.object(access, "_group_readback"), \
                patch.object(access.builder_claim, "read"), \
                patch.object(access.builder_claim, "claim"), \
                patch.object(access.builder_claim, "release"), \
                patch.object(access, "_builder_ssh_cidr", return_value=OLD), \
                patch.object(access, "_cvm_ssh_cidr", return_value=OLD), \
                patch.object(access, "_refresh_builder_ssh_rule", side_effect=lambda *a: events.append("builder")), \
                patch.object(access, "_refresh_cvm_ssh_rule", side_effect=lambda *a: events.append("cvm")), \
                patch.object(access, "replace_profile_fields", side_effect=replace_profile), \
                redirect_stdout(io.StringIO()) as output:
            access.sync(self.root, "dev", source=NEW, yes=True)
        self.assertEqual(events, ["builder", "cvm", "profile"])
        self.assertIn(record["run_id"], output.getvalue())
        self.assertIn(f'ssh_source = "{NEW}"', self.profile_path.read_text())

    def test_unexpected_builder_rule_aborts_without_writes(self):
        self.configure_profile()
        self.completed_run()
        profile = AzureProfile("dev", SUBSCRIPTION, "westeurope", "Standard_D8ds_v5",
                               "Standard_DC2as_v5", "auto", "unused", Path("/unused"),
                               OLD, None, None)
        azure = type("FakeAzure", (), {"json": lambda self, *args, **kwargs: {"id": SUBSCRIPTION}})()
        with patch.object(access, "load_azure_profile", return_value=profile), \
                patch.object(access, "AzureCLI", return_value=azure), \
                patch.object(access, "_group_readback"), \
                patch.object(access.builder_claim, "read"), \
                patch.object(access, "_builder_ssh_cidr", return_value="192.0.2.4/32"), \
                patch.object(access.builder_claim, "claim") as claim:
            with self.assertRaisesRegex(RuntimeError, "differs from saved state"):
                access.sync(self.root, "dev", source=NEW, yes=True)
            claim.assert_not_called()
        self.assertIn(f'ssh_source = "{OLD}"', self.profile_path.read_text())

    def test_no_change_skips_builder_claim_and_azure_writes(self):
        self.configure_profile()
        self.completed_run()
        profile = AzureProfile("dev", SUBSCRIPTION, "westeurope", "Standard_D8ds_v5",
                               "Standard_DC2as_v5", "auto", "unused", Path("/unused"),
                               OLD, None, None)
        azure = type("FakeAzure", (), {"json": lambda self, *args, **kwargs: {"id": SUBSCRIPTION}})()
        with patch.object(access, "load_azure_profile", return_value=profile), \
                patch.object(access, "AzureCLI", return_value=azure), \
                patch.object(access, "_group_readback"), \
                patch.object(access.builder_claim, "read"), \
                patch.object(access.builder_claim, "claim") as claim, \
                patch.object(access, "_builder_ssh_cidr", return_value=OLD), \
                patch.object(access, "_cvm_ssh_cidr", return_value=OLD), \
                patch.object(access, "_refresh_cvm_ssh_rule") as cvm, \
                redirect_stdout(io.StringIO()):
            access.sync(self.root, "dev", source=OLD)
            claim.assert_not_called()
            cvm.assert_not_called()

    def test_failed_azure_update_keeps_old_profile_for_recovery(self):
        self.configure_profile()
        self.completed_run()
        profile = AzureProfile("dev", SUBSCRIPTION, "westeurope", "Standard_D8ds_v5",
                               "Standard_DC2as_v5", "auto", "unused", Path("/unused"),
                               OLD, None, None)
        azure = type("FakeAzure", (), {"json": lambda self, *args, **kwargs: {"id": SUBSCRIPTION}})()
        with patch.object(access, "load_azure_profile", return_value=profile), \
                patch.object(access, "AzureCLI", return_value=azure), \
                patch.object(access, "_group_readback"), \
                patch.object(access.builder_claim, "read"), \
                patch.object(access.builder_claim, "claim"), \
                patch.object(access.builder_claim, "release"), \
                patch.object(access, "_builder_ssh_cidr", return_value=OLD), \
                patch.object(access, "_cvm_ssh_cidr", return_value=OLD), \
                patch.object(access, "_refresh_builder_ssh_rule"), \
                patch.object(access, "_refresh_cvm_ssh_rule", side_effect=RuntimeError("lost Azure reply")), \
                redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "lost Azure reply"):
                access.sync(self.root, "dev", source=NEW, yes=True)
        self.assertIn(f'ssh_source = "{OLD}"', self.profile_path.read_text())

    def test_cli_prompts_before_sync_and_rejects_closed_input(self):
        profile = AzureProfile("dev", SUBSCRIPTION, "westeurope", "Standard_D8ds_v5",
                               "Standard_DC2as_v5", "auto", "unused", Path("/unused"),
                               OLD, None, None)
        with patch.object(cli, "load_azure_profile", return_value=profile), \
                patch.object(cli, "current_ssh_source", return_value=NEW), \
                patch.object(cli.access, "sync") as sync, \
                patch.dict(os.environ, {"HASHBOX_DEMO_SSH_SOURCE_CIDR": ""}), \
                redirect_stdout(io.StringIO()):
            with patch.object(cli.sys, "stdin", io.StringIO()):
                with self.assertRaisesRegex(ConfigError, "access sync"):
                    cli._ensure_ssh_source(self.root, "dev")
            sync.assert_not_called()
            with patch.object(cli.sys, "stdin", TerminalInput()), \
                    patch("builtins.input", return_value="y"):
                cli._ensure_ssh_source(self.root, "dev")
            sync.assert_called_once_with(self.root, "dev", source=NEW, yes=True)

    def test_cli_can_confirm_configured_source_when_ip_discovery_fails(self):
        profile = AzureProfile("dev", SUBSCRIPTION, "westeurope", "Standard_D8ds_v5",
                               "Standard_DC2as_v5", "auto", "unused", Path("/unused"),
                               OLD, None, None)
        with patch.object(cli, "load_azure_profile", return_value=profile), \
                patch.object(cli, "current_ssh_source", side_effect=ConfigError("offline")), \
                patch.dict(os.environ, {"HASHBOX_DEMO_SSH_SOURCE_CIDR": ""}), \
                patch.object(cli.sys, "stdin", TerminalInput()), \
                patch("builtins.input", return_value="y"), \
                redirect_stdout(io.StringIO()):
            cli._ensure_ssh_source(self.root, "dev")

    def test_owned_cvm_rule_is_updated_and_read_back(self):
        record = self.completed_run()
        vm = record["resources"]["cvm_name"]
        profile = AzureProfile("dev", SUBSCRIPTION, "westeurope", "Standard_D8ds_v5",
                               "Standard_DC2as_v5", "auto", "unused", Path("/unused"),
                               NEW, None, None)

        class FakeAzure:
            def __init__(self):
                self.source = OLD
                self.updates = 0

            def json(self, *args, **kwargs):
                if args[:4] == ("network", "nsg", "show", "--resource-group"):
                    return {
                        "id": record["groups"]["cvm"]["id"] +
                              "/providers/Microsoft.Network/networkSecurityGroups/" + vm + "-nsg",
                        "tags": {"hashbox_demo_run": record["run_id"],
                                 "hashbox_demo_role": "cvm", "hashbox_demo_instance": vm},
                        "securityRules": [
                            {"name": "AllowOperatorSSH", "priority": 100, "access": "Allow",
                             "direction": "Inbound", "protocol": "Tcp", "sourcePortRange": "*",
                             "destinationPortRange": "22", "destinationAddressPrefix": "*",
                             "sourceAddressPrefix": self.source},
                            {"name": "DenyInternetOutbound", "priority": 4096, "access": "Deny",
                             "direction": "Outbound", "protocol": "*", "sourcePortRange": "*",
                             "destinationPortRange": "*", "sourceAddressPrefix": "*",
                             "destinationAddressPrefix": "Internet"},
                        ],
                    }
                if args[:4] == ("network", "nsg", "rule", "update"):
                    self.updates += 1
                    self.source = args[-1]
                    return {"sourceAddressPrefix": self.source, "provisioningState": "Succeeded"}
                raise AssertionError(args)

        azure = FakeAzure()
        cvm._refresh_cvm_ssh_rule(self.root, profile, azure, record, vm)
        self.assertEqual(azure.updates, 1)
        self.assertEqual(state.load(self.root, record["run_id"])["instances"][vm]["ssh_source_cidr"], NEW)
        cvm._refresh_cvm_ssh_rule(self.root, profile, azure, record, vm)
        self.assertEqual(azure.updates, 1)
