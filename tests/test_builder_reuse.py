"""Explicit builder reuse must validate Azure metadata before any cloud mutation."""

import copy
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hashbox.project.config import AzureProfile
from hashbox.providers.azure import builder, demo
from hashbox.providers.azure.errors import DemoError


class ReadOnlyAzure:
    """Serve synthetic Azure responses; fail on every attempted cloud mutation."""

    def __init__(self, data):
        self.data = data
        self.reads = []

    def group_show(self, name):
        self.reads.append(("group", name))
        return copy.deepcopy(self.data["group"])

    def group_exists(self, name):
        self.reads.append(("group-exists", name))
        return True

    def json(self, *arguments, **_):
        self.reads.append(arguments)
        key = {("vm", "show"): "vm", ("network", "public-ip"): "pip",
               ("vm", "get-instance-view"): "view"}[arguments[:2]]
        return copy.deepcopy(self.data[key])

    def call(self, *_args, **_kwargs):
        raise AssertionError("unexpected cloud mutation during reuse admission")


class BuilderReuseTests(unittest.TestCase):
    def setUp(self):
        self.owner = "1" * 16
        self.group = f"hbx-demo-{self.owner}-builder-rg"
        self.name = "hashbox-builder-" + hashlib.sha256(self.owner.encode()).hexdigest()[:10]
        self.profile = AzureProfile("test", "00000000-0000-0000-0000-000000000001",
                                    "centralindia", "Standard_D8ds_v5", "Standard_DC2as_v5",
                                    "auto", "ssh-ed25519 TEST-PUBLIC-KEY", Path("unused"), "192.0.2.1/32")
        group_id = f"/subscriptions/{self.profile.subscription_id}/resourceGroups/{self.group}"
        tags = {"hashbox_demo_run": self.owner, "hashbox_demo_role": "builder"}
        self.data = {
            "group": {"id": group_id, "location": "centralindia", "tags": tags},
            "vm": {
                "id": group_id + "/providers/Microsoft.Compute/virtualMachines/" + self.name,
                "tags": tags, "hardwareProfile": {"vmSize": "Standard_D8ds_v5"},
                "identity": {"principalId": "00000000-0000-0000-0000-000000000002"},
                "osProfile": {"adminUsername": "hashbox-builder", "linuxConfiguration": {
                    "ssh": {"publicKeys": [{"keyData": "ssh-ed25519 TEST-PUBLIC-KEY operator-comment"}]}}},
                "storageProfile": {"osDisk": {"osType": "Linux"}, "imageReference": {
                    "publisher": "Canonical", "offer": "ubuntu-24_04-lts", "sku": "server",
                    "version": "24.04.202601010"}}},
            "pip": {"id": group_id + "/providers/Microsoft.Network/publicIPAddresses/" + self.name + "-pip",
                    "ipAddress": "192.0.2.10", "tags": tags},
            "view": {"statuses": [{"code": "PowerState/deallocated"}]},
        }

    def resolve(self, data=None):
        azure = ReadOnlyAzure(self.data if data is None else data)
        candidate = builder._builder_from_group(azure, self.profile, self.group)
        return candidate, builder._reusable_builder(azure, candidate)

    def test_existing_group_is_admitted_without_creating_historical_run_state(self):
        candidate, reusable = self.resolve()
        self.assertTrue(reusable)
        self.assertEqual(candidate["run_id"], self.owner)
        self.assertEqual(candidate["resources"]["builder_vm_name"], self.name)
        self.assertEqual(candidate["resources"]["builder_image_version"], "24.04.202601010")
        self.assertNotIn("phase", candidate)

    def test_group_selection_rejects_other_names_before_azure_reads(self):
        azure = ReadOnlyAzure(self.data)
        with self.assertRaises(DemoError):
            builder._builder_from_group(azure, self.profile, "unrelated-group")
        self.assertEqual(azure.reads, [])

    def test_provisioning_key_does_not_override_current_guest_key_authorization(self):
        data = copy.deepcopy(self.data)
        data["vm"]["osProfile"]["linuxConfiguration"]["ssh"]["publicKeys"] = [
            {"keyData": "ssh-ed25519 ORIGINAL-PROVISIONING-KEY"}]
        _, reusable = self.resolve(data)
        self.assertTrue(reusable)

    def test_identity_key_image_and_ownership_mismatches_fail(self):
        changes = [
            ("group", "location", "westeurope"),
            ("group", "id", "/subscriptions/another/resourceGroups/other"),
            ("group", "tags", {"hashbox_demo_run": "2" * 16, "hashbox_demo_role": "builder"}),
            ("vm", "id", "/subscriptions/another/vm"),
            ("vm", "tags", {"hashbox_demo_run": self.owner, "hashbox_demo_role": "cvm"}),
            ("vm", "hardwareProfile", {"vmSize": "Standard_D2s_v5"}),
            ("vm", "identity", {"principalId": "invalid"}),
            ("vm", "osProfile", {"adminUsername": "another-admin"}),
            ("vm", "storageProfile", {"osDisk": {"osType": "Linux"}, "imageReference": {
                "publisher": "Canonical", "offer": "ubuntu-24_04-lts", "sku": "server", "version": "latest"}}),
            ("pip", "id", "/subscriptions/another/pip"),
            ("pip", "ipAddress", "not-an-address"),
            ("pip", "tags", {"hashbox_demo_run": "2" * 16, "hashbox_demo_role": "builder"}),
        ]
        for resource, field, value in changes:
            data = copy.deepcopy(self.data)
            data[resource][field] = value
            with self.subTest(resource=resource, field=field), self.assertRaises(DemoError):
                self.resolve(data)

    def test_explicit_running_builder_is_rejected_without_fresh_builder_fallback(self):
        data = copy.deepcopy(self.data)
        data["view"]["statuses"] = [{"code": "PowerState/running"}]
        azure = ReadOnlyAzure(data)
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(demo, "verify_arm_templates"), patch.object(demo, "advise_attestor"), \
                patch.object(demo, "load_azure_profile", return_value=self.profile), \
                patch.object(demo, "AzureCLI", return_value=azure), \
                patch.object(demo, "_account_preflight", return_value=self.profile), \
                patch.object(demo, "_builder_apply") as create, \
                self.assertRaisesRegex(DemoError, "not deallocated"):
            demo.run(Path(directory), "test", builder_group=self.group)
        create.assert_not_called()

    def test_explicit_group_cannot_be_deleted_or_replaced_by_run_options(self):
        for options in [{"delete_builder": True}, {"fresh_builder": True}]:
            with tempfile.TemporaryDirectory() as directory, \
                    patch.object(demo, "AzureCLI") as azure, \
                    self.subTest(options=options), self.assertRaises(DemoError):
                demo.run(Path(directory), "test", builder_group=self.group, **options)
            azure.assert_not_called()


if __name__ == "__main__":
    unittest.main()
