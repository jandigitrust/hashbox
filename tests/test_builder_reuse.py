"""Explicit builder reuse must validate Azure metadata before any cloud mutation."""

import copy
from contextlib import contextmanager, ExitStack, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import tarfile
import unittest
from unittest.mock import MagicMock, patch

from hashbox.build.remote import RemoteError, RemoteSSH
from hashbox.project.config import AzureProfile
from hashbox.operation import state
from hashbox.providers.azure import builder, builder_claim, demo, gallery
from hashbox.providers.azure.cli import AzureError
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
        if arguments[:3] == ("role", "assignment", "list"):
            if "--all" in arguments and "--scope" in arguments:
                raise AzureError("group or scope are not required when --all is used")
            return copy.deepcopy(self.data.get("roles", []))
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
                                    "auto", "ssh-ed25519 TEST-PUBLIC-KEY", Path("unused"), "192.0.2.1/32",
                                    None, None)
        group_id = f"/subscriptions/{self.profile.subscription_id}/resourceGroups/{self.group}"
        tags = {"hashbox_demo_run": self.owner, "hashbox_demo_role": "builder"}
        self.data = {
            "group": {"id": group_id, "location": "centralindia", "tags": tags},
            "vm": {
                "id": group_id + "/providers/Microsoft.Compute/virtualMachines/" + self.name, "name": self.name,
                "tags": tags, "hardwareProfile": {"vmSize": "Standard_D8ds_v5"},
                "identity": {"type": "SystemAssigned", "principalId": "00000000-0000-0000-0000-000000000002"},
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

    def test_fresh_builder_apply_uses_tokenized_claim_at_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record = state.create(root, subscription_id=self.profile.subscription_id,
                                  location=self.profile.location, profile=self.profile.name)
            with patch.object(builder, "_tofu", return_value="") as tofu, \
                    patch.object(builder, "_recover_builder_apply"), \
                    patch.object(builder.state, "advance"):
                builder._builder_apply(root, self.profile, record)
            environment = tofu.call_args_list[0].args[2]
            self.assertEqual(environment["TF_VAR_builder_claim_value"],
                             builder_claim.claim_value(record))
            self.assertNotEqual(environment["TF_VAR_builder_claim_value"], record["run_id"])

    def test_tokenless_prebuild_run_gets_persisted_claim_before_apply(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record = state.create(root, subscription_id=self.profile.subscription_id,
                                  location=self.profile.location, profile=self.profile.name)
            record.pop("builder_claim_token")
            record["phase"] = "source-captured"
            state.save(root, record)
            with patch.object(builder, "_tofu", return_value="") as tofu, \
                    patch.object(builder, "_recover_builder_apply"), \
                    patch.object(builder.state, "advance"):
                builder._builder_apply(root, self.profile, record)
            saved = state.load(root, record["run_id"])
            self.assertEqual(len(saved["builder_claim_token"]), 32)
            self.assertEqual(tofu.call_args_list[0].args[2]["TF_VAR_builder_claim_value"],
                             builder_claim.claim_value(saved))

    def test_tokenless_inflight_run_is_not_reclaimed_by_fresh_apply(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record = state.create(root, subscription_id=self.profile.subscription_id,
                                  location=self.profile.location, profile=self.profile.name)
            record.pop("builder_claim_token")
            record["phase"] = "builder-apply-submitted"
            state.save(root, record)
            with patch.object(builder, "_tofu") as tofu, \
                    self.assertRaisesRegex(DemoError, "legacy builder may already exist"):
                builder._builder_apply(root, self.profile, record)
            tofu.assert_not_called()
            self.assertNotIn("builder_claim_token", state.load(root, record["run_id"]))

    def test_fresh_builder_recovery_rejects_direct_identity_grants(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record = state.create(root, subscription_id=self.profile.subscription_id,
                                  location=self.profile.location, profile=self.profile.name)
            record["phase"] = "builder-apply-submitted"
            record["resources"].update(builder_size=self.profile.builder_size,
                                       builder_image_version="24.04.202601010")
            state.save(root, record)
            name = builder_claim.vm_name(record)
            principal = "00000000-0000-0000-0000-000000000002"
            group = record["groups"]["builder"]
            vm = {"id": group["id"] + "/providers/Microsoft.Compute/virtualMachines/" + name,
                  "tags": {"hashbox_demo_run": record["run_id"],
                           "hashbox_demo_role": "builder",
                           builder_claim.TAG: builder_claim.claim_value(record)},
                  "hardwareProfile": {"vmSize": self.profile.builder_size},
                  "identity": {"type": "SystemAssigned", "principalId": principal}}
            pip = {"id": group["id"] + "/providers/Microsoft.Network/publicIPAddresses/" + name + "-pip",
                   "ipAddress": "192.0.2.10",
                   "tags": {"hashbox_demo_run": record["run_id"],
                            "hashbox_demo_role": "builder"}}
            def azure_read(*args, **_kwargs):
                if args[:2] == ("vm", "show"):
                    return vm
                if args[:2] == ("network", "public-ip"):
                    return pip
                if args[:3] == ("role", "assignment", "list"):
                    return [{"id": "existing-direct-grant"}]
                raise AssertionError(f"unexpected Azure read: {args[:3]}")
            azure = MagicMock()
            azure.json.side_effect = azure_read
            outputs = [group["name"], "192.0.2.10", name, principal]
            (state.run_path(root, record["run_id"]) / "builder.tfstate").write_text("{}")
            with patch.object(builder, "_tofu", side_effect=outputs), \
                    patch.object(builder, "_group_readback"), \
                    patch.object(builder_claim, "claim") as claim, \
                    self.assertRaisesRegex(DemoError, "role assignments"):
                builder._recover_builder_apply(root, self.profile, azure, record)
            claim.assert_not_called()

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

    def test_provisioning_key_metadata_does_not_override_current_guest_key_admission(self):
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
            ("vm", "identity", {"type": "SystemAssigned, UserAssigned", "principalId": "00000000-0000-0000-0000-000000000002"}),
            ("vm", "identity", {"type": "SystemAssigned", "principalId": "00000000-0000-0000-0000-000000000002",
                                "userAssignedIdentities": {"unexpected": {}}}),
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
                patch.object(demo, "certificate_identity", return_value=("test-cert", b"certificate")), \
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

    def test_empty_explicit_selection_is_rejected_before_azure_access(self):
        for options in ({}, {"fresh_builder": True}, {"delete_builder": True}):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as directory, \
                    patch.object(demo, "AzureCLI") as azure, self.assertRaises(DemoError):
                demo.run(Path(directory), "test", builder_group="", **options)
            azure.assert_not_called()

    def test_old_role_assignments_prevent_reuse_without_any_mutation(self):
        data = copy.deepcopy(self.data)
        data["roles"] = [{"id": "/old-storage/providers/Microsoft.Authorization/roleAssignments/old"}]
        with self.assertRaisesRegex(DemoError, "role assignments"):
            self.resolve(data)

    def test_explicit_selection_cannot_bypass_a_known_ineligible_owner(self):
        azure = StatefulAzure(self.data)
        remote = MagicMock()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            owner = self.borrower(root)
            owner.pop("builder_owner_run_id")
            owner["run_id"] = self.owner
            owner["phase"] = "blob-role-created"
            state.run_path(root, self.owner).mkdir()
            state.save(root, owner)
            with self.execution(azure, remote), self.assertRaisesRegex(DemoError, "not eligible"):
                demo.run(root, "test", builder_group=self.group)
            self.assertFalse(azure.actions)

    def test_cleanup_of_an_unstarted_borrow_leaves_an_existing_builder_alone(self):
        azure = StatefulAzure(self.data)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = self.borrower(root)
            azure.data["vm"]["tags"][builder_claim.TAG] = "2" * 16
            state.advance(root, record, "builder-reuse-start-submitted")
            output = io.StringIO()
            with patch.object(demo, "AzureCLI", return_value=azure), redirect_stdout(output):
                demo.cleanup(root, record["run_id"])
            self.assertFalse(azure.actions)
            self.assertTrue(state.load(root, record["run_id"])["groups"]["builder"]["borrow_released"])
            self.assertIn("cleanup completed", output.getvalue())
            self.assertIn("borrowed builder retained", output.getvalue())

    def borrower(self, root):
        candidate = builder._builder_from_group(ReadOnlyAzure(self.data), self.profile, self.group)
        record = state.create(root, subscription_id=self.profile.subscription_id,
                              location=self.profile.location, profile=self.profile.name)
        record["builder_owner_run_id"] = self.owner
        record["builder_claim"] = "unclaimed"
        record["builder_disposition"] = "retain"
        record["groups"]["builder"] = candidate["groups"]["builder"]
        record["resources"].update(candidate["resources"], cvm_size=self.profile.cvm_size,
                                   secure_boot_certificate_sha256="test-cert")
        record["artifacts"]["attestor_service_source_sha256"] = hashlib.sha256(
            b"#!/bin/sh\nexit 0\n").hexdigest()
        record["cost"] = {"builder_vm_per_hour": 0.0, "cvm_vm_per_hour": 0.0}
        state.save(root, record)
        return record

    @staticmethod
    def archive(root, output, *, private_key=None):
        script = b"#!/bin/sh\nexit 0\n"
        with tarfile.open(output, "w:gz") as archive:
            item = tarfile.TarInfo("toolchain/attestor/start-guest-service.sh")
            item.size = len(script)
            archive.addfile(item, io.BytesIO(script))
            signer = tarfile.TarInfo("toolchain/secure-boot/Dockerfile.signer")
            signer.size = 0
            archive.addfile(signer, io.BytesIO())
        return hashlib.sha256(output.read_bytes()).hexdigest(), 1

    @contextmanager
    def execution(self, azure, remote):
        """Keep real claim/start/connect/retire paths; replace unrelated build work."""
        with ExitStack() as stack:
            for name in ("verify_arm_templates", "advise_attestor", "_absent_groups", "_create_group",
                         "_staging", "_grant_builder_blob", "_stage_blob",
                         "_deallocate_failed_cvm"):
                stack.enter_context(patch.object(demo, name))
            stack.enter_context(patch.object(demo, "load_azure_profile", return_value=self.profile))
            stack.enter_context(patch.object(demo, "certificate_identity",
                                             return_value=("test-cert", b"certificate")))
            stack.enter_context(patch.object(demo, "AzureCLI", return_value=azure))
            preflight = stack.enter_context(patch.object(demo, "_account_preflight", side_effect=lambda a, p, **k: p))
            stack.enter_context(patch.object(demo, "_retail_vm_hourly", return_value=0.0))
            stack.enter_context(patch.object(demo, "_gallery", side_effect=lambda root, a, r, cert:
                                            r["resources"].update(gallery_version_id="synthetic-gallery-version")))
            stack.enter_context(patch.object(demo, "_deploy_cvm", side_effect=lambda root, p, a, r:
                                            r["resources"].update(cvm_public_ip="192.0.2.20")))
            stack.enter_context(patch.object(demo, "create_archive", side_effect=self.archive))
            pin = stack.enter_context(patch.object(builder, "pinned_host_key"))
            stack.enter_context(patch.object(builder, "current_ssh_source",
                                            return_value=self.profile.ssh_source_cidr))
            ssh = stack.enter_context(patch.object(builder, "RemoteSSH", return_value=remote))
            def synthetic_build(root, profile, azure, record, **_):
                demo._connect_builder(root, profile, azure, record)
                return {"derived_vhd_sha256": "0" * 64}, "test-certificate"
            build = stack.enter_context(patch.object(demo, "_builder_build", side_effect=synthetic_build))
            yield ssh, build, preflight, pin

    def test_reuse_startup_authenticates_rotated_key_before_build_and_rejects_wrong_key(self):
        for authorized in (True, False):
            azure = StatefulAzure(self.data)
            azure.data["vm"]["osProfile"]["linuxConfiguration"]["ssh"]["publicKeys"] = [
                {"keyData": "ssh-ed25519 OLD-PROVISIONING-KEY"}]
            remote = MagicMock()
            if not authorized:
                remote.run.side_effect = DemoError("SSH key is not authorized")
            with self.subTest(authorized=authorized), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                with self.execution(azure, remote) as (ssh, build, _, pin):
                    if authorized:
                        demo.run(root, "test", builder_group=self.group)
                        build.assert_called_once()
                    else:
                        with self.assertRaisesRegex(DemoError, "not authorized"):
                            demo.run(root, "test", builder_group=self.group)
                        build.assert_called_once()
                    run_id = state.run_ids(root)[0]
                    known_hosts = state.run_path(root, run_id) / "builder.known_hosts"
                    self.assertEqual(ssh.call_args.args,
                                     ("192.0.2.10", self.profile.ssh_private_key, known_hosts))
                    pin.assert_called_once_with(azure, self.group, self.name,
                                                "192.0.2.10", known_hosts)
                    remote.run.assert_called_once_with(["true"], timeout=60)
                    self.assertIn("start", azure.actions)
                    self.assertIn("deallocate", azure.actions)

    def test_builder_checks_for_ip_drift_immediately_before_ssh(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = self.borrower(root)
            with patch.object(builder.builder_claim, "assert_held"), \
                    patch.object(builder, "pinned_host_key"), \
                    patch.object(builder, "current_ssh_source", return_value="198.51.100.2/32"), \
                    patch.object(builder, "RemoteSSH") as ssh, \
                    patch.dict(os.environ, {"HASHBOX_DEMO_SSH_SOURCE_CIDR": ""}):
                with self.assertRaisesRegex(DemoError, "hashbox access sync"):
                    builder._connect_builder(root, self.profile, object(), record)
                ssh.assert_not_called()

    def test_builder_ssh_timeout_explains_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = self.borrower(root)
            remote = MagicMock()
            remote.run.side_effect = RemoteError("ssh: connect: Operation timed out")
            with patch.object(builder.builder_claim, "assert_held"), \
                    patch.object(builder, "pinned_host_key"), \
                    patch.object(builder, "current_ssh_source",
                                 return_value=self.profile.ssh_source_cidr), \
                    patch.object(builder, "RemoteSSH", return_value=remote), \
                    patch.dict(os.environ, {"HASHBOX_DEMO_SSH_SOURCE_CIDR": ""}):
                with self.assertRaisesRegex(DemoError, "builder SSH port 22 timed out.*hashbox resume"):
                    builder._connect_builder(root, self.profile, object(), record)

    def test_builder_ssh_command_enforces_pinned_host_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key, known_hosts = root / "key", root / "builder.known_hosts"
            key.write_text("private-key")
            known_hosts.write_text("192.0.2.10 ssh-ed25519 test-host-key\n")
            with patch("hashbox.build.remote.subprocess.Popen") as popen:
                process = popen.return_value
                process.communicate.return_value = ("", "")
                process.poll.return_value = 0
                process.returncode = 0
                RemoteSSH("192.0.2.10", key, known_hosts).run(["true"])
            command = popen.call_args.args[0]
            self.assertIn("StrictHostKeyChecking=yes", command)
            self.assertIn(f"UserKnownHostsFile={known_hosts}", command)

    def test_cross_controller_claim_loser_cannot_stop_or_reconfigure_winner(self):
        azure = StatefulAzure(self.data)
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            first, second = self.borrower(Path(a)), self.borrower(Path(b))
            azure.before_patch = lambda: builder_claim.claim(Path(b), azure, second)
            with self.assertRaisesRegex(AzureError, "412"):
                builder_claim.claim(Path(a), azure, first)
            self.assertEqual(azure.data["vm"]["tags"][builder_claim.TAG],
                             builder_claim.claim_value(second))
            builder._deallocate_failed_builder(Path(a), azure, first)
            with self.assertRaisesRegex(DemoError, "not claimed"):
                builder._refresh_builder_ssh_rule(Path(a), azure, first, "192.0.2.2/32")
            self.assertNotIn("start", azure.actions)
            self.assertNotIn("deallocate", azure.actions)
            self.assertNotIn("ssh-rule", azure.actions)

    def test_same_run_id_in_separate_state_roots_has_distinct_claims(self):
        azure = StatefulAzure(self.data)
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            first, second = self.borrower(Path(a)), self.borrower(Path(b))
            old_id = second["run_id"]
            second["run_id"] = first["run_id"]
            state.run_path(Path(b), old_id).rename(state.run_path(Path(b), second["run_id"]))
            state.save(Path(b), second)
            self.assertNotEqual(builder_claim.claim_value(first), builder_claim.claim_value(second))
            builder_claim.claim(Path(a), azure, first)
            with self.assertRaisesRegex(DemoError, "claimed by another run"):
                builder_claim.claim(Path(b), azure, second)
            self.assertEqual(azure.actions.count("claim-patch"), 1)

    def test_legacy_unclaimed_run_gets_token_but_legacy_claim_is_not_adopted(self):
        for status in ("unclaimed", "released"):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                record = self.borrower(root)
                record.pop("builder_claim_token")
                record["builder_claim"] = status
                state.save(root, record)
                azure = StatefulAzure(self.data)
                builder_claim.claim(root, azure, record)
                self.assertEqual(azure.data["vm"]["tags"][builder_claim.TAG],
                                 builder_claim.claim_value(record))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = self.borrower(root)
            record.pop("builder_claim_token")
            state.save(root, record)
            azure = StatefulAzure(self.data)
            azure.data["vm"]["tags"][builder_claim.TAG] = record["run_id"]
            with self.assertRaisesRegex(DemoError, "token is missing"):
                builder_claim.claim(root, azure, record)
            self.assertFalse(azure.actions)

    def test_released_owner_can_reclaim_builder_for_cleanup(self):
        azure = StatefulAzure(self.data)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = self.borrower(root)
            old_id = record["run_id"]
            record["run_id"] = self.owner
            record.pop("builder_owner_run_id")
            state.run_path(root, old_id).rename(state.run_path(root, self.owner))
            state.save(root, record)
            builder_claim.claim(root, azure, record)
            builder_claim.release(root, azure, record)
            builder_claim.claim(root, azure, record)
            self.assertEqual(record["builder_claim"], "held")
            self.assertEqual(azure.actions.count("claim-patch"), 2)

    def test_retirement_recovers_release_before_phase_checkpoint(self):
        azure = StatefulAzure(self.data)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = self.borrower(root)
            builder_claim.claim(root, azure, record)
            state.advance(root, record, "builder-deallocate-submitted")
            builder_claim.release(root, azure, record)
            self.assertEqual(record["phase"], "builder-deallocate-submitted")
            builder._retire_builder(root, azure, record, delete_builder=False)
            self.assertEqual(record["phase"], "builder-retained")
            self.assertEqual(azure.actions.count("release-patch"), 1)

    def test_uncertain_claim_and_release_are_not_replayed(self):
        azure = StatefulAzure(self.data)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = self.borrower(root)

            def timeout():
                raise AzureError("lost PATCH response before readback")

            azure.before_patch = timeout
            with self.assertRaises(AzureError):
                builder_claim.claim(root, azure, record)
            self.assertEqual(state.load(root, record["run_id"])["builder_claim_patch"], "submitted")
            with self.assertRaisesRegex(DemoError, "claim PATCH is unconfirmed"):
                builder_claim.claim(root, azure, record)
            self.assertEqual(azure.actions.count("claim-patch"), 0)

            azure.data["vm"]["tags"][builder_claim.TAG] = builder_claim.claim_value(record)
            builder_claim.claim(root, azure, record)
            self.assertEqual(record["builder_claim"], "held")
            self.assertEqual(azure.actions.count("claim-patch"), 0)

            azure.before_patch = timeout
            with self.assertRaises(AzureError):
                builder_claim.release(root, azure, record)
            self.assertEqual(state.load(root, record["run_id"])["builder_release_patch"], "submitted")
            with self.assertRaisesRegex(DemoError, "release PATCH is unconfirmed"):
                builder_claim.release(root, azure, record)
            self.assertEqual(azure.actions.count("release-patch"), 0)

            azure.data["vm"]["tags"][builder_claim.TAG] = ""
            builder_claim.release(root, azure, record)
            self.assertEqual(record["builder_claim"], "released")
            self.assertEqual(azure.actions.count("release-patch"), 0)

    def test_claim_reconciles_lost_reply_and_requires_a_real_etag(self):
        for missing_etag in (False, True):
            azure = StatefulAzure(self.data)
            azure.lose_reply = True
            azure.missing_etag = missing_etag
            with self.subTest(missing_etag=missing_etag), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                record = self.borrower(root)
                if missing_etag:
                    with self.assertRaisesRegex(DemoError, "ETag"):
                        builder_claim.claim(root, azure, record)
                    self.assertNotIn("claim-patch", azure.actions)
                else:
                    builder_claim.claim(root, azure, record)
                    self.assertEqual(record["builder_claim"], "held")
                    self.assertEqual(azure.actions.count("claim-patch"), 1)

    def test_early_borrow_phases_resume_after_startup_readback(self):
        for phase in ("source-captured", "builder-reuse-start-submitted", "builder-created"):
            azure = StatefulAzure(self.data)
            remote = MagicMock()
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                record = self.borrower(root)
                digest, _ = self.archive(root, state.run_path(root, record["run_id"]) / "source.tar.gz")
                record["artifacts"]["source_archive_sha256"] = digest
                if phase != "source-captured":
                    builder_claim.claim(root, azure, record)
                if phase == "builder-created":
                    azure.data["view"] = {"statuses": [{"code": "PowerState/running"}]}
                state.advance(root, record, phase)
                with self.execution(azure, remote) as (_, build, preflight, _):
                    self.assertEqual(demo.resume(root, record["run_id"]), record["run_id"])
                    build.assert_called_once()
                    self.assertFalse(preflight.call_args.kwargs["builder_required"])
                self.assertEqual(azure.data["vm"]["tags"][builder_claim.TAG], "")

    def test_borrower_cleanup_stops_running_vm_before_releasing_claim(self):
        for fail in (False, True):
            azure = StatefulAzure(self.data)
            with self.subTest(failed_deallocation=fail), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                record = self.borrower(root)
                builder_claim.claim(root, azure, record)
                state.save(root, record)
                azure.data["view"] = {"statuses": [{"code": "PowerState/running"}]}
                azure.fail_deallocation = fail
                with patch.object(demo, "AzureCLI", return_value=azure):
                    if fail:
                        with self.assertRaises(AzureError):
                            demo.cleanup(root, record["run_id"])
                    else:
                        demo.cleanup(root, record["run_id"])
                saved = state.load(root, record["run_id"])
                self.assertEqual(bool(saved["groups"]["builder"].get("borrow_released")), not fail)
                if not fail:
                    self.assertEqual(saved["phase"], "cleanup-complete")
                    self.assertLess(azure.actions.index("deallocate"), azure.actions.index("release-patch"))
                    self.assertEqual(azure.data["vm"]["tags"][builder_claim.TAG], "")
                else:
                    self.assertEqual(azure.data["vm"]["tags"][builder_claim.TAG],
                                     builder_claim.claim_value(record))
                self.assertNotIn("delete-builder", azure.actions)

    def test_lost_blob_grant_reply_keeps_exact_id_for_cleanup(self):
        azure = StatefulAzure(self.data)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = self.borrower(root)
            builder_claim.claim(root, azure, record)
            storage_id = (f"/subscriptions/{self.profile.subscription_id}/resourceGroups/"
                          f"hbx-demo-{record['run_id']}-image-rg/providers/Microsoft.Storage/"
                          f"storageAccounts/hbxd{record['run_id']}")
            record["resources"]["storage_account_id"] = storage_id
            state.advance(root, record, "staging-created")
            azure.lose_role_reply = True
            with self.assertRaisesRegex(AzureError, "lost role assignment reply"):
                gallery._grant_builder_blob(root, azure, record)
            scoped_reads = [args for args in azure.reads if
                            args[:3] == ("role", "assignment", "list") and "--scope" in args]
            self.assertTrue(scoped_reads)
            self.assertTrue(all("--all" not in args for args in scoped_reads))
            saved = state.load(root, record["run_id"])
            assignment = saved["resources"]["blob_role_assignment_id"]
            self.assertEqual(saved["phase"], "blob-role-create-submitted")
            self.assertEqual(azure.data["roles"][0]["id"], assignment)
            with patch.object(demo, "AzureCLI", return_value=azure):
                demo.cleanup(root, record["run_id"])
            self.assertEqual(azure.data["roles"], [])
            self.assertIn("revoke-role", azure.actions)
            self.assertEqual(state.load(root, record["run_id"])["builder_claim"], "released")

    def test_original_owner_cleanup_cannot_delete_a_remote_borrowers_builder(self):
        azure = StatefulAzure(self.data)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = self.borrower(root)
            azure.data["vm"]["tags"][builder_claim.TAG] = builder_claim.claim_value(record)
            record.pop("builder_owner_run_id")
            record["run_id"] = self.owner
            state.run_path(root, self.owner).mkdir()
            state.save(root, record)
            with patch.object(demo, "AzureCLI", return_value=azure), \
                    patch.object(state, "active_builder_borrowers", return_value=[]), \
                    self.assertRaisesRegex(DemoError, "another run"):
                demo.cleanup(root, self.owner)
            self.assertFalse(azure.actions)


class StatefulAzure(ReadOnlyAzure):
    """Model the Azure conditional-update boundary, including competing clients."""

    def __init__(self, data):
        super().__init__(copy.deepcopy(data))
        self.actions = []
        self.version = 1
        self.before_patch = None
        self.lose_reply = False
        self.missing_etag = False
        self.fail_deallocation = False
        self.lose_role_reply = False

    def group_exists(self, name):
        return name == self.data["group"]["id"].rsplit("/", 1)[1]

    def json(self, *arguments, **kwargs):
        if arguments[:3] == ("role", "assignment", "create"):
            storage_id = arguments[arguments.index("--scope") + 1]
            principal = arguments[arguments.index("--assignee-object-id") + 1]
            name = arguments[arguments.index("--name") + 1]
            role = {"id": storage_id + "/providers/Microsoft.Authorization/roleAssignments/" + name,
                    "principalId": principal, "scope": storage_id,
                    "roleDefinitionId": storage_id +
                    "/providers/Microsoft.Authorization/roleDefinitions/ba92f5b4-2d11-453d-a403-e96b0029c9fe"}
            self.data.setdefault("roles", []).append(role)
            self.actions.append("grant-role")
            if self.lose_role_reply:
                self.lose_role_reply = False
                raise AzureError("lost role assignment reply")
            return copy.deepcopy(role)
        if arguments[:1] == ("rest",):
            vm = copy.deepcopy(self.data["vm"])
            vm["properties"] = {k: vm.pop(k) for k in ("hardwareProfile", "osProfile", "storageProfile")}
            if not self.missing_etag:
                vm["etag"] = f'"{self.version}"'
            return vm
        if arguments[:2] == ("account", "show"):
            return {"id": self.data["group"]["id"].split("/")[2], "state": "Enabled"}
        if arguments[:2] == ("vm", "list"):
            return [copy.deepcopy(self.data["vm"])]
        if arguments[:3] == ("network", "nsg", "show"):
            group = self.data["group"]["id"]
            name = self.data["vm"]["name"] + "-nsg"
            return {"id": group + "/providers/Microsoft.Network/networkSecurityGroups/" + name,
                    "tags": self.data["group"]["tags"], "securityRules": [
                        {"name": "AllowOperatorSSH", "sourceAddressPrefix": "192.0.2.1/32",
                         "priority": 100, "direction": "Inbound", "access": "Allow",
                         "protocol": "Tcp", "sourcePortRange": "*", "destinationPortRange": "22",
                         "destinationAddressPrefix": "*"}]}
        return super().json(*arguments, **kwargs)

    def call(self, *arguments, **kwargs):
        if arguments[:3] == ("role", "assignment", "delete"):
            assignment = arguments[arguments.index("--ids") + 1]
            self.data["roles"] = [r for r in self.data.get("roles", []) if r["id"] != assignment]
            self.actions.append("revoke-role")
            return "{}"
        if arguments[:1] == ("rest",):
            if self.before_patch:
                callback, self.before_patch = self.before_patch, None
                callback()
            headers = json.loads(arguments[arguments.index("--headers") + 1])
            if headers["If-Match"] != f'"{self.version}"':
                raise AzureError("412 conditional update lost to another controller")
            payload = Path(arguments[arguments.index("--body") + 1].removeprefix("@"))
            self.data["vm"]["tags"] = json.loads(payload.read_text())["tags"]
            self.version += 1
            self.actions.append("claim-patch" if self.data["vm"]["tags"][builder_claim.TAG] else "release-patch")
            if self.lose_reply:
                self.lose_reply = False
                raise AzureError("lost reply after accepted PATCH")
            return "{}"
        if arguments[:2] in (("vm", "start"), ("vm", "deallocate")):
            action = arguments[1]
            self.actions.append(action)
            if action == "deallocate" and self.fail_deallocation:
                raise AzureError("deallocation unavailable")
            power = "running" if action == "start" else "deallocated"
            self.data["view"] = {"statuses": [{"code": "PowerState/" + power}]}
            return "{}"
        raise AssertionError(f"unexpected Azure mutation: {arguments[:3]}")


if __name__ == "__main__":
    unittest.main()
