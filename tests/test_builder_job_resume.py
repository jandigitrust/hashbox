"""A stopped builder job can retry from the same saved source and Guix store."""

from contextlib import nullcontext
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hashbox.providers.azure import builder
from hashbox.providers.azure.errors import DemoError


RUN_ID = "0123456789abcdef"
UNIT_1 = f"hashbox-image-{RUN_ID}-a1.service"
UNIT_2 = f"hashbox-image-{RUN_ID}-a2.service"


def record(*, attempt=1, deallocated=True):
    return {
        "run_id": RUN_ID,
        "resources": {"builder_workdir": f"/home/hashbox-builder/project-{RUN_ID}"},
        "builder_image_job": {"unit": f"hashbox-image-{RUN_ID}-a{attempt}.service",
                              "status": "submitted", "deallocated_before_resume": deallocated},
        "builder_resume_build_attempts": attempt,
    }


class Remote:
    def __init__(self, *, unit_state="LoadState=not-found\nActiveState=inactive\n",
                 vhd="absent", checksum="absent"):
        self.unit_state = unit_state
        self.vhd = vhd
        self.checksum = checksum
        self.calls = []

    def run(self, arguments, *, timeout):
        self.calls.append(arguments)
        if arguments[:2] == ["systemctl", "show"]:
            return self.unit_state
        if arguments[:2] == ["sh", "-c"]:
            return self.checksum if ".sha256" in arguments[2] else self.vhd
        if arguments[0] == "sha256sum" or arguments[0] == "cat":
            return "a" * 64
        return ""


class BuilderJobResumeTests(unittest.TestCase):
    def finish(self, saved, remote):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(builder.state, "save"), \
                patch.object(builder.script_integrity, "check") as script_check, \
                patch.object(builder, "_wait_for_existing_build"), \
                patch.object(builder, "follow_image_log", return_value=nullcontext()), \
                patch.object(builder, "_wait_for_image_unit") as wait, \
                patch.object(builder, "_capture_attestor_image"):
            self.script_check = script_check
            builder._finish_existing_build_impl(Path(directory), saved, remote)
        return wait

    def test_before_first_image_job_can_restore_pinned_script(self):
        saved = record()
        saved["builder_image_job"] = None
        saved["builder_resume_build_attempts"] = 0
        self.finish(saved, Remote())
        self.assertTrue(self.script_check.call_args.kwargs["may_restore"])

    def test_missing_job_record_after_attempt_does_not_allow_restore(self):
        saved = record()
        saved["builder_image_job"] = None
        self.finish(saved, Remote())
        self.assertFalse(self.script_check.call_args.kwargs["may_restore"])

    def test_deallocated_job_starts_next_unit_once(self):
        saved = record()
        remote = Remote()
        wait = self.finish(saved, remote)
        self.assertFalse(self.script_check.call_args.kwargs["may_restore"])
        self.assertEqual(saved["builder_image_job"]["unit"], UNIT_2)
        self.assertEqual(saved["builder_resume_build_attempts"], 2)
        self.assertEqual(saved["builder_image_job_history"][0]["unit"], UNIT_1)
        starts = [call for call in remote.calls if call[:2] == ["sudo", "systemd-run"]]
        self.assertEqual(len(starts), 1)
        self.assertIn(f"--property=WorkingDirectory=/home/hashbox-builder/project-{RUN_ID}", starts[0])
        wait.assert_called_once()

    def test_active_unit_is_observed_without_second_build(self):
        saved = record()
        remote = Remote(unit_state="LoadState=loaded\nActiveState=active\nResult=success\n")
        self.finish(saved, remote)
        self.assertFalse(self.script_check.call_args.kwargs["may_restore"])
        self.assertEqual(saved["builder_image_job"]["unit"], UNIT_1)
        self.assertFalse(any(call[:2] == ["sudo", "systemd-run"] for call in remote.calls))

    def test_retry_requires_verified_stop_and_has_a_bound(self):
        remote = Remote()
        self.assertFalse(builder._restart_stopped_image_job(remote, record(deallocated=False)))
        self.assertFalse(remote.calls)
        saved = record(attempt=3)
        with self.assertRaisesRegex(DemoError, "bounded restart limit"):
            self.finish(saved, remote)
        self.assertFalse(any(call[:2] == ["sudo", "systemd-run"] for call in remote.calls))

    def test_incomplete_vhd_is_preserved_for_inspection(self):
        saved = record()
        remote = Remote(vhd="present")
        with self.assertRaisesRegex(DemoError, "incomplete VHD"):
            self.finish(saved, remote)
        self.assertFalse(self.script_check.call_args.kwargs["may_restore"])
        self.assertFalse(any(call[:2] == ["sudo", "systemd-run"] for call in remote.calls))

    def test_deallocated_vm_is_recorded_before_start(self):
        saved = record(deallocated=False)
        group = "/subscriptions/sub/resourceGroups/builder-rg"
        saved["groups"] = {"builder": {"id": group, "name": "builder-rg"}}
        saved["resources"].update(builder_vm_name="builder-vm", builder_size="Standard_D8ds_v5",
                                  builder_principal_id="principal", builder_public_ip="203.0.113.4")
        views = iter([{"statuses": [{"code": "PowerState/deallocated"}]},
                      {"statuses": [{"code": "PowerState/running"}]}])

        class Azure:
            def json(self, *args, **kwargs):
                if args[:2] == ("vm", "show"):
                    return {"id": group + "/providers/Microsoft.Compute/virtualMachines/builder-vm",
                            "tags": {"hashbox_demo_run": RUN_ID, "hashbox_demo_role": "builder"},
                            "hardwareProfile": {"vmSize": "Standard_D8ds_v5"},
                            "identity": {"principalId": "principal"}}
                if args[:2] == ("network", "public-ip"):
                    return {"id": group + "/providers/Microsoft.Network/publicIPAddresses/builder-vm-pip",
                            "ipAddress": "203.0.113.4",
                            "tags": {"hashbox_demo_run": RUN_ID, "hashbox_demo_role": "builder"}}
                return next(views)

            def call(self, *args, **kwargs):
                case.assertTrue(checkpoints[-1]["builder_image_job"]["deallocated_before_resume"])
                case.assertEqual(checkpoints[-1]["builder_restart"]["status"], "submitted")

        checkpoints = []
        case = self
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(builder.builder_claim, "assert_held"), \
                patch.object(builder, "_group_readback"), \
                patch.object(builder.state, "save", side_effect=lambda _root, value: checkpoints.append(deepcopy(value))):
            builder._ensure_builder_running(Path(directory), Azure(), saved)
        self.assertEqual(saved["builder_restart"]["status"], "verified")
        self.assertTrue(saved["builder_image_job"]["deallocated_before_resume"])
        self.finish(saved, Remote())
        self.assertEqual(saved["builder_image_job"]["unit"], UNIT_2)


if __name__ == "__main__":
    unittest.main()
