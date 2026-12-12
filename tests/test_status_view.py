"""Operator status must distinguish saved state, Azure reads, and safe advice."""

from contextlib import redirect_stdout
import importlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from hashbox.cli.status_view import render
from hashbox.providers.azure import demo


cli = importlib.import_module("hashbox.cli.main")
RUN_ID = "e49d7b06d7bb1e1b"


def _report() -> dict:
    return {
        "run_id": RUN_ID,
        "phase": "builder-ready",
        "saved_at": "2026-12-12T12:59:51+00:00",
        "observed_at": "2026-12-12T13:03:30+00:00",
        "builder_image_job": {"status": "submitted", "unit": f"hashbox-image-{RUN_ID}-a1.service"},
        "builder_image_job_attempts": 1,
        "builder_power_states": ["PowerState/deallocated"],
        "groups": {role: {"status": "owned-present" if role == "builder" else "absent"}
                   for role in ("builder", "image", "cvm")},
        "instance_summary": {"count": 0},
        "errors": [{"at": "2026-12-12T12:59:51+00:00", "message": "KeyboardInterrupt: "}],
        "blocker": None,
        "gallery_version_id": None,
    }


class StatusViewTests(unittest.TestCase):
    def test_readback_adds_saved_job_metadata_without_claiming_remote_job_state(self):
        record = {
            "run_id": RUN_ID, "phase": "builder-ready", "updated_at": "saved-time",
            "location": "centralindia", "subscription_id": "subscription",
            "builder_image_job": {"status": "submitted", "unit": f"hashbox-image-{RUN_ID}-a1.service",
                                  "at": "job-time", "secret_future_field": "not for status"},
            "builder_resume_build_attempts": 1,
            "groups": {role: {"name": f"{role}-group"} for role in ("builder", "image", "cvm")},
            "resources": {"builder_vm_name": "builder"}, "artifacts": {}, "errors": [],
        }

        class Azure:
            def __init__(self, _subscription):
                pass

            def group_exists(self, name):
                return name == "builder-group"

            def json(self, *args, **_kwargs):
                self_test.assertEqual(args[:2], ("vm", "get-instance-view"))
                return {"statuses": [{"code": "PowerState/deallocated"}]}

        self_test = self
        with patch.object(demo.state, "load", return_value=record), \
                patch.object(demo, "AzureCLI", Azure), \
                patch.object(demo, "_group_readback"), \
                patch.object(demo, "list_instances", return_value={"count": 0}), \
                patch.object(demo.progress, "stage") as stage:
            report = demo.status(Path("/unused"), RUN_ID)
        self.assertEqual(report["builder_image_job"],
                         {"status": "submitted", "unit": f"hashbox-image-{RUN_ID}-a1.service", "at": "job-time"})
        self.assertEqual(report["builder_power_states"], ["PowerState/deallocated"])
        self.assertEqual(report["saved_at"], "saved-time")
        self.assertEqual(report["region"], "centralindia")
        self.assertIn("checking builder resource group", [call.args[0] for call in stage.call_args_list])

    def test_default_view_explains_interrupted_deallocated_builder(self):
        report = _report()
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(cli, "repository_root", return_value=Path(directory)), \
                patch.object(cli.demo, "status", return_value=report), \
                redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main(["status", RUN_ID]), 0)
        shown = output.getvalue()
        self.assertIn("Saved checkpoint: builder-ready", shown)
        self.assertIn("Azure readback: 2026-12-12T13:03:30", shown)
        self.assertIn("Builder: owned group present; VM deallocated", shown)
        self.assertIn("Image job (saved): submitted; attempts started: 1; remote job activity not checked", shown)
        self.assertIn("Last recorded error: KeyboardInterrupt", shown)
        self.assertIn(f"hashbox resume {RUN_ID}", shown)
        self.assertNotIn("working", shown)

    def test_unknown_azure_readback_does_not_suggest_resume(self):
        report = _report()
        report["groups"]["builder"] = {"status": "unreachable-or-foreign", "error": "timeout\nwhile checking"}
        shown = render(report)
        self.assertIn("Readback uncertain: builder group: timeout while checking", shown)
        self.assertIn(f"Repeat hashbox status {RUN_ID}", shown)
        self.assertNotIn(f"hashbox resume {RUN_ID}.", shown)

    def test_inconclusive_gallery_readback_is_visible(self):
        report = _report()
        report["gallery"] = {"rest_omission_is_inconclusive": True,
                             "security_profile_in_rest_response": False}
        shown = render(report)
        self.assertIn("UEFI DB readback is inconclusive", shown)
        self.assertIn(f"Repeat hashbox status {RUN_ID}", shown)

    def test_cleanup_and_complete_have_distinct_next_steps(self):
        report = _report()
        report["phase"] = "cleanup-complete"
        report["groups"]["builder"]["status"] = "absent"
        self.assertIn("All recorded groups are absent", render(report))
        report["groups"]["builder"]["status"] = "borrowed-present"
        self.assertIn("borrowed builder remains with its owner", render(report))
        report["phase"] = "complete"
        report["groups"]["cvm"]["status"] = "owned-present"
        self.assertIn(f"hashbox instance list {RUN_ID}", render(report))


if __name__ == "__main__":
    unittest.main()
