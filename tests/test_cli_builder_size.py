"""Check builder choice at the CLI boundary and across run resume."""

from contextlib import redirect_stderr, redirect_stdout
import importlib
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from hashbox.operation import state
from hashbox.project.config import AzureProfile
from hashbox.providers.azure import demo

cli = importlib.import_module("hashbox.cli.main")


class TerminalInput(io.StringIO):
    def isatty(self):
        return True


class BuilderSizeCLITests(unittest.TestCase):
    def run_cli(self, arguments, stdin, environment=None):
        output = io.StringIO()
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(os.environ, environment or {}, clear=True), \
                patch.object(cli, "repository_root", return_value=Path(directory)), \
                patch.object(cli, "_ensure_ssh_source"), \
                patch.object(cli.demo, "run") as run, \
                patch.object(cli.sys, "stdin", stdin), \
                redirect_stdout(output), redirect_stderr(errors):
            result = cli.main(arguments, project_root=Path(directory))
        return result, run, output.getvalue(), errors.getvalue()

    def test_enter_selects_small_builder_before_run(self):
        result, run, output, _ = self.run_cli(
            ["run", "--profile", "dev"], TerminalInput("\n"))
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.kwargs["builder_size"], cli.SMALL_BUILDER)
        self.assertIn("pending the first cold D8ds measurement", output)
        self.assertNotIn("rough extrapolation", output)

    def test_second_option_selects_measured_fast_builder(self):
        result, run, output, _ = self.run_cli(
            ["run", "--profile", "dev"], TerminalInput("2\n"))
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.kwargs["builder_size"], cli.FAST_BUILDER)
        self.assertIn("25–30 min", output)

    def test_explicit_size_does_not_prompt(self):
        result, run, output, _ = self.run_cli(
            ["run", "--profile", "dev", "--builder-size", "Standard_D16s_v5"],
            TerminalInput(""))
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.kwargs["builder_size"], "Standard_D16s_v5")
        self.assertIn("no time guide", output)

    def test_piped_confirmation_selects_small_builder(self):
        result, run, output, _ = self.run_cli(
            ["run", "--profile", "dev"], io.StringIO("\n"))
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.kwargs["builder_size"], cli.SMALL_BUILDER)
        self.assertIn("Builder size [1]", output)

    def test_closed_input_stops_before_run(self):
        result, run, output, errors = self.run_cli(
            ["run", "--profile", "dev"], io.StringIO(""))
        self.assertEqual(result, 1)
        run.assert_not_called()
        self.assertIn("Builder size [1]", output)
        self.assertIn("pass --builder-size", errors)

    def test_eof_at_prompt_stops_before_run(self):
        result, run, _, errors = self.run_cli(
            ["run", "--profile", "dev"], TerminalInput(""))
        self.assertEqual(result, 1)
        run.assert_not_called()
        self.assertIn("pass --builder-size", errors)

    def test_environment_size_preserves_nonprompt_selection(self):
        result, run, _, _ = self.run_cli(
            ["run", "--profile", "dev"], TerminalInput(""),
            {"HASHBOX_DEMO_BUILDER_SIZE": cli.FAST_BUILDER})
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.kwargs["builder_size"], cli.FAST_BUILDER)

    def test_flag_takes_precedence_over_environment(self):
        result, run, _, _ = self.run_cli(
            ["run", "--profile", "dev", "--builder-size", cli.SMALL_BUILDER],
            TerminalInput(""), {"HASHBOX_DEMO_BUILDER_SIZE": cli.FAST_BUILDER})
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.kwargs["builder_size"], cli.SMALL_BUILDER)


class SavedBuilderSizeTests(unittest.TestCase):
    def test_new_run_saves_selected_size_before_build(self):
        profile = AzureProfile(
            name="dev", subscription_id="00000000-0000-0000-0000-000000000001",
            location="centralindia", builder_size=cli.FAST_BUILDER,
            cvm_size="Standard_DC2as_v5", builder_image_version="1.0.0",
            ssh_public_key="ssh-ed25519 synthetic", ssh_private_key=Path("/unused"),
            ssh_source_cidr="192.0.2.1/32", secure_boot_key=None,
            secure_boot_certificate=None,
        )

        def archive(_root, path, *, private_key):
            self.assertIsNone(private_key)
            payload = b"#!/bin/sh\n"
            info = tarfile.TarInfo("toolchain/attestor/start-guest-service.sh")
            info.size = len(payload)
            with tarfile.open(path, "w:gz") as output:
                output.addfile(info, io.BytesIO(payload))
            return "0" * 64, 1

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(demo, "verify_arm_templates"), \
                    patch.object(demo, "advise_attestor"), \
                    patch.object(demo, "load_azure_profile", return_value=profile) as load, \
                    patch.object(demo, "certificate_identity", return_value=("a" * 64, None)), \
                    patch.object(demo, "AzureCLI"), \
                    patch.object(demo, "_account_preflight", return_value=profile), \
                    patch.object(demo, "_retail_vm_hourly", return_value=1.0), \
                    patch.object(demo, "create_archive", side_effect=archive), \
                    patch.object(demo, "_run_after_source", return_value="done"):
                self.assertEqual(demo._run_locked(root, "dev", None, None, None,
                                                  False, True, None,
                                                  cli.FAST_BUILDER), "done")
            self.assertEqual(load.call_args.kwargs["builder_size_override"],
                             cli.FAST_BUILDER)
            record = state.load(root, state.run_ids(root)[0])
            self.assertEqual(record["resources"]["builder_size"], cli.FAST_BUILDER)
            self.assertIs(record["resources"]["builder_size_override"], True)

    def test_resume_restores_explicit_size(self):
        record = {"profile": "dev", "resources": {
            "builder_size": cli.FAST_BUILDER, "builder_size_override": True}}
        with patch.object(demo, "load_azure_profile") as load:
            demo._profile_for_saved_run(Path("/test"), record)
        load.assert_called_once_with("dev", Path("/test"),
                                     builder_size_override=cli.FAST_BUILDER)

    def test_legacy_run_still_uses_profile_size(self):
        record = {"profile": "dev", "resources": {
            "builder_size": cli.FAST_BUILDER}}
        with patch.object(demo, "load_azure_profile") as load:
            demo._profile_for_saved_run(Path("/test"), record)
        load.assert_called_once_with("dev", Path("/test"),
                                     builder_size_override=None)


if __name__ == "__main__":
    unittest.main()
