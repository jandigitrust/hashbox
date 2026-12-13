"""ARM GET readback includes parameter type metadata absent from request files."""

import tempfile
import unittest
from pathlib import Path

from hashbox.operation import state
from hashbox.providers.azure import gallery
from hashbox.providers.azure.resources import _deployment_parameters_match, _json_file


class DeploymentParameterReadbackTests(unittest.TestCase):
    def test_azure_types_are_checked_without_rejecting_matching_values(self):
        saved = {"location": {"value": "centralindia"},
                 "resourceTags": {"value": {"hashbox_demo_role": "image"}}}
        observed = {"location": {"type": "String", "value": "centralindia"},
                    "resourceTags": {"type": "Object", "value": {"hashbox_demo_role": "image"}}}
        self.assertTrue(_deployment_parameters_match(observed, saved))
        self.assertFalse(_deployment_parameters_match(
            {**observed, "location": {"type": "String", "value": "eastus"}}, saved))
        self.assertFalse(_deployment_parameters_match(
            {**observed, "location": {"type": "Object", "value": "centralindia"}}, saved))
        self.assertFalse(_deployment_parameters_match(
            {**observed, "foreign": {"type": "String", "value": "x"}}, saved))

    def test_secure_cvm_values_may_be_redacted_only_when_declared(self):
        saved = {"vmName": {"value": "hbx-demo"},
                 "sshPublicKey": {"value": "ssh-ed25519 example"}}
        observed = {"vmName": {"type": "String", "value": "hbx-demo"},
                    "sshPublicKey": {"type": "SecureString"}}
        self.assertTrue(_deployment_parameters_match(
            observed, saved, redacted=frozenset({"sshPublicKey"})))
        self.assertFalse(_deployment_parameters_match(observed, saved))
        self.assertFalse(_deployment_parameters_match(
            {**observed, "sshPublicKey": {"type": "String"}}, saved,
            redacted=frozenset({"sshPublicKey"})))

    def test_submitted_staging_reads_existing_typed_deployment_without_recreate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record = state.create(root, subscription_id="00000000-0000-0000-0000-000000000001",
                                  location="centralindia", profile="dev")
            run_id = record["run_id"]
            account = f"hbxd{run_id}"
            tags = {"hashbox_demo_run": run_id, "hashbox_demo_role": "image"}
            storage_id = record["groups"]["image"]["id"] + \
                f"/providers/Microsoft.Storage/storageAccounts/{account}"
            parameters = {"storageAccountName": {"value": account},
                          "location": {"value": record["location"]},
                          "resourceTags": {"value": tags}}
            _json_file(state.run_path(root, run_id) / "staging.parameters.json", {
                "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
                "contentVersion": "1.0.0.0", "parameters": parameters})
            state.advance(root, record, "staging-submitted")
            reads = []

            class Azure:
                def json(self, *arguments, **kwargs):
                    reads.append(arguments[:3])
                    if arguments[:3] == ("deployment", "group", "show"):
                        return {"properties": {"provisioningState": "Succeeded",
                                               "parameters": {
                                                   name: {"type": "Object" if name == "resourceTags" else "String",
                                                          **value}
                                                   for name, value in parameters.items()},
                                               "outputs": {"storageAccountId": {"value": storage_id},
                                                           "blobEndpoint": {
                                                               "value": f"https://{account}.blob.core.windows.net/"}}}}
                    if arguments[:3] == ("storage", "account", "show"):
                        return {"id": storage_id, "tags": tags,
                                "allowBlobPublicAccess": False, "allowSharedKeyAccess": True}
                    if arguments[:3] == ("storage", "container-rm", "show"):
                        return {"publicAccess": "None"}
                    raise AssertionError(f"write or unexpected read: {arguments}")

            gallery._staging(root, Azure(), record)
            self.assertEqual(reads, [("deployment", "group", "show"),
                                     ("storage", "account", "show"),
                                     ("storage", "container-rm", "show")])
            self.assertEqual(state.load(root, run_id)["phase"], "staging-created")


if __name__ == "__main__":
    unittest.main()
