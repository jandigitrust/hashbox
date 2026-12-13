"""Azure role lookups at a storage account must not combine --scope and --all."""

import unittest
from pathlib import Path
import json
import tempfile

from hashbox.operation import state
from hashbox.providers.azure import gallery
from hashbox.providers.azure.cli import scoped_role_assignments


class ScopedRoleAssignmentTests(unittest.TestCase):
    def test_queries_exact_scope_and_principal_without_all(self):
        class Azure:
            def __init__(self):
                self.arguments = None

            def json(self, *arguments):
                self.arguments = arguments
                return []

        azure = Azure()
        scope = "/subscriptions/test/resourceGroups/image/providers/Microsoft.Storage/storageAccounts/test"
        principal = "01234567-89ab-cdef-0123-456789abcdef"
        self.assertEqual(scoped_role_assignments(azure, scope, principal), [])
        self.assertEqual(azure.arguments, (
            "role", "assignment", "list", "--scope", scope,
            "--assignee-object-id", principal, "--fill-principal-name", "false",
            "--fill-role-definition-name", "false"))

    def test_lost_grant_reply_recovers_by_exact_scoped_readback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record = state.create(root, subscription_id="00000000-0000-0000-0000-000000000001",
                                  location="centralindia", profile="dev")
            scope = record["groups"]["image"]["id"] + "/providers/Microsoft.Storage/storageAccounts/test"
            principal = "00000000-0000-0000-0000-000000000002"
            assignment = scope + "/providers/Microsoft.Authorization/roleAssignments/test"
            record["resources"].update(storage_account_id=scope,
                                       builder_principal_id=principal,
                                       blob_role_assignment_id=assignment)
            state.advance(root, record, "blob-role-create-submitted")

            class Azure:
                def json(self, *arguments):
                    if "--all" in arguments:
                        raise AssertionError("scoped readback must not use --all")
                    return [{"id": assignment, "scope": scope, "principalId": principal,
                             "roleDefinitionId": scope +
                             "/providers/Microsoft.Authorization/roleDefinitions/"
                             "ba92f5b4-2d11-453d-a403-e96b0029c9fe"}]

            gallery._recover_builder_blob_role(root, Azure(), record)
            self.assertEqual(state.load(root, record["run_id"])["phase"], "blob-role-created")

    def test_staging_created_is_read_back_before_role_grant(self):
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
            azure_parameters = {
                name: {"type": "Object" if name == "resourceTags" else "String", **value}
                for name, value in parameters.items()
            }
            (state.run_path(root, run_id) / "staging.parameters.json").write_text(
                json.dumps({"parameters": parameters}))
            state.advance(root, record, "staging-created")
            reads = []

            class Azure:
                def json(self, *arguments):
                    reads.append(arguments[:3])
                    if arguments[:3] == ("deployment", "group", "show"):
                        return {"properties": {"provisioningState": "Succeeded",
                                               "parameters": azure_parameters,
                                               "outputs": {"storageAccountId": {"value": storage_id},
                                                           "blobEndpoint": {
                                                               "value": f"https://{account}.blob.core.windows.net/"}}}}
                    if arguments[:3] == ("storage", "account", "show"):
                        return {"id": storage_id, "tags": tags,
                                "allowBlobPublicAccess": False, "allowSharedKeyAccess": True}
                    if arguments[:3] == ("storage", "container-rm", "show"):
                        return {"publicAccess": "None"}
                    raise AssertionError(arguments)

            gallery._recover_staging(root, Azure(), record)
            self.assertEqual(reads, [("deployment", "group", "show"),
                                     ("storage", "account", "show"),
                                     ("storage", "container-rm", "show")])
            saved = state.load(root, run_id)
            self.assertEqual(saved["phase"], "staging-created")
            self.assertEqual(saved["resources"]["storage_account_id"], storage_id)


if __name__ == "__main__":
    unittest.main()
