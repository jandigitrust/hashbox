# Retained builder reuse

By default, a completed run retains its builder deallocated so a compatible
later run can reuse the Guix store. Its disk and public IP remain billable.
The normal selection is described in the [operator guide](operator-guide.md#find-and-choose-a-region).
This page covers explicit selection and ownership recovery.

## Select an existing builder

If the builder still exists in Azure but its old local run state is unavailable,
select its group explicitly:

```sh
hashbox run --profile dev --region REGION \
  --builder-group hbx-demo-ORIGINAL_RUN_ID-builder-rg
```

The group must be a deallocated HashBox builder in the selected subscription
and region, with the size selected on `run`. Pass `--builder-size` for a
non-default retained builder. HashBox checks Azure ownership tags,
the canonical VM and public IP identities, administrator account, managed
identity and exact Ubuntu source image before starting it. The current guest
must accept the profile's SSH key; the host key is pinned through Azure and
SSH authentication is checked after startup. Azure's original provisioning key
can differ after a key update. This option never falls back to creating another
builder. The new run records the
borrowed group and original owner without reconstructing a completed historical
run. It uses a separate build directory, shares `/gnu/store`, and retains the
builder after publication. `--builder-group` cannot be combined with
`--fresh-builder` or `--delete-builder`.

Reuse requires only the expected system-assigned managed identity, with no
attached user-assigned identities and no existing direct Azure RBAC assignments
in the selected subscription. Old staging Blob grants must be reconciled by
their operator before reuse. If the original local run is available, it must
also satisfy the normal retained-builder eligibility checks.

## Cloud claim and older controllers

Before startup, HashBox atomically sets the VM tag `hashbox_builder_claim` to the
new run ID plus a random token saved in owner-only run state, using the VM's ETag and
[Compute PATCH `If-Match`](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/update?view=rest-compute-2025-04-01).
New builders receive their owner's claim at creation. A competing controller
cannot change the claimed VM's SSH rule, grant its temporary Blob role, stop it
or delete its owner group. Claims do not expire automatically. Use the same
protocol version on all controllers; stop older controllers before upgrading.
Azure administrators remain authoritative over VM metadata.
An unconfirmed claim or release PATCH is not replayed; resume and cleanup stop
until Azure readback confirms the original result or the operator reconciles it.
A pre-upgrade run stopped before builder creation can receive a new token
when resumed. If it stopped after VM creation with a run-ID-only claim, this
CLI refuses to adopt the VM. Stop older controllers, then use the original
CLI and its saved state to finish or clean up that run. If that is unavailable,
inspect the exact tagged builder group, VM identity and RBAC grants with the
subscription administrator, deallocate and remove that group after preserving
needed artifacts, then start a new run. Do not clear or replace the claim tag
to bypass the ownership check. An unclaimed or released builder can receive
a new token.
The temporary Blob grant has an exact assignment ID saved before creation, so
cleanup can revoke it even if Azure loses the create response.

## Resume or clean up a borrower

`hashbox resume RUN_ID` can recover a borrowed builder from `source-captured`,
`builder-reuse-start-submitted` or `builder-created`, as well as the existing
build phases. It checks the saved source archive, cloud claim and current SSH
authentication before continuing. A partially extracted early source archive
is extracted again from those verified bytes. No build starts before the
source checkpoint. A run interrupted before source capture can be cleaned up.

Borrower cleanup revokes its recorded temporary Blob role, verifies VM
deallocation and releases the cloud claim before marking the borrow released.
If any step cannot be confirmed, cleanup stops with the claim retained. The
builder group and Guix store remain. Owner cleanup also checks the cloud claim,
including borrowers absent from its local state. Recover a crashed claim with
the original run's `resume` or `cleanup`; when that state is lost, reconcile the
exact VM and grants with its operator before clearing the claim. An older
unclaimed builder can be adopted only after the same deallocation, identity and
RBAC checks.

For other interrupted phases, see [run recovery](recovery.md).
