# HashBox Preview architecture

## Controller and module ownership

The installed `hashbox` command and checkout launcher `bin/hashbox`
enter the Python CLI in `src/hashbox/cli/`. It provides region discovery,
runs, bounded resume, inventory, CVM instance and group lifecycle, and
owned cleanup. `attestor check/upgrade/build` manages the pinned source
artifact; `attestor status` refreshes one guest's collector readback.
`measurements export` repeats the guest checks and exports a challenge-bound,
unappraised observation through pinned SSH. Its versioned exchange format
and approval boundary are defined in [measurements](measurements.md).

The export file is consumed by Sanctio's `prepare` and `approve` commands.
Sanctio submits the signed CoRIM to Tabula's Provisioning API; activation is a
separate operation. Reference clients retrieve active material from Tabula over
CoSERV. The guest Attestor endpoint remains `POST /tee-report` on loopback;
registry APIs and credentials are configured on the publisher/consumer side.

`src/hashbox/providers/azure/demo.py` keeps the
fresh build order; `instances.py` manages later CVMs. `src/hashbox/operation/state.py` is the sole mutable run-record
writer and commits checkpoints before Azure effects.

The profile reader selects one subscription ID, region, VM sizes and SSH key.
The controller verifies Azure CLI access to that subscription; Azure calls
and OpenTofu receive the explicit ID. Region discovery reads subscription
locations, exact Compute SKUs and family, regional and VM-count quotas;
`run --region` saves the
operator's choice before builder, Gallery or CVM effects. Owner-only profiles
and run records live in ignored `.local/`. See the [operator guide](operator-guide.md)
for prerequisites.

| Module | Responsibility |
| --- | --- |
| `admission.py` | Account, provider, region, quota and retail price reads. |
| `resources.py` | Exact group ownership and bounded ARM deployments for staging, Gallery parent, definition and CVM. |
| `builder.py` | OpenTofu builder, pinned SSH Guix build, bounded EFI transfer, VHD derivation, retained-builder restart and retirement. |
| `gallery.py` | Private Page Blob upload/readback and one conditional REST Gallery version publication. |
| `cvm.py` | Exact-version CVM deployment, Azure-serial-pinned guest SSH, UEFI db, TPM and managed Attestor OCI proof, failure deallocation. |
| `measurements.py` | Bounded fresh report collection and private export with a restricted deployment receipt. |
| `instances.py` | Run-owned CVM inventory, extra-instance admission, exact resource deletion and CVM group deletion. |
| `cli.py` | Bounded Azure CLI calls and instance power-code parsing. |
| `src/hashbox/build/remote.py` | Pinned-host SSH transport shared by builder and guest. |
| `src/hashbox/build/signing.py` | Operator-local Secure Boot key validation and EFI signing. |
| `src/hashbox/source/attestor.py` | Exact Attestor source pin, upstream advisory, verified source fetch and OCI archive identity. |

## Image construction and Gallery publication

The builder receives a bounded, history-free source archive and builds a Guix
Azure Gen2 VHD. The archive filter catches the configured key and common
encodings, but cannot prove that arbitrary source text lacks a split or
transformed copy; the operator must check source before upload. The bounded
unsigned EFI/UKI travels to the operator machine.
Docker parses a read-only copy with a throwaway key. The host checks the
Authenticode digest and final PE bytes against the original; local OpenSSL
signs only the bounded digest content with an owner-only private key. Only
the signed entry and a freshly encoded public certificate return to the builder;
the large VHD stays there. Transfer hashes prove byte identity, while the
operator trusts the builder to produce the intended EFI/UKI. The builder
derives the signed VHD, uploads it as a private Page Blob and downloads it for
a full SHA-256 readback.

The Gallery and image definition use ARM templates. Version publication saves
the Compute REST body and its SHA-256, records
the exact version ID, and sends one `If-None-Match: *` PUT. A bounded GET
readback checks provisioning, tags and Blob identity. Missing UEFI settings
in final GET are inconclusive; an explicitly different certificate fails.
The guest proof is required before completion. An earlier revision of this
publication path completed a live run with guest UEFI db verification.

The temporary Blob role is removed after full Blob verification and before
Gallery publication. A Gallery failure leaves the builder retired; recovery
uses the verified Blob without starting it again. The builder is retained deallocated by default with its Guix store,
disk and public IP. A later run may borrow it after matching the subscription, region, size, SSH key, exact
Azure IDs and ownership tags. It uses a separate workspace and records the
original owner. A local pool lock serializes local runs. Conditional VM-tag
claims coordinate current controllers across separate state directories; the
cloud claim fences startup, SSH-rule changes, temporary Blob grants, retirement
and owner cleanup. A claim is released after verified deallocation and RBAC
cleanup, and is retained after an unresolved interruption. See
[retained builder reuse](builder-reuse.md) and [run recovery](recovery.md).
`--fresh-builder` bypasses reuse; `--delete-builder` creates and removes a
fresh builder.

## CVM lifecycle and guest proof

The first CVM is created in a tagged group from the exact Gallery version. The
operator can choose this group's new name and the first VM name; both are saved
in the run record. Later CVMs get proposed numbered names, their own network
resources and the same Gallery version. Instance list reads Azure, and
instance deletion checks every exact resource ID and tag before removing it.
Azure readback checks `ConfidentialVM`, `VMGuestStateOnly`, vTPM, Secure Boot
and running power. The guest SSH key is matched to Azure serial output; the
guest UEFI db is parsed for the expected X.509 DER SHA-256, with Secure Boot
enabled and a TPM 2.0 device. Cloud-init writes the run ID to persistent guest
state. The Shepherd `hashbox-attestor` service starts the embedded OCI image
after cloud-init and prepares it again in tmpfs after every reboot. The CVM
deployment checks one running `crun` container, the archive SHA-256, manifest
digest and local readiness response, and records that boot's observation.
`attestor status` repeats the Azure, Secure Boot and collector checks on demand.
`group delete` removes the owned CVM group;
`cleanup` removes only exact owned groups, never a borrowed builder. Owner
cleanup refuses while a borrowing run is unfinished. Both refuse a CVM group containing
unowned resources.

## Managed collector and example workload

The selected OCI hello source is in `services/oci-hello/`. Its existing
`toolchain/oci/` scripts verify an OCI archive and launch static `crun` on
guest loopback. A pinned SSH tunnel can reach the service. OCI has no CLI route
or reboot restart policy in this demo.

`ATTESTOR_LOCK.json` pins Attestor's Git commit and source-file digests;
the pinned source's `deploy/oci/Dockerfile` and `.dockerignore` build its OCI
artifact on the native `linux/amd64` Azure builder. Attestor owns that recipe,
system OpenSSL dependencies and dependency attribution. The CLI checks upstream
before a fresh run, builder resume, standalone Attestor build and extra CVM
deployment, but never silently changes the pin. `make image` creates and verifies the OCI
archive before Guix consumes it. The Guix declaration embeds its archive and
metadata, sets IMA boot arguments, mounts `securityfs` in the initrd, makes
the IMA log readable and grants the operator account TPM device access. The
upstream runtime stage checks shared libraries before embedding. The managed
collector runs with rootless `crun` on guest loopback and recreates its bundle
in guest tmpfs after reboot. Its sole passed-through device is `/dev/tpm0`;
no SEV guest device is required. The private tmpfs certificate directory
supports directory locking and hard-link publication. Direct `crun` execution
does not use Docker's default AppArmor profile. Application workload runtimes
are a separate deployment choice. The TES launchpad applies a Docker runtime
profile;
Funnel's Docker-backed executor is one use case, and Service Info is another
container delivered at launch. Kubernetes variants need their own profiles
and guest proof. The base HashBox image does not select a workload runtime.
An earlier managed image passed a live boot and reboot readback; this source
pin and guest configuration require a new image and their own readback.
HashBox records the collector's exact OCI identity and readiness, not a verifier
verdict. Evidence appraisal and application TLS peer binding belong outside
this repository.
