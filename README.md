# HashBox Preview

HashBox Preview is a checkout-based command-line demo. It builds a signed Guix Gen2
VHD on an Azure **builder**, stages it in a private Page Blob, publishes one
Azure Compute Gallery image version, and boots a Secure Boot Confidential VM
(CVM). More CVMs can be created from that exact version in the same run-owned
CVM resource group. There is no interactive console or web UI. The CLI is
`hashbox`.

## Requirements

Run the controller from a macOS or Linux machine with:

- Python 3.11 or newer, including `venv`;
- [Azure CLI](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli/) (`az`), installed on the host and signed in with `az login`;
- OpenTofu 1.8 or newer; the builder module pins the AzureRM provider in its
  checked-in lock file;
- Git, for cloning this checkout and checking the selected Attestor source;
- OpenSSH client tools: `ssh`, `scp`, `ssh-keygen` and `ssh-keyscan`;
- OpenSSL and Docker for signing a bounded EFI entry in an isolated container;
- outbound HTTPS to Azure, the Azure retail-price API and the OpenTofu provider
  registry, plus SSH access to the builder and CVM public IPs on port 22.
  A cold local signer build also needs HTTPS to Docker Hub (registry, auth and
  layer delivery hosts) and the Ubuntu package repositories used by the pinned
  base image. Offline runs require the completed signer build layer to be
  cached beforehand; caching only the Ubuntu base does not avoid `apt-get update`.

Guix runs on the Ubuntu builder, so the host does not need it. The run also
installs Azure CLI on the builder for Blob transfer; the host still needs its
own Azure CLI session. Docker builds the signer (reusing its local build cache) from a pinned Ubuntu
image and SHA-256-checked `sbsigntool` package. It parses a read-only EFI with a
throwaway key and no network access. The host independently checks the PE
SHA-256 digest before local OpenSSL signs the bounded Authenticode content.
The operator's key is never mounted in Docker;
neither the Guix image nor the Linux kernel is built locally. A local OCI
builder is otherwise needed only if you later build
the separate [hello service](services/oci-hello/README.md). The Azure builder builds Attestor with Docker Buildx
on native `linux/amd64` before building Guix; it needs access to GitHub, the
pinned base images and the Rust package registry. The optional standalone
`attestor build` command needs the same native Docker host.

An active Azure subscription (state `Enabled`) must be accessible to the
signed-in identity. That identity must be allowed to
create and delete resource groups, VMs, disks, networks, storage and Compute
Gallery resources; run ARM deployments; read VM boot diagnostics and invoke VM
Run Command; and create and delete a temporary **Storage Blob Data Contributor**
role assignment on the staging storage account. The resource providers
`Microsoft.Compute`, `Microsoft.Network`, `Microsoft.Storage` and
`Microsoft.Resources` must be registered. The demo creates new image and CVM
groups. A later compatible run can reuse a retained builder group.

Region discovery checks the selected builder and CVM SKUs, subscription
restrictions, family and total regional vCPU quotas, and the regional VM-count
quota. The run checks its
chosen region again and reads current compute prices before creating resources.
[Azure quota and capacity are separate](https://learn.microsoft.com/en-us/azure/virtual-machines/quotas), so
a region reported ready can still reject a deployment.

**This run creates billable Azure resources.** The builder is retained
deallocated by default so the next compatible run can reuse its Guix store.
Its disk and public IP remain billable. `--delete-builder` creates a fresh
builder and removes it after the staged Blob is verified, before Gallery
publication; `--fresh-builder` creates a new
retained builder. The image and CVM groups remain until explicit cleanup. Each
extra instance adds a VM, disk, public IP and network resources. Disks,
public IPs, Blob storage, Gallery replicas and transfer can add to the VM
prices shown before the first resource is created.

## Set up the CLI

Clone the repository and prepare a virtual environment:

```sh
git clone https://github.com/jandigitrust/hashbox.git
cd hashbox
./bin/setup-venv
.venv/bin/hashbox --help
```

The setup script creates ignored `.venv/` and a checkout launcher using its
Python interpreter. It needs no package download or Azure access; `make setup`
does the same.
The CLI has no third-party Python runtime dependencies. If your `python3` is
too old, set `HASHBOX_PYTHON` to a Python 3.11+ executable before setup.
The repository also has standard `pyproject.toml` metadata, so
`.venv/bin/python -m pip install -e .` is available when Python package build
dependencies can be downloaded.

The checkout launcher `bin/hashbox` also works without installation. Both
checkout launchers find the project from their own path. If you use a
`pip`-installed command from outside the checkout, set `HASHBOX_PROJECT_ROOT`
to its absolute path. All forms use the same CLI and local run records.

## Select the Azure subscription and profile

Sign in with Azure CLI and check access to the subscription you will put in
the profile:

```sh
az version
az login
az account show --subscription YOUR_SUBSCRIPTION_UUID \
  --query '{name:name,id:id,state:state}' --output table
```

Create an owner-only profile and SSH key. The key stays outside the checkout;
the private key must be unencrypted because the CLI uses noninteractive SSH.
The commands below keep an existing key pair and profile. If only one file in
the key pair exists, choose another basename and update
`access.ssh_public_key` in the profile.

```sh
umask 077
mkdir -p "$HOME/.ssh" .local/profiles
chmod 700 "$HOME/.ssh" .local/profiles
if [ ! -e "$HOME/.ssh/hashbox-demo" ] && [ ! -e "$HOME/.ssh/hashbox-demo.pub" ]; then
  ssh-keygen -t ed25519 -N '' -f "$HOME/.ssh/hashbox-demo"
fi
if [ ! -e .local/profiles/dev.toml ]; then
  cp examples/dev.toml .local/profiles/dev.toml
fi
chmod 600 "$HOME/.ssh/hashbox-demo" .local/profiles/dev.toml
```

Create a separate Secure Boot signing identity on your local machine. Keep
`db.key` outside the checkout. The archive filter rejects the configured key
and common encodings, but cannot detect arbitrary split or transformed copies.
Before each run, check that the source contains no private-key material: source
files are uploaded to the Azure builder. Keep the same identity for later runs
if you want them to use the same certificate.

```sh
umask 077
mkdir -p "$HOME/.config/hashbox/secure-boot"
chmod 700 "$HOME/.config/hashbox/secure-boot"
if [ -e "$HOME/.config/hashbox/secure-boot/db.key" ] ||
   [ -e "$HOME/.config/hashbox/secure-boot/db.pem" ] ||
   [ -L "$HOME/.config/hashbox/secure-boot/db.key" ] ||
   [ -L "$HOME/.config/hashbox/secure-boot/db.pem" ]; then
  if [ ! -f "$HOME/.config/hashbox/secure-boot/db.key" ] ||
     [ ! -f "$HOME/.config/hashbox/secure-boot/db.pem" ] ||
     [ -L "$HOME/.config/hashbox/secure-boot/db.key" ] ||
     [ -L "$HOME/.config/hashbox/secure-boot/db.pem" ]; then
    echo 'Secure Boot key/certificate pair is incomplete; inspect it before retrying.' >&2
    exit 1
  fi
else
  openssl req -new -x509 -newkey rsa:3072 -sha256 -noenc \
    -keyout "$HOME/.config/hashbox/secure-boot/db.key" \
    -out "$HOME/.config/hashbox/secure-boot/db.pem" \
    -days 3650 -subj '/CN=HashBox Secure Boot'
fi
chmod 600 "$HOME/.config/hashbox/secure-boot/db.key"
```

The signing key must have no read grants to other users. On macOS the CLI
also rejects extended ACL entries, which `chmod 600` may leave in place;
inspect an existing key with `ls -le` before using it.

Edit `.local/profiles/dev.toml`:

| Field | What to enter |
| --- | --- |
| `subscription_id` | The UUID checked with `az account show --subscription`; this is the subscription the demo uses. |
| `location` | Default Azure region if `run --region` is omitted. |
| `build.vm_size` | An available Ubuntu builder VM size for `regions` and direct API calls; the example uses the small `Standard_D8ds_v5`. `run` prompts for a size or takes `--builder-size`. |
| `build.source_image_version` | `auto` resolves and records an exact Ubuntu 24.04 image version before creation; an explicit version also works. |
| `deployment.vm_size` | A Confidential VM size available in the region. |
| `access.ssh_public_key` | Path to the `.pub` file; the matching owner-only private key must be beside it without `.pub`. |
| `access.ssh_source` | Your current public IPv4 address with `/32`, for example `203.0.113.10/32`. You can check the address with `curl -4 https://api.ipify.org`. |
| `secure_boot.private_key` | `~/` or absolute path to your owner-only local signing key outside the checkout. |
| `secure_boot.certificate` | Path to the matching local PEM certificate; its public DER form is enrolled in the Gallery UEFI `db`. |

The sample VM sizes are illustrative; Azure availability and quota are checked
for the selected subscription. The profile file must be owned by the operator
and readable only by that user (`0600`). The profile holds no Azure password or
private key. The controller uses the Azure CLI session; OpenTofu must also be
authenticated to this subscription, without conflicting Azure credential
environment variables. `--profile dev` loads `.local/profiles/dev.toml`;
another name loads the correspondingly named
file. `HASHBOX_DEMO_PROFILE_FILE` can point to an owner-only profile elsewhere,
but its `name` must still match `--profile`. The profile's subscription ID is
authoritative: the controller passes it explicitly to Azure CLI and OpenTofu
and checks that the signed-in identity can read it. Azure CLI's default
subscription may differ. Use `az account set --subscription ...` only if you
also want your manual Azure CLI commands to default to this subscription.

## Find and choose a region

```sh
.venv/bin/hashbox regions --profile dev
```

`regions` is read-only. It scans the subscription's physical customer regions
for the exact CVM and builder sizes in the profile, CVM capability, SKU
restrictions, and remaining regional, VM-family and VM-count quotas. The table
shows why a region is blocked and marks candidates `ready`; `--json` includes every
scanned region. Use `regions --builder-size Standard_D32s_v5` when planning
to select the faster builder on `run`; otherwise the scan uses the profile
size. `HASHBOX_DEMO_BUILDER_SIZE` also selects a size for both commands
unless a CLI flag is provided. Choose a `ready` region for `run --region`;
the run repeats the check for its selected size before creating anything in Azure.

`--region` overrides the profile's default for this run. The builder, staging
Blob, Gallery and image version, and CVM all use the chosen region. The saved
run region is used if a builder resume is needed. A later run automatically
selects the newest deallocated builder with matching subscription, region,
size and SSH public key, then verifies its exact Azure identity and ownership.
Each run has a separate remote workspace and shares the Guix store. If no
saved builder is usable, a new builder is created after the quota check.

If the builder still exists in Azure but its old local run state is unavailable,
select its group explicitly:

```sh
.venv/bin/hashbox run --profile dev --region REGION \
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

## Run and clean up

```sh
.venv/bin/hashbox run --profile dev --region REGION
.venv/bin/hashbox list
.venv/bin/hashbox instance list RUN_ID
.venv/bin/hashbox instance create RUN_ID
.venv/bin/hashbox instance delete RUN_ID INSTANCE_NAME
.venv/bin/hashbox group delete RUN_ID
.venv/bin/hashbox status RUN_ID
.venv/bin/hashbox attestor status RUN_ID
.venv/bin/hashbox cleanup RUN_ID
```

Without an explicit size, `run` lists the builder options and waits for
confirmation; Enter selects the small `Standard_D8ds_v5`, and option 2
selects `Standard_D32s_v5`. Use `--builder-size Standard_D32s_v5` to
select it without a prompt. A run with closed standard input stops before
creating Azure resources. The existing `HASHBOX_DEMO_BUILDER_SIZE`
environment variable also selects a size without prompting; an explicit flag
takes precedence. The selection is saved so
`resume` uses the same size even if the profile has a different one.
The displayed estimate covers only a cold Guix image build. D32s has one
measured cold build; the D8ds range is an unmeasured extrapolation. Reusing
a warm Guix store can be much faster. See the [sizing evidence](docs/builder-sizing.md).

`run` proposes `hbx-demo-RUN_ID-cvm-rg` for the CVM group and
`hbx-demo-RUN_ID_PREFIX` for the first instance. Set `--group NAME` and
`--name NAME` on `run` to choose other names. Names use lowercase letters,
digits and hyphens. The CVM group must be new; the demo never adopts an
existing group. The selected names, exact group IDs and later instance names
are saved in `.local/demo-runs/RUN_ID/run.json` before Azure effects. Builder
and image groups receive separate generated names. `run` displays the run ID,
names and compute prices before creating the builder. Local records and request
bodies go under `.local/demo-runs/` and are excluded from source archives. The
run transfers only the bounded unsigned EFI/UKI from builder to operator,
checks its digest and signs its bounded Authenticode content locally,
verifies the final entry against the original, returns it with the public
certificate, then derives
the signed VHD on builder. The signing command uses the key file only locally;
source files are uploaded to the builder, so the operator must ensure they do
not contain the key in plain, encoded, split or transformed form.
The archive accepts bounded binary assets while checking known raw and encoded
forms of the configured key. The local Docker signer is built from an isolated
context populated from the saved source archive, including after `resume`.
Only a freshly encoded public certificate is uploaded, even if the local PEM
file contains other blocks. The builder is trusted to produce the intended
EFI/UKI in this path. Transfer
hashes and a local signature do not independently prove its build provenance;
an independently reproduced EFI/UKI or authenticated build attestation would
be required to defend against a compromised builder.
It verifies the staged Blob byte-for-byte and publishes an exact Gallery version with one conditional
REST PUT, deploys the CVM, and finishes only after Azure configuration and the
guest Secure Boot, UEFI db and TPM checks pass. The image build includes the
pinned Attestor OCI artifact and IMA configuration. Shepherd starts that
collector on each guest boot; `run` also checks its running OCI identity,
archive SHA-256, manifest digest and local readiness before completion.
Readiness is not an attestation result.

`list` shows locally recorded runs and counts their current Azure CVMs;
`instance list RUN_ID` shows the count, names, power states and addresses in
one owned group. An unreachable group is reported as unknown, not counted as
zero. `instance create RUN_ID` proposes the next name, such as
`hbx-demo-RUN_ID_PREFIX-2`; `--name NAME` overrides it. It rechecks the saved
source and Gallery identities, current CVM quota and price, then creates and
guest-verifies one CVM without rebuilding the image. Run these commands
sequentially; creating more VMs increases cost.
`resume RUN_ID` recovers the saved deployment and guest proof for the pending
additional VM. If the operator's IPv4 `/32` changed, it validates the saved
request with its original CIDR and updates only that VM's owned SSH rule.
It also continues a locally reserved additional VM before its first Azure write.
An uncertain SSH rule update is read back and is never sent again blindly;
unexpected ingress rules stop recovery for inspection.
An older Gallery image without the managed Attestor service needs a fresh run
before it can be used for new instances through this CLI.

`instance delete` checks exact IDs and ownership tags before removing that
VM, its disk and its network resources. `group delete` removes the whole owned
CVM group and all its instances, leaving the image group for `cleanup`. A new
full run is needed to create a new CVM group after `group delete`.
`cleanup` removes the groups owned by the run, including the Gallery and
staging storage. It never deletes a borrowed builder; cleanup of its owner
waits until unfinished borrowing runs complete or are cleaned up. Both group
deletion commands refuse a CVM group containing
resources without this run's ownership tags.

If the builder build outlives the SSH connection, use
`.venv/bin/hashbox resume RUN_ID` after inspecting `status`. Resume is
limited to saved builder, signing, image staging, Blob, Gallery publication
and CVM deployment phases. It checks ownership before starting a deallocated builder and verifies
the saved source. A missing build restarts only when no VHD exists. An
uncertain Blob upload is read back in full; an uncertain Gallery PUT is never
repeated. Image group, staging deployment, Blob role and Gallery recovery
check exact IDs, ownership and saved request bodies before continuing. An
unconfirmed or incomplete resource is not blindly overwritten: inspect
`status`, use `cleanup` for the owned groups, then start a fresh run. A
submitted start, deallocate or delete is not resent while its result remains
unconfirmed. The builder's temporary Blob grant is removed and its VM is
deallocated or deleted after full Blob readback, before Gallery publication.
If local resume admission fails for a current-format run, the controller checks
the Azure subscription and exact resource ownership, attempts to revoke its
temporary builder Blob grant, then attempts to deallocate the builder VM and CVM.
A legacy run without the local signer or saved certificate
identity is rejected without Azure access. If ownership, grant revocation or
deallocation cannot be confirmed, use `status` and explicit cleanup; the grant
or a VM may remain active.
Resume can finish a confirmed retirement and Gallery setup without restarting
the builder. It can also retire a builder whose Blob grant was revoked after
the full Blob readback. A failed run revokes its temporary Blob grant. If that
happens before the Blob is fully verified, clean up that run and start a new one;
cleanup removes that run's builder group along with its other owned groups.
If Gallery publication fails after the verified Blob, the builder stays retired;
resume continues publication from the saved Blob identity. An interrupted
initial source capture can be resumed before any Azure write; the source is
screened again and a differing prior archive is preserved locally.
Resume rejects unsupported saved source or certificate identity using local
checks before contacting Azure. Once the signed VHD is ready, later recovery
checks the public certificate against the saved digest without opening the
private signing key. The profile may omit the private key for these later
phases while retaining the public certificate; its saved identity is still
checked if the certificate has since expired. Resume also reads back an
interrupted builder startup before transferring the saved source again.
An interrupted local signing step rechecks the source and builder
identity before replacing only that run's temporary signing files.
Resume rejects source archives from before operator-local signing before
starting the builder or changing Azure resources. If the service marker is
missing but its script exists in the original verified archive, resume restores
the digest from those exact archived bytes.
If your public IPv4 changed, set `HASHBOX_DEMO_SSH_SOURCE_CIDR` to the new
`/32` before resuming; the resume path refreshes the owned builder SSH rule.
`status` reads the saved run and current Azure resources. Keep Azure CLI access
to the recorded subscription for deletion and cleanup.

An earlier managed Attestor image completed a live build, guest boot and
reboot check. The updated Attestor pin and guest configuration need a fresh
Guix image and CVM boot/reboot check. The earlier source archive and observations
remain in their owner-only run record. See [PLAN.md](PLAN.md) for the workflow and
[docs/architecture.md](docs/architecture.md) for module ownership. The OCI
hello service is a separate manual step; it has no demo CLI command.

## Attestor source and service

This checkout pins the unreleased Attestor `0.2.0` source by Git commit and
checks its Git tree, Cargo manifest, lockfile and licence before an optional
OCI build. No prebuilt Attestor package or mutable Git branch is used as the
build input. Inspect the selected source in [ATTESTOR_LOCK.json](ATTESTOR_LOCK.json).
The build uses `deploy/oci/Dockerfile` and `.dockerignore` from that verified
Attestor checkout, following its [OCI contract](https://github.com/jandigitrust/attestor/tree/main/deploy/oci).
HashBox does not maintain a separate collector Dockerfile. The upstream recipe
supplies system OpenSSL, TPM libraries and dependency attribution in the image.

```sh
.venv/bin/hashbox attestor check
.venv/bin/hashbox attestor status RUN_ID
.venv/bin/hashbox attestor build --fetch-only
.venv/bin/hashbox attestor build
```

`check` compares the selected commit with upstream `main`. Fresh `run`,
builder `resume`, `instance create` and `attestor build` also make this
read-only check before Azure effects. If upstream differs, the CLI prints the
new commit and offers
`hashbox attestor upgrade`; that explicit command advances the source lock to
a verified descendant. Rebuild the OCI artifact after an upgrade. An
unavailable GitHub check leaves the existing pin selected and prints a warning.
An upgrade does not replace the source archive captured by a saved run; use
a fresh run to build an image with the new collector.

`build` needs native `linux/amd64` Docker because this demo does not use QEMU.
It saves a no-replace OCI archive and its source, archive, manifest, config and
layer digests under ignored `.local/attestor/`. A normal fresh run does this
on the Azure builder, then places the exact OCI archive and metadata in the
Guix image. The guest declaration enables IMA, mounts `securityfs` in the
initrd, makes its measurement log readable, and grants `hashbox` access to
TPM devices. Cloud-init supplies the run ID; Shepherd prepares the OCI bundle
in guest tmpfs and starts Attestor with `crun` after cloud-init. It does this
again after reboot. The collector listens only on guest `127.0.0.1:18001`.
The bundle passes only `/dev/tpm0`; the Azure SNP/HCL report is read through
the vTPM, so `/dev/sev-guest` may be absent. Activation grants read access to
the exact IMA path used by the collector. Each preparation creates a private
certificate directory in guest tmpfs, which supports the directory lock and
hard links required by Attestor initialization. Its certificate identity is
recreated after a guest reboot or service restart.
The Guix launcher uses `crun` directly and does not apply Docker's default
AppArmor profile or require Docker-specific AppArmor options.

`run` and `instance create` wait for the collector's local HEAD response,
check one running `crun` container, hash the embedded OCI archive and match
its metadata to the builder-verified manifest digest. They save the digest,
container identity and guest boot ID in the owner-only run record. After a
reboot, repeat that readback with `hashbox attestor status RUN_ID`; use
`--name VM_NAME` for an additional instance. This command verifies the live
Azure CVM and Secure Boot configuration before checking the guest. Plain
`hashbox status` displays the saved Attestor readback and does not itself
reconnect to the guest. The service log is `/var/log/hashbox-attestor.log`.
The service execs a Python supervisor under Shepherd's PID and process group.
A per-run lock prevents concurrent supervisors. After an unexpected supervisor
exit, startup tears down that run's stale collector before launching another.
Failed teardown retains runtime state and prevents a replacement from starting;
after resolving the runtime failure, restart the Shepherd service to retry.
The final successful guest proof and run completion share one state checkpoint.

A prior run verified managed Attestor startup on first boot and after one Azure
restart. The updated source pin and guest setup require their own guest proof.
The collector exposes challenge-bound evidence on guest loopback. HashBox
checks deployment identity and readiness. `hashbox measurements export RUN_ID
--output /private/measurements.json` additionally collects a fresh, unappraised
observation for transfer to Sanctio and a publisher's reference registry.
Sanctio authenticates the observation, explicitly approves/signs a CoRIM and
publishes it to Tabula. Tabula provides activation and CoSERV reference
retrieval. See the [commands and exchange contract](docs/measurements.md).
Reference approval, evidence appraisal and application TLS peer authentication
belong to the publisher, independent verifier and consuming application.

Run `make check-measurements` after CLI setup to check export boundaries without
Azure access or TPM hardware.
Run `PYTHONPATH=src .venv/bin/python -m unittest discover -s tests -v` to include
the explicit builder-reuse admission checks.

## License

HashBox Preview is distributed under [GPL-2.0-or-later](LICENSE).
