# Operate HashBox Preview

Run these commands from the repository checkout. The installed `hashbox`
command reads the checkout's project files and writes owner-only run state
under `.local/`. Set `HASHBOX_PROJECT_ROOT` to the checkout's absolute
path when invoking it elsewhere. Read the [security boundary](../SECURITY.md)
before uploading source to a builder.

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

Guix and the Linux kernel build on the Azure builder, which also builds the
pinned Attestor OCI image with native Docker Buildx. The operator host uses
Docker and OpenSSL only for bounded EFI signing; it does not build the VHD
locally. The builder needs outbound access to GitHub, pinned base images and
the Rust package registry. The optional standalone Attestor build also
requires native linux/amd64 Docker. See the [architecture](architecture.md)
and [security boundary](../SECURITY.md) for the trust flow.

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

For the normal install, also install [pipx](https://pipx.pypa.io/) and ensure
its application directory is on `PATH`.

## Install the CLI

From the checkout, install the Python command in pipx's isolated environment:

```sh
pipx install --editable .
hashbox --help
```

The editable install keeps the command on the checked-out source revision.
Use a Python 3.11+ interpreter for pipx; if its default Python is older, pass
`--python /absolute/path/to/python3.11-or-newer`. Installation may fetch
the Python build backend. After a metadata or interpreter change, reinstall
the pipx environment. The demo still uses checkout files and does not ship a
standalone image-building wheel.

For a local environment without pipx, use `./bin/setup-venv`, activate
`.venv/bin/activate`, then run `hashbox --help`. This setup needs no
package download. If the selected `python3` is older than 3.11, set
`HASHBOX_PYTHON` before running the setup script.

## Prepare Azure access and local files

Prepare the local files, then sign in to the subscription named in the profile:

```sh
az version
az login
./bin/init-demo
az account show --subscription YOUR_SUBSCRIPTION_UUID \
  --query '{name:name,id:id,state:state}' --output table
```

`init-demo` creates `.local/profiles/dev.toml`,
`~/.ssh/hashbox-demo` and `~/.config/hashbox/secure-boot/db.key`
with its matching certificate when absent. It never overwrites existing
files. It stops on a partial key pair or symbolic link so the operator can
inspect it. Existing key and profile files are left intact, with private-file
modes set to `0600`; the CLI later checks ownership, key pairing and
certificate validity. The private SSH key must be unencrypted because the
CLI uses noninteractive SSH. On macOS, a signing key with extended ACL grants
is rejected even after `chmod 600`; inspect it with `ls -le`. On macOS,
`init-demo` rejects an SSH directory or private SSH key with an extended ACL,
and the CLI rejects that private key even if its mode bits are `0600`. The
initializer also rejects ACLs on the profile or its private directories; the
CLI repeats the profile-file ACL check when loading it.

Only one `init-demo` can run for a home directory at a time. If profile copying
fails, the final profile remains absent, so rerun the command. If a
process is forcibly killed and the setup lock remains, verify that no setup
is running before removing `~/.config/hashbox/.init-demo.lock`.
The signing key and certificate are generated in a private directory and
published together. On macOS the generated key is stripped of inherited ACLs
before publication. An existing signing directory with unrelated files but no
identity must be inspected before setup can continue.

In a terminal, `init-demo` runs the local `hashbox setup --profile dev` step.
It proposes the selected subscription from Azure CLI and the public IPv4 seen
by a direct HTTPS request, and writes either value only after confirmation.
If discovery is unavailable or a value is declined, edit the profile or rerun
`hashbox setup --profile dev`. A noninteractive initialization leaves the
placeholders for an explicit later setup. Existing valid values are preserved;
use `hashbox access sync --profile dev` to change an established SSH source.

The Secure Boot key stays outside the checkout. Source files are uploaded
to Azure; the archive filter rejects the configured key and common
encodings but cannot recognize every transformed or split copy. Inspect the
source before each run. Keep the same signing identity for later runs if
they must use the same certificate.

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
hashbox regions --profile dev
```

`regions` is read-only and only needs a valid subscription and VM sizes in the
owner-only profile; SSH keys and `access.ssh_source` can be configured later.
It scans the subscription's physical customer regions
for the exact CVM and builder sizes in the profile, CVM capability, SKU
restrictions, and remaining regional, VM-family and VM-count quotas. The table
shows why a region is blocked and marks candidates `ready`; `--json` includes every
scanned region. Use `regions --builder-size Standard_D32s_v5` when planning
to select the faster builder on `run`; otherwise the scan uses the profile
size. `HASHBOX_DEMO_BUILDER_SIZE` also selects a size for both commands
unless a CLI flag is provided. Choose a `ready` region for `run --region`;
the run repeats the check for its selected size before creating anything in Azure.

### SSH source changes

`run`, `resume`, `instance create`, `attestor status` and measurement export
check the configured SSH `/32` against the public IP seen by direct HTTPS before
using SSH. If the address differs, the CLI offers to sync it. Check that HTTPS
and SSH use the same route, especially with a VPN or proxy. If they do not,
set an explicit `/32` with `hashbox access sync --profile dev --ssh-source
ADDRESS/32`. For a single run with a deliberate environment override, use
`HASHBOX_DEMO_SSH_SOURCE_CIDR=ADDRESS/32`; this skips automatic IP discovery.

`hashbox access sync --profile dev` first reads the saved runs and exact owned
Azure NSGs, then shows each proposed change and asks for confirmation. It
reconciles a retained deallocated builder under its claim and the verified CVMs
in completed runs, checking each result. It writes the local profile last. If
the command is interrupted, rerun it to reconcile its saved checkpoints; an
unfinished run updates its own SSH rule when resumed. It will not change an
unowned NSG or widen access to a range larger than one IPv4 address. The
command needs permission to update NSG rules; it creates no new VM.

The public IP can change while Azure creates the builder. The CLI checks it
again immediately before the first builder SSH connection. If the check finds
a change, the run stops and deallocates the builder. To recover the same run:

```sh
hashbox access sync --profile dev
hashbox resume RUN_ID
```

For an unfinished run, `access sync` updates the profile; `resume` verifies
ownership, starts the deallocated builder and updates its exact SSH rule before
connecting. `resume` starts billable compute again. If SSH still times out while
the HTTPS IP matches the profile, check whether VPN, proxy or local network
policy sends or blocks TCP port 22 differently. Supply the actual SSH egress
`/32` with `access sync --ssh-source ADDRESS/32` when it differs from HTTPS.

`--region` overrides the profile's default for this run. The builder, staging
Blob, Gallery and image version, and CVM all use the chosen region. The saved
run region is used if a builder resume is needed. A later run automatically
selects the newest deallocated builder with matching subscription, region,
size and SSH public key, then verifies its exact Azure identity and ownership.
Each run has a separate remote workspace and shares the Guix store. If no
saved builder is usable, a new builder is created after the quota check.

For automatic reuse and explicit selection of a deallocated builder, see
[retained builder reuse](builder-reuse.md).

## Start a run

```sh
hashbox run --profile dev --region REGION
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
a warm Guix store can be much faster. See the [sizing evidence](builder-sizing.md).

### Operation timings

Every `hashbox` command writes an owner-only journal in `.local/logs/` and
prints its path on exit. Git ignores this directory. Each JSONL event has a UTC
timestamp. Cloud operations record a fixed action name, completion status and
elapsed seconds. The journal omits command arguments, environment variables,
Azure responses and error text. It also records run phase transitions and the
elapsed time since the prior phase. A finished `run` or `resume` records both
total command time and run time starting after builder selection.

```sh
hashbox timings
hashbox timings --limit 20
```

`Image/VHD` includes waiting for the detached builder job, VHD verification and
other work in that stage. It is a wall-clock comparison, not an isolated kernel
compile measurement. Interrupted runs keep a partial journal; a later `resume`
gets a new journal. Compare cold runs using the same source and region and note
whether the Guix store was reused. Existing processes started before this CLI
change do not acquire a journal retroactively.

### Live progress

In a terminal, cloud-facing commands show the current phase, active operation
and elapsed time when an operation takes more than five seconds; the view then
updates every 15 seconds. A count appears only when the CLI can confirm
individual steps. For example, `cleanup` counts run-owned groups after Azure
verifies each deletion or absence, and its final message says which groups
were deleted now and which were already absent. There is no reliable overall
percentage for a deployment or kernel build.

While a detached builder image job runs, the CLI shows a small, updating view
of its latest journal lines instead of printing the full build output in the
terminal. It also appends the received stream to the owner-only
`.local/demo-runs/RUN_ID/builder-live.log`, which Git ignores. Redirected output
keeps the file but does not draw the terminal view. A disconnected SSH stream
may leave a gap in this local log; `resume` attaches to the latest journal
lines. New image jobs request verbose Guix logs so kernel compile messages can
appear in the view; the CLI does not derive a percent from them. The separate
systemd unit readback and VHD checks determine whether the
build succeeded. See [builder progress](builder-progress.md) for the display
and reconnect limits.

`run` proposes a fresh CVM group and a name for its first instance.
Use `--group NAME` and `--name NAME` to override them. It saves
selected names and exact resource IDs under `.local/demo-runs/RUN_ID/`
before Azure writes, then displays compute prices before creating the
builder. The run verifies the staged Blob, removes the temporary Blob role
and retires the builder before Gallery publication. It finishes after
Azure configuration, guest Secure Boot, UEFI db, TPM and managed Attestor
readiness checks.

The unsigned EFI/UKI travels to the operator for local signing; the private
key stays there. The builder is trusted to produce the intended EFI/UKI, so
transfer hashes and a local signature do not independently prove its build
provenance. Inspect the source for private-key material before upload. See
the [security boundary](../SECURITY.md) for the exact limitation.

## Inspect and add instances

```sh
hashbox list
hashbox status RUN_ID
hashbox status RUN_ID --json
hashbox attestor status RUN_ID
hashbox instance list RUN_ID
hashbox instance create RUN_ID
```

`status` defaults to a short human summary: the saved checkpoint and last
recorded error, separately from fresh Azure group and VM readbacks. A saved
image-job submission does not prove the remote job is still running. Use
`--json` for the detailed report and scripts; JSON stays on stdout, while
terminal progress and the private operation-log path go to stderr. The
suggested `resume` command is conditional: resume performs its own ownership
and artifact checks and can refuse uncertain effects.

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

## Delete instances and owned groups

```sh
hashbox instance delete RUN_ID INSTANCE_NAME
hashbox group delete RUN_ID
hashbox cleanup RUN_ID
```

`instance delete` checks exact IDs and ownership tags before removing that
VM, its disk and its network resources. `group delete` removes the whole owned
CVM group and all its instances, leaving the image group for `cleanup`. A new
full run is needed to create a new CVM group after `group delete`.
`cleanup` removes the groups owned by the run, including the Gallery and
staging storage. It never deletes a borrowed builder; cleanup of its owner
waits until unfinished borrowing runs complete or are cleaned up. Both group
deletion commands refuse a CVM group containing
resources without this run's ownership tags.

For interrupted runs and uncertain Azure results, follow
[run recovery](recovery.md). For borrowed-builder cleanup, see
[retained builder reuse](builder-reuse.md).

## Verification scope

An earlier managed Attestor image completed a live build, guest boot and
reboot check. The updated Attestor pin and guest configuration need a fresh
Guix image and CVM boot/reboot check. See the [project plan](../PLAN.md),
[architecture](architecture.md) and [dated qualification](qualification-2026-12-03.md).
The OCI hello service is a separate manual step; it has no demo CLI command.
