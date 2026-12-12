# HashBox Preview

HashBox is a checkout-based command-line demo that builds a signed Guix Gen2
VHD on an Azure builder, publishes an exact Azure Compute Gallery image
version, and boots one or more Secure Boot Confidential VMs (CVMs). The
controller is the `hashbox` command; there is no web UI.

**Preview status:** the current source revision has not completed a fresh
end-to-end live run. This is not a production security claim. Historical
qualification is recorded with its source revision in
[the dated result](docs/qualification-2026-12-03.md).

## What a run does

```text
checkout source → Azure builder (Guix + unsigned EFI/UKI)
                → operator host (sign EFI with local key)
                → Azure builder (signed VHD) → private Page Blob
                → Compute Gallery → Secure Boot CVM
```

The builder produces the unsigned EFI/UKI; the operator signs it locally, and
the builder derives the signed VHD. HashBox checks the deployed CVM's
configuration, guest Secure Boot, TPM and managed Attestor readiness. Collector
readiness is not evidence appraisal. See the [architecture](docs/architecture.md)
and [security boundary](SECURITY.md).

## Quick start

You need macOS or Linux, Python 3.11+, pipx, Azure CLI, OpenTofu 1.8+, Git,
OpenSSH, OpenSSL, Docker, an enabled Azure subscription and the permissions in
the [operator guide](docs/operator-guide.md#requirements). Install
[pipx](https://pipx.pypa.io/) and ensure its application directory is on
`PATH`. From the checkout:

```sh
git clone https://github.com/jandigitrust/hashbox.git
cd hashbox
pipx install --editable .
az login
./bin/init-demo
```

The bootstrap creates an owner-only `dev` profile, SSH key pair and Secure
Boot signing identity if they are absent. In a terminal it proposes the
selected Azure subscription and a detected public SSH source; confirm both.
Run `hashbox setup --profile dev` to fill remaining placeholders or edit
`.local/profiles/dev.toml` manually. Keep the signing key outside the
checkout and inspect the source for key material before a run. The
[setup procedure](docs/operator-guide.md#prepare-azure-access-and-local-files)
explains the fields and checks.

**A run creates billable Azure resources.** Sign in and choose a region before
creating any:

```sh
hashbox regions --profile dev
hashbox run --profile dev --region REGION
```

`run` asks for a builder size, with `Standard_D8ds_v5` selected by
Enter; `--builder-size` selects one without a prompt. After selection, the CLI
shows a cold Guix image time guide where measured. The small builder is awaiting
its first cold timing; see [builder sizing](docs/builder-sizing.md). Save the
printed run ID.

Each CLI invocation writes an owner-only JSONL journal under `.local/logs/`
(ignored by Git). It records cloud operation names, outcomes and elapsed times,
run phases, and total duration without command arguments or response bodies.
The completed journal path is printed by the CLI. Use `hashbox timings` to see
recent run durations and the builder image/VHD stage; see the
[operator guide](docs/operator-guide.md#operation-timings).

Cloud commands show elapsed progress in a terminal. During the image build,
the latest builder lines appear in a bounded view and the received stream is
saved under the ignored `.local/` directory. See [builder progress](docs/builder-progress.md).

Before SSH work, the CLI compares the profile's `/32` with the observed public
IP and offers to sync the profile and exact owned Azure SSH rules if it changed.
Use `hashbox access sync --profile dev` to do this separately for retained
builders and existing CVMs. Confirm that the observed HTTPS IP is also your SSH
egress IP; see the [operator guide](docs/operator-guide.md#ssh-source-changes).

Inspect status and explicitly delete run-owned resources when finished:

```sh
hashbox status RUN_ID
hashbox cleanup RUN_ID
```

A retained builder, its disk and public IP remain billable until cleanup.
The [operator guide](docs/operator-guide.md) covers costs, additional CVMs
and cleanup behavior; [recovery](docs/recovery.md) covers interruptions.

## Documentation

- [Operator guide](docs/operator-guide.md): prerequisites, installation,
  Azure profile, region selection, run and cleanup.
- [Retained builder reuse](docs/builder-reuse.md) and
  [run recovery](docs/recovery.md): exact ownership and interruption paths.
- [Managed Attestor](docs/attestor.md) and
  [measurement export](docs/measurements.md): guest collector and reference
  handoff; exported observations are unappraised.
- [Architecture](docs/architecture.md), [builder sizing](docs/builder-sizing.md)
  and [documentation index](docs/README.md): design and navigation.
- [Project plan](PLAN.md), [ARM template history](ARM_TEMPLATE_CHANGELOG.md)
  and [dated qualification](docs/qualification-2026-12-03.md): design and
  historical records, not current-run acceptance.

For development and change checks, see [CONTRIBUTING.md](CONTRIBUTING.md).
HashBox Preview is licensed under [GPL-2.0-or-later](LICENSE).
