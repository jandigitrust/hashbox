# Managed Attestor source and service

A fresh HashBox run builds the pinned Attestor OCI archive on the Azure
builder and embeds it in the Guix image. This page covers the source pin,
guest service and readback. The [operator guide](operator-guide.md) covers
the Azure run; [measurement export](measurements.md) covers unappraised
observations and reference handoff.

## Source pin and OCI artifact

This checkout pins the unreleased Attestor `0.2.0` source by Git commit and
checks its Git tree, Cargo manifest, lockfile and licence before an optional
OCI build. No prebuilt Attestor package or mutable Git branch is used as the
build input. Inspect the selected source in [ATTESTOR_LOCK.json](../ATTESTOR_LOCK.json).
The build uses `deploy/oci/Dockerfile` and `.dockerignore` from that verified
Attestor checkout, following its [OCI contract](https://github.com/jandigitrust/attestor/tree/main/deploy/oci).
HashBox does not maintain a separate collector Dockerfile. The upstream recipe
supplies system OpenSSL, TPM libraries and dependency attribution in the image.

```sh
hashbox attestor check
hashbox attestor status RUN_ID
hashbox attestor build --fetch-only
hashbox attestor build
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

## Guest readback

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

## Evidence boundary and checks

A prior run verified managed Attestor startup on first boot and after one Azure
restart. The updated source pin and guest setup require their own guest proof.
The collector exposes challenge-bound evidence on guest loopback. HashBox
checks deployment identity and readiness. `hashbox measurements export RUN_ID --output /private/measurements.json` additionally collects a fresh, unappraised
observation for transfer to Sanctio and a publisher's reference registry.
Sanctio authenticates the observation, explicitly approves/signs a CoRIM and
publishes it to Tabula. Tabula provides activation and CoSERV reference
retrieval. See the [commands and exchange contract](measurements.md).
Reference approval, evidence appraisal and application TLS peer authentication
belong to the publisher, independent verifier and consuming application.

After `./bin/setup-venv`, run `make check-measurements` to check export
boundaries without Azure access or TPM hardware. See [Contributing](../CONTRIBUTING.md)
for the full unit test command.
