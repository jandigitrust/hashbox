# Export measurements for a reference registry

After a completed run, collect an observation from its running CVM:

```sh
.venv/bin/hashbox measurements export RUN_ID --output /private/measurements.json
# Select another instance from the same run with --name VM_NAME.
```

Run from the prepared HashBox checkout with the original owner-only run state,
Azure CLI session, SSH key and pinned guest host key. This command reads Azure
and the guest; it creates no cloud resources. It repeats the live identity,
Secure Boot, vTPM, embedded OCI digest and readiness checks used by
`attestor status`. It then generates a random 32-byte nonce on the controller,
requests `/tee-report` over pinned SSH to guest loopback and checks that the
guest boot ID did not change. The report itself is not appraised by HashBox.

The output must be absent. Publication uses a temporary mode-0600 file and a
no-clobber link. A failed collection creates no bundle. Keep this artifact
private: it includes host evidence and deployment identifiers. The printed
receipt contains only the output path, bundle digest, run and instance names,
and `assessment: unappraised`.

Take this file to Sanctio. Its `prepare` command requires a separately trusted
platform policy and authenticates evidence using Confido. It produces a
candidate, not software approval. A publisher reviews the candidate and
explicitly signs and commits reference values into their own registry.
Consumers separately authorize that publisher and enroll an immutable commit.
HashBox does not need registry credentials or a publisher signing key.

## Exchange contract v1

`hashbox.measurements/v1` is UTF-8 JSON. All fields below are required; only
`guest.guix_system` may be null. The profile is `azure-snp-vtpm-ima/1` and
assessment is always `unappraised`. A different schema is required to change
these meanings. Reject duplicate keys and unknown schema/profile versions.

| Object | Fields and representation |
| --- | --- |
| Root | `schema`, `profile`, `assessment`, `context`, `deployment`, `guest`, `report` |
| `context` | `nonce_base64` (standard base64, 32 bytes); `requested_at`, `completed_at` (integer Unix seconds); `elapsed_milliseconds` (monotonic duration) |
| `deployment` | `run_id` (16 lowercase hex), `instance_name`, `vm_id`, `image_version_id`, `source_archive_sha256`, `vhd_sha256`, `uefi_db_certificate_sha256`, `attestor` |
| `deployment.attestor` | `commit`, `tree` (40 lowercase hex); `archive_sha256` (64 lowercase hex); `manifest_digest` (`sha256:` plus 64 lowercase hex) |
| `guest` | `boot_id`, `kernel_release`, `os`, `guix_system`, `kernel_package`; strings at most 512 UTF-8 bytes; Guix system, when present, is an absolute `/gnu/store/` path |
| `report` | `encoding: base64`, `sha256` (64 lowercase hex over the original bytes), `data` (standard base64 of the exact Attestor HTTP response body) |

All other SHA-256 values are 64 lowercase hex. Resource IDs begin with
`/subscriptions/`. The collection transport is bounded to 6 MiB and 60 seconds;
the decoded report to 4 MiB; the transferable bundle to 8 MiB in Sanctio.
Collection elapsed time cannot exceed 120 seconds; the wall-clock interval
must be ordered and at most 121 seconds. Controller times are collection
metadata, not a hardware timestamp or proof of freshness to a later recipient.
The challenge proves report/context consistency when the evidence is checked.
A relying party requiring its own freshness must issue its own live challenge.

## Decision: observation and approval are separate

Status: implemented, experimental. The exporter uses one bounded JSON artifact
with a base64 report instead of an extracted archive. This preserves original
bytes, supports offline transfer and avoids archive traversal. Base64 increases
size, so collection and ingestion have explicit limits.

The publisher verifies the SNP certificate chain and signature, platform pins,
vTPM quote, nonce/certificate binding and IMA/PCR consistency through Confido.
Matching an IMA reference derived from that same report establishes consistency;
it cannot establish that the measured software is acceptable. Signing remains
an explicit publisher action, and consumers choose authorized publishers.

The deployment receipt records what the controller and guest observed. Its
source, VHD, OCI and Secure Boot certificate hashes are useful provenance, but
this profile does not cryptographically bind all those claims to SNP evidence.
The existing reference covers `boot_aggregate` and `kernel_modules`. It does
not establish application or OCI contents. Nonces, generated Attestor TLS
certificates and VM identifiers must not become reusable baseline values.

When report bytes, nonce, candidate or signed manifest are changed, ingestion
must fail before creating an approved policy or registry commit. When the VM
reboots during collection, export must fail before publishing its output.
Checks exercise these boundaries with synthetic failure cases and separately
with local real TPM evidence. A fresh Guix Azure boot/reboot is a separate
deployment check; local evidence collection does not establish it.
