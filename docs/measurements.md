# Export measurements and publish references in Tabula

## Collect a private observation

After a completed run, collect an observation from its running CVM:

```sh
hashbox measurements export RUN_ID --output /private/measurements.json
# Select another instance from the same run with --name VM_NAME.
```

Run from the prepared HashBox checkout with the original owner-only run state,
Azure CLI session, SSH key and pinned guest host key. This command reads Azure
and the guest; it creates no cloud resources. It repeats the live identity,
Secure Boot, vTPM, embedded OCI digest and readiness checks used by
`attestor status`. It then generates a random 32-byte nonce on the controller,
requests `/tee-report` over pinned SSH to guest loopback and checks that the
guest boot ID did not change through metadata collection. Incomplete HTTP
responses are rejected. The report itself is not appraised by HashBox.

The output must be absent. Publication uses a temporary mode-0600 file and a
no-clobber link. A failed collection creates no bundle. Keep this artifact
private: it includes host evidence and deployment identifiers. The printed
receipt contains only the output path, bundle digest, run and instance names,
and `assessment: unappraised`. The file and output directory are synced before
the success receipt is returned.

Take this file to [Sanctio](https://github.com/teraveri/sanctio).
Its `prepare` command requires a separately trusted platform policy and
authenticates evidence using Confido. It produces a
candidate, not software approval. A publisher reviews the candidate, explicitly
approves and signs a CoRIM with Sanctio, then submits it to the
[Tabula](https://github.com/teraveri/tabula) reference registry.
Submission is inactive; activation is a separate authorized
operation. Consumers retrieve active references through CoSERV and independently
authorize the publisher and platform policy.
HashBox does not need registry credentials or a publisher signing key.

## Interfaces

| Producer | Interface | Consumer | Payload |
| --- | --- | --- | --- |
| Attestor in the CVM | `POST /tee-report` on guest loopback | HashBox over pinned SSH | Challenge-bound Evidentia wire-v1 response |
| HashBox controller | Owner-only `measurements.json` | Sanctio | Original evidence bytes, retained challenge and deployment receipt |
| Sanctio | Tabula Provisioning `submit` | Tabula | Publisher-signed CoMID/CoRIM |
| Sanctio | Tabula Provisioning `activate` / `deactivate` | Tabula | Lifecycle selection of an immutable publication |
| Tabula | CoSERV | Sanctio or a Verifier's reference client | Active signed reference material |

CoSERV discovery and distribution are served by Tabula at the registry origin.
HashBox export uses the collector's evidence endpoint and a private file. The
guest collector does not serve CoSERV or hold Tabula credentials. AMD collateral
is obtained by Sanctio from AMD KDS or from explicitly supplied offline files.

## Publish with Sanctio

Prerequisites on the publisher machine: installed `sanctio`, a running Tabula,
an OAuth2 client, and a publisher key authorized in Tabula for the selected
namespace and environment. Obtain the platform policy independently; its
`product`, `ark_sha256`, `minimum_tcb` and `launch_measurement` are trust inputs.
The publisher and consumer can run on separate machines from the HashBox
controller. They need no TPM to process an exported bundle. Preparation uses
the approved native Confido Go/Veraison library; set `SANCTIO_CONFIDO_LIBRARY`
to its absolute path as described in the
[native handoff](https://github.com/teraveri/sanctio/blob/main/docs/native-confido.md).

Create the publisher key once. Configure its public metadata in Tabula before
publication, and distribute the public key to consumers through a trusted
channel:

```sh
sanctio keygen --output /private/publisher.pk8
```

Transfer `measurements.json` privately to the publisher machine. Prepare the
candidate, then review its reference values and provenance before approval:

```sh
sanctio prepare /private/measurements.json \
  --platform /private/platform.json \
  --entry entries/hashbox/YOUR_RELEASE --output /private/candidate

# After reviewing this candidate:
sanctio approve /private/candidate \
  --platform /private/platform.json \
  --id hashbox/YOUR_RELEASE --namespace hashbox --environment azure-genoa \
  --deployment-profile YOUR_DEPLOYMENT_PROFILE --publisher YOUR_PUBLISHER \
  --signing-key /private/publisher.pk8 --output /private/reference.cose
```

For offline preparation, add both `--amd-chain /private/amd-chain.pem` and
`--vcek /private/vcek.der`. The key, platform policy, candidate directory and
output paths belong to Sanctio; they are not stored in HashBox run state.
`approve` writes an approved signed CoRIM. It does not activate it in Tabula.
Preparation defaults to strict `attested-snapshot/3`. For explicit `/4`
firmware update, TCB and mitigation bounds, pass the same independently selected
`--confido-policy FILE` to both `prepare` and `approve`. Sanctio pins its digest
in candidate schema v2 and rejects approval under a different policy. Collection
never derives or relaxes those bounds.

Log in and submit the signed artifact. The registry URL is the Tabula origin,
not the guest collector address:

```sh
sanctio login --registry https://tabula.example \
  --issuer https://identity.example/tenant --client-id YOUR_CLIENT \
  --audience tabula --session /private/session.json
sanctio publish /private/reference.cose --session /private/session.json
sanctio activate hashbox/YOUR_RELEASE --session /private/session.json
```

Replace the issuer, client ID and audience with the configured IdP values. For
automation, add `--client-secret-file /private/client-secret` to login; the file
must be owner-only. For an internal CA, add `--ca /private/ca.pem` to login and
fetch. `publish` returns the signed artifact digest and `active:false`.
Activation requires its own grant. Consumers can retrieve it after activation.
The submitted signed artifact contains reusable references and bounded
provenance; the raw exported bundle is kept private.

If a submit response is lost, query `sanctio receipt SIGNED_ARTIFACT_SHA256
--session /private/session.json`. Repeating the same signed bytes is idempotent.
Different signed bytes under an existing ID conflict; select a new publication
ID for a replacement. Deactivate with `sanctio deactivate hashbox/YOUR_RELEASE
--session /private/session.json`.

## Retrieve reference material

Create `/private/publisher-trust.json` from independently admitted public data:

```json
{
  "publisher": "YOUR_PUBLISHER",
  "public_key": "<standard base64 of the publisher's 32-byte Ed25519 public key>",
  "namespace": "hashbox",
  "environment": "azure-genoa"
}
```

Retrieve through CoSERV and export exact reference bytes under the consumer's
independent platform policy:

```sh
sanctio fetch --registry https://tabula.example --id hashbox/YOUR_RELEASE \
  --trust /private/publisher-trust.json --output /private/fetched.cose
sanctio material /private/fetched.cose --id hashbox/YOUR_RELEASE \
  --trust /private/publisher-trust.json --platform /private/consumer-platform.json \
  --output /private/verified-material
```

`fetch` checks the original publisher signature, profile, applicability and
validity. `material` also checks signed platform applicability against the
local policy and writes `reference.json`, `provenance.json` and a digest
receipt. The consuming Verifier must support the published measurement profile;
CoRIM parsing alone does not provide that support. These operations validate
reference material; a Verifier still needs to appraise fresh evidence.
Tabula serves active references publicly in its current interface.
Deactivation stops new service results; cached CoSERV results
can remain valid for up to 30 seconds.

For Confido's native SNP/vTPM/IMA engine, add `--confido --amd-chain FILE --vcek
FILE` and the consumer's optional `--confido-policy FILE` to `material`. This
exports `confido.cbor`, `confido-admission.json` and `certificate-table.bin`,
after native admission, alongside the source references and receipt. It preserves
the signed source's validity. The consumer adds its own EAR signing configuration,
obtains the admitted material/model hashes, issues a fresh challenge and uses
`confido-cli appraise-native`. Follow the complete
[native procedure](https://github.com/teraveri/sanctio/blob/main/docs/native-confido.md#export-and-appraise-fresh-evidence).
The [Azure qualification](qualification-2026-12-03.md) records one real execution
and its build-versus-live measurement coverage.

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

## Validation and measurement coverage

The exporter preserves the original report in bounded base64 JSON. HashBox
checks the exchange envelope and collection context; Sanctio authenticates the
evidence before producing a candidate.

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
must fail before accepting or publishing the affected reference. When the VM
reboots during collection, export must fail before publishing its output.
Checks exercise these boundaries with synthetic failure cases and separately
with local real TPM evidence. A fresh Guix Azure boot/reboot is a separate
deployment check; local evidence collection does not establish it.

## Export checks

After `./bin/setup-venv`, run `make check-measurements`. These tests cover the
controller export and guest collection program with synthetic I/O: report-byte
preservation, retained challenge, boot changes, failed/cached responses, private
output permissions, collection bounds and concurrent output creation. No Azure
account, TPM or Tabula instance is required for these tests.
