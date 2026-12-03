# Azure measurement and registry qualification — 2026-12-03

The controlled-run path completed on an Azure `Standard_DC2as_v5` CVM in
`centralindia`, using the retained HashBox build. Source for that build was
`d8173a9a3644c90348bf36d321887eb24e953566`. No rebuild or new Azure resources
were needed for the registry/appraisal qualification.

## Build and live measurements

The exact signed UKI was extracted from the built VHD. Expected SHA-256 PCR11
was calculated with `systemd-measure 255.4`, for the pinned `systemd-stub 261.3`
UKI and `--phase=:` (Guix uses Shepherd). The value was:

```text
4a4f54cc567b4d211042a40ed8bc6dc15489a463811a891a1660b4ce46b5bfd2
```

It matched live PCR11 before and after reboot, and during reference collection.
This qualifies that build-derived UKI measurement comparison. It does not
predict a complete SNP launch measurement, IMA/PCR10 baseline or application
measurement from the image. The published reference below was derived from an
explicitly approved controlled run. Current coverage is `boot_aggregate` and
`kernel_modules`; no application/OCI approval is implied.

The guest had `/dev/tpm0` and no `/dev/sev-guest`. Attestor collected Azure HCL
and the vTPM quote successfully through that supported path.

## Publication and independent fresh appraisal

The tested path used installed CLIs and the regular Tabula service with SQLite,
OAuth client-credentials authentication and explicit namespace/publisher grants:

```text
HashBox export → Sanctio prepare → explicit approve/sign
  → Tabula Provisioning (inactive) → activate → CoSERV fetch
  → Sanctio material --confido → fresh HashBox export → Confido CLI
```

CoSERV fetch before activation failed without creating an artifact. After
activation the fetched bytes exactly matched the publisher's signed CoRIM:
SHA-256 `02c8ba10e37831a21004c362601009ed3a16a5cfefcc4e4f08575e760bf276f4`.
The consumer independently pinned publisher authority, AMD platform policy and
its native model. Material export preserved the source validity. A second
HashBox collection generated a different nonce and retained the same deployment
receipt; the consumer authenticated the original signed Confido EAR.

The integration policy used context `attested-snapshot/4`, minimum Guest SVN 0,
`allow-provisional`, current TCB floor `[4,0,29,225]`, committed and launch floors
`[4,0,29,222]`, and required current/launch mitigation bits `[0,1,2]`. TCB order
is boot loader, TEE, SNP, microcode. This is an **integration-only policy** for
the observed platform, not a production security baseline. The model SHA-256
was `b6cd1b2705e99e95698f8617587181ab35e1190466c454ceff4613a33b8595e9`.

| Case on the same fresh evidence | Result |
| --- | --- |
| Explicit integration policy | `affirming`; 150 IMA entries replayed, exact reference and boot match |
| Change update policy to `committed-only` | `contraindicated`; crypto/IMA still passed |
| Require current SNP SVN ≥30 | `contraindicated`; crypto/IMA still passed |
| Require current mitigation bit 6 | `contraindicated`; crypto/IMA still passed |
| Wrong nonce | `contraindicated`; no authenticated platform facts |
| Corrupted SNP signature | `contraindicated`; no authenticated platform facts |
| Admit authentic EAR against another model hash | Rejected by SDK admission |

The Go/Veraison native library was built from Confido `91a2a23466266a74c83308bafbba3f14c62fe432`
(merged by PR #29); SHA-256
`891a10098e9cc828008f9ac368a21763ee10b256a037e96d65064a3fb8ddf963`.
The Rust/CLI selection helper is tracked in
[Confido PR #30](https://github.com/jandigitrust/confido/pull/30).
Publisher and consumer keys, OAuth sessions, raw evidence and EARs remain in
private operator state, outside source control. The local development issuer
does not qualify production identity-provider deployment.

Reproduce the interfaces using [measurement export](measurements.md), the
[Sanctio service workflow](https://github.com/teraveri/sanctio/blob/main/docs/service-workflow.md)
and its [native Confido handoff](https://github.com/teraveri/sanctio/blob/main/docs/native-confido.md).
