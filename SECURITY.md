# Security boundary

HashBox Preview is an Azure CVM demo, not a production security claim. The
[current source revision has not completed a fresh end-to-end live run](README.md).
The [operator guide](docs/operator-guide.md) describes admission, cost and
cleanup; the [project plan](PLAN.md) records the required guest checks.

## Operator material and source upload

Keep Azure credentials, private keys, owner-only profiles, run records and
unredacted logs outside publishable source. The UEFI DB signing key stays on
the operator machine in an owner-only file without extended ACL grants.
The entire bounded source archive goes to the Azure builder. The archiver
rejects the configured key in its original form and common raw and text DER
encodings, but cannot prove that arbitrary source text lacks a plain,
encoded, split or transformed copy. Inspect source before each run.

## Signing and builder trust

The pinned local Docker tool parses a bounded read-only EFI/UKI with a
throwaway key. The operator host independently checks the Authenticode
SHA-256 digest and final executable bytes against the downloaded EFI. Local
OpenSSL signs only the bounded digest content with the operator key; Docker
never mounts that key. Only the signed EFI and a freshly encoded public
certificate return to Azure. The VHD remains on the builder.

This path trusts the builder to produce the intended unsigned EFI/UKI. A
compromised builder can supply attacker-chosen EFI and obtain the operator's
signature on it. Transfer hashes and local byte checks cannot distinguish
that payload from the intended build. Preventing this requires an
independently reproduced EFI/UKI or authenticated build attestation bound to
the intended source before signing.

## Guest and evidence boundary

Gallery publication alone does not prove that the guest booted with Secure
Boot enabled. The run requires Azure and guest Secure Boot, UEFI db and TPM
readback. Managed Attestor readiness is checked separately; it is not an
attestation verdict. [Measurement export](docs/measurements.md) produces an
unappraised observation for independent approval and appraisal.

There is no published security contact or disclosure SLA for this draft.
