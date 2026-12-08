# Security boundary

This Azure CVM demo is not a production security claim. The signed Secure Boot
image path and required guest checks are described in [PLAN.md](PLAN.md). The
current source revision has not completed a fresh end-to-end live run.

Keep Azure credentials, private keys, local profile state and unredacted logs
outside the publishable source. The UEFI DB signing key stays in an owner-only
file on the operator machine. The pinned local Docker tool parses the bounded
EFI/UKI with a throwaway key. Local OpenSSL sees only the small Authenticode
digest content and signs it with the operator key; Docker never mounts that key.
Docker attaches and verifies the resulting signature. Only the signed EFI
and a freshly encoded public certificate return to Azure; the VHD remains on
the builder. This path trusts the builder to produce the intended unsigned
EFI/UKI. Transfer hashes and local signing do not independently prove build
provenance. Gallery publication alone does not prove that the deployed guest
booted with Secure Boot enabled; the run requires guest verification.

There is no published security contact or disclosure SLA for this draft.
