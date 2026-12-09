# Security boundary

This Azure CVM demo is not a production security claim. The signed Secure Boot
image path and required guest checks are described in [PLAN.md](PLAN.md). The
current source revision has not completed a fresh end-to-end live run.

Keep Azure credentials, private keys, local profile state and unredacted logs
outside the publishable source. The UEFI DB signing key stays in an owner-only
file without extended ACL grants on the operator machine. The source archiver
rejects the configured key in its original form and common raw and text DER encodings;
it cannot prove that arbitrary source text does not encode a secret. Before a
run, the operator must check that no source file contains a plain, encoded,
split or transformed copy of the key. The entire source archive goes to the
Azure builder. The pinned
local Docker tool parses the bounded
read-only EFI/UKI with a throwaway key. The host independently checks the
Authenticode SHA-256 digest and final executable bytes against the downloaded
EFI. Local OpenSSL signs only the small digest content with the operator key;
Docker never mounts that key. Only the signed EFI
and a freshly encoded public certificate return to Azure; the VHD remains on
the builder. This path trusts the builder to produce the intended unsigned
EFI/UKI. A compromised builder can supply attacker-chosen EFI and obtain the
operator's signature on it; transfer hashes and local byte checks cannot
distinguish that payload from the intended build. Preventing this requires an
independently reproduced EFI/UKI or authenticated build attestation bound to
the intended source before signing. Gallery publication alone does not prove
that the deployed guest booted with Secure Boot enabled; the run requires guest
verification.

There is no published security contact or disclosure SLA for this draft.
