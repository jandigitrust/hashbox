# Recover a saved run

Use the original owner-only run record, Azure CLI access to its recorded
subscription and the saved source archive. Read `hashbox status RUN_ID`
before `hashbox resume RUN_ID`. A failed or uncertain Azure operation
requires exact resource readback; do not assume it had no effect. See
[retained builder reuse](builder-reuse.md) for cloud claims and borrowed
builders.

`status` shows the saved checkpoint and last recorded error alongside fresh
Azure group and VM reads. It does not inspect the remote systemd build unit,
so `Image job (saved): submitted` does not mean the kernel is compiling now.
Use `hashbox status RUN_ID --json` for the detailed report. A readback warning
means the resource state is unknown; repeat or investigate that read before
resuming. The suggested next command is guidance, not a recovery guarantee.

## Resume and Azure readback

If the builder build outlives the SSH connection, use
`hashbox resume RUN_ID` after inspecting `status`. Resume is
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
If the builder was deallocated during a detached image job, `resume` starts
the same owned VM, checks the recorded unit and VHD files, and starts the next
bounded job attempt only if the old unit stopped and no VHD or checksum exists.
The saved source tree and Guix store stay on the builder disk. Completed Guix
derivations can be reused, but compilation interrupted inside one derivation,
including the kernel, may start over. An active old unit is observed without
starting another build; a partial VHD is retained for inspection. Updating
the CLI does not change the run's saved source archive or the already running
builder script, so verbose Guix logs require a new run with the updated source.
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
resume continues publication from the saved Blob identity.

## Source and signing checkpoints

An interrupted initial source capture can be resumed before any Azure write; the source is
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

Keep the run record until cleanup confirms that run-owned resources are gone.
