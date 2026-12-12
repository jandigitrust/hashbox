# HashBox documentation

Start in the [repository README](../README.md) for the demo's purpose,
current status and shortest operator path. Run commands from the checkout
with the installed `hashbox` command.

| Task | Document |
| --- | --- |
| Install and operate the demo | [Operator guide](operator-guide.md) |
| Reuse an existing Azure builder | [Retained builder reuse](builder-reuse.md) |
| Follow a builder build and understand progress limits | [Builder progress](builder-progress.md) |
| Resume or clean up an interrupted run | [Run recovery](recovery.md) |
| Check the managed guest collector | [Managed Attestor](attestor.md) |
| Export unappraised measurements and publish references | [Measurement export](measurements.md) |
| Understand module boundaries and trust flow | [Architecture](architecture.md) and [security boundary](../SECURITY.md) |
| Choose a builder size using stage evidence and estimates | [Builder sizing](builder-sizing.md) |
| Review a dated, revision-specific result | [Azure qualification, 2026-12-03](qualification-2026-12-03.md) |
| Review design and template history | [Project plan](../PLAN.md) and [ARM template change log](../ARM_TEMPLATE_CHANGELOG.md) |
| Contribute or run local checks | [Contributing](../CONTRIBUTING.md) |

## Repository layout

| Role | Location | Purpose |
| --- | --- | --- |
| Operator CLI | `bin/`, `src/hashbox/cli/` | Checkout bootstrap and the installable `hashbox` command. |
| Profile and local state | `examples/dev.toml`, `src/hashbox/project/`, `src/hashbox/operation/` | Owner-only configuration, run records and ownership checks. |
| Build and transfer | `src/hashbox/build/`, `backends/guix/`, `toolchain/` | Source archive, remote build, EFI signing and VHD derivation. |
| Azure provider | `src/hashbox/providers/azure/`, `infra/providers/azure/` | Admission, builder, Blob, Gallery and CVM lifecycle. |
| Selected hello service | `services/oci-hello/`, `toolchain/oci/` | Separate manual OCI example; not part of the demo CLI. |
| Documentation | `README.md`, `SECURITY.md`, `PLAN.md`, `docs/` | Entry, security boundary, design record and task guides. |

The active path builds one signed VHD, publishes one Gallery version and
checks the first Secure Boot CVM. Further CVMs use the same exact version in
the same run-owned group. Dated qualifications describe their own source
revisions; they are not current-run acceptance.
