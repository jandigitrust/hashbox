# Azure builder sizing baseline

The sample profile uses `Standard_D32ds_v5` (32 vCPU, 128 GiB RAM) and the
builder module provisions a 1,024 GiB Premium SSD OS disk (P30). This is a
**candidate for faster cold Linux kernel builds**, not a measured optimum for
this repository. The profile may select another SKU; `hashbox regions` and the
run admission check its availability and quota before creating resources.

| Stage | Work and concurrency | What the larger builder changes |
| --- | --- | --- |
| Attestor OCI | Docker Buildx builds Rust before Guix; its Dockerfile controls internal parallelism. | More CPU and RAM can shorten compilation; this stage cannot overlap the Guix image build in the current `make image` recipe. |
| Guix image | Independent derivations can run in parallel. The customized Linux kernel itself uses make parallelism, but its final links and some image assembly are serial. | `--max-jobs=2 --cores=0` permits two derivations while letting each use all available vCPUs. A heavy second derivation can oversubscribe the VM, so this is a baseline to benchmark. |
| Raw-to-VHD, validation and SHA-256 | One image is converted, checked and hashed in sequence. | Persistent disk throughput and single-stream performance matter more than extra vCPUs. |
| Local EFI signing, VHD derivation, Blob verification | The unsigned EFI is transferred for local signing; the builder then derives the VHD and transfers/checks the Blob. | Additional builder vCPUs are unlikely to accelerate these serial or network-bound steps much. |

The previous example used `D8ds_v5` (8 vCPU, 32 GiB RAM). The builder module's
default was already `D32ds_v5`, but the sample profile overrode it with D8.
`D64ds_v5` has 64 vCPU and 256 GiB RAM, at twice the West Europe Linux VM
hourly price of D32 in the Azure retail API on 2026-12-09
(USD 4.352 versus USD 2.176 per hour; D8 was USD 0.544). Kernel linking,
VHD processing and transfer do not scale with vCPU count, so D64 needs a
measured wall-clock benefit before becoming the default. Prices and capacity
vary by region and date; the run checks the selected SKU's current price.

The former 256 GiB Premium SSD OS disk was P15 (1,100 provisioned IOPS,
125 MB/s). P30 provides 5,000 IOPS and 200 MB/s. The Guix store stays on
persistent storage so a deallocated builder can be reused; the VM's local
temporary disk is not suitable for that store. **The P30 disk remains billable
while a builder is retained and deallocated.** Use `--delete-builder` for a
one-off run if retaining the store is not useful.

The image job emits elapsed seconds for `attestor-oci`, `guix-image` and
`raw-to-vhd` to its systemd journal. For a run that has passed the normal
source, ownership, cost and Azure admission checks, compare a cold build
against a later build with the same retained builder and source. Record the
three stage durations, total wall time, builder VM hours and disk cost. Try
D16, D32 and D64 only where the regional SKU and quota checks pass. Keep a
larger size only if the measured saving in wall time justifies its price and
retained disk cost for the intended workload. The P30 choice is likewise a
candidate: disk latency or IOPS data from the build should confirm whether
P20/P30 changes the image time.

Sources: [Azure Ddsv5 sizes](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/ddsv5-series),
[Premium SSD tiers](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-types),
[Guix daemon options](https://guix.gnu.org/manual/1.5.0/en/html_node/Invoking-guix_002ddaemon.html),
and [Guix common build options](https://guix.gnu.org/manual/1.5.0/en/html_node/Common-Build-Options.html).
