# Azure builder sizing baseline

The sample profile and CLI prompt default to `Standard_D8ds_v5` (8 vCPU,
32 GiB RAM); the faster option is `Standard_D32s_v5` (32 vCPU, 128 GiB RAM).
The builder module provisions a persistent 256 GiB Premium SSD OS disk (P15).
The builder has no attached data disk: `ReadWrite` enables host caching of the
managed OS disk, while the Guix store remains on that persistent disk.
The previous D8ds builder used the same 256 GiB OS disk. P15 is retained for
the measured build throughput, rather than a need for 256 GiB of artifacts; a
smaller P10 disk has not been benchmarked.
D32s is a faster-build candidate, not a universal optimum. The CLI selection
overrides the profile size for that run; region discovery can take the same
`--builder-size` option. Admission checks the selected size and quota before
resource creation.

| Stage | Work and concurrency | Sizing implication |
| --- | --- | --- |
| Attestor OCI | Docker Buildx builds Rust before Guix. | CPU and RAM can shorten compilation, but this stage does not overlap the Guix image build in `make image`. |
| Guix image | Independent derivations can run in parallel. The customized Linux kernel uses make parallelism, followed by less parallel linking and image assembly. | `--max-jobs=2 --cores=0` permits two derivations and lets each use all available vCPUs. Concurrent heavy derivations can oversubscribe the VM. |
| Raw-to-VHD, validation and SHA-256 | The image is converted, checked and hashed in sequence. | Persistent disk throughput matters more than additional vCPUs. |
| Local EFI signing, VHD derivation and Blob verification | These follow the image build. | They add serial and network work that a larger builder does not substantially accelerate. |

A cold test in Central India on 2026-12-09 used
`Standard_D32ds_v5` (32 vCPU, 128 GiB RAM, local temporary disk) and a
1,024 GiB P30 OS disk. The image job completed the Attestor OCI in **96 s**,
the full Guix image in **1,548 s (25 min 48 s)**, and raw-to-VHD conversion
in **8 s**. During kernel compilation 23–31 `cc1` processes were observed,
with 86–91% CPU busy and 0% disk wait in a five-second sample. More than
120 GiB RAM remained available. Linking and subsequent image assembly
included stretches with low CPU use. This does not isolate the kernel
derivation's exact duration from the rest of Guix image construction.

A second cold build in the same region on 2026-12-09 used
`Standard_D32s_v5` with a 256 GiB P15 OS disk. Attestor OCI took **100 s**,
the Guix image **1,460 s (24 min 20 s)**, and raw-to-VHD conversion **9 s**.
The image and VHD checks completed and the unsigned EFI artifact was
downloaded. A short sample during compilation showed 85–89% user CPU,
7–8% system CPU and 0% disk wait, with about 119 GiB RAM available.
Both new builders started without a reused Guix store, but the samples
used different source commits and Azure hosts. This is one run per shape,
so the 88 s (5.7%) shorter Guix stage does not establish a repeatable
speed advantage. It does show that P15 did not bottleneck this cold build.

These measurements support a persistent P15 OS disk and a Dsv5 VM without
the Ddsv5 local temporary disk for this image. The Guix store stays on
persistent storage for reuse. P15 provides 1,100 IOPS and 125 MB/s,
versus 5,000 IOPS and 200 MB/s for P30. The full demo did not finish
on the controller because its user could not access the local Docker
socket for EFI signing; the builder image and VHD validation succeeded.

In the same region on 2026-12-09, Azure's Linux retail prices were
USD 1.616/h for D32s and USD 1.952/h for D32ds. P15 LRS was
USD 38.012142/month and P30 LRS USD 135.17/month. Prices and capacity vary
by date and region. The disk remains billable while a builder is retained
deallocated; `--delete-builder` removes it after successful Blob verification.

An older D8ds run on 2026-12-03 reused an existing Guix store. Its image
job began at 19:37:27 UTC and staging preparation began at 19:44:46 UTC,
so the **warm image job took at most 7 min 19 s**; its exact finish time
was not recorded. The complete demo run took 23 min 55 s. This warm
D8 result cannot be compared directly with the cold D32 result.

The CLI gives a **rough 40–70 min** cold Guix image estimate for D8ds by
extrapolating from the D32 cold run and expected CPU scaling; no cold D8
run measured this duration. Its D32s estimate is **25–30 min**, based on
one measured 24 min 20 s run. These numbers exclude builder provisioning,
Attestor OCI, signing, Blob transfer, Gallery publication and CVM startup.
Warm Guix store reuse can make the image stage much shorter.
The CLI shows the D32s time guide after size selection and leaves the D8ds
baseline pending its first cold measurement. It saves actual wall times in
`.local/logs/`; `hashbox timings` summarizes completed and partial runs.
The `Image/VHD` timing includes job polling and VHD validation, so use it for
end-to-end builder-stage comparison rather than an exact Guix compile time.

For any further size change, compare cold and warm runs with the same
source revision in the same region. Record the three stage durations,
CPU saturation, disk wait, total VM hours and retained disk cost.
A 64-vCPU size needs a measured time saving to justify its higher hourly
price, especially during serial links and image processing.

Sources: [Azure Dsv5 sizes](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/dsv5-series),
[Azure Ddsv5 sizes](https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/ddsv5-series),
[Premium SSD tiers](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-types),
[Guix daemon options](https://guix.gnu.org/manual/1.5.0/en/html_node/Invoking-guix_002ddaemon.html),
and [Guix common build options](https://guix.gnu.org/manual/1.5.0/en/html_node/Common-Build-Options.html).
