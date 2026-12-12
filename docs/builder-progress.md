# Builder progress

The image build runs as a detached systemd service on the Azure builder. The
CLI observes its journal through a separate pinned SSH connection while a
separate poll reads the exact unit state. The journal is useful for seeing
Guix and kernel output; it does not establish completion. The CLI still checks
the unit result, VHD and checksum before advancing the run.

An interactive terminal shows at most eight recent lines in place, with
elapsed time and a count of received lines. It skips repeated Guix "still in
progress" messages in the view and identifies an active kernel derivation in
the header. The full received text is appended to an owner-only file in the
run's ignored `.local/` directory. Control characters from the builder are
removed from the view. The view does not claim a build percentage: Guix
downloads, parallel compilation, kernel links and disk derivation do not
provide a common measure of remaining work.

While this panel is open, a separate read-only, pinned SSH command samples
builder metrics once immediately and then every 30 seconds. Each sample spans
one second and shows CPU busy as both a percentage of all builder vCPUs and an
approximate busy/total vCPU count, I/O wait percentage, available/total RAM
using Linux's `MemAvailable` estimate, and available/total space on the
`/gnu/store` filesystem. `MemAvailable` includes reclaimable cache, so it is
not a measurement of process RSS or the peak memory needed by a full build.
Read and write rates from that filesystem's block-device counters are shown
when available. The panel marks the age of the most recent sample; a failed
sample shows `Builder metrics unavailable; retrying` and does not interrupt
the image build. The command has bounded output and a 15-second timeout.
There is no extra daemon or image-template change, so the CLI can display
metrics for an already created builder after it reconnects. Metrics are
diagnostic only; the exact unit result, VHD and checksum remain the completion
checks. The values are not a benchmark or a guarantee of remaining time.

New runs pin a script that requests Guix verbosity 3, which sends build-log output to
standard error, including kernel compile and link messages. This does not
change a job already running. On resume, the CLI compares the builder's
`toolchain/release/build-raw.sh` with the exact script in the run's saved,
SHA-256-pinned source archive. It reports when that pinned script predates
verbose Guix output. If the remote script is missing or modified, the CLI
restores the pinned bytes only before the first image job, with no VHD; it
preserves a modified file under an `unexpected-` name. After any image job
attempt, a mismatch stops recovery for inspection because Guix store outputs
may have been produced under the changed script. Getting a newer build script
requires a fresh run with a new source archive. A warm store or substitute may
have no local kernel compilation to show.

The controller starts a new journal follow when a run is resumed. On the
first attachment it requests all existing lines for the exact unit; when a
local log already exists it requests the most recent ten lines. Reconnection
can therefore duplicate lines or miss output produced while the controller
was away. The local log contains only lines received by the controller.

For lossless reconnection, a later change should save a journald cursor beside
the log after each durable append, resume with `--after-cursor`, and confirm
that the cursor belongs to the same unit and builder identity. A unit restart
or a rotated journal needs an explicit gap marker. Until then, inspect the
builder's journal when an exact historical account of its output is needed.
