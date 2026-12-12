# Builder progress

The image build runs as a detached systemd service on the Azure builder. The
CLI observes its journal through the already pinned SSH connection while a
separate poll reads the exact unit state. The journal is useful for seeing
Guix and kernel output; it does not establish completion. The CLI still checks
the unit result, VHD and checksum before advancing the run.

An interactive terminal shows at most eight recent updates in place, with
elapsed time and a count of received lines. Control characters from the
builder are removed from the view. The full received text is appended to an
owner-only file in the run's ignored `.local/` directory. The view does not
claim a build percentage: Guix downloads, parallel compilation, kernel links
and disk derivation do not provide a common measure of remaining work.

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
