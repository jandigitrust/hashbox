"""Bounded, read-only builder telemetry over the existing pinned SSH transport."""

from __future__ import annotations

from dataclasses import dataclass
import json
import math

from .remote import RemoteSSH


POLL_INTERVAL = 30.0

# The CLI sends fixed code to the existing builder. This also works for runs
# whose saved source archive predates the metrics UI.
_REMOTE_SAMPLE = '''import json, os, time
def cpu():
    values = [int(value) for value in open('/proc/stat').readline().split()[1:9]]
    return sum(values), values[3], values[4], values[7]
def disk_io():
    try:
        device = os.stat('/gnu/store').st_dev
        with open('/sys/dev/block/%d:%d/stat' % (os.major(device), os.minor(device))) as source:
            fields = [int(value) for value in source.read().split()]
        return fields[2], fields[6]
    except (OSError, IndexError, ValueError):
        return None
before_cpu, before_io, start = cpu(), disk_io(), time.monotonic()
time.sleep(1)
after_cpu, after_io, elapsed = cpu(), disk_io(), time.monotonic() - start
total = after_cpu[0] - before_cpu[0]
assert total > 0 and elapsed > 0
memory = {}
with open('/proc/meminfo') as source:
    for line in source:
        key, _, value = line.partition(':')
        if key in ('MemTotal', 'MemAvailable'):
            memory[key] = int(value.split()[0]) * 1024
space = os.statvfs('/gnu/store')
disk_total = space.f_blocks * space.f_frsize
disk_free = space.f_bavail * space.f_frsize
result = {
    'cpu_busy': max(0, 100 * (total - sum(after_cpu[i] - before_cpu[i] for i in (1, 2, 3))) / total),
    'cpu_cores': os.sysconf('SC_NPROCESSORS_ONLN'),
    'io_wait': max(0, 100 * (after_cpu[2] - before_cpu[2]) / total),
    'mem_total': memory['MemTotal'],
    'mem_available': memory['MemAvailable'],
    'disk_total': disk_total,
    'disk_free': disk_free,
    'disk_read': None,
    'disk_write': None,
}
if before_io is not None and after_io is not None:
    result['disk_read'] = max(0, (after_io[0] - before_io[0]) * 512 / elapsed)
    result['disk_write'] = max(0, (after_io[1] - before_io[1]) * 512 / elapsed)
print(json.dumps(result, separators=(',', ':')))
'''


def _quantity(value: object, *, maximum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("invalid builder metric")
    number = float(value)
    if not math.isfinite(number) or number < 0 or (maximum is not None and number > maximum):
        raise ValueError("builder metric outside expected range")
    return number


@dataclass(frozen=True)
class BuilderMetrics:
    cpu_busy: float
    cpu_cores: int
    io_wait: float
    mem_total: float
    mem_available: float
    disk_total: float
    disk_free: float
    disk_read: float | None
    disk_write: float | None

    def display(self) -> tuple[str, str]:
        gib = 1024 ** 3
        first = (f"CPU {self.cpu_busy:.0f}% ({self.cpu_busy * self.cpu_cores / 100:.1f}/"
                 f"{self.cpu_cores} vCPU busy) | I/O wait {self.io_wait:.0f}% | "
                 f"RAM {self.mem_available / gib:.1f}/{self.mem_total / gib:.1f} GiB available")
        used_pct = 100 * (1 - self.disk_free / self.disk_total)
        second = (f"Guix disk {self.disk_free / gib:.1f}/{self.disk_total / gib:.1f} GiB free "
                  f"({used_pct:.0f}% used)")
        if self.disk_read is not None and self.disk_write is not None:
            mib = 1024 ** 2
            second += f" | R {self.disk_read / mib:.1f} W {self.disk_write / mib:.1f} MiB/s"
        return first, second


def collect(remote: RemoteSSH) -> BuilderMetrics:
    """Take a one-second sample; a failed optional read never decides the build."""
    raw = remote.run_bounded(["python3", "-I", "-B", "-c", _REMOTE_SAMPLE],
                             max_output_bytes=2048, timeout=15)
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("builder metrics are not an object")
    mem_total = _quantity(value["mem_total"])
    disk_total = _quantity(value["disk_total"])
    if mem_total <= 0 or disk_total <= 0:
        raise ValueError("builder memory or disk total is zero")
    mem_available = _quantity(value["mem_available"], maximum=mem_total)
    disk_free = _quantity(value["disk_free"], maximum=disk_total)
    read = value.get("disk_read")
    write = value.get("disk_write")
    cpu_cores = value.get("cpu_cores")
    if isinstance(cpu_cores, bool) or not isinstance(cpu_cores, int) or not 1 <= cpu_cores <= 1024:
        raise ValueError("invalid builder vCPU count")
    return BuilderMetrics(
        cpu_busy=_quantity(value["cpu_busy"], maximum=100),
        cpu_cores=cpu_cores,
        io_wait=_quantity(value["io_wait"], maximum=100),
        mem_total=mem_total, mem_available=mem_available, disk_total=disk_total, disk_free=disk_free,
        disk_read=_quantity(read) if read is not None else None,
        disk_write=_quantity(write) if write is not None else None,
    )
