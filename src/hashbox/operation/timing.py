"""Owner-only, append-only timing journal for one CLI invocation.

The journal records fixed operation names and durations, never command lines,
environment variables, resource identifiers, responses, or exception text.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from typing import Iterator

from . import progress


_active: ContextVar["Journal | None"] = ContextVar("hashbox_timing", default=None)
_LABEL = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _safe(label: str) -> str:
    return label if _LABEL.fullmatch(label) else "other"


class Journal:
    def __init__(self, path: Path, descriptor: int, command: str, run_id: str | None) -> None:
        self.path = path
        self._descriptor = descriptor
        self._lock = threading.Lock()
        self._started = time.monotonic()
        self._run_started: float | None = None
        self._phase_started: float | None = None
        self._sequence = 0
        self._run_id = run_id
        self._failed = False
        self.write("command", "start", name=_safe(command))

    def write(self, kind: str, event: str, **fields: object) -> None:
        with self._lock:
            self._sequence += 1
            entry = {"at": _now(), "sequence": self._sequence,
                     "kind": kind, "event": event, **fields}
            if self._run_id:
                entry["run_id"] = self._run_id
            payload = (json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n").encode()
            while payload:
                payload = payload[os.write(self._descriptor, payload):]
            os.fsync(self._descriptor)

    def bind_run(self, run_id: str) -> None:
        if not re.fullmatch(r"[0-9a-f]{16}", run_id):
            raise ValueError("invalid timing run ID")
        self._run_id = run_id
        self.write("run", "bound")

    def start_run(self, *, builder_size: str, region: str | None) -> None:
        self._run_started = time.monotonic()
        self._phase_started = self._run_started
        self.write("run", "start", builder_size=_safe(builder_size),
                   region=_safe(region) if region else None)

    def phase(self, name: str) -> None:
        now = time.monotonic()
        elapsed = None if self._phase_started is None else round(now - self._phase_started, 3)
        self.write("phase", "reached", name=_safe(name), elapsed_seconds=elapsed)
        self._phase_started = now

    def finish(self, status: str) -> None:
        fields = {"status": status, "duration_seconds": round(time.monotonic() - self._started, 3)}
        if self._run_started is not None:
            fields["run_duration_seconds"] = round(time.monotonic() - self._run_started, 3)
        try:
            self.write("command", "end", **fields)
        finally:
            os.close(self._descriptor)

    def mark_failed(self) -> None:
        self._failed = True


def _open(root: Path, command: str, run_id: str | None) -> Journal:
    local = root / ".local"
    if local.is_symlink():
        raise OSError("refusing a symlinked local state directory")
    local.mkdir(mode=0o700, exist_ok=True)
    logs = local / "logs"
    if logs.is_symlink():
        raise OSError("refusing a symlinked timing directory")
    logs.mkdir(mode=0o700, exist_ok=True)
    for directory in (local, logs):
        if not directory.is_dir() or directory.stat().st_uid != os.getuid():
            raise OSError("timing directory is not owned by this user")
        os.chmod(directory, 0o700)
    filename = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%S%fZ}-{secrets.token_hex(6)}.jsonl"
    path = logs / filename
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        return Journal(path, descriptor, command, run_id)
    except BaseException:
        os.close(descriptor)
        raise


@contextmanager
def command(root: Path, name: str, *, run_id: str | None = None) -> Iterator[Journal]:
    journal = _open(root, name, run_id)
    token = _active.set(journal)
    status = "ok"
    try:
        yield journal
        if journal._failed:
            status = "failed"
    except BaseException:
        status = "failed"
        raise
    finally:
        try:
            journal.finish(status)
        finally:
            _active.reset(token)
            print(f"Operation log: {journal.path}", file=sys.stderr)


def current() -> Journal | None:
    return _active.get()


def bind_run(run_id: str) -> None:
    journal = current()
    if journal:
        journal.bind_run(run_id)


def phase(name: str) -> None:
    journal = current()
    if journal:
        journal.phase(name)
    progress.stage(name)


@contextmanager
def operation(provider: str, name: str) -> Iterator[None]:
    journal = current()
    if journal is None:
        yield
        return
    provider, name = _safe(provider), _safe(name)
    started = time.monotonic()
    journal.write("operation", "start", provider=provider, name=name)
    status = "ok"
    try:
        with progress.activity(provider, name):
            yield
    except BaseException:
        status = "failed"
        raise
    finally:
        journal.write("operation", "end", provider=provider, name=name,
                      status=status, duration_seconds=round(time.monotonic() - started, 3))


def summaries(root: Path, *, limit: int = 10, exclude: Path | None = None) -> list[dict]:
    """Read recent private journals for an operator-facing timing summary."""
    logs = root / ".local" / "logs"
    if not logs.is_dir() or logs.is_symlink():
        return []
    rows = []
    for path in sorted(logs.glob("*.jsonl"), reverse=True):
        if path == exclude or path.is_symlink() or not path.is_file() or path.stat().st_size > 16 * 1024 * 1024:
            continue
        row = {"started": "-", "command": "-", "run_id": "-", "builder_size": "-",
               "run_seconds": None, "image_seconds": None, "status": "in progress"}
        try:
            with path.open(encoding="utf-8") as source:
                for line in source:
                    event = json.loads(line)
                    if event.get("run_id"):
                        row["run_id"] = event["run_id"]
                    if event.get("kind") == "command" and event.get("event") == "start":
                        row["command"] = event.get("name", "-")
                        row["started"] = event.get("at", "-")
                    elif event.get("kind") == "run" and event.get("event") == "start":
                        row["builder_size"] = event.get("builder_size", "-")
                    elif (event.get("kind") == "operation" and event.get("event") == "end" and
                          event.get("provider") == "builder" and event.get("name") == "image-and-vhd"):
                        row["image_seconds"] = event.get("duration_seconds")
                    elif event.get("kind") == "command" and event.get("event") == "end":
                        row["run_seconds"] = event.get("run_duration_seconds", event.get("duration_seconds"))
                        row["status"] = event.get("status", "unknown")
        except (OSError, UnicodeError, json.JSONDecodeError):
            row["status"] = "incomplete log"
        if row["command"] not in ("-", "timings"):
            rows.append(row)
        if len(rows) == limit:
            break
    return rows
