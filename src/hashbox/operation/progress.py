"""Terminal-only activity view; durable timings live in the operation journal."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import sys
import threading
import time
from typing import Iterator, TextIO


_active: ContextVar["Progress | None"] = ContextVar("hashbox_progress", default=None)


def _elapsed(seconds: float) -> str:
    whole = int(seconds)
    if whole < 60:
        return f"{whole}s"
    return f"{whole // 60}m {whole % 60:02d}s"


class Progress:
    def __init__(self, label: str, *, stream: TextIO | None = None,
                 initial_delay: float = 5.0, interval: float = 15.0,
                 show_activity: bool = True) -> None:
        self.label = label
        self.stream = sys.stderr if stream is None else stream
        self.enabled = self.stream.isatty()
        self.initial_delay = initial_delay
        self.interval = interval
        self.show_activity = show_activity
        self.started = 0.0
        self.stage_name = "working"
        self.activity_name: str | None = None
        self.completed: int | None = None
        self.total: int | None = None
        self.reported = False
        self.result_code = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._token = None
        self._suspended = 0

    def __enter__(self) -> "Progress":
        self.started = time.monotonic()
        self._token = _active.set(self)
        if self.enabled:
            self._thread = threading.Thread(target=self._heartbeat, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, kind, _value, _traceback) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join()
        try:
            if self.enabled and self.reported:
                outcome = ("interrupted" if kind is KeyboardInterrupt else
                           "failed" if kind or self.result_code else "completed")
                self._write(f"{self.label}: {outcome} after {_elapsed(time.monotonic() - self.started)}")
        finally:
            _active.reset(self._token)

    def stage(self, name: str, *, completed: int | None = None,
              total: int | None = None) -> None:
        with self._lock:
            next_completed = self.completed if completed is None else completed
            next_total = self.total if total is None else total
            changed = (name, next_completed, next_total) != (self.stage_name, self.completed, self.total)
            self.stage_name = name
            self.completed, self.total = next_completed, next_total
            if self.enabled and self.reported and changed and not self._suspended:
                self._report_locked()

    def result(self, code: int) -> None:
        self.result_code = code

    @contextmanager
    def suspend(self) -> Iterator[None]:
        with self._lock:
            self._suspended += 1
        try:
            yield
        finally:
            with self._lock:
                self._suspended -= 1

    @contextmanager
    def activity(self, label: str) -> Iterator[None]:
        with self._lock:
            previous = self.activity_name
            self.activity_name = label
        try:
            yield
        finally:
            with self._lock:
                self.activity_name = previous

    def _write(self, value: str) -> None:
        try:
            print(value, file=self.stream, flush=True)
        except OSError:
            self.enabled = False

    def _report_locked(self) -> None:
        count = (f"{self.completed}/{self.total} steps; "
                 if self.completed is not None and self.total is not None else "")
        activity = f"; {self.activity_name}" if self.show_activity and self.activity_name else ""
        self._write(f"{self.label}: {count}{self.stage_name}{activity} "
                    f"({_elapsed(time.monotonic() - self.started)} elapsed)")
        self.reported = True

    def _heartbeat(self) -> None:
        if self._stop.wait(self.initial_delay):
            return
        while True:
            with self._lock:
                if self.enabled and not self._suspended:
                    self._report_locked()
            if self._stop.wait(self.interval):
                return


def stage(name: str, *, completed: int | None = None, total: int | None = None) -> None:
    active = _active.get()
    if active is not None:
        active.stage(name, completed=completed, total=total)


@contextmanager
def suspend() -> Iterator[None]:
    active = _active.get()
    if active is None:
        yield
    else:
        with active.suspend():
            yield


@contextmanager
def activity(provider: str, name: str) -> Iterator[None]:
    active = _active.get()
    if active is None:
        yield
    else:
        with active.activity(f"{provider} {name}"):
            yield
