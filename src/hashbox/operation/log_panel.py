"""Bounded terminal view for a live builder journal."""

from __future__ import annotations

from collections import deque
import os
import shutil
import sys
import threading
import time
from typing import TextIO

from hashbox.build.metrics import BuilderMetrics


class LogPanel:
    def __init__(self, *, stream: TextIO | None = None, enabled: bool | None = None,
                 interval: float = 0.25) -> None:
        self.stream = sys.stderr if stream is None else stream
        size = shutil.get_terminal_size((80, 24))
        self.enabled = (self.stream.isatty() and os.environ.get("TERM") != "dumb"
                        and size.columns >= 40 and size.lines >= 10
                        if enabled is None else enabled)
        self.width = max(40, size.columns)
        self.rows = min(8, max(2, size.lines - 5))
        self.interval = interval
        self.started = time.monotonic()
        self.lines: deque[str] = deque(maxlen=self.rows)
        self.count = 0
        self.status = "connecting to builder journal"
        self.metrics: BuilderMetrics | None = None
        self.metrics_at: float | None = None
        self.metrics_unavailable = False
        self._rendered = False
        self._last_render = 0.0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._ticker: threading.Thread | None = None

    def __enter__(self) -> "LogPanel":
        if self.enabled:
            with self._lock:
                self._render()
            if self.enabled:
                self._ticker = threading.Thread(target=self._tick, daemon=True)
                self._ticker.start()
        return self

    def __exit__(self, _kind, _value, _traceback) -> None:
        self._stop.set()
        if self._ticker is not None:
            self._ticker.join()
        if self.enabled:
            with self._lock:
                self._render()

    def append(self, raw: str) -> None:
        """Keep only display-safe text in memory; the caller saves raw output."""
        safe = raw[:8192].rstrip("\r\n").expandtabs(4).encode("ascii", "backslashreplace").decode("ascii")
        safe = "".join(character if character.isprintable() else "?" for character in safe)
        with self._lock:
            self.count += 1
            if self.status == "connecting to builder journal":
                self.status = "receiving build output"
            kernel_derivation = ("linux-libre-hashbox-coco" in safe and
                                 safe.endswith((".drv", ".drv...")))
            if kernel_derivation and safe.startswith("successfully built "):
                self.status = "kernel derivation built"
            elif kernel_derivation and (safe.startswith("building ") or
                                        safe.startswith("/gnu/store/")):
                self.status = "kernel derivation active"
            elif safe.startswith("HashBox stage guix-image:"):
                self.status = "Guix image built; finishing VHD"
            if safe and safe != "The following build is still in progress:" and not (
                    kernel_derivation and safe.startswith("/gnu/store/")):
                self.lines.append(safe)
            if self.enabled and time.monotonic() - self._last_render >= self.interval:
                self._render()

    def set_status(self, value: str) -> None:
        with self._lock:
            changed = self.status != value
            self.status = value
            if self.enabled and changed:
                self._render()

    def set_metrics(self, value: BuilderMetrics | None) -> None:
        with self._lock:
            self.metrics = value
            self.metrics_at = time.monotonic() if value is not None else None
            self.metrics_unavailable = value is None
            if self.enabled:
                self._render()

    def _tick(self) -> None:
        while not self._stop.wait(1.0):
            with self._lock:
                if self.enabled:
                    self._render()

    def _render(self) -> None:
        elapsed = int(time.monotonic() - self.started)
        header = f"Builder: {self.status} | {self.count} lines | {elapsed // 60}m {elapsed % 60:02d}s"
        if self.metrics is not None and self.metrics_at is not None:
            first_metric, second_metric = self.metrics.display()
            second_metric += f" | {int(time.monotonic() - self.metrics_at)}s old"
        elif self.metrics_unavailable:
            first_metric, second_metric = "Builder metrics unavailable; retrying", ""
        else:
            first_metric, second_metric = "Waiting for builder metrics", ""
        footer = f"Latest {self.rows} lines; saved stream: builder-live.log"
        contents = [header, first_metric, second_metric,
                    *([""] * (self.rows - len(self.lines))), *self.lines, footer]
        previous = f"\x1b[{len(contents)}F" if self._rendered else ""
        width = min(self.width, shutil.get_terminal_size((self.width, 24)).columns)
        frame = "".join("\x1b[2K" + content[:max(1, width - 1)] + "\n" for content in contents)
        try:
            self.stream.write(previous + frame)
            self.stream.flush()
        except OSError:
            self.enabled = False
            self._stop.set()
            return
        self._rendered = True
        self._last_render = time.monotonic()
