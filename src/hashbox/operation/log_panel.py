"""Bounded terminal view for a live builder journal."""

from __future__ import annotations

from collections import deque
import os
import shutil
import sys
import threading
import time
from typing import TextIO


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
        self.status = "waiting for builder output"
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
        if not self.enabled:
            with self._lock:
                self.count += 1
            return
        safe = raw[:8192].rstrip("\r\n").expandtabs(4).encode("ascii", "backslashreplace").decode("ascii")
        safe = "".join(character if character.isprintable() else "?" for character in safe)
        with self._lock:
            self.count += 1
            self.lines.append(safe)
            if time.monotonic() - self._last_render >= self.interval:
                self._render()

    def set_status(self, value: str) -> None:
        with self._lock:
            changed = self.status != value
            self.status = value
            if self.enabled and changed:
                self._render()

    def _tick(self) -> None:
        while not self._stop.wait(1.0):
            with self._lock:
                if self.enabled:
                    self._render()

    def _render(self) -> None:
        elapsed = int(time.monotonic() - self.started)
        header = f"Builder: {self.status} | {self.count} updates | {elapsed // 60}m {elapsed % 60:02d}s"
        footer = f"Latest {self.rows} updates; saved stream: builder-live.log"
        contents = [header, *([""] * (self.rows - len(self.lines))), *self.lines, footer]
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
