"""Best-effort observation of a detached builder job; never a completion proof."""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
import os
from pathlib import Path
import stat
import subprocess
import sys
import threading
from typing import Iterator

from hashbox.operation import progress
from hashbox.operation.log_panel import LogPanel

from .remote import RemoteSSH


@contextmanager
def follow_image_log(remote: RemoteSSH, unit: str, path: Path) -> Iterator[None]:
    """Show received journal output while the separate unit readback owns outcome."""
    existed = path.exists() or path.is_symlink()
    descriptor = -1
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT |
                             getattr(os, "O_NOFOLLOW", 0), 0o600)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise OSError("unsafe local builder log")
        log = os.fdopen(descriptor, "a")
        descriptor = -1
    except OSError:
        if descriptor >= 0:
            os.close(descriptor)
        print("Builder live log unavailable; unit status polling continues.", file=sys.stderr)
        yield
        return
    try:
        process = remote.follow_journal(unit, from_start=not existed)
    except (OSError, RuntimeError):
        log.close()
        print("Builder journal stream unavailable; unit status polling continues.", file=sys.stderr)
        yield
        return
    panel = LogPanel()
    failures: list[BaseException] = []

    def copy_log() -> None:
        try:
            with log:
                assert process.stdout is not None
                for chunk in iter(lambda: process.stdout.readline(8192), ""):
                    log.write(chunk)
                    log.flush()
                    panel.append(chunk)
            panel.set_status("journal disconnected; checking unit")
        except BaseException as error:
            failures.append(error)
            panel.set_status("journal save failed; checking unit")

    print(f"Builder live log: {path}", file=sys.stderr, flush=True)
    try:
        with (progress.suspend() if panel.enabled else nullcontext()), panel:
            thread = threading.Thread(target=copy_log, daemon=True)
            thread.start()
            try:
                yield
            except BaseException:
                panel.set_status("unit readback failed")
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                thread.join(timeout=5)
                if thread.is_alive():
                    panel.enabled = False
                    failures.append(RuntimeError("builder journal reader did not stop"))
                elif not failures and panel.status != "unit readback failed":
                    panel.set_status("unit readback settled")
    finally:
        if failures:
            print("Builder live log is incomplete; unit readback remains authoritative.",
                  file=sys.stderr)
