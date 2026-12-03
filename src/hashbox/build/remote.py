"""Pinned-host SSH transport for the builder and CVM guest."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import shlex
import selectors
import subprocess
import time


class RemoteError(RuntimeError):
    pass


class RemoteSSH:
    def __init__(self, public_ip: str, private_key: Path, known_hosts: Path, *, user: str = "hashbox-builder") -> None:
        ipaddress.ip_address(public_ip)
        if not re.fullmatch(r"[a-z][a-z0-9-]*", user):
            raise RemoteError("invalid SSH user")
        if not private_key.is_file() or not known_hosts.is_file():
            raise RemoteError("SSH key or pinned host-key file is missing")
        self.public_ip = public_ip
        self.private_key = private_key
        self.known_hosts = known_hosts
        self.user = user

    def _options(self) -> list[str]:
        return [
            "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"UserKnownHostsFile={self.known_hosts}",
            "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=20",
            "-i", str(self.private_key),
        ]

    def run(self, arguments: list[str], *, timeout: int = 120, heartbeat: str | None = None) -> str:
        command = ["ssh", *self._options(), f"{self.user}@{self.public_ip}", shlex.join(arguments)]
        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        except OSError as error:
            raise RemoteError("could not start remote SSH") from error
        deadline = time.monotonic() + timeout
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    process.terminate()
                    raise RemoteError(f"remote SSH timed out during {arguments[0]}")
                try:
                    stdout, stderr = process.communicate(timeout=min(30, remaining))
                    break
                except subprocess.TimeoutExpired:
                    if heartbeat:
                        print(f"{heartbeat}: still running", flush=True)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        if process.returncode:
            detail = (stdout + stderr)[-2000:]
            raise RemoteError(f"remote command {arguments[0]} failed ({process.returncode}): {detail}")
        return stdout.strip()

    def run_logged(self, step: str, command: str, *, timeout: int) -> None:
        log = f"/home/{self.user}/{step}.log"
        script = f"{command} > {log} 2>&1; code=$?; tail -n 30 {log}; exit $code"
        self.run(["sh", "-c", script], timeout=timeout, heartbeat=step)

    def run_bounded(self, arguments: list[str], *, max_output_bytes: int, timeout: int) -> str:
        """Read bounded UTF-8 output without exposing remote bodies on failure.

        Stdout and stderr are consumed together so a full stderr pipe cannot
        block collection. The deadline covers reads and process termination.
        """
        if max_output_bytes <= 0 or timeout <= 0:
            raise RemoteError("invalid bounded SSH limits")
        command = ["ssh", *self._options(), f"{self.user}@{self.public_ip}", shlex.join(arguments)]
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        output = bytearray()
        stderr_bytes = 0
        deadline = time.monotonic() + timeout
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ, "stdout")
                selector.register(process.stderr, selectors.EVENT_READ, "stderr")
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RemoteError("measurement SSH collection timed out")
                    for key, _ in selector.select(min(remaining, 1)):
                        data = os.read(key.fd, 65536)
                        if not data:
                            selector.unregister(key.fileobj)
                        elif key.data == "stdout":
                            if len(output) + len(data) > max_output_bytes:
                                raise RemoteError("measurement SSH output exceeds its limit")
                            output.extend(data)
                        else:
                            stderr_bytes += len(data)
                            if stderr_bytes > 16384:
                                raise RemoteError("measurement SSH diagnostics exceed their limit")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RemoteError("measurement SSH collection timed out")
            process.wait(timeout=remaining)
            if process.returncode:
                raise RemoteError(f"measurement SSH collection failed (exit {process.returncode})")
            try:
                return output.decode("utf-8")
            except UnicodeError:
                raise RemoteError("measurement SSH returned invalid UTF-8") from None
        except subprocess.TimeoutExpired:
            raise RemoteError("measurement SSH collection timed out") from None
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
            process.stdout.close()
            process.stderr.close()

    def upload(self, source: Path, remote_name: str, *, timeout: int = 180) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", remote_name):
            raise RemoteError("invalid remote source name")
        command = [
            "scp", *self._options(), str(source),
            f"{self.user}@{self.public_ip}:/home/{self.user}/{remote_name}",
        ]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RemoteError("remote upload did not complete") from error
        if result.returncode:
            raise RemoteError(f"remote upload failed: {result.stderr[-700:]}")


def pinned_host_key(azure: object, group: str, vm_name: str, public_ip: str, output: Path) -> None:
    """Take the host public key from Azure Run Command, never from SSH keyscan."""
    ipaddress.ip_address(public_ip)
    records = azure.json(
        "vm", "run-command", "invoke", "--resource-group", group,
        "--name", vm_name, "--command-id", "RunShellScript",
        "--scripts", "cloud-init status --wait; cat /etc/ssh/ssh_host_ed25519_key.pub",
        timeout=600,
    )
    values = records.get("value") if isinstance(records, dict) else None
    if not isinstance(values, list) or not values:
        raise RemoteError("Azure VM Run Command returned no host key")
    lines = [line.strip() for value in values for line in str(value.get("message", "")).splitlines()]
    keys = [line for line in lines if re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+(?: .*)?", line)]
    if len(set(keys)) != 1:
        raise RemoteError("Azure VM Run Command returned an ambiguous host key")
    output.write_text(f"{public_ip} {keys[0]}\n", encoding="ascii")
    output.chmod(0o600)
