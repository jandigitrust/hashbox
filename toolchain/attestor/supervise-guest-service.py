#!/usr/bin/env python3
"""Serialize collector lifetimes and recover owned runtime state after a crash."""
import fcntl
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile

RUNTIME = '/run/current-system/profile/bin/crun'


def owned(path, directory=False):
    metadata = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(metadata.st_mode) or metadata.st_uid != os.getuid():
        raise RuntimeError('unsafe collector runtime ownership or file type')


def remove_runtime(root, container_id):
    """Remove files only after successful teardown; failures retain recovery data."""
    import shutil
    owned(root, directory=True)
    state = root / 'work/runtime-state'
    if state.exists():
        owned(state, directory=True)
        container = state / container_id
        if container.exists() or container.is_symlink():
            owned(container, directory=True)
            result = subprocess.run(
                [RUNTIME, '--cgroup-manager=disabled', '--root', str(state),
                 'delete', '--force', container_id],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            if result.returncode:
                raise RuntimeError('collector teardown failed; runtime state retained')
    shutil.rmtree(root)


def supervise():
    os.umask(0o077)
    run_id = Path('/var/lib/hashbox/run-id').read_text().strip()
    if len(run_id) != 16 or any(c not in '0123456789abcdef' for c in run_id):
        raise RuntimeError('invalid HashBox run identity')
    prefix = f'hashbox-attestor-{run_id}-'
    container_id = f'attestor-{run_id}'
    lock_path = Path(f'/dev/shm/hashbox-attestor-{run_id}.lock')
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'r+') as lock:
        owned(lock_path)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('collector supervisor already running') from None
        # A killed supervisor releases its lock. Recover its exact run's old
        # containers before opening a new listener; retain failures for retry.
        for stale in sorted(Path('/dev/shm').glob(prefix + '*')):
            remove_runtime(stale, container_id)
        root = Path(tempfile.mkdtemp(prefix=prefix, dir='/dev/shm'))
        launcher = None

        def interrupted(signum, frame):
            raise SystemExit(128 + signum)

        for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, interrupted)
        try:
            work = root / 'work'
            launcher = subprocess.Popen(['python3', '/etc/hashbox/prepare-attestor.py',
                                         '--run-id', run_id, '--output', str(work)])
            if launcher.wait():
                raise RuntimeError('collector preparation failed')
            (work / 'runtime-state').mkdir(mode=0o700)
            launcher = subprocess.Popen([
                'sh', '/etc/hashbox/launch-attestor.sh', str(work / 'bundle'),
                RUNTIME, str(work / 'runtime-state'), container_id, 'foreground'])
            code = launcher.wait()
            if code:
                raise RuntimeError('collector launcher exited unsuccessfully')
        finally:
            # Finish stopping the launcher before examining its container state.
            # Ignore further stop signals while completing bounded cleanup.
            for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                signal.signal(signum, signal.SIG_IGN)
            if launcher is not None and launcher.poll() is None:
                launcher.terminate()
                try:
                    launcher.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    launcher.kill()
                    launcher.wait()
            remove_runtime(root, container_id)


if __name__ == '__main__':
    try:
        supervise()
    except Exception as error:
        # Runtime command output and collector logs remain private files.
        raise SystemExit(f'Attestor supervisor: {type(error).__name__}: {error}')
