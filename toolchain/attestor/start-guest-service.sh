#!/bin/sh
# Exec preserves Shepherd's supervised PID and process group.
set -eu
exec python3 /etc/hashbox/supervise-attestor.py
