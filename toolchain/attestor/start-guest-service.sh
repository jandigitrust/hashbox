#!/bin/sh
# Shepherd runs this as hashbox after cloud-init has written the run identity.
set -eu
umask 077

run_id=$(cat /var/lib/hashbox/run-id)
case $run_id in
    ''|*[!0-9a-f]*) echo 'invalid HashBox run identity' >&2; exit 1 ;;
esac
if [ "${#run_id}" -ne 16 ]; then
    echo 'invalid HashBox run identity length' >&2
    exit 1
fi

runtime=/run/current-system/profile/bin/crun
container_id=attestor-$run_id
root=$(mktemp -d "/dev/shm/hashbox-attestor-$run_id-XXXXXXXX")
work=$root/work
launcher_pid=

cleanup() {
    trap - EXIT HUP INT TERM
    if [ -n "$launcher_pid" ]; then
        kill "$launcher_pid" 2>/dev/null || :
    fi
    if [ -d "$work/runtime-state" ]; then
        "$runtime" --cgroup-manager=disabled --root "$work/runtime-state" \
            delete --force "$container_id" >/dev/null 2>&1 || :
        if [ -f "$work/runtime-state/$container_id.log" ]; then
            tail -n 30 "$work/runtime-state/$container_id.log" >&2
        fi
    fi
    if [ -n "$launcher_pid" ]; then
        wait "$launcher_pid" 2>/dev/null || :
    fi
    rm -rf -- "$root"
}
trap cleanup EXIT
trap 'exit 143' HUP TERM
trap 'exit 130' INT

python3 /etc/hashbox/prepare-attestor.py --run-id "$run_id" --output "$work"
mkdir -m 700 "$work/runtime-state"
sh /etc/hashbox/launch-attestor.sh "$work/bundle" "$runtime" \
    "$work/runtime-state" "$container_id" foreground &
launcher_pid=$!
wait "$launcher_pid"
