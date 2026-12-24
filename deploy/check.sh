#!/usr/bin/env bash
# Checks the running honeypot container on its host (docs/deploy.md):
#   sudo deploy/check.sh [container]
# 1. it runs without privileges on a read-only file system;
# 2. it cannot open a connection, and the nftables table is what stopped it.
# Exit 0: everything holds. The probe's attempts really leave the host if the block is
# missing: a few packets to public DNS resolvers.
set -uo pipefail

container="${1:-mirage-honeypot-1}"
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC2206 # a command with arguments, for tests
nft=(${NFT:-nft})
failed=0

ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; failed=1; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: expected '$3', got '$2'"; fi; }
# what the container prints is not trusted: no control characters, no endless output
in_container() {
    timeout -k 2 60 docker exec -i "$container" "$@" 2>/dev/null | head -c 20000 | tr -cd '[:print:]\t\n'
    return "${PIPESTATUS[0]}"
}
dropped() { "${nft[@]}" list counter inet mirage_egress dropped 2>/dev/null | awk '/packets/ {print $2}'; }

if [ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" != true ]; then
    bad "container $container is not running"
    exit 1
fi

echo "published: $(docker port "$container" | tr '\n' ' ')"
status="$(in_container cat /proc/1/status)"
field() { awk -v name="$1:" '$1 == name {print $2}' <<<"$status"; }
if [ "$(field Uid)" -gt 0 ] 2>/dev/null; then ok "not root (uid $(field Uid))"; else bad "runs as root"; fi
expect "no capabilities (effective)" "$(field CapEff)" 0000000000000000
expect "no capabilities (bounding set)" "$(field CapBnd)" 0000000000000000
expect "no new privileges" "$(field NoNewPrivs)" 1
expect "seccomp filter" "$(field Seccomp)" 2
expect "not privileged" "$(docker inspect -f '{{.HostConfig.Privileged}}' "$container")" false
expect "read-only root file system" "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$container")" true
if in_container sh -c 'touch /app/x || touch /etc/x || touch /usr/x'; then
    bad "wrote outside /data"
else
    ok "cannot write to /app, /etc, /usr"
fi
if in_container sh -c 'test -w /data'; then ok "/data is writable"; else bad "/data is not writable"; fi
expect "healthy" "$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$container")" healthy

expect "the guard's timer runs (mirage-guard.timer)" "$(systemctl is-active mirage-guard.timer 2>/dev/null)" active
if systemctl is-failed --quiet mirage-guard.service; then bad "the guard failed: journalctl -u mirage-guard"; fi

before="$(dropped)"
if [ -z "$before" ]; then
    bad "nftables table inet mirage_egress is not loaded"
    before=0
fi
echo "outgoing connections:"
if in_container python -I - <"$here/egress_probe.py"; then
    ok "nothing got out"
else
    bad "the container can open connections"
fi
after="$(dropped)"
# without this, a host that is offline would pass
if [ "${after:-0}" -gt "$before" ]; then
    ok "the table dropped the attempts ($((after - before)) packets)"
else
    bad "the table dropped nothing: something else stopped the attempts"
fi
exit "$failed"
