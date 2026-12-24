#!/usr/bin/env bash
# Watches over the running honeypot (docs/deploy.md A.7); mirage-guard.timer runs it every
# minute as root:  mirage-guard [container]
# 1. The egress block: the loaded nftables table must be exactly the one of the rules file.
#    Missing, changed or not checkable: the container is stopped.
# 2. The disk of the event log, against logging.disk_*_percent of config.yaml: a warning, or
#    at the critical level the container is stopped.
# It never starts anything. After a stop every run fails (`systemctl --failed`) until the
# operator has started the container again. Messages go to the journal with their priority.
set -uo pipefail

container="${1:-mirage-honeypot-1}"
rules="${MIRAGE_EGRESS_RULES:-/etc/mirage/mirage-egress.nft}"
state="${STATE_DIRECTORY:-/var/lib/mirage-guard}/stopped"

error() { echo "<3>$1" >&2; }
warning() { echo "<4>$1" >&2; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" = true ]; }

stop_honeypot() {
    error "$1: stopping $container"
    # docker stop: not started again by its restart policy, nor by a restart of Docker
    docker stop -t 10 "$container" >/dev/null || docker kill "$container" >/dev/null
    if running; then
        error "$container could NOT be stopped"
    else
        error "$container is stopped and stays so until you start it"
    fi
    echo "$(date -u +%FT%TZ) $1" >"$state" # may fail on a full disk: the journal has it
    exit 1
}

listing() { nft -s list table inet mirage_egress; }
# nft prints rules in its own form: load the file in an empty network namespace, compare that
# shellcheck disable=SC2016 # expanded by the inner bash
expected() { unshare --net bash -c 'nft -f "$1" && nft -s list table inet mirage_egress' _ "$rules"; }
block_is_loaded() {
    local want have
    want="$(expected)" && have="$(listing)" && [ -n "$want" ] && [ "$want" = "$have" ]
}

# The docker client would start a stopped Docker through its socket
if ! systemctl is-active --quiet docker.service; then
    warning "docker.service is not running: nothing to guard"
    exit 0
fi
if ! running; then
    if [ -s "$state" ]; then
        error "$container was stopped by the guard: $(cat "$state")"
        exit 1
    fi
    exit 0 # stopped by the operator, or not installed yet
fi
rm -f "$state"

if ! block_is_loaded 2>/dev/null; then
    sleep 2 # a restart of nftables.service flushes the table and loads it again
    if ! block_is_loaded; then
        stop_honeypot "the egress block (table inet mirage_egress) is missing or not that of $rules"
    fi
fi

message="$(timeout 20 docker exec "$container" mirage disk --config /etc/mirage/config.yaml 2>&1)"
case $? in
0) ;;
10) warning "$message" ;;
11) stop_honeypot "$message" ;;
*)
    error "the disk check failed: ${message:0:300}"
    exit 1
    ;;
esac
