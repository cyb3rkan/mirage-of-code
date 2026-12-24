#!/usr/bin/env bash
# Watches over the running honeypot (docs/deploy.md A.7); mirage-guard.timer runs it every
# minute as root:  mirage-guard [container]
# 1. The egress block: the loaded nftables table must be exactly the one of the rules file,
#    and the honeypot must have no network but the bridges it filters. If not, or if that
#    cannot be checked, the honeypot is stopped.
# 2. The disk of /data, against logging.disk_*_percent of the honeypot's config.yaml: a
#    warning, or at the critical level the honeypot is stopped.
#
# It finds the honeypot by the uid of its processes, not by asking Docker: containers outlive
# a dockerd that crashed, hangs or is being stopped. It reads nothing a process in the
# container can write. It never starts anything. After a stop every run fails
# (`systemctl --failed`) until the operator has started the honeypot again.
# Exit 0: fine, or nothing runs; 3: stopped by the guard; anything else is an error of the
# guard itself, and mirage-guard-failed.service stops the honeypot.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

container="${1:-mirage-honeypot-1}" # only asked for if its processes cannot be listed
uid=10001                           # `user:` of docker-compose.yml
bridge=mirage0                      # its network in docker-compose.yml
rules=/etc/mirage/mirage-egress.nft
state=/var/lib/mirage-guard/stopped

error() { echo "<3>$1" >&2; } # the journal takes <N> as the priority
warning() { echo "<4>$1" >&2; }

# 0: it runs, 1: it does not, more: cannot tell
alive() { pgrep -u "$uid" >/dev/null; }

container_ids() {
    local pid
    for pid in $(pgrep -u "$uid"); do
        grep -oE '[0-9a-f]{64}' "/proc/$pid/cgroup" 2>/dev/null
    done | sort -u
}

stop_honeypot() {
    local ids
    error "$1: stopping the honeypot"
    mapfile -t ids < <(container_ids)
    # Not started again by its restart policy, nor by a restart of Docker. Only if Docker
    # runs: the client would start it through its socket.
    if timeout -k 2 5 systemctl is-active --quiet docker.service; then
        timeout -k 2 25 docker stop -t 10 "${ids[@]:-$container}" >/dev/null
    fi
    if alive; then
        # Docker may start it again after this: without its bridge it has no network then.
        # A restart of Docker brings the bridge back up, and the block with it.
        error "docker did not stop it: killing its processes, taking $bridge down"
        ip link set "$bridge" down
        pkill -KILL -u "$uid"
        sleep 2
    fi
    alive
    case $? in
    0) error "the honeypot could NOT be stopped" ;;
    1) error "the honeypot is stopped: start it yourself when this is repaired" ;;
    *) error "cannot tell whether the honeypot is stopped" ;;
    esac
    { mkdir -p "${state%/*}" && echo "$(date -u +%FT%TZ) $1" >"$state"; } 2>/dev/null
    exit 3
}

listing() { timeout -k 2 10 nft -s list table inet mirage_egress; }
# nft prints rules in its own form: load the file in an empty network namespace, compare that
# shellcheck disable=SC2016 # expanded by the inner bash
expected() {
    timeout -k 2 10 unshare --net \
        bash -c 'nft -f "$1" && nft -s list table inet mirage_egress' _ "$rules"
}

# Every interface that is up in the honeypot's network namespaces must be a veth whose other
# end is in one of the filtered bridges ($1, a line each).
only_filtered_networks() {
    local bridges="$1" host links pid ns seen=" " name peer master
    links="$(ip -o link show)" && host="$(readlink /proc/1/ns/net)" || return 1
    for pid in $(pgrep -u "$uid"); do
        ns="$(readlink "/proc/$pid/ns/net")" || continue # it has just ended
        [[ "$seen" == *" $ns "* ]] && continue
        seen+="$ns "
        [ "$ns" != "$host" ] || return 1
        while read -r _ name _; do
            name="${name%:}"
            [ "$name" != lo ] || continue
            [[ "$name" =~ @if([0-9]+)$ ]] || return 1
            peer="${BASH_REMATCH[1]}"
            master="$(sed -nE "s/^$peer: .* master ([^ ]+) .*/\1/p" <<<"$links")"
            [ -n "$master" ] && grep -qxF -- "$master" <<<"$bridges" || return 1
        done < <(timeout -k 2 5 nsenter --net="/proc/$pid/ns/net" ip -o link show up)
    done
}

problem=
block_is_complete() {
    local want have bridges
    problem="the egress block (table inet mirage_egress) is missing or not that of $rules"
    want="$(expected)" && have="$(listing)" && [ -n "$want" ] && [ "$want" = "$have" ] || return 1
    problem="the honeypot has a network that the egress block does not filter"
    bridges="$(tr -d '\n' <<<"$want" | grep -oE 'elements = \{[^}]*\}' | grep -oE '"[^"]+"' | tr -d '"')"
    only_filtered_networks "$bridges"
}

# A limit of the config the honeypot runs with (its root file system is read-only)
limit() { # key default file
    local value
    value="$(sed -nE "s/^[[:space:]]+$1:[[:space:]]*([0-9]{1,2})[[:space:]]*(#.*)?$/\1/p" "$3")"
    if [[ "$value" =~ ^[0-9]+$ ]]; then
        echo "$((10#$value))"
    else
        grep -qE "^[^#]*$1" "$3" && error "$1 in config.yaml is not a plain number: using $2"
        echo "$2"
    fi
}

check_disk() {
    local pid root blocks free available size used percent warn critical text
    pid="$(pgrep -o -u "$uid")" && root="/proc/$pid/root" &&
        read -r blocks free available size < <(timeout -k 2 10 stat -f -c '%b %f %a %S' "$root/data") &&
        [ "$((blocks - free + available))" -gt 0 ] || return 1
    used=$((blocks - free))
    percent=$(((100 * used + used + available - 1) / (used + available))) # as df: rounded up
    warn="$(limit disk_warning_percent 80 "$root/etc/mirage/config.yaml")"
    critical="$(limit disk_critical_percent 90 "$root/etc/mirage/config.yaml")"
    text="the event log's disk is $percent% full, $((available * size / 1000000)) MB left"
    if [ "$percent" -ge "$critical" ]; then
        stop_honeypot "critical: $text (limit $critical%)"
    elif [ "$percent" -ge "$warn" ]; then
        warning "warning: $text (limit $warn%)"
    fi
}

alive
if [ $? -eq 1 ]; then
    if [ -s "$state" ]; then
        error "the honeypot was stopped by the guard: $(head -c 300 "$state")"
        exit 3
    fi
    exit 0 # stopped by the operator, or not installed yet
fi

if ! block_is_complete 2>/dev/null; then
    sleep 2 # a restart of nftables.service flushes the table and loads it again
    block_is_complete || stop_honeypot "$problem"
fi
rm -f "$state"
check_disk || { alive && error "the disk could not be checked"; }
exit 0
