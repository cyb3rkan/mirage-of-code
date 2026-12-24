"""Build a persona's sockets.tsv from a root ref collection (docs/SPEC.md §5.2, §5.3.4).

Reads the output of ``scripts/collect_ref_root.sh`` (``ss -an`` and ``ss -anp`` as
root, ``ps -eo pid,ppid,user,comm,args``) and writes the sockets of the persona's
processes in the order ss lists them, numeric, with their holders mapped to the
persona's pids:

    uv run python scripts/import_sockets.py data/raw/ref4root/ref-root \
        data/personas/web-prod-02

Sockets of processes the persona does not have (the collector's own SSH session,
desktop daemons...) are left out, the reference VM's interface and address become the
placeholders {interface} and {address} (load_persona fills in the persona's). The
attacker's own TCP connection is added at run time (mirage.engine.handlers.sockets).
Output columns: netid, state, recv_q, send_q, local, peer, holders ("pid:fd,pid:fd", in
ss order).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from mirage.persona.loader import load_persona

HEADER = "netid\tstate\trecv_q\tsend_q\tlocal\tpeer\tholders"
_USERS_RE = re.compile(r'\("(?P<comm>[^"]*)",pid=(?P<pid>\d+),fd=(?P<fd>\d+)\)')
_ROW_RE = re.compile(
    r"^(?P<netid>\S+)\s+(?P<state>\S+)\s+(?P<recv>\d+)\s+(?P<send>\d+)\s+"
    r"(?P<local>.+?)\s+(?P<peer>\S+(?: \d+)?)(?:\s+users:\((?P<users>.*)\))?\s*$"
)


def _rows(text: str) -> list[dict[str, str]]:
    rows = []
    for line in text.splitlines():
        if line.startswith(("Netid", "RTNETLINK", "###")) or not line.strip():
            continue
        match = _ROW_RE.match(line)
        if match is None:
            raise SystemExit(f"unparsed ss line: {line!r}")
        row = match.groupdict()
        if row["netid"].startswith("u_"):
            # unix: "path inode" / "* inode" (the regex may split the local column late)
            parts = line.split()
            row["local"] = f"{parts[4]} {parts[5]}"
            row["peer"] = f"{parts[6]} {parts[7]}"
        rows.append(row)
    return rows


def _ref_processes(ps: str) -> dict[int, str]:
    """ref pid -> args."""
    procs = {}
    for line in ps.splitlines()[1:]:
        fields = line.split(None, 4)
        if len(fields) == 5 and fields[0].isdigit():
            procs[int(fields[0])] = fields[4]
    return procs


def convert(an: str, anp: str, ps: str, persona_dir: Path) -> tuple[list[str], int]:
    persona = load_persona(persona_dir)
    ref_args = _ref_processes(ps)
    by_args: dict[str, list[int]] = {}
    for fact in persona.processes:
        by_args.setdefault(fact.command, []).append(fact.pid)
    ref_by_args: dict[str, list[int]] = {}
    for pid, args in ref_args.items():
        ref_by_args.setdefault(args, []).append(pid)

    def persona_pids(ref_pid: int) -> list[int]:
        args = ref_args.get(ref_pid)
        if args is None or args not in by_args:
            return []
        return sorted(by_args[args], reverse=True)

    holders_of: dict[tuple[str, str, str], list[tuple[int, int]]] = {}
    for row in _rows(anp):
        if row["users"]:
            key = (row["netid"], row["local"], row["peer"])
            holders_of[key] = [
                (int(m["pid"]), int(m["fd"])) for m in _USERS_RE.finditer(row["users"])
            ]

    out, dropped = [], 0
    for row in _rows(an):
        netid, local, peer = row["netid"], row["local"], row["peer"]
        if "eth1" in local or "10.40.40." in local or "10.40.40." in peer:
            dropped += 1
            continue  # the reference VM's second NIC and its management connection
        local = re.sub(r"\d+\.\d+\.\d+\.\d+%eth0", "{address}%{interface}", local)
        local = local.replace("eth0", "{interface}")
        holders: list[tuple[int, int]] = []
        if netid == "nl":
            proto, _, portid = local.partition(":")
            if portid.lstrip("-").isdigit() and int(portid) > 0:
                mapped = persona_pids(int(portid))
                if not mapped:
                    dropped += 1
                    continue  # the netlink socket of a process the persona does not have
                local = f"{proto}:{min(mapped)}"
        else:
            ref_holders = holders_of.get((netid, row["local"], row["peer"]), [])
            for ref_pid, fd in ref_holders:
                mapped = persona_pids(ref_pid)
                siblings = ref_by_args.get(ref_args.get(ref_pid, ""), [])
                if len(mapped) > 1 and all(
                    p in {h for h, _ in ref_holders} for p in siblings
                ):  # every process of that command holds it (nginx workers)
                    holders += [(pid, fd) for pid in mapped if (pid, fd) not in holders]
                elif mapped:
                    rank = sorted(siblings, reverse=True).index(ref_pid)
                    holders.append((mapped[min(rank, len(mapped) - 1)], fd))
            if ref_holders and not holders:
                dropped += 1
                continue
        holders.sort(key=lambda h: -h[0])
        out.append(
            "\t".join(
                [
                    netid,
                    row["state"],
                    row["recv"],
                    row["send"],
                    local,
                    peer,
                    ",".join(f"{pid}:{fd}" for pid, fd in holders),
                ]
            )
        )
    return out, dropped


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("collection", type=Path, help="extracted ref-root directory")
    parser.add_argument("persona", type=Path, help="persona directory (writes sockets.tsv)")
    args = parser.parse_args(argv)
    text = (args.collection / "ss_an.out").read_text(encoding="utf-8")
    an, _, anp = text.partition("### ss -anp")
    ps = (args.collection / "ps_map.out").read_text(encoding="utf-8")
    rows, dropped = convert(an, anp, ps, args.persona)
    target = args.persona / "sockets.tsv"
    target.write_text(HEADER + "\n" + "\n".join(rows) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(rows)} sockets to {target} ({dropped} left out)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
