"""ss from the persona's socket table (sockets.tsv) and the session state.

The table is what ``ss -an`` showed as root on ref, mapped to the persona's
processes (scripts/import_sockets.py). At run time:

- sockets whose holders were all killed are gone, killed holders leave ``-p``;
- the attacker's own SSH connection is an ESTAB row, ss's own sock_diag socket a
  netlink row (its pid is the ss process);
- unix inode numbers and autobind netlink ids move by an offset drawn per honeypot
  process (one "boot"), so two installations do not show the same numbers.

Columns follow iproute2 6.19's renderer (misc/ss.c, render_calc_width): without a
terminal and without $COLUMNS the columns are as wide as their content ("compact",
an exec channel); on a terminal the spare width is spread over the columns, the
rightmost first. Measured on ref: tests/test_sockets.py. Options that are not
modelled (filters, -e, -i, -o, -m, -K ...) raise ``Unhandled``.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from mirage.engine.handlers import Unhandled, procs
from mirage.engine.state import Out, ShellState
from mirage.persona.loader import SocketFact

# ss "dbs" (tables) of each netid; netid column only when more than one is shown
_DB = {
    "nl": "netlink", "p_raw": "packet_raw", "p_dgr": "packet_dgram", "u_str": "unix_st",
    "u_dgr": "unix_dg", "u_seq": "unix_sq", "icmp6": "raw", "raw": "raw", "udp": "udp",
    "tcp": "tcp",
}  # fmt: skip
_LETTER_DBS = {
    "t": {"tcp"},
    "u": {"udp"},
    "w": {"raw"},
    "x": {"unix_st", "unix_dg", "unix_sq"},
    "0": {"packet_raw", "packet_dgram"},
}
_INET_DBS = {"tcp", "udp", "raw"}
_ALL_DBS = set(_DB.values())
_LONG = {
    "--tcp": "t", "--udp": "u", "--raw": "w", "--unix": "x", "--packet": "0",
    "--listening": "l", "--all": "a", "--numeric": "n", "--processes": "p",
    "--summary": "s", "--ipv4": "4", "--ipv6": "6", "--no-header": "H", "--version": "V",
}  # fmt: skip
_LETTERS = frozenset("tuwx0lanps46HV")
# states: SS_CONN is every state except LISTEN, UNCONN (CLOSE), TIME-WAIT, SYN-RECV
_CONN = frozenset({"ESTAB", "SYN-SENT", "FIN-WAIT-1", "FIN-WAIT-2", "CLOSE-WAIT", "LAST-ACK",
                   "CLOSING"})  # fmt: skip
_LISTENING = frozenset({"LISTEN", "UNCONN"})
# default state filter per table when neither -a nor -l is given (ref: ss -u and ss -w
# show no State column, i.e. one state)
_DEFAULT_STATES = {"udp": frozenset({"ESTAB"}), "raw": frozenset({"ESTAB"})}
_NETLINK = {0: "rtnl", 4: "tcpdiag", 9: "audit", 10: "fiblookup", 11: "connector",
            12: "nft", 15: "uevent", 16: "genl", 18: "scsi-trans"}  # fmt: skip
_ETHERTYPES = {35020: "LLDP", 2048: "ip", 2054: "arp", 34525: "ipv6"}
# ref: printed on stderr when ss lists all tables (a socket family ss queries that this
# kernel's diag module refuses); not with -t/-u/-w/-x/-0
_RTNETLINK = "RTNETLINK answers: Invalid argument\n"
# ss -s "Total" is /proc/net/sockstat's "sockets: used": not every socket ss -an lists is
# in it. ref: 253 rows of ss -an, "Total: 227" right after (the offset is measured).
_UNCOUNTED = 26
_HEADERS = ("Netid", "State", "Recv-Q", "Send-Q", "Local Address:", "Port", "Peer Address:",
            "Port", "Process")  # fmt: skip
_RIGHT = frozenset({4, 6})  # address columns are right-aligned
_LDELIM = ("", " ", " ", " ", " ", "", " ", "", "")
_OWN_DIAG_RECV_Q = 4352  # ss's own sock_diag socket while it reads the dump (ref)
_SESSION_FD = 9  # ref: both sshd-session processes hold the connection as fd 9


@dataclass
class _Options:
    letters: set[str] = field(default_factory=set)

    def has(self, letter: str) -> bool:
        return letter in self.letters


def _parse(args: list[str]) -> _Options:
    options = _Options()
    for arg in args:
        if arg in _LONG:
            options.letters.add(_LONG[arg])
        elif arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
            letters = set(arg[1:])
            if not letters <= _LETTERS:
                raise Unhandled  # -e, -i, -o, -m, -K, -f FAMILY, -A QUERY ...
            options.letters |= letters
        else:
            raise Unhandled  # state/address filters, --help, other long options
    return options


# --- the socket table -------------------------------------------------------------------


@dataclass(frozen=True)
class Socket:
    netid: str
    state: str
    recv_q: int
    send_q: int
    local: str
    peer: str
    holders: tuple[tuple[int, int], ...] = ()

    @property
    def db(self) -> str:
        return _DB[self.netid]

    @property
    def family(self) -> str:
        """ "4", "6" for inet sockets, "" otherwise."""
        if self.db not in _INET_DBS:
            return ""
        return "6" if self.local.startswith(("[", "*")) else "4"


def _seed(state: ShellState) -> random.Random:
    # not a secret: varies the numbers between honeypot processes
    return random.Random(f"sockets:{state.boot_id}")  # noqa: S311


def _shift_unix(text: str, offset: int) -> str:
    address, _, inode = text.rpartition(" ")
    if not inode.isdigit() or inode == "0":
        return text
    return f"{address} {int(inode) + offset}"


def live_sockets(state: ShellState, own_pid: int) -> list[Socket]:
    """The persona's sockets as of the session: killed holders gone, dynamic rows added."""
    rng = _seed(state)
    inode_offset = rng.randrange(0, 4096)
    autobind: dict[str, str] = {}
    dead = state.dead_pids
    persona = state.persona
    rows: list[Socket] = []
    own_added = False
    for fact in persona.sockets:
        socket = _from_fact(fact)
        if socket.holders:
            alive = tuple(h for h in socket.holders if h[0] not in dead)
            if not alive:
                continue
            socket = _replace(socket, holders=alive)
        if socket.netid == "nl":
            proto, _, portid = socket.local.partition(":")
            if portid.lstrip("-").isdigit() and int(portid) in dead:
                continue
            if portid.startswith("-"):  # an autobind id: random per boot
                if portid not in autobind:
                    autobind[portid] = str(-rng.randrange(1 << 20, 1 << 31))
                socket = _replace(socket, local=f"{proto}:{autobind[portid]}")
            if proto == "4" and portid == "0" and not own_added:
                rows.append(_replace(socket, recv_q=_OWN_DIAG_RECV_Q, local=f"4:{own_pid}"))
                own_added = True
        elif socket.db.startswith("unix"):
            socket = _replace(
                socket,
                local=_shift_unix(socket.local, inode_offset),
                peer=_shift_unix(socket.peer, inode_offset),
            )
        rows.append(socket)
    return _with_session(state, rows)


def _from_fact(fact: SocketFact) -> Socket:
    return Socket(
        fact.netid, fact.state, fact.recv_q, fact.send_q, fact.local, fact.peer, fact.holders
    )


def _replace(socket: Socket, **changes: object) -> Socket:
    values = {
        "netid": socket.netid,
        "state": socket.state,
        "recv_q": socket.recv_q,
        "send_q": socket.send_q,
        "local": socket.local,
        "peer": socket.peer,
        "holders": socket.holders,
    }
    values.update(changes)
    return Socket(**values)  # type: ignore[arg-type]


def _with_session(state: ShellState, rows: list[Socket]) -> list[Socket]:
    """The attacker's SSH connection, after the listening sockets of its family."""
    client = state.client_ip or ""
    if not client:
        return rows
    if client.lower().startswith("::ffff:") and "." in client:
        client = client[7:]  # an IPv4 client on a dual-stack listener
    v6 = ":" in client  # not modelled: the persona has no IPv6 address (fingerprint.md)
    peer = f"[{client}]:{state.client_port}" if v6 else f"{client}:{state.client_port}"
    local_ip = f"[{state.persona.network.address}]" if v6 else state.persona.network.address
    shell = state.pid
    estab = Socket(
        "tcp",
        "ESTAB",
        0,
        0,
        f"{local_ip}:{state.persona.system.ssh_port}",
        peer,
        ((shell - 1, _SESSION_FD), (shell - 9, _SESSION_FD)),
    )
    family = "6" if v6 else "4"
    index = len(rows)
    for i, row in enumerate(rows):
        if row.netid == "tcp" and row.family == family:
            index = i + 1
    return [*rows[:index], estab, *rows[index:]]


# --- names (without -n) -------------------------------------------------------------------


def _file_text(state: ShellState, path: str) -> str:
    """A file of the session's VFS (the attacker may have changed it), or ""."""
    node = state.fs.get(path)
    if node is None or node.kind != "file":
        return ""
    return state.fs.text(node)


def _table(text: str) -> list[list[str]]:
    rows = []
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if len(words) >= 2:
            rows.append(words)
    return rows


class Names:
    """Port and protocol names (/etc/services, /etc/protocols) and process names."""

    def __init__(self, services: str, protocols: str, comms: dict[int, str]) -> None:
        self._services_text = services
        self._protocols_text = protocols
        self.comms = comms
        self._services: dict[tuple[str, str], str] | None = None
        self._protocols: dict[str, str] | None = None

    def service(self, port: str, proto: str) -> str:
        if self._services is None:
            self._services = {}
            for words in _table(self._services_text):
                number, _, kind = words[1].partition("/")
                self._services.setdefault((number, kind), words[0])
        return self._services.get((port, proto), port)

    def protocol(self, number: str) -> str:
        if self._protocols is None:
            self._protocols = {w[1]: w[0] for w in _table(self._protocols_text)}
        return self._protocols.get(number, number)

    def process(self, pid: int) -> str | None:
        return self.comms.get(pid)


def _split(text: str, unix: bool) -> tuple[str, str]:
    """ss's address field (with its delimiter) and port field."""
    if unix:
        address, _, port = text.rpartition(" ")
        return address + " ", port
    if ":" not in text:
        return text, ""  # netlink / packet peer "*"
    address, _, port = text.rpartition(":")
    return address + ":", port


def _fields(socket: Socket, numeric: bool, names: Names) -> tuple[str, str, str, str]:
    unix = socket.db.startswith("unix")
    laddr, lport = _split(socket.local, unix)
    paddr, pport = _split(socket.peer, unix)
    if numeric:
        return laddr, lport, paddr, pport
    if socket.db in ("tcp", "udp"):
        lport = names.service(lport, socket.db) if lport != "*" else lport
        pport = names.service(pport, socket.db) if pport != "*" else pport
    elif socket.db == "raw":
        lport = names.protocol(lport)
    elif socket.netid == "nl":
        proto = laddr[:-1]
        laddr = _NETLINK.get(int(proto), proto) + ":" if proto.isdigit() else laddr
        if lport == "0":
            lport = "kernel"
        elif lport.isdigit():
            comm = names.process(int(lport))
            lport = f"{comm}/{lport}" if comm else lport
    elif socket.db.startswith("packet") and laddr.startswith("["):
        number = laddr[1:].split("]", 1)[0]
        if number.isdigit():
            laddr = _ETHERTYPES.get(int(number), laddr[:-1]) + ":"
    return laddr, lport, paddr, pport


# --- layout (iproute2 render_calc_width / render) ------------------------------------------


def render(rows: list[list[str]], enabled: list[bool], width: int | None, header: bool) -> str:
    """Lay out ss's columns. ``rows`` hold all 9 fields; ``width`` None = compact."""
    columns = [i for i in range(len(_HEADERS)) if enabled[i]]
    lines = ([list(_HEADERS)] if header else []) + rows
    widths: dict[int, int] = {}
    first = True
    for i in columns:
        longest = max((len(line[i]) for line in lines), default=0)
        size = longest + len(_LDELIM[i]) if (not first and longest) else longest
        if width is not None:
            size = min(size, width)
        widths[i] = size
        if size:
            first = False
    if width is not None:
        _spread(columns, widths, width)
    out = []
    for line in lines:
        text = ""
        started = False
        for i in columns:
            if not widths[i] and not line[i]:
                continue
            chunk = _LDELIM[i] if started else ""
            started = True
            token = line[i]
            if i in _RIGHT:
                chunk += " " * max(0, widths[i] - len(token) - len(chunk)) + token
            else:
                chunk += token
                chunk += " " * max(0, widths[i] - len(chunk))
            text += chunk
        out.append(text + "\n")
    return "".join(out)


def _spread(columns: list[int], widths: dict[int, int], screen: int) -> None:
    """Break the line where it overflows and spread the spare width (rightmost first)."""
    shown = [i for i in columns if widths[i]]
    line: list[int] = []
    length = 0
    k = 0
    while k < len(shown):
        i = shown[k]
        line.append(i)
        length += widths[i]
        last = k == len(shown) - 1
        if not last and length < screen:
            k += 1
            continue
        if length > screen and len(line) > 1:  # the column starts the next line
            length -= widths[i]
            line.pop()
            k -= 1
        if length != screen:
            pad = screen - length
            spacing, rem = divmod(pad, len(line))
            for j in reversed(line):
                widths[j] += spacing
                if rem:
                    widths[j] += 1
                    rem -= 1
        line, length = [], 0
        k += 1


def _screen_width(state: ShellState) -> int | None:
    """ss: the terminal's width, else $COLUMNS (exported), else unknown (compact)."""
    if state.tty and state.width > 0:
        return state.width
    columns = state.env.get("COLUMNS")
    if columns:
        digits = columns.strip()
        if digits.isdigit() and 0 < int(digits) <= 10_000:
            return int(digits)
    return None


# --- ss -------------------------------------------------------------------------------------


def ss(state: ShellState, args: list[str], out: Out) -> int:
    options = _parse(args)
    if options.has("V"):
        version = state.persona.versions.get("ss")
        if version is None:
            raise Unhandled
        out.out(version + "\n")
        return 0
    # ss is a process too: its pid (as ps would show it) names its own netlink socket
    state.last_pid += 1 + len(state.pipeline)
    own_pid = state.last_pid
    names = Names(
        _file_text(state, "/etc/services"),
        _file_text(state, "/etc/protocols"),
        _comms(state, own_pid),
    )
    stdout, stderr = listing(
        live_sockets(state, own_pid),
        options,
        names,
        root=state.uid == 0,
        width=_screen_width(state),
    )
    if stderr:
        out.err(stderr)
    out.out(stdout)
    return 0


def listing(
    sockets: list[Socket], options: _Options, names: Names, *, root: bool, width: int | None
) -> tuple[str, str]:
    """ss's stdout and stderr for ``sockets`` (in ss order) and the parsed options."""
    explicit: set[str] = set()
    for letter, dbs_of_letter in _LETTER_DBS.items():
        if options.has(letter):
            explicit |= dbs_of_letter
    families = {f for f in "46" if options.has(f)}
    if options.has("s"):
        if explicit or families or options.letters - {"s", "n", "H"}:
            raise Unhandled  # the summary followed by a listing: not modelled
        return _summary(sockets), ""
    dbs = explicit or (_INET_DBS if families else _ALL_DBS)
    if families:
        dbs = dbs & _INET_DBS
    states_of: dict[str, frozenset[str] | None]
    if options.has("a"):
        states_of = dict.fromkeys(dbs)  # every state
    elif options.has("l"):
        states_of = dict.fromkeys(dbs, _LISTENING)
    else:
        states_of = {db: _DEFAULT_STATES.get(db, _CONN) for db in dbs}
    selected = []
    for socket in sockets:
        if socket.db not in dbs:
            continue
        if families and socket.family not in families:
            continue
        wanted = states_of[socket.db]
        if wanted is not None and socket.state not in wanted and socket.db != "raw":
            continue  # raw sockets: listed whatever the state filter (ref: icmp6)
        selected.append(socket)
    all_states = {s for wanted in states_of.values() for s in (wanted or {"*", "**"})}
    enabled = [len(dbs) > 1, len(all_states) > 1, *([True] * 6), options.has("p")]
    numeric = options.has("n")
    rows = []
    for socket in selected:
        laddr, lport, paddr, pport = _fields(socket, numeric, names)
        process = _process(socket, names) if options.has("p") and root else ""
        rows.append([
            # ss prints the queues with "%-6d": a column is at least 6 wide, -H or not
            socket.netid, socket.state, f"{socket.recv_q:<6}", f"{socket.send_q:<6}",
            laddr, lport, paddr, pport, process,
        ])  # fmt: skip
    stderr = _RTNETLINK if not explicit and not families else ""
    return render(rows, enabled, width, not options.has("H")), stderr


def _comms(state: ShellState, own_pid: int) -> dict[int, str]:
    """pid -> comm of every live process ss could name (daemons, session, itself)."""
    comms = {p.pid: p.comm for p in procs.daemons(state)}
    shell = state.pid
    comms[shell - 9] = comms[shell - 1] = "sshd-session"
    comms[own_pid] = "ss"
    return comms


def _process(socket: Socket, names: Names) -> str:
    """ss -p as root (ref: an unprivileged user sees no process, not even its own
    sshd-session, which is not dumpable)."""
    users = []
    for pid, fd in socket.holders:
        comm = names.process(pid)
        if comm is not None:
            users.append(f'("{comm}",pid={pid},fd={fd})')
    return f" users:({','.join(users)})" if users else ""


def _summary(sockets: list[Socket]) -> str:
    """ss -s (format: ref)."""

    def count(db: str, family: str | None = None) -> int:
        return sum(1 for s in sockets if s.db == db and (family is None or s.family == family))

    tcp = [s for s in sockets if s.db == "tcp"]
    estab = sum(1 for s in tcp if s.state == "ESTAB")
    raw4, raw6 = count("raw", "4"), count("raw", "6")
    udp4, udp6 = count("udp", "4"), count("udp", "6")
    tcp4, tcp6 = count("tcp", "4"), count("tcp", "6")
    total = max(len(sockets) - _UNCOUNTED, len(tcp) + udp4 + udp6 + raw4 + raw6)

    def row(name: str, v4: int, v6: int) -> str:
        return f"{name}\t  {v4 + v6:<9} {v4:<9} {v6:<9}\n"

    return (
        f"Total: {total}\n"
        f"TCP:   {len(tcp)} (estab {estab}, closed 0, orphaned 0, timewait 0)\n\n"
        "Transport Total     IP        IPv6\n"
        + row("RAW", raw4, raw6)
        + row("UDP", udp4, udp6)
        + row("TCP", tcp4, tcp6)
        + row("INET", raw4 + udp4 + tcp4, raw6 + udp6 + tcp6)
        + row("FRAG", 0, 0)
        + "\n"
    )
