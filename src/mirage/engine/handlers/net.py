"""ip (iproute2) for the persona's single virtio NIC. On a terminal iproute2 colors
names and addresses like ref-ubuntu; in a pipe it prints plain text."""

from __future__ import annotations

import re

from mirage.engine.handlers import Unhandled
from mirage.engine.state import Out, ShellState
from mirage.persona import facts

_USAGE = """Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }
       ip [ -force ] -batch filename
where  OBJECT := { address | addrlabel | fou | help | ila | ioam | l2tp | link |
                   macsec | maddress | monitor | mptcp | mroute | mrule |
                   neighbor | neighbour | netconf | netns | nexthop | ntable |
                   ntbl | route | rule | sr | stats | tap | tcpmetrics |
                   token | tunnel | tuntap | vrf | xfrm }
       OPTIONS := { -V[ersion] | -s[tatistics] | -d[etails] | -r[esolve] |
                    -h[uman-readable] | -iec | -j[son] | -p[retty] |
                    -f[amily] { inet | inet6 | mpls | bridge | link } |
                    -4 | -6 | -M | -B | -0 |
                    -l[oops] { maximum-addr-flush-attempts } | -echo | -br[ief] |
                    -o[neline] | -t[imestamp] | -ts[hort] | -b[atch] [filename] |
                    -rc[vbuf] [size] | -n[etns] name | -N[umeric] | -a[ll] |
                    -c[olor]}
"""

_IFNAME, _UP, _MAC, _V4, _V6 = "1;36", "1;32", "1;33", "1;35", "1;94"
_ZERO_MAC = "00:00:00:00:00:00"


class _Paint:
    def __init__(self, on: bool) -> None:
        self.on = on

    def __call__(self, code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.on else text


def ip(state: ShellState, args: list[str], out: Out) -> int:
    family: str | None = None
    brief = False
    rest = list(args)
    while rest and rest[0].startswith("-"):
        option = rest.pop(0)
        if option == "-4":
            family = "inet"
        elif option == "-6":
            family = "inet6"
        elif option in ("-br", "-brief"):
            brief = True
        elif option in ("-c", "-color", "--color", "-color=auto"):
            continue
        else:
            raise Unhandled
    if not rest:
        out.err(_USAGE)
        return 255
    obj, command = rest[0], rest[1:]
    # iproute2 accepts any prefix of an object name ("a", "addr", "address")
    kind = next(
        (k for k, name in _OBJECTS if obj and name.startswith(obj) and len(obj) >= len(k)), None
    )
    if kind is None:
        raise Unhandled
    paint = _Paint(state.tty)
    net = state.persona.network
    if command and command[0] in ("show", "list", "ls", "lst"):
        command = command[1:]
    if command[:1] == ["dev"]:
        command = command[1:]
    if len(command) > 1 or (command and kind not in ("a", "l")):
        raise Unhandled
    device = command[0] if command else None
    if device is not None and device not in ("lo", net.interface):
        out.err(f'Device "{device}" does not exist.\n')
        return 1
    if kind == "a":
        text = _brief(state, paint, family) if brief else _addresses(state, paint, family)
    elif brief or (kind == "l" and family) or family == "inet6":
        raise Unhandled
    elif kind == "l":
        text = _links(state, paint)
    elif kind == "r":
        text = _routes(state, paint)
    else:
        text = (
            f"{paint(_V4, net.gateway + ' ')}dev {paint(_IFNAME, net.interface + ' ')}"
            f"lladdr {paint(_MAC, net.gateway_mac + ' ')}REACHABLE \n"
        )
    if device is not None:
        text = _only_device(text, device)
    out.out(text)
    return 0


# (shortest accepted abbreviation, full name) of the modelled objects
_OBJECTS = (("a", "address"), ("l", "link"), ("r", "route"), ("n", "neighbour"), ("n", "neighbor"))


def _only_device(text: str, device: str) -> str:
    """Keep the interface block(s) of one device (``ip a show dev X``)."""
    blocks: list[list[str]] = []
    for line in text.splitlines(keepends=True):
        if not line.startswith(" ") or not blocks:
            blocks.append([line])
        else:
            blocks[-1].append(line)
    plain = re.compile(r"\x1b\[[0-9;]*m")
    return "".join(
        "".join(b) for b in blocks if f" {device}: " in plain.sub("", b[0]).split("<", 1)[0]
    )


def _lo_header(paint: _Paint, mode: bool) -> str:
    default = "mode DEFAULT " if mode else ""
    return (
        f"1: {paint(_IFNAME, 'lo: ')}<LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state "
        f"UNKNOWN {default}group default qlen 1000\n"
        f"    link/loopback {paint(_MAC, _ZERO_MAC)} brd {paint(_MAC, _ZERO_MAC)}\n"
    )


def _nic_header(state: ShellState, paint: _Paint, mode: bool) -> str:
    net = state.persona.network
    default = "mode DEFAULT " if mode else ""
    altnames = (net.altname, "enx" + net.mac.replace(":", "")) if net.altname else ()
    return (
        f"2: {paint(_IFNAME, net.interface + ': ')}<BROADCAST,MULTICAST,UP,LOWER_UP> "
        f"mtu {net.mtu} qdisc mq state {paint(_UP, 'UP ')}{default}group default qlen 1000\n"
        f"    link/ether {paint(_MAC, net.mac)} brd {paint(_MAC, 'ff:ff:ff:ff:ff:ff')}\n"
        + "".join(f"    altname {name}\n" for name in altnames)
    )


def _lease(state: ShellState) -> int:
    """Seconds left of the DHCP lease (one day, renewed at half time)."""
    return 86400 - int(state.fs.now() % 43200)


def _addresses(state: ShellState, paint: _Paint, family: str | None) -> str:
    net = state.persona.network
    v4 = family in (None, "inet")
    v6 = family in (None, "inet6")
    lease = _lease(state)
    lo = _lo_header(paint, False)
    nic = _nic_header(state, paint, False)
    if family is not None:  # -4 / -6 drop the link/ether lines
        lo = lo.splitlines(keepends=True)[0]
        nic = "".join(line for line in nic.splitlines(keepends=True) if "link/" not in line)
    text = lo
    if v4:
        text += (
            f"    inet {paint(_V4, '127.0.0.1')}/8 scope host lo\n"
            "       valid_lft forever preferred_lft forever\n"
        )
    if v6:
        text += (
            f"    inet6 {paint(_V6, '::1')}/128 scope host noprefixroute \n"
            "       valid_lft forever preferred_lft forever\n"
        )
    text += nic
    if v4:
        brd = facts.broadcast(net.address, net.prefix)
        text += (
            f"    inet {paint(_V4, net.address)}/{net.prefix} metric 100 "
            f"brd {paint(_V4, brd + ' ')}"
            f"scope global dynamic {net.interface}\n"
            f"       valid_lft {lease}sec preferred_lft {lease}sec\n"
        )
    if v6:
        text += (
            f"    inet6 {paint(_V6, facts.link_local(net.mac))}/64 scope link proto kernel_ll \n"
            "       valid_lft forever preferred_lft forever\n"
        )
    return text


def _brief(state: ShellState, paint: _Paint, family: str | None) -> str:
    net = state.persona.network
    lo_addrs = []
    nic_addrs = []
    if family in (None, "inet"):
        lo_addrs.append(f"{paint(_V4, '127.0.0.1')}/8")
        nic_addrs.append(f"{paint(_V4, net.address)}/{net.prefix} metric 100")
    if family in (None, "inet6"):
        lo_addrs.append(f"{paint(_V6, '::1')}/128")
        nic_addrs.append(f"{paint(_V6, facts.link_local(net.mac))}/64")
    return (
        f"{paint(_IFNAME, f'{"lo":<16} ')}UNKNOWN        {' '.join(lo_addrs)} \n"
        f"{paint(_IFNAME, f'{net.interface:<16} ')}{paint(_UP, f'{"UP":<14} ')}"
        f"{' '.join(nic_addrs)} \n"
    )


def _links(state: ShellState, paint: _Paint) -> str:
    return _lo_header(paint, True) + "".join(
        line for line in _nic_header(state, paint, True).splitlines(keepends=True)
    )


def _routes(state: ShellState, paint: _Paint) -> str:
    net = state.persona.network
    subnet = facts.network_address(net.address, net.prefix)
    dev = paint(_IFNAME, net.interface + " ")
    src = paint(_V4, net.address + " ")
    return (
        f"default via {paint(_V4, net.gateway + ' ')}dev {dev}proto dhcp src {src}metric 100 \n"
        f"{paint(_V4, f'{subnet}/{net.prefix} ')}dev {dev}proto kernel scope link src {src}"
        "metric 100 \n"
        f"{paint(_V4, net.gateway + ' ')}dev {dev}proto dhcp scope link src {src}metric 100 \n"
    )
