"""Programs bots run that are neither coreutils nor shells (texts from ref-ubuntu).

- Downloaders (``wget``, ``curl``, busybox ``wget``/``tftp``/``ftpget``): the URL is
  logged as an IOC (``cowrie.session.file_download``) and **nothing is fetched**;
  the output is the failure ref-ubuntu prints when the host does not resolve
  (names) or refuses the connection (IP addresses). Parsing a URL is pure string
  work (``urllib.parse``), no socket is opened (security rule 3).
- Interpreters (``python3``, ``perl``): code given with ``-c``/``-e`` or in a file is
  never run and never sent to the LLM (security rule 8); they succeed silently.
- Bot housekeeping (``chattr``, ``crontab``, ``chpasswd``, ``passwd``, ``pkill``,
  ``killall``, ``which``): realistic quiet success or the error ref-ubuntu shows.
"""

from __future__ import annotations

import contextlib
import time
from urllib.parse import urlsplit

from mirage.engine import builtins
from mirage.engine.handlers import procs
from mirage.engine.state import Out, ShellState
from mirage.engine.textutils import read_input
from mirage.engine.vfs import FSError, normalize
from mirage.models import EventId

MAX_URLS = 16


def _is_ip(host: str) -> bool:
    parts = host.split(".")
    return len(parts) == 4 and all((p.isascii() and p.isdigit()) and int(p) < 256 for p in parts)


def _quotes(state: ShellState) -> tuple[str, str]:
    """GNU programs use typographic quotes in a UTF-8 locale, ASCII otherwise."""
    lang = state.get_var("LC_ALL") or state.get_var("LANG") or ""
    return ("\u2018", "\u2019") if "UTF-8" in lang.upper() else ("'", "'")


def _split_url(raw: str) -> tuple[str, str, int] | None:
    """(url as wget shows it, host, port) or None if there is no host."""
    url = raw if "://" in raw else "http://" + raw
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname or ""
    if not host:
        return None
    default = {"https": 443, "ftp": 21}.get(parts.scheme, 80)
    return url, host, port or default


def log_download(state: ShellState, url: str, outfile: str) -> None:
    state.emit(EventId.FILE_DOWNLOAD, url=url[:2048], outfile=outfile[:1024])


# --- wget -----------------------------------------------------------------------------

_WGET_VALUE_OPTS = frozenset(
    [
        "-O",
        "-o",
        "-a",
        "-P",
        "-T",
        "-t",
        "-U",
        "-e",
        "-w",
        "-Y",
        "-i",
        "-B",
        "--header",
        "--user-agent",
        "--output-document",
        "--directory-prefix",
        "--tries",
        "--timeout",
        "--post-data",
        "--referer",
    ]
)


def wget(state: ShellState, argv: list[str], out: Out) -> int:
    quiet = False
    output: str | None = None
    urls: list[str] = []
    it = iter(argv)
    for arg in it:
        if arg in ("-q", "--quiet", "-nv", "--no-verbose"):
            quiet = True
        elif arg in _WGET_VALUE_OPTS:
            value = next(it, "")
            if arg in ("-O", "--output-document"):
                output = value
        elif arg.startswith("--output-document="):
            output = arg.split("=", 1)[1]
        elif arg.startswith("-O") and len(arg) > 2:
            output = arg[2:]
        elif arg.startswith("-") and arg != "-":
            continue
        else:
            urls.append(arg)
    if not urls:
        out.err(
            "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\n"
            "Try `wget --help' for more options.\n"
        )
        return 1
    left, right = _quotes(state)
    for raw in urls[:MAX_URLS]:
        split = _split_url(raw)
        name = raw.rstrip("/").rsplit("/", 1)[-1] or "index.html"
        target = output or name
        log_download(state, raw, "-" if target == "-" else normalize(target, state.cwd))
        if output and output != "-":
            _create_empty(state, output)  # wget -O truncates/creates before connecting
        if quiet:
            continue
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(state.fs.now()))
        if split is None:
            out.err(f"{raw}: Invalid URL {raw}: Unsupported scheme\n")
            continue
        url, host, port = split
        out.err(f"--{stamp}--  {url}\n")
        if _is_ip(host):
            out.err(f"Connecting to {host}:{port}... failed: Connection refused.\n")
        else:
            out.err(
                f"Resolving {host} ({host})... failed: Temporary failure in name resolution.\n"
                f"wget: unable to resolve host address {left}{host}{right}\n"
            )
    return 4


def _create_empty(state: ShellState, path: str) -> None:
    with contextlib.suppress(FSError):
        state.fs.write_file(
            normalize(path, state.cwd), b"", uid=state.uid, gids=state.gids, append=False
        )


# --- curl -----------------------------------------------------------------------------

CURL_METER = (
    "  % Total    % Received % Xferd  Average Speed  Time    Time    Time   Current\n"
    "                                 Dload  Upload  Total   Spent   Left   Speed\n"
    "\r  0      0   0      0   0      0      0      0                              0\n"
)
_CURL_VALUE_OPTS = frozenset(
    [
        "-o",
        "-A",
        "-H",
        "-d",
        "-X",
        "-e",
        "-u",
        "-m",
        "-x",
        "-T",
        "-F",
        "-b",
        "-c",
        "--output",
        "--user-agent",
        "--header",
        "--data",
        "--request",
        "--max-time",
        "--connect-timeout",
        "--retry",
        "--proxy",
    ]
)


def curl(state: ShellState, argv: list[str], out: Out) -> int:
    silent = show_error = remote_name = False
    output: str | None = None
    urls: list[str] = []
    it = iter(argv)
    for arg in it:
        if arg in _CURL_VALUE_OPTS:
            value = next(it, "")
            if arg in ("-o", "--output"):
                output = value
        elif arg.startswith("--"):
            silent = silent or arg == "--silent"
            show_error = show_error or arg == "--show-error"
            remote_name = remote_name or arg == "--remote-name"
        elif arg.startswith("-") and len(arg) > 1:
            flags = arg[1:]
            if "o" in flags and flags.endswith("o"):
                output = next(it, "")
            silent = silent or "s" in flags
            show_error = show_error or "S" in flags
            remote_name = remote_name or "O" in flags
        else:
            urls.append(arg)
    if not urls:
        out.err("curl: try 'curl --help' or 'curl --manual' for more information\n")
        return 2
    status = 0
    for raw in urls[:MAX_URLS]:
        split = _split_url(raw)
        name = raw.rstrip("/").rsplit("/", 1)[-1]
        target = output or (name if remote_name else "-")
        log_download(state, raw, "-" if target == "-" else normalize(target, state.cwd))
        if not silent and (not state.tty or output or remote_name):
            out.err(CURL_METER)
        if split is None:
            message, status = "curl: (3) URL rejected: Malformed input to a URL function\n", 3
        elif _is_ip(split[1]):
            _, host, port = split
            message = (
                f"curl: (7) Failed to connect to {host} port {port} after 0 ms: "
                "Could not connect to server\n"
            )
            status = 7
        else:
            message, status = f"curl: (6) Could not resolve host: {split[1]}\n", 6
        if not silent or show_error:
            out.err(message)
    return status


# --- busybox downloaders ------------------------------------------------------------------


def busybox_wget(state: ShellState, argv: list[str], out: Out) -> int:
    urls = [a for a in argv if not a.startswith("-")]
    if not urls:
        out.err("BusyBox v1.37.0 (Ubuntu 1:1.37.0-7ubuntu1) multi-call binary.\n\n"
                "Usage: wget [-cqS] [--spider] [-O FILE] [-o LOGFILE] [--header STR]\n"
                "\t[--post-data STR | --post-file FILE] [-Y on/off]\n"
                "\t[-P DIR] [-U AGENT] [-T SEC] URL...\n")  # fmt: skip
        return 1
    status = 0
    for raw in urls[:MAX_URLS]:
        log_download(
            state, raw, normalize(raw.rstrip("/").rsplit("/", 1)[-1] or "index.html", state.cwd)
        )
        split = _split_url(raw)
        host = split[1] if split else raw
        if split and _is_ip(host):
            out.err(f"wget: can't connect to remote host ({host}): Connection refused\n")
        else:
            out.err(f"wget: bad address '{host}'\n")
        status = 1
    return status


def busybox_tftp(state: ShellState, argv: list[str], out: Out) -> int:
    """``tftp -g -r FILE HOST`` / ``ftpget HOST LOCAL REMOTE``: logged as IOC URLs."""
    remote = local = None
    rest: list[str] = []
    it = iter(argv)
    for arg in it:
        if arg == "-r":
            remote = next(it, None)
        elif arg == "-l":
            local = next(it, None)
        elif not arg.startswith("-"):
            rest.append(arg)
    host = rest[0] if rest else ""
    file = remote or (rest[2] if len(rest) > 2 else "")
    if host:
        log_download(state, f"tftp://{host}/{file}", normalize(local or file or ".", state.cwd))
    out.err(f"tftp: can't connect to remote host ({host}): Connection refused\n" if _is_ip(host)
            else f"tftp: bad address '{host}'\n")  # fmt: skip
    return 1


# --- interpreters -------------------------------------------------------------------------


def python3(state: ShellState, argv: list[str], out: Out) -> int:
    """Never runs code: ``-c``/``-m``/stdin succeed silently, a missing script is an error."""
    if argv and argv[0] in ("-V", "--version"):
        out.out(state.persona.versions.get("python3", "Python 3") + "\n")
        return 0
    it = iter(argv)
    for arg in it:
        if arg in ("-c", "-m"):
            return 0
        if arg.startswith("-"):
            continue
        missing = (
            f"python3: can't open file '{normalize(arg, state.cwd)}': "
            "[Errno 2] No such file or directory\n"
        )
        return _script_exists(state, arg, out, missing)
    return 0


def perl(state: ShellState, argv: list[str], out: Out) -> int:
    if argv and argv[0] in ("-v", "--version"):
        out.out("\n" + state.persona.versions.get("perl", "This is perl 5") + "\n")
        return 0
    for arg in argv:
        if arg.startswith("-e") or arg.startswith("-E"):
            return 0
        if arg.startswith("-"):
            continue
        return _script_exists(
            state, arg, out, f'Can\'t open perl script "{arg}": No such file or directory\n'
        )
    return 0


def _script_exists(state: ShellState, path: str, out: Out, missing: str) -> int:
    try:
        state.fs.lookup(normalize(path, state.cwd))
    except FSError:
        out.err(missing)
        return 2
    return 0


# --- bot housekeeping ---------------------------------------------------------------------


def chattr(state: ShellState, argv: list[str], out: Out) -> int:
    status = 0
    for arg in argv:
        if arg.startswith(("-", "+", "=")) and len(arg) > 1 and arg[1:].isalpha():
            continue
        try:
            state.fs.lookup(normalize(arg, state.cwd))
        except FSError as exc:
            out.err(f"chattr: {exc.message} while trying to stat {arg}\n")
            status = 1
    return status


def crontab(state: ShellState, argv: list[str], out: Out) -> int:
    user = state.user.name
    for i, arg in enumerate(argv):
        if arg == "-u" and i + 1 < len(argv):
            user = argv[i + 1]
    flags = {a for a in argv if a in ("-l", "-r", "-e", "-i")}
    operands = [
        a for i, a in enumerate(argv) if not a.startswith("-") and (i == 0 or argv[i - 1] != "-u")
    ]
    if "-l" in flags or "-r" in flags:
        if user not in state.crontabs:
            out.err(f"no crontab for {user}\n")
            return 1
        if "-l" in flags:
            out.out(state.crontabs[user])
        else:
            del state.crontabs[user]
        return 0
    if "-e" in flags:
        return 0
    source = operands[0] if operands else "-"
    text = read_input(state, "crontab", source, out)
    if text is None:
        return 1
    state.crontabs[user] = text[:8192]
    return 0


def chpasswd(state: ShellState, argv: list[str], out: Out) -> int:
    """Root succeeds silently (ref behaviour for non-root below)."""
    lines = [line for line in (out.stdin or "").splitlines() if line.strip()]
    if state.uid == 0:
        return 0
    status = 0
    for number, line in enumerate(lines, start=1):
        target = line.split(":", 1)[0]
        out.out(f"Changing password for {target}.\n")
        out.err(
            f"chpasswd: (user {target}) pam_chauthtok() failed, error:\n"
            "Authentication token manipulation error\n"
            f"chpasswd: (line {number}, user {target}) password not changed\n"
        )
        status = 1
    return status


def passwd(state: ShellState, argv: list[str], out: Out) -> int:
    name = next((a for a in argv if not a.startswith("-")), state.user.name)
    if state.uid == 0 and out.stdin is not None:
        return 0
    out.out(f"Changing password for {name}.\n")
    prompt = "New password: " if state.uid == 0 else "Current password: "
    out.err(
        f"{prompt}passwd: Authentication token manipulation error\npasswd: password unchanged\n"
    )
    return 10


def _signal(state: ShellState, matched: list[procs.Proc]) -> list[procs.Proc]:
    """The matched processes the user may not signal (root may signal all)."""
    if state.uid == 0:
        return []
    return [p for p in matched if p.user != state.user.name]


def pkill(state: ShellState, argv: list[str], out: Out) -> int:
    patterns = [a for a in argv if not a.startswith("-")]
    if not patterns:
        out.err("pkill: no matching criteria specified\nTry `pkill --help' for more information.\n")
        return 2
    full = "--full" in argv or any(
        a.startswith("-") and not a.startswith("--") and "f" in a[1:] for a in argv
    )
    # The pattern is a regex for pkill; attacker regexes are never compiled (ReDoS):
    # it is matched as plain text, which is what nearly every payload uses.
    pattern = patterns[0]
    matched = [p for p in procs.daemons(state) if pattern in (p.command if full else p.comm[:15])]
    if not matched:
        return 1
    denied = _signal(state, matched)
    for proc in denied:
        out.err(f"pkill: killing pid {proc.pid} failed: Operation not permitted\n")
    return 1 if len(denied) == len(matched) else 0


def killall(state: ShellState, argv: list[str], out: Out) -> int:
    names = [a for a in argv if not a.startswith("-")]
    if not names:
        out.err("Usage: killall [OPTION]... [--] NAME...\n")
        return 1
    quiet = "-q" in argv
    status = 0
    for name in names:
        matched = [p for p in procs.daemons(state) if p.comm == name]
        if not matched:
            if not quiet:
                out.err(f"{name}: no process found\n")
            status = 1
            continue
        denied = _signal(state, matched)
        if not quiet:
            for proc in denied:
                out.err(f"{name}({proc.pid}): Operation not permitted\n")
        if len(denied) == len(matched):
            status = 1
    return status


def which(state: ShellState, argv: list[str], out: Out) -> int:
    status = 0
    for name in (a for a in argv if not a.startswith("-")):
        path = builtins.find_in_path(state, name) if "/" not in name else None
        if path is None:
            status = 1
        else:
            out.out(path + "\n")
    return status
