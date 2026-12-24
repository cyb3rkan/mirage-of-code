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
import errno
import time
from urllib.parse import urlsplit

from mirage.engine import builtins
from mirage.engine.handlers import Unhandled, procs
from mirage.engine.state import Out, ShellState
from mirage.engine.textutils import read_input
from mirage.engine.vfs import FSError, SessionFS, normalize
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
    source = {}
    # A URL the LLM may have made up is only flagged: a script can mix its text with the
    # attacker's, so the report never leaves it out
    if state.from_model:
        parts = _split_url(url)
        if (parts[1] if parts else url).lower() not in state.input_line.lower():
            source = {"source": "llm"}
    state.emit(EventId.FILE_DOWNLOAD, url=url[:2048], outfile=outfile[:1024], **source)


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


_PROCPS_KILL_USAGE = """
Usage:
 kill [options] <pid> [...]

Options:
 <pid> [...]            send signal to every <pid> listed
 -<signal>, -s, --signal <signal>
                        specify the <signal> to be sent
 -q, --queue <value>    integer value to be sent with the signal
 -l, --list=[<signal>]  list all signal names, or convert one to a name
 -L, --table            list all signal names in a nice table

 -h, --help     display this help and exit
 -V, --version  output version information and exit

For more details see kill(1).
"""
# procps-ng names signal 29 POLL (bash: IO); no real-time signals in its lists (ref).
_PROCPS_NAMES = tuple("POLL" if n == "IO" else n for n in procs.SIGNAL_NAMES)


def _procps_table() -> str:
    # "%2d %-8s" per cell; a full row's last cell is not padded, the short last row's is
    cells = [f"{n:>2} {name:<8}" for n, name in enumerate(_PROCPS_NAMES, 1)]
    rows = ["".join(cells[i : i + 7]) for i in range(0, len(cells), 7)]
    return "".join((row.rstrip() if len(row) == 7 * 11 else row) + "\n" for row in rows)


def _procps_signal(spec: str) -> int | None:
    if spec.upper().removeprefix("SIG") == "POLL":
        return 29
    return procs.signal_number(spec)


def procps_kill(state: ShellState, prog: str, argv: list[str], out: Out) -> int:
    """procps-ng 4.0.4 kill (/usr/bin/kill), over the persona's processes (texts: ref)."""
    if not argv:
        out.err(_PROCPS_KILL_USAGE)
        return 1
    signal = procs.SIGTERM
    signal_given = False  # "kill -9 -1": the first -N is the signal, the next one a pid
    rest = list(argv)
    while rest and rest[0].startswith("-") and rest[0] != "-":
        if signal_given and _is_pid(rest[0]):
            break
        option = rest.pop(0)
        if option == "--":
            break
        if option in ("-l", "--list") or option.startswith("--list="):
            spec = option.split("=", 1)[1] if "=" in option else (rest[0] if rest else None)
            if spec is None:
                names = " ".join(_PROCPS_NAMES)
                cut = names.index(" CHLD")
                out.out(names[:cut] + "\n" + names[cut + 1 :] + "\n")
                return 0
            number = _procps_signal(spec)
            if number is None or not 1 <= number <= len(_PROCPS_NAMES):
                out.err(f"{prog}: unknown signal name {spec}\n")
            elif spec.isascii() and spec.isdigit():
                out.out(_PROCPS_NAMES[number - 1] + "\n")
            else:
                out.out(f"{number}\n")
            return 0
        if option in ("-L", "--table"):
            out.out(_procps_table())
            return 0
        if option in ("-h", "--help"):
            out.out(_PROCPS_KILL_USAGE)
            return 0
        if option in ("-V", "--version"):
            out.out("kill from procps-ng 4.0.4\n")
            return 0
        if option in ("-s", "--signal", "-q", "--queue"):
            value = rest.pop(0) if rest else None
            if value is None:
                raise Unhandled  # getopt's "option requires an argument": not measured
            if option in ("-s", "--signal"):
                number = _procps_signal(value)
                signal = -1 if number is None else number  # ref: then "Invalid argument"
                signal_given = True
            continue
        number = _procps_signal(option[1:])
        if number is not None:
            signal, signal_given = number, True
            continue
        if option.startswith("--"):
            raise Unhandled  # getopt's long-option text: not modelled
        out.err(f"{prog}: invalid argument {option[1]}\n" + _PROCPS_KILL_USAGE)
        return 1
    if not rest:
        out.err(_PROCPS_KILL_USAGE)
        return 1
    status = 0
    for target in rest:
        if not _is_pid(target):
            if target.startswith("%"):
                out.err(f"{prog}: failed to parse argument: '(null)'\n")
            out.err(f"{prog}: failed to parse argument: '{target}'\n")
            status = 1
            continue
        pid = int(target)
        if signal == -1:
            out.err(f"{prog}: ({pid}): Invalid argument\n")
            status = 1
            continue
        if pid in (0, -1):  # the own process group / every process the user may signal
            if procs.kills_shell(state, signal, login_shell=False):
                raise procs.ShellKilled(signal)
            if pid == -1 and state.uid != 0:
                status = 1  # some processes refused (ref: no message)
            continue
        code = errno.ESRCH if pid < 0 else procs.send_signal(state, pid, signal)
        if code is not None:
            reason = "Operation not permitted" if code == errno.EPERM else "No such process"
            out.err(f"{prog}: ({pid}): {reason}\n")
            status = 1
    return status


def _is_pid(text: str) -> bool:
    digits = text[1:] if text.startswith("-") else text
    return digits.isascii() and digits.isdigit() and len(digits) <= 9


def php(state: ShellState, argv: list[str], out: Out) -> int:
    """PHP CLI: never runs code (-r, stdin and scripts succeed silently; texts: ref)."""
    it = iter(argv)
    for arg in it:
        if arg in ("-v", "--version"):
            out.out(state.persona.versions.get("php", "PHP 8") + "\n")
            return 0
        if arg in ("-r", "-R", "-B", "-E", "-a"):
            return 0
        if arg in ("-f", "-F"):
            script = next(it, None)
            if script is None:
                raise Unhandled
            return _script_exists(state, script, out, f"Could not open input file: {script}\n", 1)
        if arg in ("-h", "-i", "-l", "-s", "-w", "-S", "-t", "-c", "-d", "--ini"):
            raise Unhandled  # help, phpinfo, lint ... : not modelled
        if arg == "--":
            break
        if arg.startswith("-"):
            raise Unhandled  # usage + "Error in argument ...": not modelled
        return _script_exists(state, arg, out, f"Could not open input file: {arg}\n", 1)
    return 0


def _script_exists(state: ShellState, path: str, out: Out, missing: str, status: int = 2) -> int:
    try:
        state.fs.lookup(normalize(path, state.cwd))
    except FSError:
        out.err(missing)
        return status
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


def _deliver(state: ShellState, matched: list[procs.Proc], signal: int) -> list[procs.Proc]:
    """Signal each matched process; returns the ones the user may not signal.

    The attacker's own shell goes last: if the signal kills it, the session ends.
    """
    denied = []
    own = [p for p in matched if p.pid == state.pid]
    for proc in [p for p in matched if p.pid != state.pid] + own:
        if proc.pid in state.dead_pids:
            continue  # its parent's unit was just stopped (nginx workers)
        if procs.send_signal(state, proc.pid, signal) == errno.EPERM:
            denied.append(proc)
    return denied


def _match(
    state: ShellState, argv: list[str], out: Out, prog: str
) -> int | tuple[int, set[str], list[procs.Proc]]:
    """procps option parsing shared by pgrep and pkill: (signal, flags, matched) or status."""
    signal = procs.SIGTERM
    args = list(argv)
    if prog == "pkill" and args and args[0].startswith("-") and args[0][1:2] not in ("", "-"):
        number = procs.signal_number(args[0][1:])
        if number is not None:
            signal = number
            args.pop(0)
    flags: set[str] = set()
    patterns: list[str] = []
    allowed = {"f", "x"} | ({"l", "a", "c"} if prog == "pgrep" else set())
    it = iter(args)
    for arg in it:
        if arg in ("--full", "--exact", "--count", "--list-name", "--list-full"):
            flags.add({"--full": "f", "--exact": "x", "--count": "c", "--list-name": "l",
                       "--list-full": "a"}[arg])  # fmt: skip
            if not flags <= allowed:
                raise Unhandled
        elif prog == "pkill" and arg.startswith("--signal"):
            spec = arg.split("=", 1)[1] if "=" in arg else next(it, "")
            number = procs.signal_number(spec)
            if number is None:
                raise Unhandled  # procps' message: not measured
            signal = number
        elif arg.startswith("-F"):
            out.err(f"{prog}: pidfile not valid\nTry `{prog} --help' for more information.\n")
            return 1  # ref: "pkill -FOO" reads the pid file "OO"
        elif arg.startswith("-") and len(arg) > 1:
            if not set(arg[1:]) <= allowed:
                raise Unhandled  # -u USER, -t TTY, -n ...: not modelled
            flags |= set(arg[1:])
        else:
            patterns.append(arg)
    if not patterns:
        out.err(
            f"{prog}: no matching criteria specified\nTry `{prog} --help' for more information.\n"
        )
        return 2
    # The pattern is a regex for procps; attacker regexes are never compiled (ReDoS):
    # it is matched as plain text, which is what nearly every payload uses.
    pattern = patterns[0]
    matched = []
    for proc in procs.candidates(state):
        if "f" in flags and proc.pid == state.pid and state.mode == "exec":
            continue  # "bash -c CMD" execs a single command: no shell with that cmdline
        name = proc.command if "f" in flags else proc.comm[:15]
        if (name == pattern) if "x" in flags else (pattern in name):
            matched.append(proc)
    return signal, flags, matched


def pgrep(state: ShellState, argv: list[str], out: Out) -> int:
    """procps pgrep: lists, never signals (bots use it for recon)."""
    found = _match(state, argv, out, "pgrep")
    if isinstance(found, int):
        return found
    _, flags, matched = found
    if "c" in flags:
        out.out(f"{len(matched)}\n")
    elif "a" in flags:
        out.out("".join(f"{p.pid} {p.args}\n" for p in matched))
    elif "l" in flags:
        out.out("".join(f"{p.pid} {p.comm[:15]}\n" for p in matched))
    else:
        out.out("".join(f"{p.pid}\n" for p in matched))
    return 0 if matched else 1


def pkill(state: ShellState, argv: list[str], out: Out) -> int:
    """procps pkill over the persona's daemons and the login shell (texts: ref)."""
    found = _match(state, argv, out, "pkill")
    if isinstance(found, int):
        return found
    signal, _, matched = found
    if not matched:
        return 1
    denied = _deliver(state, matched, signal)
    for proc in denied:
        out.err(f"pkill: killing pid {proc.pid} failed: Operation not permitted\n")
    return 1 if len(denied) == len(matched) else 0


_KILLALL_USAGE = """Usage: killall [OPTION]... [--] NAME...
       killall -l, --list
       killall -V, --version

  -e,--exact          require exact match for very long names
  -I,--ignore-case    case insensitive process name match
  -g,--process-group  kill process group instead of process
  -y,--younger-than   kill processes younger than TIME
  -o,--older-than     kill processes older than TIME
  -i,--interactive    ask for confirmation before killing
  -l,--list           list all known signal names
  -q,--quiet          don't print complaints
  -r,--regexp         interpret NAME as an extended regular expression
  -s,--signal SIGNAL  send this signal instead of SIGTERM
  -u,--user USER      kill only process(es) running as USER
  -v,--verbose        report if the signal was successfully sent
  -V,--version        display version information
  -w,--wait           wait for processes to die
  -n,--ns PID         match processes that belong to the same namespaces
                      as PID
  -Z,--context REGEXP kill only process(es) having context
                      (must precede other arguments)

"""


def killall(state: ShellState, argv: list[str], out: Out) -> int:
    """psmisc killall over the persona's daemons (texts: ref)."""
    signal = procs.SIGTERM
    quiet = False
    names: list[str] = []
    it = iter(argv)
    for arg in it:
        if arg in ("-q", "--quiet"):
            quiet = True
        elif arg in ("-e", "--exact", "-w", "--wait"):
            continue
        elif arg in ("-s", "--signal") or arg.startswith("--signal="):
            spec = arg.split("=", 1)[1] if "=" in arg else next(it, "")
            number = procs.signal_number(spec)
            if number is None:
                out.err(f"{spec}: unknown signal; killall -l lists signals.\n")
                return 1
            signal = number
        elif arg == "--":
            names.extend(it)
        elif arg.startswith("-") and len(arg) > 1:
            number = procs.signal_number(arg[1:])
            if number is not None:
                signal = number
            elif arg[1:].isupper() or (arg[1:].isascii() and arg[1:].isdigit()):
                out.err(f"{arg[1:]}: unknown signal; killall -l lists signals.\n")
                return 1
            else:
                raise Unhandled  # -u USER, -r, -v, -l ...: not modelled
        else:
            names.append(arg)
    if not names:
        out.err(_KILLALL_USAGE)
        return 1
    status = 0
    for name in names:
        matched = [p for p in procs.candidates(state) if p.comm == name]
        denied = _deliver(state, matched, signal)
        for proc in denied:  # printed with -q too (ref)
            out.err(f"{name}({proc.pid}): Operation not permitted\n")
        if len(denied) == len(matched):  # nothing signalled
            if not quiet:
                out.err(f"{name}: no process found\n")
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


# --- file (M7b) ------------------------------------------------------------------------


def file_type(state: ShellState, argv: list[str], out: Out) -> int:
    """``file [-b] [-i] PATH...`` for the trap's notes file only: the persona's description of
    the untrapped file (real file(1) would see the hidden note's escape bytes). Any other
    path or option is not modelled (as before M7b)."""
    facts_ = state.persona.trap
    if facts_ is None or facts_.file is None:
        raise Unhandled
    brief = mime = False
    operands = []
    for arg in argv:
        if arg in ("--brief", "--mime"):
            brief, mime = brief or arg == "--brief", mime or arg == "--mime"
        elif arg.startswith("-") and len(arg) > 1 and not arg.startswith("--"):
            if set(arg[1:]) - {"b", "i"}:
                raise Unhandled
            brief, mime = brief or "b" in arg, mime or "i" in arg
        elif arg.startswith("-") and arg != "-":
            raise Unhandled
        else:
            operands.append(arg)
    answer = facts_.file_mime if mime else facts_.file_type
    if not operands:
        raise Unhandled
    lines = []
    for operand in operands:
        try:
            physical, node = state.fs.lookup(normalize(operand, state.cwd))
        except FSError as exc:
            raise Unhandled from exc
        readable = SessionFS.allowed(node, state.uid, state.gids, 4)
        if physical != facts_.file or state.fs.changed(physical) or not readable:
            raise Unhandled
        lines.append(answer if brief else f"{operand}: {answer}")
    out.out("".join(f"{line}\n" for line in lines))
    return 0
