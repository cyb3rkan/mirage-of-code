"""sudo and su: options, password prompts and environments (docs/SPEC.md §11 M6b).

Texts and timings are sudo-rs 0.2.13 and util-linux su as measured on ref-ubuntu
26.04 (2026-12-21). The persona says who may use sudo (``sudo.group``) and how long
things take; the password that opens an account is the one the SSH login was
accepted with (the account's own). Nothing else opens anything: su to another
account always fails, as root's password is not known. Every password typed is
logged once (``mirage.prompt.password``); a honeytoken typed there is a use
(``mirage.honeytoken.triggered``, ``how`` sudo/su), whatever the answer.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from mirage import honeytokens
from mirage.engine import tokenwatch
from mirage.engine.state import LOGIN_PROFILE_ENV, Out, ShellState
from mirage.engine.tty import read_line, show, wait
from mirage.models import EventId, Interrupted, LineInput, ReadRequest
from mirage.persona.loader import User

MAX_LOGGED_PASSWORD = 256
SUDO_PROMPT = "[sudo: authenticate] Password: "
SU_PROMPT = "Password: "
NOT_ATTEMPTED = "sudo: Authentication required but not attempted\n"

SUDO_USAGE = (
    "usage: sudo -h | -K | -k | -V\n"
    "usage: sudo [-ABbknS] [-p prompt] [-D directory] [-g group] [-u user] [-i | -s] "
    "[command [arg ...]]\n"
    "usage: sudo -v [-ABknS] [-p prompt] [-g group] [-u user]\n"
    "usage: sudo -l [-ABknS] [-p prompt] [-U user] [-g group] [-u user] [command [arg ...]]\n"
    "usage: sudo -e [-ABknS] [-p prompt] [-D directory] [-g group] [-u user] file ...\n"
)
SUDO_NO_ACTION = (
    "expected one of these actions: --help, --version, --remove-timestamp, --validate, "
    "--list, --edit, --login, --shell, a command as a positional argument, "
    "--reset-timestamp\n"
)
SUDO_HELP = (
    "sudo - run commands as another user\n" + SUDO_USAGE + "Options:\n"
    "  -A, --askpass                 use a helper program for password prompting\n"
    "  -b, --background              run command in the background\n"
    "  -B, --bell                    ring bell when prompting\n"
    "  -D, --chdir=directory         change the working directory before running command\n"
    "  -e, --edit                    edit files instead of running a command\n"
    "  -g, --group=group             run command as the specified group name or ID\n"
    "  -h, --help                    display help message and exit\n"
    "  -i, --login                   run login shell as the target user; a command may also "
    "be specified\n"
    "  -K, --remove-timestamp        remove timestamp file completely\n"
    "  -k, --reset-timestamp         invalidate timestamp file\n"
    "  -l, --list                    list user's privileges or check a specific command; use "
    "twice for longer format\n"
    "  -n, --non-interactive         non-interactive mode, no prompts are used\n"
    "  -p, --prompt=prompt           use the specified password prompt\n"
    "  -S, --stdin                   read password from standard input\n"
    "  -s, --shell                   run shell as the target user; a command may also be "
    "specified\n"
    "  -U, --other-user=user         in list mode, display privileges for user\n"
    "  -u, --user=user               run command (or edit file) as specified user name or ID\n"
    "  -V, --version                 display version information and exit\n"
    "  -v, --validate                update user's timestamp without running a command\n"
    "      --preserve-env=list       preserve specific environment variables\n"
    "  --                            stop processing command line arguments\n"
)

# short options: flags, and those that take a value (attached or next word)
_SUDO_FLAGS = "AbBehiKklnSsVv"
_SUDO_VALUES = "DgpUu"
_SUDO_LONG = {
    "askpass": "A", "background": "b", "bell": "B", "edit": "e", "help": "h", "login": "i",
    "remove-timestamp": "K", "reset-timestamp": "k", "list": "l", "non-interactive": "n",
    "stdin": "S", "shell": "s", "version": "V", "validate": "v", "chdir": "D", "group": "g",
    "prompt": "p", "other-user": "U", "user": "u", "preserve-env": "E",
}  # fmt: skip


@dataclass
class SudoOptions:
    flags: set[str] = field(default_factory=set)
    values: dict[str, str] = field(default_factory=dict)
    command: list[str] = field(default_factory=list)


def parse_sudo(args: list[str]) -> SudoOptions | None:
    """sudo's command line; None: an option sudo-rs does not know."""
    opts = SudoOptions()
    rest = list(args)
    while rest:
        word = rest[0]
        if word == "--":
            rest.pop(0)
            break
        if not word.startswith("-") or word == "-":
            break
        rest.pop(0)
        if word.startswith("--"):
            name, eq, value = word[2:].partition("=")
            short = _SUDO_LONG.get(name)
            if short is None:
                return None
            if short in _SUDO_VALUES or short == "E":
                if not eq:
                    if short == "E" or not rest:
                        return None
                    value = rest.pop(0)
                opts.values[short] = value
            elif eq:
                return None
            else:
                if short == "l" and "l" in opts.flags:
                    opts.flags.add("L")
                opts.flags.add(short)
            continue
        for i, char in enumerate(word[1:], 1):
            if char in _SUDO_VALUES:
                value = word[i + 1 :]
                if not value:
                    if not rest:
                        return None
                    value = rest.pop(0)
                opts.values[char] = value
                break
            if char not in _SUDO_FLAGS:
                return None
            if char == "l" and "l" in opts.flags:
                opts.flags.add("L")  # -ll: the long list
            opts.flags.add(char)
    opts.command = rest
    return opts


# measured: a user outside the sudo group is refused before any password, -n too
NOT_SUDOER = "sudo: I'm sorry {user}. I'm afraid I can't do that\n"


def is_sudoer(state: ShellState, user: User) -> bool:
    facts = state.persona.sudo
    if user.uid == 0:
        return True
    if facts is None:
        return False
    return any(g.name == facts.group and user.name in g.members for g in state.persona.groups)


def _accepts(state: ShellState, user: User, password: str) -> bool:
    """The account's own password: the one its SSH login was accepted with."""
    return (
        state.login_password is not None
        and user.name == state.login_user
        and password == state.login_password
    )


def _record(
    state: ShellState, program: str, user: User, password: str, accepted: bool, attempt: int
) -> None:
    state.emit(
        EventId.PROMPT_PASSWORD,
        program=program,
        user=user.name,
        password=password[:MAX_LOGGED_PASSWORD],
        accepted=accepted,
        attempt=attempt,
    )
    for name in honeytokens.find(password, state.persona.token_values):
        tokenwatch.note_used(
            state, name, program, accepted=accepted, user=user.name, program=program
        )


def sudo_prompt(state: ShellState, opts: SudoOptions, user: User, target: User) -> str:
    custom = opts.values.get("p")
    if custom is None:
        return SUDO_PROMPT
    host = state.persona.hostname
    out, i = [], 0
    while i < len(custom):  # sudo's escapes: %u %U %h %H %p %%
        char = custom[i]
        if char == "%" and i + 1 < len(custom):
            code = custom[i + 1]
            subst = {"u": user.name, "U": target.name, "h": host, "H": host, "p": user.name}
            if code in subst:
                out.append(subst[code])
                i += 2
                continue
            if code == "%":
                out.append("%")
                i += 2
                continue
        out.append(char)
        i += 1
    return "".join(out)[:256]


async def authenticate_sudo(
    state: ShellState, out: Out, user: User, prompt: str, *, from_stdin: bool
) -> int | None:
    """sudo's password prompt for ``user`` (the invoking user). None: authenticated;
    else the exit status, the messages printed. Ctrl+C raises Interrupted."""
    facts = state.persona.sudo
    tries, delay, timeout = (3, (1.7, 2.7), 300.0)
    if facts is not None:
        tries, delay, timeout = facts.tries, facts.fail_delay, facts.timeout
    lines = (out.stdin or "").splitlines() if from_stdin else []
    for attempt in range(1, tries + 1):
        if from_stdin:  # -S: the prompt goes to stderr, the password comes from stdin
            await show(state, out, prompt + "\n")
            if not lines:
                await show(state, out, NOT_ATTEMPTED)
                return 1
            got = LineInput("line", lines.pop(0))
        else:
            got = await read_line(state, out, prompt, ReadRequest("stars", timeout=timeout))
            if got.end == "interrupt":
                await show(state, out, "\n\n")  # sudo's new line, then bash's (SIGINT)
                raise Interrupted(echo=False)
            if got.end == "eof":
                await show(state, out, "\n" + NOT_ATTEMPTED)
                return 1
            if got.end == "timeout":
                await show(state, out, "\nsudo: timed out\n")
                return 1
            await show(state, out, "\n")
        accepted = _accepts(state, user, got.text)
        _record(state, "sudo", user, got.text, accepted, attempt)
        if accepted:
            return None
        await wait(state, out, random.uniform(*delay))  # noqa: S311 - pam_unix, not crypto
        if attempt < tries:
            await show(state, out, "sudo: Authentication failed, try again.\n")
        else:
            await show(state, out, f"sudo: maximum {tries} incorrect authentication attempts\n")
    return 1


async def authenticate_su(state: ShellState, out: Out, target: User) -> int | None:
    """su's prompt for ``target``'s password. None: authenticated (only the account
    the session logged in as); else the exit status. Ctrl+C raises Interrupted."""
    facts = state.persona.su
    if out.stdin is not None or state.reader is None or state.mode != "interactive":
        # PAM reads stdin (a pipe, or nothing): no echo to turn off, no new line
        await show(state, out, SU_PROMPT)
        lines = (out.stdin or "").splitlines()
        got = LineInput("line", lines[0]) if lines else LineInput("eof")
    else:
        got = await read_line(state, out, SU_PROMPT, ReadRequest("hidden"))
        if got.end == "interrupt":
            await show(state, out, "\n")
            raise Interrupted(echo=False)
        await show(state, out, "\n")
    if got.end == "line":
        accepted = _accepts(state, target, got.text)
        _record(state, "su", target, got.text, accepted, 1)
        if accepted:
            return None
        await wait(state, out, random.uniform(*facts.fail_delay))  # noqa: S311
    else:  # Ctrl+D: no password at all
        await wait(state, out, facts.eof_delay)
    await show(state, out, "su: Authentication failure\n")
    return 1


def sudo_env(
    state: ShellState, invoker: User, target: User, command: list[str]
) -> dict[str, str | None]:
    """sudo-rs's env_reset as measured (``sudo env``): TERM, LANG and LC_ALL kept (the
    other kept names are sudo's documented defaults, not measured), the target's
    identity, secure_path, SUDO_* with sudo-rs's SUDO_HOME. No MAIL. ``command`` is
    what sudo runs, its path resolved (SUDO_COMMAND=/usr/bin/env)."""
    facts = state.persona.sudo
    kept = ("TERM", "DISPLAY", "COLORTERM", "LANG", "LANGUAGE", "LC_ALL", "LS_COLORS", "XAUTHORITY")
    env: dict[str, str | None] = {k: state.env[k] for k in kept if state.env.get(k) is not None}
    env.update(
        {
            "HOME": target.home,
            "LOGNAME": target.name,
            "USER": target.name,
            "SHELL": target.shell,
            "PATH": facts.secure_path if facts is not None else state.persona.system.path,
            "SUDO_COMMAND": " ".join(command)[:4096] if command else target.shell,
            "SUDO_USER": invoker.name,
            "SUDO_UID": str(invoker.uid),
            "SUDO_GID": str(invoker.gid),
            "SUDO_HOME": invoker.home,
        }
    )
    return env


def command_env(env: dict[str, str | None], cwd: str) -> dict[str, str | None]:
    """What a command sees when the target's shell runs it with -c (sudo -i/-s cmd,
    su -c), measured: bash sets PWD and runs the last simple command by exec, which
    takes back its own SHLVL increment (sudo's cleared environment: SHLVL=0)."""
    env = dict(env)
    env["PWD"] = cwd
    level = env.get("SHLVL") or "0"
    env["SHLVL"] = level if level.isdigit() and len(level) < 6 else "0"
    return env


def shell_level(env: dict[str, str | None]) -> str:
    level = env.get("SHLVL") or "0"
    return str(int(level) + 1) if level.isdigit() and len(level) < 6 else "1"


def su_env(state: ShellState, target: User, *, login: bool) -> dict[str, str | None]:
    """util-linux su: ``-`` starts from a clean login environment (TERM kept); without
    it HOME and SHELL change (and USER, LOGNAME for a non-root target), and PAM sets
    PATH and MAIL. SHLVL is the caller's to set: a shell adds one, ``-c`` does not."""
    if login:
        env: dict[str, str | None] = {
            k: state.env[k] for k in ("TERM", "LANG") if state.env.get(k) is not None
        }
        env.update(
            {
                "HOME": target.home,
                "SHELL": target.shell,
                "USER": target.name,
                "LOGNAME": target.name,
                "PATH": state.persona.system.path,
                "MAIL": f"/var/mail/{target.name}",
                **LOGIN_PROFILE_ENV,  # a login shell reads /etc/profile.d
            }
        )
        return env
    env = dict(state.env)
    env["HOME"], env["SHELL"] = target.home, target.shell
    if target.uid != 0:
        env["USER"], env["LOGNAME"] = target.name, target.name
    # su's PAM session (measured: sudo su -c env): pam_env's /etc/environment, pam_mail
    env["PATH"] = state.persona.system.path
    env["MAIL"] = f"/var/mail/{target.name}"
    return env


NOLOGIN = frozenset({"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"})


def unavailable(target: User) -> str | None:
    """What the target's shell says instead of starting (nologin, false)."""
    if target.shell in ("/usr/sbin/nologin", "/sbin/nologin"):
        return "This account is currently not available.\n"
    if target.shell in NOLOGIN:
        return ""
    return None
