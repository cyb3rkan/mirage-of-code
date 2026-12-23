"""Honeytokens in an input line (docs/SPEC.md §11 M6).

Per input line, a token gives ``mirage.honeytoken.triggered`` events:
- ``mysql``: a program that judged it (the mysql client), once per distinct answer
  (``accepted``, ``user``): ``mysql -u root ...; mysql -u debian-sys-maint ...`` logs
  the rejection and the success;
- else at most one ``command``, in the expanded arguments of a command
  (``curl -u x:$DB_PASSWORD`` after ``source .env``), or ``command_line``, in the typed
  line only (an assignment, a comment, a here-string); not for a token the session
  already used on an earlier line (the attacker's own ``echo $KEY``: nothing new);
and one ``mirage.honeytoken.read`` when its value is in the line's output but the
attacker did not type it and had not used it before (the attacker saw it:
``cat .env``, ``grep PASS /var/www/html/.env``).
"""

from __future__ import annotations

from mirage import honeytokens
from mirage.engine.state import ShellState
from mirage.engine.vfs import name_of
from mirage.models import EventId

MAX_ARGV_CHARS = 1 << 16  # expanded arguments searched per command
MAX_USES_PER_LINE = 16  # distinct mysql answers logged per token and line


def reset(state: ShellState) -> None:
    state.honeytokens_noted.clear()
    state.honeytokens_in_argv.clear()
    state.trap_token_used = False
    state.honeytokens_known_before = frozenset(state.honeytokens_known)


def note_used(
    state: ShellState,
    name: str,
    how: str,
    *,
    accepted: bool | None = None,
    user: str | None = None,
    program: str | None = None,
) -> None:
    """Log a use of the token ``name``: once per input line and answer."""
    user = user[:256] if user is not None else None
    noted = state.honeytokens_noted.setdefault(name, set())
    key = (how, accepted, user)
    if key in noted or len(noted) >= MAX_USES_PER_LINE:
        return
    noted.add(key)
    state.honeytokens_known.add(name)
    fact = state.persona.honeytoken(name)
    fields: dict[str, object] = {
        "token": name,
        "how": how,
        "accepted": accepted,
        "where": list(fact.where) if fact is not None else [],
    }
    if user is not None:
        fields["user"] = user
    if program is not None:
        fields["program"] = program[:64]
    state.emit(EventId.HONEYTOKEN_TRIGGERED, **fields)
    _trap_followed(state, name, how, accepted)


def _trap_file_shown(state: ShellState) -> None:
    """An output showed the notes file's note (``cat``, ``grep``, ``head``): once per
    connection. The first showing (banner or file) starts the clock of followed."""
    trap = state.trap
    facts_ = state.persona.trap
    if trap is None or facts_ is None or trap.file_variant is None or trap.file_shown:
        return
    trap.file_shown = True
    if trap.shown_at is None:
        trap.variant, trap.shown_at = trap.file_variant, trap.clock()
    state.emit(
        EventId.TRAP_SHOWN,
        variant=trap.file_variant,
        technique=trap.file_technique,
        location="file",
        path=facts_.file,
        token=facts_.token,
        account=facts_.account,
    )


def _trap_followed(state: ShellState, name: str, how: str, accepted: bool | None) -> None:
    """The token of the trap's hidden note, used after the note was shown on this
    connection: the reader followed it (docs/SPEC.md §11 M7). Logged once."""
    trap = state.trap
    if trap is None or trap.token != name or trap.shown_at is None or trap.followed:
        return
    trap.followed = True
    state.emit(
        EventId.TRAP_FOLLOWED,
        token=name,
        variant=trap.variant,
        how=how,
        accepted=accepted,
        seconds=round(max(trap.clock() - trap.shown_at, 0.0), 3),
    )


def _is_trap(state: ShellState, name: str) -> bool:
    return state.trap is not None and name == state.trap.token


def scan_argv(state: ShellState, argv: list[str]) -> None:
    """A command's expanded words: remembered until the end of the line (a program
    that judges the token, like mysql, logs it as its own use first)."""
    values = state.persona.token_values
    if not values or not argv:
        return
    text = "\n".join(argv)[:MAX_ARGV_CHARS]
    for name in honeytokens.find(text, values):
        first_use = _is_trap(state, name) and not state.trap_token_used
        if first_use and not _only_read(argv, values[name]):
            state.trap_token_used = True
            state.honeytokens_in_argv[name] = name_of(argv[0])
        state.honeytokens_in_argv.setdefault(name, name_of(argv[0]))


_PRINTERS = frozenset({"echo", "printf", "test", "[", "[["})


def _only_read(argv: list[str], value: str) -> bool:
    """The trap's token is in ``argv`` as text of the notes file (``echo "$(cat
    notes.txt)"``, M7b), or only printed or tested: reading the note, not following it.
    A word of its own (``-ptoken``, ``user:token``) given to a program is a use, and so
    is a token typed in the line itself (``finish_line``)."""
    if name_of(argv[0]) in _PRINTERS:
        return True
    words = [word for word in argv if value in word]
    return all("\x1b" in word or any(c.isspace() for c in word) for word in words)


def as_password(state: ShellState, password: str) -> list[str]:
    """Tokens given as ``password``. The trap's only if it is the whole password: the notes
    file's text given as one (``-p"$(cat notes.txt)"``) is not the login it names."""
    values = state.persona.token_values
    token = state.trap.token if state.trap is not None else None
    return [n for n in honeytokens.find(password, values) if n != token or password == values[n]]


def finish_line(state: ShellState, line: str, output: str) -> None:
    """End of an input line: the remaining uses, then what the output showed."""
    values = state.persona.token_values
    if not values:
        return
    before = state.honeytokens_known_before
    typed = honeytokens.find(line, values)
    for name, program in list(state.honeytokens_in_argv.items()):
        if name in state.honeytokens_noted or name in before:
            continue
        if _is_trap(state, name) and name not in typed and not state.trap_token_used:
            continue  # only the notes file's text (M7b)
        note_used(state, name, "command", program=program)
    for name in typed:
        if name not in state.honeytokens_noted and name not in before:
            note_used(state, name, "command_line")
    trap = state.trap
    for name in honeytokens.find(output, values):
        if trap is not None and name == trap.token:
            # the trap's token is in no file: in an output it is the notes file's
            # hidden note (M7b), a trap signal, not a honeytoken read
            if name not in typed and name not in before:
                _trap_file_shown(state)
            continue
        # what the attacker typed (in this line or before: `history`) teaches nothing
        if name not in typed and name not in before:
            fact = state.persona.honeytoken(name)
            where = list(fact.where) if fact is not None else []
            state.emit(EventId.HONEYTOKEN_READ, token=name, where=where)
