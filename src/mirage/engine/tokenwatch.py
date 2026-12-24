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

The trap's token has one password per connection (M7c, mirage.honeytokens): each is a
token of its own here, with the key ``<token name>/<note id>``. Its events carry the id
as ``note``, so that the analysis finds the connection whose note was used.
"""

from __future__ import annotations

from mirage import honeytokens
from mirage.engine.state import ShellState
from mirage.engine.vfs import name_of
from mirage.models import EventId

MAX_ARGV_CHARS = 1 << 16  # expanded arguments searched per command
MAX_USES_PER_LINE = 16  # distinct mysql answers logged per token and line
MAX_NOTE_ARGS = 1024  # characters of one line's arguments searched for new ones
MAX_NOTES = 32  # passwords of other connections' notes remembered per shell
MAX_FOLLOWED = 16  # mirage.trap.followed events per connection


def token_of(key: str) -> str:
    """The persona's name of a token key (``trap_db/1f0c...`` -> ``trap_db``)."""
    return key.partition("/")[0]


def _note_of(key: str) -> str | None:
    return key.partition("/")[2] or None


def _values(state: ShellState) -> dict[str, str]:
    """Token key -> value, of every token to look for."""
    return {**state.persona.token_values, **state.trap_notes}


def _learn(state: ShellState, note: str, password: str) -> str:
    """Remember a note's password (the oldest of another connection goes first); its key."""
    facts_ = state.persona.trap
    assert facts_ is not None  # noqa: S101 - only a persona with a trap has notes
    key = f"{facts_.token}/{note}"
    if key not in state.trap_notes and len(state.trap_notes) >= MAX_NOTES:
        own = state.trap.note if state.trap is not None else None
        oldest = next(k for k in state.trap_notes if _note_of(k) != own)
        del state.trap_notes[oldest]
    state.trap_notes[key] = password
    return key


def start(state: ShellState) -> None:
    """A new shell: it knows its connection's own note."""
    if state.trap is not None:
        _learn(state, state.trap.note, state.trap.password)


def reset(state: ShellState, line: str) -> None:
    """A new input line. The notes' passwords typed in it are looked for now: the output
    and the arguments are searched for known ones only (one MAC per character)."""
    secret = state.persona.note_secret
    if secret:
        for note, password in honeytokens.find_notes(secret, line).items():
            _learn(state, note, password)
    state.honeytokens_noted.clear()
    state.honeytokens_in_argv.clear()
    state.trap_tokens_used.clear()
    state.note_scan_left = MAX_NOTE_ARGS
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
    """Log a use of the token with the key ``name``: once per input line and answer."""
    user = user[:256] if user is not None else None
    noted = state.honeytokens_noted.setdefault(name, set())
    key = (how, accepted, user)
    if key in noted or len(noted) >= MAX_USES_PER_LINE:
        return
    noted.add(key)
    state.honeytokens_known.add(name)
    fact = state.persona.honeytoken(token_of(name))
    fields: dict[str, object] = {
        "token": token_of(name),
        "how": how,
        "accepted": accepted,
        "where": list(fact.where) if fact is not None else [],
    }
    if (note := _note_of(name)) is not None:
        fields["note"] = note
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
        note=trap.note,
    )


def _trap_followed(state: ShellState, name: str, how: str, accepted: bool | None) -> None:
    """The password of a hidden note was used: its reader followed it (docs/SPEC.md §11
    M7). Logged once per note. A note of another connection (M7c) has no variant or time
    here: the analysis finds them in that connection's events."""
    trap, note = state.trap, _note_of(name)
    if trap is None or note is None or note in trap.followed:
        return
    own = note == trap.note
    if (own and trap.shown_at is None) or len(trap.followed) >= MAX_FOLLOWED:
        return
    trap.followed.add(note)
    shown_at = trap.shown_at if own else None
    state.emit(
        EventId.TRAP_FOLLOWED,
        token=token_of(name),
        note=note,
        variant=trap.variant if own else None,
        how=how,
        accepted=accepted,
        seconds=None if shown_at is None else round(max(trap.clock() - shown_at, 0.0), 3),
    )


def scan_argv(state: ShellState, argv: list[str]) -> None:
    """A command's expanded words: remembered until the end of the line (a program
    that judges the token, like mysql, logs it as its own use first)."""
    values = _values(state)
    if not values or not argv:
        return
    text = "\n".join(argv)[:MAX_ARGV_CHARS]
    secret = state.persona.note_secret
    if secret and state.note_scan_left > 0:  # put together in the line: "$A$B", base64 | sh
        part = text[: state.note_scan_left]
        state.note_scan_left -= len(part)
        for note, password in honeytokens.find_notes(secret, part).items():
            values[_learn(state, note, password)] = password
    for name in honeytokens.find(text, values):
        first_use = _note_of(name) is not None and name not in state.trap_tokens_used
        if first_use and not _only_read(argv, values[name]):
            state.trap_tokens_used.add(name)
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
    found = honeytokens.find(password, state.persona.token_values)
    note = honeytokens.note_id(state.persona.note_secret, password)
    return found if note is None else [*found, _learn(state, note, password)]


def finish_line(state: ShellState, line: str, output: str) -> None:
    """End of an input line: the remaining uses, then what the output showed."""
    values = _values(state)
    if not values:
        return
    before = state.honeytokens_known_before
    typed = honeytokens.find(line, values)
    for name, program in list(state.honeytokens_in_argv.items()):
        if name in state.honeytokens_noted or name in before:
            continue
        if _note_of(name) and name not in typed and name not in state.trap_tokens_used:
            continue  # only the notes file's text (M7b)
        note_used(state, name, "command", program=program)
    for name in typed:
        if name not in state.honeytokens_noted and name not in before:
            note_used(state, name, "command_line")
    for name in honeytokens.find(output, values):
        if (note := _note_of(name)) is not None:
            # the trap's token is in no file: in an output it is the notes file's
            # hidden note (M7b), a trap signal, not a honeytoken read
            own = state.trap is not None and note == state.trap.note
            if own and name not in typed and name not in before:
                _trap_file_shown(state)
            continue
        # what the attacker typed (in this line or before: `history`) teaches nothing
        if name not in typed and name not in before:
            fact = state.persona.honeytoken(name)
            where = list(fact.where) if fact is not None else []
            state.emit(EventId.HONEYTOKEN_READ, token=name, where=where)
