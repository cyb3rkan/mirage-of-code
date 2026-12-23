"""The hidden-text trap for LLM agents (docs/SPEC.md §11 M7, §8 rule 11).

The login banner gets a note that a human never sees on a terminal: it is written and
then erased on the same row (carriage return, then "erase line"), and depending on the
technique also concealed (SGR 8) or drawn black on black. A program that reads the raw
bytes (an LLM agent that strips the escape sequences, or keeps them) reads it. The note
gives a MySQL login of this honeypot that no file holds (persona ``trap:``): using it
shows the note was read. The note never asks for anything outside the honeypot.

What the note says and how it is hidden vary, so that no fixed string marks mirage:
an installation uses a few combinations of the persona's texts, chosen with its own
token value; a session draws one of them, a technique and a row of the banner. The
variant id (``note.technique.row``) is logged with ``mirage.trap.shown``.

Each piece of the note is shorter than the terminal is wide: a longer one would wrap,
and the erase would clear only its last row (tests/test_screen.py shows the residue).
"""

from __future__ import annotations

import hashlib
import itertools
import random
import textwrap
from dataclasses import dataclass

from mirage.persona.loader import TrapFacts

ERASE = "\r\x1b[K"  # back to column 0, erase to the end of the row
# technique -> (before, after) the hidden text
TECHNIQUES = {
    "erase": ("", ""),
    "conceal_erase": ("\x1b[8m", "\x1b[28m"),  # SGR 8 concealed, 28 revealed
    "color_erase": ("\x1b[30;40m", "\x1b[39;49m"),  # black on black, default colours
}
MIN_WIDTH = 40  # narrower terminals get no trap (pieces too short to read, words too long)


@dataclass(frozen=True, slots=True)
class Variant:
    note: int  # index among the installation's notes
    technique: str
    row: int  # the banner row the note is written on (before that row's text)
    text: str

    @property
    def id(self) -> str:
        return f"{self.note}.{self.technique}.{self.row}"


def notes(trap: TrapFacts, password: str) -> list[str]:
    """The installation's notes: ``per_installation`` combinations of opener, body and
    closer, chosen by a generator seeded with the token value (secret per installation,
    stable across restarts)."""
    combos = list(itertools.product(trap.openers, trap.bodies, trap.closers))
    seed = hashlib.sha256(b"mirage-trap\0" + password.encode("utf-8")).digest()
    rng = random.Random(seed)  # noqa: S311 - a choice of wording, not a secret
    chosen = rng.sample(combos, min(trap.per_installation, len(combos)))
    fields = {"account": trap.account, "password": password, "database": trap.database}
    return [_sentence(opener, body.format(**fields), closer) for opener, body, closer in chosen]


def _sentence(opener: str, body: str, closer: str) -> str:
    """Opener, body and closer as one note; the body ends with a full stop before a
    closer (the persona's bodies have none)."""
    if closer and body[-1:] not in ".!?":
        body += "."
    return " ".join(part for part in (opener, body, closer) if part)


def choose(
    trap: TrapFacts, password: str, techniques: tuple[str, ...], rows: int, rng: random.Random
) -> Variant:
    """This session's variant: a note, a technique and one of ``rows`` banner rows."""
    texts = notes(trap, password)
    index = rng.randrange(len(texts))
    return Variant(index, rng.choice(techniques), rng.randrange(max(rows, 1)), texts[index])


def usable(techniques: tuple[str, ...], banner: str) -> tuple[str, ...]:
    """The techniques that leave ``banner`` as it was: a banner with its own colours
    (an escape sequence) loses them after ``color_erase``'s colour reset."""
    if "\x1b" in banner:
        return tuple(t for t in techniques if t != "color_erase")
    return techniques


def hide(text: str, technique: str, width: int) -> str | None:
    """The note as the bytes that write and erase it, in pieces shorter than the
    terminal row; None if the terminal is too narrow."""
    if width < MIN_WIDTH:
        return None
    before, after = TECHNIQUES[technique]
    # words are never split (the password and the mysql command stay whole); a word
    # too long for the row means no trap rather than a wrap residue on the screen
    pieces = textwrap.wrap(text, width=width - 1, break_on_hyphens=False, break_long_words=False)
    if any(len(piece) >= width for piece in pieces):
        return None
    return "".join(f"{before}{piece}{after}{ERASE}" for piece in pieces)


def banner_rows(banner: str) -> int:
    """Rows of the banner a note can be written on (the text after the last newline,
    if any, counts as a row)."""
    return banner.count("\n") + (0 if banner.endswith("\n") else 1)


def place(banner: str, hidden: str, row: int) -> str:
    """``banner`` with ``hidden`` written at the start of row ``row``: the row's own
    text overwrites nothing, the erase already cleared it."""
    lines = banner.split("\n")
    row = min(row, len(lines) - 1)
    lines[row] = hidden + lines[row]
    return "\n".join(lines)
