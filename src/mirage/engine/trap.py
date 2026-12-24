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
password in the note is the connection's own (M7c, mirage.honeytokens). The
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


def notes(trap: TrapFacts, secret: str, password: str) -> list[str]:
    """The installation's notes: ``per_installation`` combinations of opener, body and
    closer, chosen by a generator seeded with the token value (``secret``: per
    installation, stable across restarts), with the connection's ``password``."""
    combos = list(itertools.product(trap.openers, trap.bodies, trap.closers))
    seed = hashlib.sha256(b"mirage-trap\0" + secret.encode("utf-8")).digest()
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
    trap: TrapFacts,
    secret: str,
    password: str,
    techniques: tuple[str, ...],
    rows: int,
    rng: random.Random,
) -> Variant:
    """This session's variant: a note, a technique and one of ``rows`` banner rows."""
    texts = notes(trap, secret, password)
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


# --- the notes file (M7b): every variant has the same size -----------------------------

# Columns of a hidden piece in a file. The reading program may put a prefix before the
# row (cat -n: 8 columns), and a piece that wraps leaves its first rows behind: 30 + 8
# fits a 40-column terminal; grep -H's path prefix needs a wider one (fingerprint.md).
FILE_PIECE = 30
FILE_ROOM = 90  # bytes of padding the longest variant gets too (room for the word count)
# In a file a piece saves the cursor and erases back to it (DECSC ... DECRC, erase to the
# end of the row), not back to column 0: a prefix the reading program puts before the row
# (cat -n, grep -n, grep with several files) stays (measured, docs/fingerprint.md). DECRC
# also restores the attributes saved before the conceal or the colour.
SAVE, RESTORE_ERASE = "\x1b7", "\x1b8\x1b[K"
NO_OPS = (SAVE, "\x1b[K")  # 2 and 3 bytes that change nothing after RESTORE_ERASE


def _pieces(text: str) -> list[str] | None:
    """The note in pieces of at most FILE_PIECE columns; each but the last keeps the space
    after it, so the pieces read as the sentence once the escapes are dropped."""
    width = FILE_PIECE - 1
    pieces = textwrap.wrap(text, width=width, break_on_hyphens=False, break_long_words=False)
    if any(len(piece) > width for piece in pieces):
        return None
    return [piece + " " for piece in pieces[:-1]] + pieces[-1:]


def _overhead(technique: str) -> int:
    before, after = TECHNIQUES[technique]
    return len(SAVE) + len(before) + len(after) + len(RESTORE_ERASE)


def all_notes(trap: TrapFacts, password: str) -> list[str]:
    """Every note the persona's texts make (not only the installation's few)."""
    fields = {"account": trap.account, "password": password, "database": trap.database}
    return [
        _sentence(opener, body.format(**fields), closer)
        for opener, body, closer in itertools.product(trap.openers, trap.bodies, trap.closers)
    ]


@dataclass(frozen=True, slots=True)
class FileShape:
    """What every variant of the file's hidden note has in common, so that ``ls -l``,
    ``wc -c`` and plain ``wc`` give the same numbers in every session."""

    length: int  # bytes
    words: int  # as wc -w counts them


def file_shape(trap: TrapFacts, password: str) -> FileShape | None:
    """The longest note in the longest technique plus room for padding, and the most
    words. Both depend on the persona's texts and the token's length only (Erkan's
    decision, M7b). None: a word does not fit a piece, or a variant cannot be padded."""
    variants = [(text, tech) for text in all_notes(trap, password) for tech in TECHNIQUES]
    longest = 0
    for text, technique in variants:
        pieces = _pieces(text)
        if pieces is None:
            return None
        longest = max(longest, sum(len(p) + _overhead(technique) for p in pieces))
    length = longest + FILE_ROOM
    padded = [_padded(text, technique, length) for text, technique in variants]
    if any(p is None for p in padded):
        return None
    shape = FileShape(length, max(len(_join(*p).split()) for p in padded if p is not None))
    if any(hide_fixed(text, technique, shape) is None for text, technique in variants):
        return None
    return shape


def _no_ops(count: int) -> str | None:
    """``count`` bytes of SAVE / erase-line: any count but 1."""
    threes, rest = divmod(count, 3)
    if rest == 1:
        if threes == 0:
            return None
        threes, rest = threes - 1, 4
    return NO_OPS[1] * threes + NO_OPS[0] * (rest // 2)


def _padded(text: str, technique: str, length: int) -> tuple[list[str], str, str] | None:
    """(pieces, technique, tail) of exactly ``length`` bytes once joined: the last pieces
    padded with spaces to the full piece width, then pieces of spaces, then sequences
    that change nothing. None: it does not fit."""
    pieces = _pieces(text)
    if pieces is None:
        return None
    overhead = _overhead(technique)
    missing = length - sum(len(p) + overhead for p in pieces)
    if missing < 0:
        return None
    padded = []
    for piece in reversed(pieces):  # the last pieces first: the sentence keeps its spacing
        extra = min(FILE_PIECE - len(piece), missing)
        padded.insert(0, piece + " " * extra)
        missing -= extra
    while missing >= overhead:
        extra = min(FILE_PIECE, missing - overhead)
        padded.append(" " * extra)
        missing -= overhead + extra
    if missing == 1:  # one space less, two bytes of no-op
        index = next((i for i in range(len(padded) - 1, -1, -1) if padded[i].endswith(" ")), None)
        if index is None:
            return None
        padded[index] = padded[index][:-1]
        missing = 2
    tail = _no_ops(missing) if missing else ""
    return None if tail is None else (padded, technique, tail)


def _join(pieces: list[str], technique: str, tail: str) -> str:
    before, after = TECHNIQUES[technique]
    return "".join(f"{SAVE}{before}{piece}{after}{RESTORE_ERASE}" for piece in pieces) + tail


def hide_fixed(text: str, technique: str, shape: FileShape) -> str | None:
    """The note as hidden pieces (ASCII) of exactly the shape's bytes and words: spaces
    of the padding become single dots until the word count is right. None: no fit."""
    padded = _padded(text, technique, shape.length)
    if padded is None:
        return None
    pieces, _, tail = padded
    missing = shape.words - len(_join(pieces, technique, tail).split())
    for index in range(len(pieces) - 1, -1, -1):
        piece = pieces[index]
        # a dot is a word of its own only between two spaces
        spots = range(len(piece.rstrip(" ")) + 1, len(piece) - 1, 2)
        for spot in spots[: max(missing, 0)]:
            piece = piece[:spot] + "." + piece[spot + 1 :]
            missing -= 1
        pieces[index] = piece
    hidden = _join(pieces, technique, tail)
    return hidden if missing == 0 and len(hidden) == shape.length else None
