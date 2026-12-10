"""Safe rendering of attacker-controlled text on the analyst's terminal.

Attacker input (commands, usernames, passwords, URLs, client banners) can
contain ANSI escape sequences or other control characters. Printed raw, they
could rewrite the analyst's screen, hide lines or change the window title.
Every attacker-derived string must go through :func:`escape_terminal` before
it reaches a terminal (architecture rule 8).
"""

from __future__ import annotations

import logging
import unicodedata

_NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "\\": "\\\\"}

# Control (Cc), format (Cf: bidi overrides, zero-width), surrogate (Cs),
# private use (Co), unassigned (Cn), line/paragraph separators (Zl, Zp).
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})

ELLIPSIS = "…"


def _escape_char(ch: str) -> str:
    named = _NAMED.get(ch)
    if named is not None:
        return named
    cp = ord(ch)
    if cp <= 0xFF:
        return f"\\x{cp:02x}"
    if cp <= 0xFFFF:
        return f"\\u{cp:04x}"
    return f"\\U{cp:08x}"


def escape_terminal(text: str, *, keep_newlines: bool = False, max_len: int | None = None) -> str:
    """Return ``text`` with every non-printable character made visible.

    - Backslashes are doubled, so attacker text cannot imitate an escape.
    - ESC and other control/format characters become ``\\xNN`` / ``\\uNNNN``.
    - Printable Unicode (including Turkish letters) is kept as is.
    - ``keep_newlines`` keeps ``\\n`` for multi-line output.
    - ``max_len`` truncates the *escaped* result and appends an ellipsis.
    """
    out: list[str] = []
    for ch in text:
        if ch == "\n" and keep_newlines:
            out.append(ch)
        elif ch == "\\" or unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            out.append(_escape_char(ch))
        else:
            out.append(ch)
    result = "".join(out)
    if max_len is not None and len(result) > max_len:
        result = result[:max_len] + ELLIPSIS
    return result


class SafeFormatter(logging.Formatter):
    """Logging formatter for the operator's console (architecture rule 8).

    Log records can carry attacker data anywhere: AsyncSSH debug messages
    (usernames, client versions), exception texts and tracebacks. The whole
    formatted record is escaped, so no record can emit raw control characters.
    """

    def format(self, record: logging.LogRecord) -> str:
        return escape_terminal(super().format(record), keep_newlines=True)
