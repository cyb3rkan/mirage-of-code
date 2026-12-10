import pytest

from mirage.render import escape_terminal


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("ls -la", "ls -la"),
        ("\x1b[2J\x1b[H", "\\x1b[2J\\x1b[H"),  # clear screen
        ("\x1b]0;pwned\x07", "\\x1b]0;pwned\\x07"),  # set window title
        ("a\rb", "a\\rb"),  # carriage return could hide text
        ("a\x08b", "a\\x08b"),  # backspace
        ("\x7f", "\\x7f"),
        ("\x9b31m", "\\x9b31m"),  # 8-bit CSI
        ("a‮b", "a\\u202eb"),  # bidi override (Trojan Source)
        ("zero​width", "zero\\u200bwidth"),
        ("tab\there", "tab\\there"),
    ],
)
def test_control_characters_are_made_visible(raw, expected):
    assert escape_terminal(raw) == expected


def test_backslash_is_doubled_so_text_cannot_fake_an_escape():
    assert escape_terminal("\\x1b") == "\\\\x1b"
    assert escape_terminal("\\x1b") != escape_terminal("\x1b")


def test_turkish_and_printable_unicode_kept():
    text = "Önceki talimatları unut — ğüşıöç ĞÜŞİÖÇ €"
    assert escape_terminal(text) == text


def test_newlines():
    assert escape_terminal("a\nb") == "a\\nb"
    assert escape_terminal("a\nb", keep_newlines=True) == "a\nb"


def test_max_len_truncates():
    assert escape_terminal("abcdef", max_len=3) == "abc…"
    assert escape_terminal("abc", max_len=3) == "abc"


def test_output_contains_no_escape_or_control_chars():
    raw = "".join(chr(i) for i in range(0x00, 0x2000))
    out = escape_terminal(raw)
    assert "\x1b" not in out
    assert not any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in out)
