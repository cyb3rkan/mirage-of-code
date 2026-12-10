"""T3 tokenizer and parser tests (hand-written shell grammar for bot payloads).

Expected error texts come from bash 5.3 on ref-ubuntu (docs/fingerprint.md). The
corpus in tests/data/bot_payloads.txt is defanged public bot traffic.
"""

import contextlib
import random
from pathlib import Path

import pytest

from mirage.engine.lexer import (
    CmdSub,
    Incomplete,
    Lit,
    Op,
    Param,
    ShellSyntaxError,
    Tilde,
    UnsupportedSyntax,
    Word,
    tokenize,
)
from mirage.engine.parser import Group, Simple, parse

CORPUS = Path(__file__).parent / "data" / "bot_payloads.txt"


def payloads() -> list[str]:
    lines = CORPUS.read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line.strip() and not line.startswith("#")]


def words(text: str) -> list[str | None]:
    """Literal text of each word (None if it contains an expansion), operators as-is."""
    result: list[str | None] = []
    for token in tokenize(text):
        result.append(token.text if isinstance(token, Op) else token.literal)
    return result


def parts(text: str) -> tuple:
    (token,) = tokenize(text)
    assert isinstance(token, Word)
    return token.parts


# --- tokenizer: words and quoting ---------------------------------------------------


def test_words_split_on_blanks_only():
    assert words("  ls   -la\t/tmp ") == ["ls", "-la", "/tmp"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("'a b'", "a b"),
        ('"a b"', "a b"),
        ("a\\ b", "a b"),
        ("'a'\"b\"c", "abc"),
        ('"a\\"b"', 'a"b'),
        ('"a\\nb"', "a\\nb"),  # inside "", backslash only escapes $ ` " \ newline
        ("'a\\'", "a\\"),
        ("''", ""),
        ('""', ""),
    ],
)
def test_quoting(text, expected):
    assert words(text) == [expected]


def test_empty_quotes_keep_an_empty_word():
    assert parts("''") == (Lit("", True),)
    assert words("echo '' x") == ["echo", "", "x"]


def test_comments_start_only_at_a_word():
    assert words("echo a#b # comment") == ["echo", "a#b"]
    assert words("echo '#' x") == ["echo", "#", "x"]


def test_line_continuation():
    assert words("ec\\\nho hi") == ["echo", "hi"]


# --- tokenizer: expansions ----------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("$HOME", (Param("HOME", False),)),
        ("${HOME}x", (Param("HOME", False), Lit("x", False))),
        ('"$HOME"', (Param("HOME", True),)),
        ("$?", (Param("?", False),)),
        ("$$", (Param("$", False),)),
        ("$1", (Param("1", False),)),
        ("${#X}", (Param("X", False, "#"),)),
        ("${X:-def}", (Param("X", False, ":-", "def"),)),
        ("${X-def}", (Param("X", False, "-", "def"),)),
        ("${X:+alt}", (Param("X", False, ":+", "alt"),)),
        ("${X:=set}", (Param("X", False, ":=", "set"),)),
        ("$", (Lit("$", False),)),
        ("a$", (Lit("a$", False),)),
    ],
)
def test_parameters(text, expected):
    assert parts(text) == expected


def test_command_substitution_keeps_its_source():
    assert parts("$(echo a)") == (CmdSub("echo a", False),)
    assert parts('"$(echo "a b")"') == (CmdSub('echo "a b"', True),)
    assert parts("$(echo $(id -u))") == (CmdSub("echo $(id -u)", False),)
    assert parts("$(echo ')')") == (CmdSub("echo ')'", False),)


def test_backticks_unescape_inner_backticks():
    assert parts("`echo a`") == (CmdSub("echo a", False),)
    assert parts("`echo a \\`echo b\\``") == (CmdSub("echo a `echo b`", False),)


def test_tilde_only_at_word_start():
    assert parts("~") == (Tilde(""),)
    assert parts("~/x") == (Tilde(""), Lit("/x", False))
    assert parts("~root") == (Tilde("root"),)
    assert words("a~") == ["a~"]
    assert parts("'~'") == (Lit("~", True),)


def test_glob_characters_stay_literal_in_the_tokenizer():
    assert parts("*.sh") == (Lit("*.sh", False),)
    assert parts("'*'") == (Lit("*", True),)


@pytest.mark.parametrize(
    ("text", "quote"),
    [
        ("echo 'open", "'"),
        ('echo "open', '"'),
        ("echo `id", "`"),
        ("echo $(id", "$("),
        ("echo ${X", "${"),
        ("echo \\", "\\"),
        ('echo "$(id"', "$("),
    ],
)
def test_unclosed_quotes_need_more_input(text, quote):
    with pytest.raises(Incomplete) as caught:
        tokenize(text)
    assert caught.value.quote == quote


@pytest.mark.parametrize(
    ("text", "construct"),
    [
        ("echo $((1+2))", "arithmetic expansion"),
        ("echo ${X/a/b}", "parameter expansion"),
        ("echo ${#X:-a}", "parameter expansion"),
    ],
)
def test_unsupported_expansions(text, construct):
    with pytest.raises(UnsupportedSyntax) as caught:
        tokenize(text)
    assert caught.value.construct == construct


def test_bad_substitution_message_is_bash_like():
    with pytest.raises(UnsupportedSyntax, match=r"^\$\{X/a/b\}: bad substitution$"):
        tokenize("echo ${X/a/b}")


# --- tokenizer: operators -----------------------------------------------------------


def test_operators_longest_match():
    assert words("a&&b||c|d;e&f") == ["a", "&&", "b", "||", "c", "|", "d", ";", "e", "&", "f"]
    assert words("a >>b 2>&1 &>c &>>d |& e") == [
        "a", ">>", "b", "2>&", "1", "&>", "c", "&>>", "d", "|&", "e",
    ]  # fmt: skip


def test_io_numbers_attach_only_when_adjacent():
    assert words("echo 2>/dev/null") == ["echo", "2>", "/dev/null"]
    assert words("echo 2 >/dev/null") == ["echo", "2", ">", "/dev/null"]
    assert words("echo a2>x") == ["echo", "a2", ">", "x"]
    assert words("echo '2'>x") == ["echo", "2", ">", "x"]


def test_dash_inside_words_is_not_an_operator():
    # regression: "<<-" once made "-" look like the start of an operator
    assert words("uname -a; ls -la") == ["uname", "-a", ";", "ls", "-la"]


def test_newline_is_an_operator():
    assert words("a\nb") == ["a", "\n", "b"]


# --- parser: lists, pipelines, groups -----------------------------------------------


def first_words(item) -> list[str | None]:
    return [w.literal for w in item.first.commands[0].words]


def test_lists_and_and_or():
    items = parse("a; b && c || d")
    assert len(items) == 2
    assert [op for op, _ in items[1].rest] == ["&&", "||"]


def test_pipeline_negation_and_background():
    (item,) = parse("! a | b &")
    assert item.background
    assert item.first.negate
    assert len(item.first.commands) == 2


def test_pipe_ampersand_redirects_stderr():
    (item,) = parse("a |& b")
    (redirect,) = item.first.commands[0].redirects
    assert (redirect.fd, redirect.op, redirect.target.literal) == (2, ">&", "1")


def test_subshell_and_group():
    (item,) = parse("(cd /; ls) > out")
    group = item.first.commands[0]
    assert isinstance(group, Group) and group.subshell
    assert len(group.body) == 2
    assert group.redirects[0].target.literal == "out"
    (item,) = parse("{ a; b; } | c")
    group = item.first.commands[0]
    assert isinstance(group, Group) and not group.subshell


def test_braces_are_only_keywords_at_command_start():
    (item,) = parse("echo { }")
    assert first_words(item) == ["echo", "{", "}"]


def test_assignments_only_before_the_command():
    (item,) = parse("A=1 B=$X cmd C=2")
    cmd = item.first.commands[0]
    assert isinstance(cmd, Simple)
    assert [name for name, _ in cmd.assignments] == ["A", "B"]
    assert [w.literal for w in cmd.words] == ["cmd", "C=2"]
    (item,) = parse("'A'=1")
    assert item.first.commands[0].assignments == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("cmd >f", [(1, ">", "f")]),
        ("cmd 2>/dev/null", [(2, ">", "/dev/null")]),
        ("cmd >/dev/null 2>&1", [(1, ">", "/dev/null"), (2, ">&", "1")]),
        ("cmd >>log", [(1, ">>", "log")]),
        ("cmd &>all", [(1, "&>", "all")]),
        ("cmd <in", [(0, "<", "in")]),
        ("cmd 1>&2", [(1, ">&", "2")]),
        (">f cmd", [(1, ">", "f")]),
    ],
)
def test_redirections(text, expected):
    (item,) = parse(text)
    cmd = item.first.commands[0]
    assert [(r.fd, r.op, r.target.literal) for r in cmd.redirects] == expected


def test_aliases_expand_once_and_only_in_command_position():
    aliases = {"ls": "ls --color=auto", "ll": "ls -alF", "a": "b", "b": "a"}
    (item,) = parse("ll /tmp", aliases)
    assert first_words(item) == ["ls", "--color=auto", "-alF", "/tmp"]
    (item,) = parse("echo ll", aliases)
    assert first_words(item) == ["echo", "ll"]
    (item,) = parse("a", aliases)  # a -> b -> a stops (bash: no recursion)
    assert len(first_words(item)) == 1
    (item,) = parse("'ll'", aliases)
    assert first_words(item) == ["ll"]


# --- parser: errors -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "token"),
    [
        ("| ls", "|"),
        ("ls ;;", ";;"),
        (")", ")"),
        ("; ls", ";"),
        ("&& ls", "&&"),
        ("echo (", "newline"),
        ("echo ( x", "x"),
        ("ls > ;", ";"),
        ("ls >", "newline"),
        ("fi", "fi"),
        ("done", "done"),
        ("( )", ")"),
        ("{ }", "}"),
    ],
)
def test_syntax_errors_name_the_token(text, token):
    with pytest.raises(ShellSyntaxError) as caught:
        parse(text)
    assert not isinstance(caught.value, UnsupportedSyntax)
    assert caught.value.message == f"syntax error near unexpected token `{token}'"


def test_syntax_error_line_numbers():
    with pytest.raises(ShellSyntaxError) as caught:
        parse("echo a\necho b\n| x")
    assert caught.value.line == 3


@pytest.mark.parametrize("text", ["ls |", "ls &&", "ls ||", "ls |&", "(ls", "{ ls;", "a &&\n"])
def test_trailing_operators_need_more_input(text):
    with pytest.raises(Incomplete):
        parse(text)


@pytest.mark.parametrize(
    ("text", "construct"),
    [
        ("cat <<EOF", "here-document"),
        ("cat <<-EOF", "here-document"),
        ("cat <<< x", "here-string"),
        ("diff <(ls) <(ls)", "process substitution"),
        ("f() { :; }", "function definition"),
        ("function f { :; }", "keyword function"),
        ("for i in 1 2; do echo $i; done", "keyword for"),
        ("if true; then :; fi", "keyword if"),
        ("while true; do :; done", "keyword while"),
        ("case x in x) ;; esac", "keyword case"),
        ("[[ -f x ]]", "keyword [["),
        ("exec 3<>/dev/tcp/x/1", "read-write redirection"),
        ("(" * 40 + "ls" + ")" * 40, "deep nesting"),
    ],
)
def test_unsupported_constructs_are_reported(text, construct):
    with pytest.raises(UnsupportedSyntax) as caught:
        parse(text)
    assert caught.value.construct == construct


# --- robustness ---------------------------------------------------------------------


@pytest.mark.parametrize("payload", payloads())
def test_corpus_parses_or_fails_cleanly(payload):
    """Every corpus line gives an AST or one of the three shell outcomes, nothing else."""
    with contextlib.suppress(Incomplete, ShellSyntaxError):
        parse(payload)


def test_corpus_is_not_empty_and_has_no_live_addresses():
    lines = payloads()
    assert len(lines) >= 50
    for line in lines:
        for word in line.replace("/", " ").replace(":", " ").split():
            octets = word.split(".")
            if len(octets) == 4 and all(o.isdigit() for o in octets):
                assert word.startswith(("198.51.100.", "203.0.113.")), word


def test_random_input_never_crashes_the_parser():
    alphabet = "ab $(){}[]<>|&;'\"`\\\n#~*?=-12"
    rng = random.Random(1234)  # noqa: S311 - test data, not security
    for _ in range(3000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 40)))
        with contextlib.suppress(Incomplete, ShellSyntaxError):
            parse(text, {"a": "b c", "b": "a"})


def test_long_input_does_not_recurse_too_deep():
    with pytest.raises(UnsupportedSyntax):
        parse("(" * 500 + "x" + ")" * 500)
    with pytest.raises((Incomplete, ShellSyntaxError)):
        parse("$(" * 500)
    parse("a | " * 200 + "b")
    parse("a && " * 200 + "b")
