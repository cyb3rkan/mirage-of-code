"""test / [ builtins (engine/testcmd.py) called directly, without the router.

Expected texts and statuses: bash 5.3 on ref-ubuntu, ``bash -c CASE``.
"""

import time

import pytest

from mirage.engine import testcmd
from mirage.engine.router import Engine
from mirage.engine.state import Out
from mirage.models import ShellContext
from mirage.persona.loader import load_persona
from tests.conftest import PERSONA_DIR

NOW = 1_797_150_300.0  # 2026-12-13 08:25:00 UTC, after every persona mtime


@pytest.fixture(scope="module")
def engine():
    return Engine(load_persona(PERSONA_DIR), clock=lambda: NOW)


def make_state(engine, user="deploy", mode="exec", term=None):
    shell = engine.open_shell(ShellContext(user, mode, "1.2.3.4", 1, "5.6.7.8", term=term))
    state = shell.state
    state.line_no = 1  # "bash: line 1: " like bash -c
    return state


@pytest.fixture
def deploy(engine):
    return make_state(engine)


@pytest.fixture
def root(engine):
    return make_state(engine, user="root")


def run(state, argv):
    """argv as typed: ["[", ..., "]"] or ["test", ...]."""
    out = Out()
    if argv and argv[0] == "[":
        status = testcmd.bracket(state, argv[1:], out)
    else:
        status = testcmd.test(state, argv[1:], out)
    stderr = "".join(text for fd, text in out.chunks if fd == 2)
    return status, out.stdout, stderr


def words(case):
    return case.split(" ") if case else []


# --- measured on ref-ubuntu ---------------------------------------------------------------

MEASURED_ERRORS = [
    ("[ 1", "[: missing `]'"),
    ("[ -f", "[: missing `]'"),
    ("[ 1 -eq a ]", "[: a: integer expected"),
    ("[ a = ]", "[: a: unary operator expected"),
    ("[ a b c ]", "[: b: binary operator expected"),
    ("[ -q a ]", "[: -q: unary operator expected"),
    ("test 1 -lt", "test: 1: unary operator expected"),
    ("test a -nt", "test: a: unary operator expected"),
    ("[ 1 2 ]", "[: 1: unary operator expected"),
    ("[ a -a ]", "[: a: unary operator expected"),
    ("[ 99999999999999999999 -gt 1 ]", "[: 99999999999999999999: integer expected"),
    ("[ 1 -eq 1", "[: missing `]'"),
    ("test 1 ]", "test: 1: unary operator expected"),
    ("[ a -o ]", "[: a: unary operator expected"),
    ("[ 3x -eq 3 ]", "[: 3x: integer expected"),
    ("[ 0x10 -eq 16 ]", "[: 0x10: integer expected"),
]


@pytest.mark.parametrize(("case", "message"), MEASURED_ERRORS)
def test_measured_errors(deploy, case, message):
    assert run(deploy, words(case)) == (2, "", f"bash: line 1: {message}\n")


MEASURED_STATUS = [
    (["[", "!", "]"], 0),
    (["[", "-n", "]"], 0),
    (["test"], 1),
    (["[", "]"], 1),
    (["[", "!", "-f", "]"], 1),
    (["[", "", "]"], 1),
    (["[", "a", "]"], 0),
    (["[", "-1", "-lt", "2", "]"], 0),
    (["[", " 3 ", "-eq", "3", "]"], 0),
    (["test", "--help"], 0),
    (["[", "--help", "]"], 0),
    (["[", "--version", "]"], 0),
    (["test", "abc", "<", "abd"], 0),
    (["test", "1", "-eq", "01"], 0),
    (["test", "-z", ""], 0),
    (["test", "a", "==", "a"], 0),
    (["test", "-v", "PATH"], 0),
    (["test", "-o", "emacs"], 1),
    (["test", "-t", "0"], 1),
    (["test", "-p", "/nope"], 1),
    (["test", "a", "=", "a", "-a", "b", "=", "c"], 1),
    (["test", "(", "a", "=", "a", ")", "-o", "b", "=", "c"], 0),
]


@pytest.mark.parametrize(("argv", "status"), MEASURED_STATUS)
def test_measured_status(deploy, argv, status):
    assert run(deploy, argv) == (status, "", "")


# reference user ubuntu (uid 1000) = the persona's deploy
DEPLOY_FILES = [
    (["-e", "/etc"], 0),
    (["-d", "/etc/passwd"], 1),
    (["-f", "/etc/passwd"], 0),
    (["-r", "/etc/shadow"], 1),
    (["-w", "/etc/passwd"], 1),
    (["-x", "/usr/bin/ls"], 0),
    (["-s", "/etc/hostname"], 0),
    (["-L", "/bin"], 0),
    (["-h", "/bin"], 0),
    (["-u", "/usr/bin/sudo"], 0),
    (["-k", "/tmp"], 0),
    (["-O", "/tmp"], 1),
    (["-G", "/home/deploy"], 0),
    (["-O", "/home/deploy"], 0),
    (["/etc", "-ef", "/etc/"], 0),
    (["-c", "/dev/null"], 0),
    (["-x", "/root"], 1),
    (["-r", "/root/.bashrc"], 1),
    (["-e", "/root/.bashrc"], 1),  # /root is not searchable: stat fails
    (["-r", "/etc/passwd"], 0),
    (["-w", "/home/deploy"], 0),
    (["-d", "/home/deploy"], 0),
    (["-f", "/dev/null"], 1),
    (["-s", "/dev/null"], 1),
    (["-g", "/usr/bin/sudo"], 1),
    (["-L", "/etc/passwd"], 1),
    (["-e", "/nope"], 1),
    (["-e", ""], 1),
    (["-f", "/etc/passwd/"], 1),
    (["-d", "/bin/"], 0),
    (["-L", "/bin/"], 1),  # the trailing slash follows the link
    (["-b", "/dev/null"], 1),
    (["-S", "/tmp"], 1),
    (["-N", "/etc/passwd"], 1),
    (["-a", "/etc"], 0),
    (["/etc/passwd", "-ef", "/etc/shadow"], 1),
    (["/bin", "-ef", "/usr/bin"], 0),
    (["/nope", "-ef", "/nope"], 1),
]


@pytest.mark.parametrize(("args", "status"), DEPLOY_FILES)
def test_file_tests_as_deploy(deploy, args, status):
    assert run(deploy, ["test", *args]) == (status, "", "")


ROOT_FILES = [
    (["-r", "/etc/shadow"], 0),
    (["-w", "/etc/shadow"], 0),
    (["-w", "/etc/passwd"], 0),
    (["-x", "/root"], 0),
    (["-r", "/root/.bashrc"], 0),
    (["-x", "/root/.bashrc"], 1),  # root needs an x bit on files
    (["-x", "/usr/bin/sudo"], 0),
    (["-O", "/root"], 0),
    (["-G", "/root"], 0),
    (["-O", "/home/deploy"], 1),
    (["-G", "/home/deploy"], 1),
    (["-r", "/home/deploy/.bash_history"], 0),
    (["-k", "/tmp"], 0),
    (["-c", "/dev/null"], 0),
]


@pytest.mark.parametrize(("args", "status"), ROOT_FILES)
def test_file_tests_as_root(root, args, status):
    assert run(root, ["test", *args]) == (status, "", "")


def test_relative_paths_use_cwd(deploy):
    deploy.cwd = "/etc"
    assert run(deploy, ["test", "-f", "passwd"])[0] == 0
    assert run(deploy, ["test", "-d", "../home/deploy"])[0] == 0
    assert run(deploy, ["test", "-f", "../../../etc/passwd"])[0] == 0


def test_newer_older(deploy):
    deploy.fs.write_file("/tmp/new", b"x", uid=deploy.uid, gids=deploy.gids, append=False)
    assert run(deploy, ["test", "/tmp/new", "-nt", "/etc/passwd"])[0] == 0
    assert run(deploy, ["test", "/tmp/new", "-ot", "/etc/passwd"])[0] == 1
    assert run(deploy, ["test", "/etc/passwd", "-ot", "/tmp/new"])[0] == 0
    # a missing file is older than an existing one
    assert run(deploy, ["test", "/etc/passwd", "-nt", "/nope"])[0] == 0
    assert run(deploy, ["test", "/nope", "-ot", "/etc/passwd"])[0] == 0
    assert run(deploy, ["test", "/nope", "-nt", "/etc/passwd"])[0] == 1
    assert run(deploy, ["test", "/nope", "-nt", "/nope2"])[0] == 1
    assert run(deploy, ["test", "/nope", "-ot", "/nope2"])[0] == 1


def test_interactive_shell_options_and_tty(engine):
    state = make_state(engine, user="deploy", mode="interactive", term="xterm-256color")
    assert run(state, ["test", "-o", "emacs"]) == (0, "", "")
    assert run(state, ["test", "-o", "monitor"]) == (0, "", "")
    assert run(state, ["test", "-o", "nosuchoption"]) == (1, "", "")
    assert run(state, ["test", "-t", "0"]) == (0, "", "")
    assert run(state, ["test", "-t", "2"]) == (0, "", "")
    assert run(state, ["test", "-t", "7"]) == (1, "", "")
    state.stdout_tty = True
    assert run(state, ["test", "-t", "1"]) == (0, "", "")
    assert run(state, ["test", "-t"]) == (0, "", "")  # one argument: non-empty string
    # errors in an interactive shell have bash's "-bash: " prefix
    assert run(state, ["[", "1"]) == (2, "", "-bash: [: missing `]'\n")


def test_options_and_variables_non_interactive(deploy):
    assert run(deploy, ["test", "-o", "hashall"])[0] == 0
    assert run(deploy, ["test", "-o", "histexpand"])[0] == 1
    assert run(deploy, ["test", "-v", "NOPE_UNSET"])[0] == 1
    assert run(deploy, ["test", "-v", "OLDPWD"])[0] == 1  # exported without a value
    deploy.set_var("x", "")
    assert run(deploy, ["test", "-v", "x"])[0] == 0


# ref-ubuntu 2026-12-12 (bash -c), the cases the first version had guessed
REF_EXTRA = [
    (["test", "-t", "abc"], 2, "bash: line 1: test: abc: integer expected\n"),
    (["test", "-t"], 0, ""),
    (["test", "-t", "99"], 1, ""),
    (["[", "-o", "braceexpand", "]"], 0, ""),
    (["[", "a", "=~", "a", "]"], 2, "bash: line 1: [: =~: binary operator expected\n"),
    (["[", "(", "-f", ")", "-o", "x", "]"], 0, ""),
    (["[", "(", "a", ")", "]"], 0, ""),
    (["[", "x", "-a", "(", "y", ")", "]"], 0, ""),
    (["[", "(", "a", "b", ")", "]"], 2, "bash: line 1: [: a: unary operator expected\n"),
    (["[", "(", ")", "]"], 2, "bash: line 1: [: (: unary operator expected\n"),
    (["[", "(", "a", "=", "a", "]"], 2, "bash: line 1: [: `)' expected, found ]\n"),
    (["[", "-a", "/etc", "]"], 0, ""),
    (["[", "-R", "x", "]"], 1, ""),
]


@pytest.mark.parametrize(("argv", "status", "stderr"), REF_EXTRA)
def test_more_cases_measured_on_ref(deploy, argv, status, stderr):
    assert run(deploy, argv) == (status, "", stderr)


# --- grammar (bash test.c) ------------------------------------------------------------------

GRAMMAR_STATUS = [
    (["!", "a", "=", "b"], 0),
    (["(", "a", "=", "a", ")"], 0),
    (["(", "", ")"], 1),
    (["(", "-n", "x", ")"], 0),
    (["!", "!", "a"], 0),
    (["!", "a", "-a", ""], 0),  # four arguments: ! (a -a "")
    (["", "-o", "a"], 0),
    (["a", "-a", ""], 1),
    (["a", "-o", "b", "-a", ""], 0),  # -a binds tighter than -o
    (["", "-a", "b", "-o", "c"], 0),
    (["!", "(", "a", "=", "b", ")", "-a", "x"], 0),
    (["(", "(", "a", "=", "a", ")", ")", "-a", "(", "", ")", "-o", "x"], 0),
    (["(", "-f", ")", "-o", "x"], 0),  # "( X )": the one-argument rule, -f is a string
    (["!", "-f", "/nope", "-a", "-d", "/etc"], 0),
    (["a", "<", "b"], 0),
    (["b", ">", "a"], 0),
    (["é", ">", "z"], 0),  # code points (UTF-8 bytes), not the locale
    (["-9223372036854775808", "-lt", "9223372036854775807"], 0),
    (["5", "-ge", "5", "-a", "4", "-le", "3"], 1),
    (["1", "-ne", "2"], 0),
    (["2", "-gt", "1"], 0),
    (["=", "=", "="], 0),
    (["!", "="], 1),
]


@pytest.mark.parametrize(("args", "status"), GRAMMAR_STATUS)
def test_grammar(deploy, args, status):
    assert run(deploy, ["test", *args]) == (status, "", "")


GRAMMAR_ERRORS = [
    (["a", "=", "a", "-a"], "argument expected"),
    (["a", "=", "a", "-o", "!"], "argument expected"),
    (["a", "b", "c", "d"], "too many arguments"),
    (["a", "b", "c", "d", "e"], "too many arguments"),
    (["a", "=", "a", "-x"], "syntax error: `-x' unexpected"),
    (["(", "a", "=", "a", "-a", "b"], "`)' expected"),
    (["(", "a", "=", "a", "b", "c"], "`)' expected, found b"),
    (["a", "=", "a", "-a", "-q"], "-q: unary operator expected"),
    (["a", "=", "a", "-a", "-f"], "argument expected"),
    (["1", "-eq", "2", "-a", "x", "-lt", "y"], "x: integer expected"),
    (["a", "=~", "a"], "=~: binary operator expected"),
]


@pytest.mark.parametrize(("args", "message"), GRAMMAR_ERRORS)
def test_grammar_errors(deploy, args, message):
    assert run(deploy, ["test", *args]) == (2, "", f"bash: line 1: test: {message}\n")


# --- integers ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text", ["²", "١", "３", "1²", "٣", "-", "+", "", " ", "1 2", "1\n", "0x1", "1e3", "--1"]
)
def test_non_ascii_and_bad_integers_rejected(deploy, text):
    assert testcmd.legal_number(text) is None
    status, _, err = run(deploy, ["[", text, "-eq", "1", "]"])
    assert (status, err) == (2, f"bash: line 1: [: {text}: integer expected\n")


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("0", 0),
        ("+7", 7),
        ("-7", -7),
        (" \t\n12 \t", 12),
        ("0009", 9),
        ("9223372036854775807", 2**63 - 1),
        ("-9223372036854775808", -(2**63)),
        ("0" * 5000 + "1", 1),
    ],
)
def test_legal_number(text, value):
    assert testcmd.legal_number(text) == value


@pytest.mark.parametrize("text", ["9223372036854775808", "-9223372036854775809", "9" * 5000])
def test_legal_number_overflow(text):
    assert testcmd.legal_number(text) is None


# --- bounded work ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["!"] * 5000 + ["a"],
        ["("] * 2500 + ["a"] + [")"] * 2500,
        ["("] * 2500 + ["a", "=", "a"] + [")"] * 2500,
        ["!", "("] * 2000 + ["x"] + [")"] * 2000,
        ["a", "-o"] * 2500 + ["a"],
        ["a", "-a"] * 2500 + ["a"],
        ["("] * 5000,
    ],
)
def test_many_arguments_are_fast_and_flat(deploy, args):
    start = time.process_time()
    status, _, _ = run(deploy, ["[", *args, "]"])
    assert time.process_time() - start < 1.0
    assert status in (0, 1, 2)


def test_deep_nesting_results(deploy):
    assert run(deploy, ["test", *(["!"] * 5000), "a"])[0] == 0
    assert run(deploy, ["test", *(["!"] * 5001), "a"])[0] == 1
    nested = ["("] * 2500 + ["a", "=", "b"] + [")"] * 2500
    assert run(deploy, ["test", *nested])[0] == 1
    assert run(deploy, ["test", "!", *nested])[0] == 0
    assert run(deploy, ["test", *(["("] * 5000)]) == (
        2,
        "",
        "bash: line 1: test: argument expected\n",  # nothing after the last "("
    )
    assert run(deploy, ["test", *(["("] * 3000), "a"]) == (
        2,
        "",
        "bash: line 1: test: `)' expected\n",
    )
