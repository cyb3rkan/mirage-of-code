"""uutils sort, uniq, cut and tr (coreutils 0.10.0). Expected texts marked "(ref)" were
measured on ref-ubuntu under LC_ALL=en_US.UTF-8 (2026-12-12)."""

import pytest

from mirage.engine.handlers import Unhandled
from mirage.engine.router import Engine
from mirage.engine.sortutils import cut, lines_of, sort, tr, uniq
from mirage.engine.state import Out
from mirage.models import ShellContext
from mirage.persona.loader import load_persona
from tests.conftest import PERSONA_DIR

NOW = 1_797_150_300.0


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture
def state(persona):
    engine = Engine(persona, clock=lambda: NOW)
    ctx = ShellContext("root", "exec", "198.51.100.7", 40000, "127.0.0.1")
    return engine.open_shell(ctx).state


@pytest.fixture
def deploy(persona):
    engine = Engine(persona, clock=lambda: NOW)
    ctx = ShellContext("deploy", "exec", "198.51.100.7", 40000, "127.0.0.1")
    return engine.open_shell(ctx).state


def call(program, state, *argv, stdin=None):
    out = Out(stdin)
    status = program(state, list(argv), out)
    stderr = "".join(t for fd, t in out.chunks if fd == 2)
    return status, out.stdout, stderr


def ok(text):
    return (0, text, "")


# --- sort ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "stdin", "expected"),
    [
        # en_US.UTF-8 collation (ref)
        ([], "b\nA\na\nB\n_x\n.y\n1\n10\n2\n-c\nZ z\nz\n\n",
         "\n1\n10\n2\na\nA\nb\nB\n-c\n_x\n.y\nz\nZ z\n"),
        (["-f"], "b\nA\na\nB\n", "A\na\nB\nb\n"),
        (["-u"], "b\nA\na\nB\na\n", "a\nA\nb\nB\n"),
        (["-fu"], "b\nA\na\nB\na\n", "A\nb\n"),
        (["-fr"], "B\na\nC\n", "C\nB\na\n"),
        (["-n"], "10\n9\n-1\nx\n2.5\n\n1e3\n", "-1\n\nx\n1e3\n2.5\n9\n10\n"),
        (["-rn"], "10\n9\n-1\nx\n2.5\n", "10\n9\n2.5\nx\n-1\n"),
        (["-n"], "3\n 2\n1\n", "1\n 2\n3\n"),
        (["-nu"], "1\n01\n1.0\n2\n", "1\n2\n"),
        (["-h"], "1K\n2M\n512\n1G\n3k\n", "512\n1K\n3k\n2M\n1G\n"),
        (["-V"], "1.10\n1.2\n1.9\n", "1.2\n1.9\n1.10\n"),
        (["-k2"], "a 3\nb 1\nc 2\n", "b 1\nc 2\na 3\n"),
        (["-k2n"], "a 3\nb 1\nc 2\n", "b 1\nc 2\na 3\n"),
        (["-t:", "-k2,2", "-n"], "a:3\nb:1\nc:2\n", "b:1\nc:2\na:3\n"),
        (["-k2"], "x  b\ny a\n", "y a\nx  b\n"),
        (["-k1,1", "-k2nr"], "b 2\na 1\nb 1\na 2\n", "a 2\na 1\nb 2\nb 1\n"),
        (["-k2,2", "-u"], "x 1\ny 1\nz 2\n", "x 1\nz 2\n"),
        (["-r"], "a\nb\nc", "c\nb\na\n"),
        (["-m"], "b\na\n", "b\na\n"),
        (["-k=2"], "x 2\n", "x 2\n"),
    ],
)  # fmt: skip
def test_sort_orders(state, args, stdin, expected):
    assert call(sort, state, *args, stdin=stdin) == ok(expected)


def test_sort_files_and_stdin(state):
    assert call(sort, state, "-", "/etc/hostname", stdin="b\na\n") == ok("a\nb\nweb-prod-02\n")


def test_sort_passwd_by_uid(state):
    _, stdout, _ = call(sort, state, "-t:", "-k3", "-n", "/etc/passwd")
    uids = [int(line.split(":")[2]) for line in stdout.splitlines()]
    assert uids == sorted(uids) and uids[0] == 0


def test_sort_output_file(state):
    assert call(sort, state, "-o", "/tmp/sorted", stdin="b\na\n") == ok("")
    _, node = state.fs.lookup("/tmp/sorted")
    assert node.data == b"a\nb\n"


@pytest.mark.parametrize(
    ("args", "status", "stderr"),
    [
        (["-k"], 1, "error: a value is required for '--key <key>' but none was supplied\n\n"
                    "For more information, try '--help'.\n"),
        (["-t"], 1, "error: a value is required for '--field-separator <field-separator>' "
                    "but none was supplied\n\nFor more information, try '--help'.\n"),
        (["-k", "0"], 2, "sort: field number is zero: invalid field specification '0'\n"),
        (["-k", "x"], 2,
         "sort: invalid number at field start: invalid count at start of 'x'\n"),
        (["-k", "1,x"], 2, "sort: invalid number after ',': invalid count at start of 'x'\n"),
        (["-k", "1.x"], 2, "sort: invalid number after '.': invalid count at start of 'x'\n"),
        (["-k", "1.0"], 2,
         "sort: character offset is zero: invalid field specification '1.0'\n"),
        (["-k", "1q"], 2,
         "sort: stray character in field spec: invalid field specification '1q'\n"),
        (["-t", "ab"], 2, "sort: separator must be exactly one character long: 'ab'\n"
                          "Try 'sort --help' for more information.\n"),
        (["-t="], 2, "sort: separator must be exactly one character long: ''\n"
                     "Try 'sort --help' for more information.\n"),
        (["/nope"], 2, "sort: cannot read: /nope: No such file or directory\n"),
        (["/nope", "/etc/hostname"], 2, "sort: cannot read: /nope: No such file or directory\n"),
        (["/etc"], 2, "sort: Is a directory (os error 21)\n"),
        (["-nh"], 2, "sort: options '-hn' are incompatible\n"),
        (["--foo"], 2, "error: unexpected argument '--foo' found\n\n"
                       "  tip: to pass '--foo' as a value, use '-- --foo'\n\n"
                       "Usage: sort [OPTION]... [FILE]...\n\n"
                       "For more information, try '--help'.\n"),
        (["-Q"], 2, "error: unexpected argument '-Q' found\n\n"
                    "  tip: to pass '-Q' as a value, use '-- -Q'\n\n"
                    "Usage: sort [OPTION]... [FILE]...\n\nFor more information, try '--help'.\n"),
    ],
)  # fmt: skip
def test_sort_errors(state, args, status, stderr):
    assert call(sort, state, *args, stdin="") == (status, "", stderr)  # all (ref)


def test_sort_permission_denied(deploy):
    assert call(sort, deploy, "/root/x") == (
        2,
        "",
        "sort: cannot read: /root/x: Permission denied\n",  # (ref)
    )


def test_sort_check(state):
    assert call(sort, state, "-c", stdin="b\na\n") == (1, "", "sort: -:2: disorder: a\n")  # (ref)
    assert call(sort, state, "-C", stdin="b\na\n") == (1, "", "")  # (ref)
    assert call(sort, state, "-c", stdin="a\nb\n") == (0, "", "")  # (ref)
    assert call(sort, state, "-cu", stdin="a\na\n") == (1, "", "sort: -:2: disorder: a\n")  # (ref)
    status, _, stderr = call(sort, state, "-c", "/etc/passwd")
    assert status == 1 and stderr.startswith("sort: /etc/passwd:2: disorder: ")  # (ref)


def test_sort_version(state):
    assert call(sort, state, "--version") == ok("sort (uutils coreutils) 0.10.0\n")  # (ref)


@pytest.mark.parametrize(
    "args", [["-R"], ["-g"], ["-M"], ["-d"], ["-z"], ["--help"], ["-k1M"], ["--debug"]]
)
def test_sort_unmodelled(state, args):
    out = Out("b\na\n")
    with pytest.raises(Unhandled):
        sort(state, args, out)
    assert out.chunks == []


# --- uniq ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "stdin", "expected"),
    [
        ([], "x\nx\ny\nx\n", "x\ny\nx\n"),
        (["-c"], "x\nx\ny\nx\n", "      2 x\n      1 y\n      1 x\n"),
        (["-c"], "a\n" * 1500, "   1500 a\n"),
        (["-d"], "x\nx\ny\nX\n", "x\n"),
        (["-u"], "x\nx\ny\nX\n", "y\nX\n"),
        (["-ci"], "x\nx\ny\nX\n", "      2 x\n      1 y\n      1 X\n"),
        (["-c"], "x\nx", "      2 x\n"),
        (["-c", "-d"], "a\n", ""),
        (["-cd"], "a\na\nb\n", "      2 a\n"),
        (["-D"], "a\na\nb\n", "a\na\n"),
        (["-f1"], "a 1\nb 1\n", "a 1\n"),
    ],
)  # fmt: skip
def test_uniq(state, args, stdin, expected):
    assert call(uniq, state, *args, stdin=stdin) == ok(expected)  # all (ref)


@pytest.mark.parametrize(
    ("args", "stderr"),
    [
        (["/nope"], "uniq: Could not open /nope: No such file or directory\n"),
        (["/etc"], "uniq: read error: Is a directory\n"),
        (["-w", "x"], "uniq: Invalid argument for check-chars: x\n"),
        (["a", "b", "c"], "error: unexpected value 'c' for '[files]...' found; no more were "
                          "expected\n\nUsage: uniq [OPTION]... [INPUT [OUTPUT]]\n\n"
                          "For more information, try '--help'.\n"),
        (["-q"], "error: unexpected argument '-q' found\n\n"
                 "  tip: to pass '-q' as a value, use '-- -q'\n\n"
                 "Usage: uniq [OPTION]... [INPUT [OUTPUT]]\n\n"
                 "For more information, try '--help'.\n"),
        (["-f"], "error: a value is required for '--skip-fields <N>' but none was supplied\n\n"
                 "For more information, try '--help'.\n"),
    ],
)  # fmt: skip
def test_uniq_errors(state, args, stderr):
    assert call(uniq, state, *args, stdin="") == (1, "", stderr)  # all (ref)


def test_uniq_permission_denied(deploy):
    assert call(uniq, deploy, "/root/x") == (
        1,
        "",
        "uniq: Could not open /root/x: Permission denied\n",  # (ref)
    )


def test_uniq_output_file_is_unhandled(state):
    out = Out("a\n")
    with pytest.raises(Unhandled):
        uniq(state, ["-", "/tmp/out"], out)
    assert out.chunks == []


# --- cut -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "stdin", "expected"),
    [
        (["-d:", "-f2"], "a:b:c\nnodelim\n", "b\nnodelim\n"),
        (["-d:", "-f2", "-s"], "a:b:c\nnodelim\n", "b\n"),
        (["-d:", "-f1,3"], "a:b:c\n", "a:c\n"),
        (["-d:", "-f2-"], "a:b:c\n", "b:c\n"),
        (["-d:", "-f-2", "--output-delimiter=,"], "a:b:c\n", "a,b\n"),
        (["-d:", "--complement", "-f2"], "a:b:c\n", "a:c\n"),
        (["-c2-4"], "hello\n", "ell\n"),
        (["-b1,3"], "hello\n", "hl\n"),
        (["-f2"], "a\tb\n", "b\n"),
        (["-c", "2,1"], "abc\n", "ab\n"),
        (["-c", "1-2,2-3"], "abc\n", "abc\n"),
        (["-c1"], "abc", "a\n"),
        (["-d", " ", "-f3"], "a b  c\n", "\n"),
        (["-b2", "-n"], "abc\n", "b\n"),
        (["-d", "", "-f1"], "x\n", "x\n"),
        (["-d:", "-f3"], "a:b\n", "\n"),
        (["-d=", "-f2"], "a=b\n", "b\n"),
    ],
)  # fmt: skip
def test_cut(state, args, stdin, expected):
    assert call(cut, state, *args, stdin=stdin) == ok(expected)  # all (ref)


@pytest.mark.parametrize(
    ("args", "stderr"),
    [
        ([], "cut: invalid usage: expects one of --fields (-f), --chars (-c) or --bytes (-b)\n"),
        (["/etc/hostname"],
         "cut: invalid usage: expects one of --fields (-f), --chars (-c) or --bytes (-b)\n"),
        (["-c1", "-f1"], "cut: invalid usage: expects no more than one of --fields (-f), "
                         "--chars (-c) or --bytes (-b)\n"),
        (["-f"], "error: a value is required for '--fields <LIST>' but none was supplied\n\n"
                 "For more information, try '--help'.\n"),
        (["-c"], "error: a value is required for '--characters <LIST>' but none was "
                 "supplied\n\nFor more information, try '--help'.\n"),
        (["-f1", "-d"], "error: a value is required for '--delimiter <DELIM>' but none was "
                        "supplied\n\nFor more information, try '--help'.\n"),
        (["-f", "x"], "cut: range 'x' was invalid: failed to parse range\n"),
        (["-f", ""], "cut: range '' was invalid: failed to parse range\n"),
        (["-f", "0"], "cut: range '0' was invalid: fields and positions are numbered from 1\n"),
        (["-f", "0-2"],
         "cut: range '0-2' was invalid: fields and positions are numbered from 1\n"),
        (["-f", "3-1"],
         "cut: range '3-1' was invalid: high end of range less than low end\n"),
        (["-c", "-"], "cut: range '-' was invalid: invalid range with no endpoint\n"),
        (["-d", "ab", "-f1"], "cut: the delimiter must be a single character\n"),
        (["-d", "==", "-f2"], "cut: the delimiter must be a single character\n"),
        (["-c1", "-d:"], "cut: invalid input: The '--delimiter' ('-d') option can only be used "
                         "when printing a sequence of fields\n"),
        (["-s", "-c1"], "cut: invalid input: The '--only-delimited' ('-s') option can only be "
                        "used when printing a sequence of fields\n"),
        (["-f1", "/nope"], "cut: /nope: No such file or directory\n"),
        (["--foo"], "error: unexpected argument '--foo' found\n\n"
                    "  tip: to pass '--foo' as a value, use '-- --foo'\n\n"
                    "Usage: cut OPTION... [FILE]...\n\nFor more information, try '--help'.\n"),
    ],
)  # fmt: skip
def test_cut_errors(state, args, stderr):
    assert call(cut, state, *args, stdin="a:b\n") == (1, "", stderr)  # all (ref)


def test_cut_continues_after_a_bad_file(deploy):
    assert call(cut, deploy, "-f1", "/root/x", "/etc/hostname") == (
        1,
        "web-prod-02\n",
        "cut: /root/x: Permission denied\n",  # (ref)
    )
    assert call(cut, deploy, "-f1", "/etc", "/etc/hostname") == (
        1,
        "web-prod-02\n",
        "cut: /etc: Is a directory\n",  # (ref)
    )


def test_cut_sort_uniq_pipeline(state):
    """cut -d: -f1 /etc/passwd | sort | uniq -c"""
    _, names, _ = call(cut, state, "-d:", "-f1", "/etc/passwd")
    passwd = state.fs.text(state.fs.lookup("/etc/passwd")[1])
    assert names.splitlines() == [line.split(":")[0] for line in lines_of(passwd)]
    _, ordered, _ = call(sort, state, stdin=names)
    assert sorted(ordered.splitlines()) == sorted(names.splitlines())
    assert ordered.splitlines().index("root") < ordered.splitlines().index("www-data")
    status, counted, stderr = call(uniq, state, "-c", stdin=ordered)
    assert (status, stderr) == (0, "")
    assert counted.splitlines() == [f"      1 {name}" for name in ordered.splitlines()]


# --- tr --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "stdin", "expected"),
    [
        (["a-z", "A-Z"], "Hello\n", "HELLO\n"),
        (["[:lower:]", "[:upper:]"], "Hello\n", "HELLO\n"),
        (["[:upper:]", "[:lower:]"], "abc\n", "abc\n"),
        (["-s", " "], "Hello  World\n", "Hello World\n"),
        (["-d", "l"], "Hello\n", "Heo\n"),
        (["-cd", "[:digit:]"], "Hello 123\n", "123"),
        (["-c", "a-z", "x"], "Hello\n", "xellox"),
        (["-C", "a", "x"], "abc\n", "axxx"),
        ([":", "\\n"], "a:b\n", "a\nb\n"),
        (["abc", "x"], "abc\n", "xxx\n"),
        (["a", "xyz"], "abc\n", "xbc\n"),
        (["\\141", "z"], "abc\n", "zbc\n"),
        (["-s", "a-c"], "aabbcc\n", "abc\n"),
        (["-s", "a-c", "x"], "aabbcc\n", "x\n"),
        (["-ds", "a", "b"], "aabb\n", "b\n"),
        (["a-", "xy"], "abc\n", "xbc\n"),
        (["--", "-", "_"], "a-c\n", "a_c\n"),
        (["a", "[x*]"], "abc\n", "xbc\n"),
        (["[=a=]", "x"], "abc\n", "xbc\n"),
        (["-d", "[:punct:]"], "Hi!\n", "Hi\n"),
        (["[:alnum:]", "x"], "Hi 1\n", "xx x\n"),
        (["-s", "[:space:]"], "Hi\n\n", "Hi\n"),
        (["-t", "abc", "x"], "abc\n", "xbc\n"),
        (["\\q", "x"], "q\n", "x\n"),
    ],
)  # fmt: skip
def test_tr(state, args, stdin, expected):
    assert call(tr, state, *args, stdin=stdin) == ok(expected)  # all (ref)


def test_tr_trailing_backslash_warns(state):
    assert call(tr, state, "\\", "/", stdin="a\\b\n") == (
        0,
        "a/b\n",
        "tr: warning: an unescaped backslash at end of string is not portable\n",
    )  # (ref)


@pytest.mark.parametrize(
    ("args", "stderr"),
    [
        (["a"], "tr: missing operand after 'a'\nTwo strings must be given when translating.\n"
                "Try 'tr --help' for more information.\n"),
        ([], "tr: missing operand\nTry 'tr --help' for more information.\n"),
        (["-d"], "tr: missing operand\nTry 'tr --help' for more information.\n"),
        (["-s"], "tr: missing operand\nTry 'tr --help' for more information.\n"),
        (["a", "b", "/etc/hostname"],
         "tr: extra operand '/etc/hostname'\nTry 'tr --help' for more information.\n"),
        (["-d", "a", "b"], "tr: extra operand 'b'\nOnly one string may be given when deleting "
                           "without squeezing repeats.\nTry 'tr --help' for more information.\n"),
        (["-ds", "a"], "tr: missing operand after 'a'\nTwo strings must be given when deleting "
                       "and squeezing.\nTry 'tr --help' for more information.\n"),
        (["z-a", "x"], "tr: range-endpoints of 'z-a' are in reverse collating sequence order\n"),
        (["[:foo:]", "x"], "tr: invalid character class 'foo'\n"),
        (["a", ""], "tr: when not truncating set1, string2 must be non-empty\n"),
        (["[a*]", "x"], "tr: the [c*] repeat construct may not appear in string1\n"),
        (["[:lower:]", "[:upper:][:upper:]"],
         "tr: when translating, every 'upper'/'lower' in set2 must be matched by a "
         "'upper'/'lower' in the same position in set1\n"),
        (["a-c", "[:upper:]"],
         "tr: when translating, every 'upper'/'lower' in set2 must be matched by a "
         "'upper'/'lower' in the same position in set1\n"),
        (["a", "[:digit:]"], "tr: when translating, the only character classes that may "
                             "appear in set2 are 'upper' and 'lower'\n"),
        (["-x", "a", "b"], "error: unexpected argument '-x' found\n\n"
                           "  tip: to pass '-x' as a value, use '-- -x'\n\n"
                           "Usage: tr [OPTION]... SET1 [SET2]\n\n"
                           "For more information, try '--help'.\n"),
    ],
)  # fmt: skip
def test_tr_errors(state, args, stderr):
    assert call(tr, state, *args, stdin="abc\n") == (1, "", stderr)  # all (ref)


def test_tr_keeps_utf8(state):
    assert call(tr, state, "a", "b", stdin="häa\n") == ok("häb\n")


@pytest.mark.parametrize("program", [sort, uniq, cut, tr])
def test_versions(state, program):
    name = program.__name__
    assert call(program, state, "--version") == ok(f"{name} (uutils coreutils) 0.10.0\n")  # (ref)


@pytest.mark.parametrize("program", [sort, uniq, cut, tr])
def test_help_is_unhandled(state, program):
    out = Out("")
    with pytest.raises(Unhandled):
        program(state, ["--help"], out)
    assert out.chunks == []
