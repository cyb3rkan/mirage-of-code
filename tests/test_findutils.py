"""GNU find (findutils 4.10.0) over the VFS. Expected texts marked "(ref)" were measured on
ref-ubuntu under LC_ALL=en_US.UTF-8 (2026-12-12)."""

import pytest

from mirage.engine.findutils import MAX_EXPRESSION, MAX_LINE_WORK, find, glob_regex
from mirage.engine.handlers import Unhandled
from mirage.engine.router import Engine
from mirage.engine.state import Out
from mirage.models import ShellContext
from mirage.persona.loader import load_persona
from tests.conftest import PERSONA_DIR

NOW = 1_797_150_300.0  # 2026-12-13 08:25:00 UTC

DENIED_ROOT = "find: ‘/root’: Permission denied\n"  # (ref)


@pytest.fixture(scope="module")
def persona():
    return load_persona(PERSONA_DIR)


@pytest.fixture
def engine(persona):
    return Engine(persona, clock=lambda: NOW)


def state_of(engine, user="root", term=None):
    ctx = ShellContext(user, "exec", "198.51.100.7", 40000, "127.0.0.1", term=term)
    return engine.open_shell(ctx).state


def call(state, *argv, stdin=None):
    out = Out(stdin)
    status = find(state, list(argv), out)
    stderr = "".join(t for fd, t in out.chunks if fd == 2)
    return status, out.stdout, stderr


def tree_order(paths):
    """GNU's pre-order walk over the VFS (names sorted in every directory)."""
    return sorted(paths, key=lambda p: p.split("/"))


def setuid_files(state):
    fs = state.fs
    found = []
    for path in fs.base.nodes:
        current = fs.get(path)
        if current is not None and current.kind == "file" and current.mode & 0o4000:
            found.append(path)
    return tree_order(found)


# --- SUID scans ---------------------------------------------------------------------


@pytest.mark.parametrize("perm", ["-4000", "-u=s", "/4000", "/u=s"])
def test_suid_scan_as_root_lists_the_persona_setuid_files(engine, perm):
    state = state_of(engine)
    expected = setuid_files(state)
    assert expected  # the persona has setuid binaries (passwd, su, mount ...)
    status, stdout, stderr = call(state, "/", "-perm", perm, "-type", "f")
    assert (status, stderr) == (0, "")
    assert stdout.splitlines() == expected


def test_suid_scan_sees_overlay_changes(engine):
    state = state_of(engine)
    state.fs.write_file("/tmp/rootshell", b"x", uid=0, gids={0}, append=False)
    state.fs.chmod("/tmp/rootshell", 0o4755, uid=0)
    _, stdout, _ = call(state, "/", "-perm", "-4000", "-type", "f")
    assert "/tmp/rootshell" in stdout.splitlines()
    assert stdout.splitlines() == tree_order(stdout.splitlines())


def test_suid_scan_as_normal_user_reports_unreadable_directories(engine):
    state = state_of(engine, "deploy")
    status, stdout, stderr = call(state, "/", "-perm", "-u=s", "-type", "f")
    assert status == 1  # (ref) any error -> 1
    assert DENIED_ROOT in stderr
    assert all(line.startswith("find: ‘") for line in stderr.splitlines())
    expected = [p for p in setuid_files(state) if not p.startswith("/root/")]
    assert stdout.splitlines() == expected


# --- start points and errors ----------------------------------------------------------


def test_unreadable_directory_is_printed_then_denied(engine):
    status, stdout, stderr = call(state_of(engine, "deploy"), "/root")
    assert (status, stdout, stderr) == (1, "/root\n", DENIED_ROOT)  # (ref)


def test_unreadable_directory_at_maxdepth_0_is_not_opened(engine):
    assert call(state_of(engine, "deploy"), "/root", "-maxdepth", "0") == (0, "/root\n", "")


def test_missing_start_point_and_order_of_messages(engine):
    state = state_of(engine)
    status, stdout, stderr = call(state, "/nope", "/etc/hostname")
    assert status == 1
    assert stderr == "find: ‘/nope’: No such file or directory\n"  # (ref)
    assert stdout == "/etc/hostname\n"


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("/etc/hostname/", "find: ‘/etc/hostname/’: Not a directory\n"),  # (ref)
        ("/etc/hostname/x", "find: ‘/etc/hostname/x’: Not a directory\n"),  # (ref)
        ("", "find: ‘’: No such file or directory\n"),  # (ref)
    ],
)
def test_start_point_errors(engine, path, message):
    assert call(state_of(engine), path) == (1, "", message)


def test_default_start_point_is_dot(engine):
    state = state_of(engine)
    state.cwd = "/etc/ssh"
    status, stdout, _ = call(state, "-maxdepth", "1", "-name", "sshd_config")
    assert (status, stdout) == (0, "./sshd_config\n")
    assert call(state, "-maxdepth", "0") == (0, ".\n", "")  # (ref)


def test_paths_keep_their_spelling(engine):
    state = state_of(engine)
    _, stdout, _ = call(state, "/etc//ssh", "-maxdepth", "1", "-name", "sshd_config")
    assert stdout == "/etc//ssh/sshd_config\n"  # (ref: "/etc//ssh/sshd_config.d")
    _, stdout, _ = call(state, "/etc/ssh/", "-maxdepth", "1", "-name", "sshd_config")
    assert stdout == "/etc/ssh/sshd_config\n"


def test_symlinks_are_not_followed_unless_trailing_slash_or_H(engine):
    state = state_of(engine)
    assert call(state, "/bin") == (0, "/bin\n", "")  # (ref: /bin -> usr/bin)
    assert call(state, "/bin", "-type", "l") == (0, "/bin\n", "")  # (ref)
    _, stdout, _ = call(state, "/bin/", "-maxdepth", "1", "-name", "su")
    assert stdout == "/bin/su\n"
    assert call(state, "-H", "/bin", "-maxdepth", "0", "-type", "d") == (0, "/bin\n", "")  # (ref)


# --- tests and operators -----------------------------------------------------------------


def test_name_type_and_depth(engine):
    state = state_of(engine)
    _, stdout, _ = call(state, "/etc/ssh", "-mindepth", "1", "-maxdepth", "1", "-type", "d")
    assert stdout.splitlines() == ["/etc/ssh/sshd_config.d"]
    _, stdout, _ = call(state, "/etc/ssh", "-mindepth", "2")
    assert all(line.count("/") == 4 for line in stdout.splitlines()) and stdout
    _, stdout, _ = call(state, "/etc", "-maxdepth", "1", "-name", "host*")
    assert stdout.splitlines() == ["/etc/hostname", "/etc/hosts"]


def test_or_and_not(engine):
    state = state_of(engine)
    args = ["/etc", "-maxdepth", "1"]
    _, stdout, _ = call(state, *args, "-name", "hostname", "-o", "-name", "hosts")
    assert stdout.splitlines() == ["/etc/hostname", "/etc/hosts"]
    # (ref) -print binds to the second branch only
    _, stdout, _ = call(state, *args, "-name", "hostname", "-o", "-name", "hosts", "-print")
    assert stdout.splitlines() == ["/etc/hosts"]
    _, stdout, _ = call(state, *args, "(", "-name", "hostname", "-o", "-name", "hosts", ")",
                        "-print")  # fmt: skip
    assert stdout.splitlines() == ["/etc/hostname", "/etc/hosts"]
    assert call(state, "/etc/hostname", "!", "-name", "x") == (0, "/etc/hostname\n", "")
    assert call(state, "/etc/hostname", "-not", "-name", "hostname") == (0, "", "")
    assert call(state, "/etc/hostname", "!", "!", "-name", "hostname")[1] == "/etc/hostname\n"


def test_iname_path_and_glob_classes(engine):
    state = state_of(engine)
    _, stdout, _ = call(state, "/etc/ssh", "-iname", "SSHD*")
    assert "/etc/ssh/sshd_config" in stdout.splitlines()
    assert call(state, "/etc/ssh", "-name", "SSH*")[1] == ""
    _, stdout, _ = call(state, "/etc/ssh", "-path", "*config.d*")
    assert stdout.splitlines()[0] == "/etc/ssh/sshd_config.d"
    assert call(state, "/etc/ssh", "-wholename", "/etc/ssh")[1] == "/etc/ssh\n"  # (ref)
    assert call(state, "/etc/hostname", "-name", "[a-z]*name")[1] == "/etc/hostname\n"  # (ref)
    assert glob_regex("[[:digit:]]?").match("1x")
    assert glob_regex("[!a]").match("b") and not glob_regex("[!a]").match("a")
    assert glob_regex("*").match(".hidden")  # no FNM_PERIOD
    assert glob_regex("a\\*").match("a*") and not glob_regex("a\\*").match("ab")


def test_name_matches_the_root_and_dot(engine):
    state = state_of(engine)
    assert call(state, "/", "-maxdepth", "0", "-name", "/") == (0, "/\n", "")  # (ref)


def test_size_tests(engine):
    state = state_of(engine)  # /etc/hostname: "web-prod-02\n", 12 bytes
    for size in ("1k", "12c", "+11c", "1", "-2", "1M", "+0M"):  # all (ref)
        assert call(state, "/etc/hostname", "-size", size)[1] == "/etc/hostname\n", size
    for size in ("-1k", "13c", "+1"):
        assert call(state, "/etc/hostname", "-size", size)[1] == "", size


def test_perm_exact_and_symbolic(engine):
    state = state_of(engine)
    assert call(state, "/usr/bin/passwd", "-perm", "4755")[1] == "/usr/bin/passwd\n"  # (ref)
    assert call(state, "/usr/bin/passwd", "-perm", "u=rwxs,go=rx")[1] == "/usr/bin/passwd\n"
    assert call(state, "/usr/bin/passwd", "-perm", "-g=s")[1] == ""  # (ref)
    assert call(state, "/etc/hostname", "-perm", "-0")[1] == "/etc/hostname\n"  # (ref)
    assert call(state, "/etc/hostname", "-perm", "-u=x")[1] == ""  # (ref)


def test_perm_slash_zero_warns(engine):
    status, stdout, stderr = call(state_of(engine), "/etc/hostname", "-perm", "/0")
    assert (status, stdout) == (0, "/etc/hostname\n")
    assert stderr == (
        "find: warning: you have specified a mode pattern /0 (which is equivalent to /000). "
        "The meaning of -perm /000 has now been changed to be consistent with -perm -000; "
        "that is, while it used to match no files, it now matches all files.\n"
    )  # (ref)


def test_owner_tests(engine):
    state = state_of(engine)
    line = ["/etc/hostname", "-user", "root", "-group", "root", "-uid", "0", "-gid", "0"]
    assert call(state, *line)[1] == "/etc/hostname\n"  # (ref)
    assert call(state, "/etc/hostname", "-user", "0")[1] == "/etc/hostname\n"  # (ref)
    _, stdout, _ = call(state, "/home", "-maxdepth", "1", "-user", "deploy")
    assert stdout == "/home/deploy\n"
    assert call(state, "/etc/hostname", "-nouser")[1] == ""


def test_time_tests_use_the_session_clock(engine):
    state = state_of(engine)
    state.fs.write_file("/tmp/new", b"", uid=0, gids={0}, append=False)  # mtime = NOW
    assert call(state, "/tmp/new", "-mmin", "-1")[1] == "/tmp/new\n"
    assert call(state, "/tmp/new", "-mtime", "0")[1] == "/tmp/new\n"
    assert call(state, "/tmp/new", "-mtime", "+0")[1] == ""
    assert call(state, "/etc/hostname", "-mtime", "+1")[1] == "/etc/hostname\n"
    assert call(state, "/tmp/new", "-newer", "/etc/hostname")[1] == "/tmp/new\n"
    assert call(state, "/etc/hostname", "-newer", "/tmp/new")[1] == ""


def test_empty_and_access_tests(engine):
    state = state_of(engine, "deploy")
    state.fs.mkdir("/tmp/emptydir", uid=1000, gids=state.gids)
    assert call(state, "/tmp/emptydir", "-empty")[1] == "/tmp/emptydir\n"
    assert call(state, "/etc/hostname", "-empty")[1] == ""
    assert call(state, "/etc/hostname", "-readable")[1] == "/etc/hostname\n"
    assert call(state, "/etc/hostname", "-writable")[1] == ""
    assert call(state, "/tmp/emptydir", "-writable")[1] == "/tmp/emptydir\n"
    assert call(state, "/etc/shadow", "-readable")[1] == ""
    assert call(state, "/usr/bin/passwd", "-executable")[1] == "/usr/bin/passwd\n"


def test_print0_quit_prune_and_ls(engine):
    state = state_of(engine)
    assert call(state, "/etc/hostname", "-print0", "-print")[1] == "/etc/hostname\0/etc/hostname\n"
    _, stdout, _ = call(state, "/etc/ssh", "-maxdepth", "1", "-quit")
    assert stdout == ""  # -quit before the implicit -print
    _, stdout, _ = call(state, "/etc/ssh", "-print", "-quit")
    assert stdout == "/etc/ssh\n"
    _, stdout, _ = call(state, "/etc/ssh", "-name", "sshd_config.d", "-prune", "-o", "-print")
    assert "/etc/ssh/sshd_config.d" not in stdout and "sshd_config.d/" not in stdout
    _, stdout, _ = call(state, "/usr/bin/passwd", "-ls")
    fields = stdout.split()
    assert fields[1:] == ["92", "-rwsr-xr-x", "1", "root", "root", "93640", *fields[7:10],
                          "/usr/bin/passwd"]  # fmt: skip
    assert len(stdout) - len(stdout.lstrip()) + len(fields[0]) == 9  # inode: %9lu (ref)
    _, stdout, _ = call(state, "/bin", "-maxdepth", "0", "-ls")
    assert stdout.endswith(" 0 lrwxrwxrwx   1 root     root            7 Apr 20  2026 /bin "
                           "-> usr/bin\n")  # fmt: skip


def test_depth_first(engine):
    _, stdout, _ = call(state_of(engine), "/etc/ssh", "-depth")
    lines = stdout.splitlines()
    assert lines[-1] == "/etc/ssh"
    assert lines.index("/etc/ssh/sshd_config.d") > lines.index(
        next(x for x in lines if x.startswith("/etc/ssh/sshd_config.d/"))
    )


# --- parse errors (all ref) ------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["-foo"], "find: unknown predicate `-foo'\n"),
        (["-type", "q"], "find: Unknown argument to -type: q\n"),
        (["-type", "fd"], "find: Must separate multiple arguments to -type using: ','\n"),
        (["-type"], "find: missing argument to `-type'\n"),
        (["-name"], "find: missing argument to `-name'\n"),
        (["-perm", "9999"], "find: invalid mode ‘9999’\n"),
        (["-perm", "+4000"], "find: invalid mode ‘+4000’\n"),
        (["-perm", "u=q"], "find: invalid mode ‘u=q’\n"),
        (["-size", "3x"], "find: invalid -size type `x'\n"),
        (["-size", "+"], "find: invalid -size type `+'\n"),
        (["-size", "k"], "find: Invalid argument `k' to -size\n"),
        (["-maxdepth", "x"],
         "find: Expected a positive decimal integer argument to -maxdepth, but got ‘x’\n"),
        (["-maxdepth", "-1"],
         "find: Expected a positive decimal integer argument to -maxdepth, but got ‘-1’\n"),
        (["-user", "nobodyx"], "find: invalid user name or UID argument to -user: ‘nobodyx’\n"),
        (["-group", "nobodyx"],
         "find: invalid group name or GID argument to -group: ‘nobodyx’\n"),
        (["-uid", "x"], "find: non-numeric argument to -uid: ‘x’\n"),
        (["-mtime", "x"], "find: invalid argument `x' to `-mtime'\n"),
        (["-mmin", "-1x"], "find: invalid argument `-1x' to `-mmin'\n"),
        (["-newer", "/nope"], "find: ‘/nope’: No such file or directory\n"),
        (["(", "-name", "a"],
         "find: invalid expression; I was expecting to find a ')' somewhere but did not see "
         "one.\n"),
        (["-name", "a", ")"], "find: you have too many ')'\n"),
        (["(", ")"], "find: invalid expression; empty parentheses are not allowed.\n"),
        (["-o"],
         "find: invalid expression; you have used a binary operator '-o' with nothing before "
         "it.\n"),
        (["-a", "-print"],
         "find: invalid expression; you have used a binary operator '-a' with nothing before "
         "it.\n"),
        (["-name", "a", "-o"], "find: expected an expression after '-o'\n"),
        (["-name", "x", "-a"], "find: expected an expression after '-a'\n"),
        (["-true", "-o"], "find: expected an expression after '-o'\n"),
        (["-print", "-o"], "find: invalid expression\n"),
        (["-name", "x", "-o", "-print", "-o"], "find: invalid expression\n"),
        (["!"], "find: expected an expression after '!'\n"),
        (["-print", "x"], "find: paths must precede expression: `x'\n"),
    ],
)  # fmt: skip
def test_parse_errors(engine, args, message):
    assert call(state_of(engine), "/etc/hostname", *args) == (1, "", message)


def test_unquoted_pattern_hint(engine):
    status, stdout, stderr = call(state_of(engine), "-name", "hostname", "-maxdepth", "1", "/etc")
    assert (status, stdout) == (1, "")
    assert stderr == (
        "find: paths must precede expression: `/etc'\n"
        "find: possible unquoted pattern after predicate `-maxdepth'?\n"
    )  # (ref)
    # a glob the shell expanded: find / -name *.conf with two matches in the cwd
    stderr = call(state_of(engine), "/", "-name", "a.conf", "b.conf")[2]
    assert stderr.endswith("find: possible unquoted pattern after predicate `-name'?\n")


GLOBAL_WARNING = (
    "find: warning: you have specified the global option -maxdepth after the argument -name, "
    "but global options are not positional, i.e., -maxdepth affects tests specified before it "
    "as well as those specified after it.  Please specify global options before other "
    "arguments.\n"
)  # (ref, with a terminal on stdin)


def test_positional_warning_only_with_a_terminal(engine):
    args = ["/etc/hostname", "-name", "x", "-maxdepth", "2"]
    assert call(state_of(engine, term="xterm"), *args) == (0, "", GLOBAL_WARNING)
    assert call(state_of(engine), *args) == (0, "", "")  # (ref: no tty, no warning)
    assert call(state_of(engine, term="xterm"), *args, stdin="") == (0, "", "")  # </dev/null


def test_name_with_slash_warns_with_a_terminal(engine):
    _, _, stderr = call(state_of(engine, term="xterm"), "/etc/hostname", "-name", "x/y")
    assert stderr == (
        "find: warning: ‘-name’ matches against basenames only, but the given pattern contains "
        "a directory separator (‘/’), thus the expression will evaluate to false all the "
        "time.  Did you mean ‘-wholename’?\n"
    )  # (ref)


def test_c_locale_uses_ascii_quotes(engine):
    state = state_of(engine, "deploy")
    state.set_var("LC_ALL", "C", export=True)
    assert call(state, "/root") == (1, "/root\n", "find: '/root': Permission denied\n")


def test_version(engine):
    status, stdout, _ = call(state_of(engine), "--version")
    assert status == 0
    assert stdout.startswith("find (GNU findutils) 4.10.0\nCopyright (C) 2024")  # (ref)
    assert stdout.endswith("Features enabled: D_TYPE O_NOFOLLOW(enabled) LEAF_OPTIMISATION "
                           "FTS(FTS_CWDFD) CBO(level=1) \n")  # fmt: skip


# --- not modelled -> Unhandled, without output ------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["/", "-name", "x", "-exec", "cat", "{}", ";"],
        ["/", "-execdir", "rm", "{}", "+"],
        ["/tmp", "-delete"],
        ["/", "-ok", "rm", "{}", ";"],
        ["/", "-fprint", "/tmp/x"],
        ["/", "-printf", "%p\n"],
        ["/", "-regex", ".*"],
        ["-L", "/"],
        ["/", "-atime", "1"],
        ["/", "-newermt", "2026-01-01"],
        ["/", "--help"],
    ],
)
def test_unmodelled_forms_raise_before_output(engine, args):
    state = state_of(engine)
    out = Out()
    with pytest.raises(Unhandled):
        find(state, args, out)
    assert out.chunks == []


def test_walk_is_bounded(engine, monkeypatch):
    monkeypatch.setattr("mirage.engine.findutils.MAX_LINE_WORK", 10)
    status, stdout, _ = call(state_of(engine), "/", "-true")
    assert status == 0
    assert len(stdout.splitlines()) == 5  # weight 2 (one test): 5 nodes
    assert MAX_LINE_WORK == 25_000


def test_the_budget_is_shared_by_the_line(engine, monkeypatch):
    monkeypatch.setattr("mirage.engine.findutils.MAX_LINE_WORK", 10)
    state = state_of(engine)
    assert len(call(state, "/")[1].splitlines()) == 10
    assert call(state, "/")[1] == ""  # the same input line: nothing left


async def test_repeated_start_points_and_tests_stay_cheap(engine):
    import time

    shell = engine.open_shell(ShellContext("root", "exec", "198.51.100.7", 40000, "127.0.0.1"))
    starts = " ".join(["/"] * 100)
    tests = " -o ".join(["-empty"] * 60)
    began = time.perf_counter()
    for _ in range(3):
        await shell.run(f"find {starts} {tests} > /dev/null; find {starts} > /dev/null")
    assert time.perf_counter() - began < 6  # ~1 s a line on a laptop; unbounded: minutes


def test_long_expressions_are_not_modelled(engine):
    with pytest.raises(Unhandled):
        find(state_of(engine), ["/", *["-true"] * (MAX_EXPRESSION + 1)], Out())
