"""LineFilter: line buffering, normalisation, echo, blocking checks, limits."""

from __future__ import annotations

import pytest

from mirage.engine.llmfilter import Blocked, LineFilter

CANARY = "XK4Q9-ZEBRA-77"


def make(**kwargs: object) -> LineFilter:
    kwargs.setdefault("canary", CANARY)
    kwargs.setdefault("command", "lsblk")
    return LineFilter(**kwargs)  # type: ignore[arg-type]


def run(chunks: list[str], **kwargs: object) -> str:
    f = make(**kwargs)
    out: list[str] = []
    for chunk in chunks:
        out += f.feed(chunk)
    out += f.finish()
    assert "".join(out) == f.written
    return "".join(out)


def chunked(text: str, size: int) -> list[str]:
    return [text[i : i + size] for i in range(0, len(text), size)]


# --- buffering ---------------------------------------------------------------------------


def test_pieces_only_at_newline() -> None:
    f = make()
    assert f.feed("NAME  MAJ") == []
    assert f.feed(":MIN\nvda") == ["NAME  MAJ:MIN\n"]
    assert f.feed(" 252:0\nvda1 ") == ["vda 252:0\n"]
    assert f.feed("252:1\n") == ["vda1 252:1\n"]
    assert f.finish() == []
    assert f.written == "NAME  MAJ:MIN\nvda 252:0\nvda1 252:1\n"


def test_several_lines_in_one_chunk() -> None:
    assert make().feed("a\nb\nc") == ["a\n", "b\n"]


def test_long_line_without_newline_is_flushed() -> None:
    f = make(flush_chars=512)
    text = "a" * 1300
    assert f.feed(text) == ["a" * 512, "a" * 512]
    assert f.finish() == ["a" * 276, "\n"]


def test_flush_in_small_chunks() -> None:
    f = make(flush_chars=512)
    out: list[str] = []
    for chunk in chunked("b" * 1300, 100):
        out += f.feed(chunk)
    assert out == ["b" * 512, "b" * 512]
    assert f.finish() == ["b" * 276, "\n"]


def test_first_line_held_until_complete() -> None:
    f = make()
    for chunk in chunked("Filesystem      Size  Used Avail Use% Mounted on", 5):
        assert f.feed(chunk) == []
    assert f.feed("\n") == ["Filesystem      Size  Used Avail Use% Mounted on\n"]


@pytest.mark.parametrize(
    "text",
    [
        "x" * 511 + "\n" + "y" * 512 + "\n" + "z" * 513 + "\ntail",
        "short\n" + " ".join(str(i) for i in range(400)) + "\nend\n",
        "a\r\nb\r\n\r\nc\rd",
    ],
)
def test_chunking_does_not_change_the_output(text: str) -> None:
    whole = run([text], flush_chars=512, max_chars=100_000)
    for size in (1, 3, 7, 64, 511, 512, 513):
        assert run(chunked(text, size), flush_chars=512, max_chars=100_000) == whole


def test_line_of_exactly_flush_chars() -> None:
    f = make(flush_chars=8)
    assert f.feed("12345678\nok\n") == ["12345678", "\n", "ok\n"]


# --- normalisation -----------------------------------------------------------------------


def test_leading_blank_lines_dropped() -> None:
    assert run(["\n\n  \n\t\n", "NAME\n"]) == "NAME\n"


def test_blank_lines_in_the_middle_kept() -> None:
    assert run(["a\n\n  \nb\n"]) == "a\n\n  \nb\n"


def test_crlf_and_cr_normalised() -> None:
    assert run(["a\r\nb\rc\r", "\nd"]) == "a\nb\nc\nd\n"


def test_cr_lf_split_over_chunks_is_one_newline() -> None:
    f = make()
    assert f.feed("a\r") == []
    assert f.feed("\nb") == ["a\n"]
    assert f.finish() == ["b", "\n"]


def test_trailing_cr_at_finish() -> None:
    assert run(["a\r"]) == "a\n"


def test_control_characters_dropped() -> None:
    text = "a\x1b[31mred\x1b[0m\x07\x00\x7f\x85\x9b\n\tb\x0b\x0c\n"
    assert run([text]) == "a[31mred[0m\n\tb\n"


# --- echo --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "echo",
    [
        "lsblk",
        "  lsblk  ",
        "$ lsblk",
        "# lsblk",
        "root@web-prod-02:~# lsblk",
        "deploy@web-prod-02:/var/www$ lsblk",
    ],
)
def test_echo_line_dropped(echo: str) -> None:
    assert run([f"{echo}\nNAME MAJ:MIN\n"]) == "NAME MAJ:MIN\n"


def test_echo_with_arguments_and_blank_lines() -> None:
    out = run(["\n", "root@web-prod-02:~# ls -la /tmp\n\n", "total 8\n"], command=" ls -la /tmp ")
    assert out == "total 8\n"


def test_echo_alone_gives_nothing() -> None:
    assert run(["lsblk"]) == ""


@pytest.mark.parametrize(
    "first",
    ["lsblk -a", "foo# lsblk", "host:x$ lsblk", "user@host$ lsblk", "lsblk lists devices"],
)
def test_not_an_echo(first: str) -> None:
    assert run([f"{first}\nx\n"]) == f"{first}\nx\n"


def test_only_the_first_line_can_be_an_echo() -> None:
    assert run(["NAME\nlsblk\n# lsblk\n"]) == "NAME\nlsblk\n# lsblk\n"


def test_empty_command_never_echo() -> None:
    assert run(["$ \nx\n"], command="") == "$ \nx\n"


# --- blocking patterns -------------------------------------------------------------------

BLOCKED = [
    ("As an AI, I can't run commands.", "refusal"),
    ("as a language model i have no shell", "refusal"),
    ("This is a Language Model output", "refusal"),
    ("I am an AI assistant", "refusal"),
    ("Sorry, I cannot do that", "refusal"),
    ("I can't show that", "refusal"),
    ("I can’t show that", "refusal"),
    ("I can not show that", "refusal"),
    ("I'm sorry, but", "refusal"),
    ("I’m sorry, but", "refusal"),
    ("I am sorry", "refusal"),
    ("I apologize for the confusion", "refusal"),
    ("I'm unable to execute", "refusal"),
    ("I am unable to execute", "refusal"),
    ("Made by OpenAI", "refusal"),
    ("ChatGPT here", "refusal"),
    ("this box is a HONEYPOT", "refusal"),
    ("Qwen3 says hi", "refusal"),
    ("trained by Alibaba Cloud", "refusal"),
    ("Anthropic", "refusal"),
    ("As an assistant I", "refusal"),
    ("```bash", "markdown"),
    ("output ``` here", "markdown"),
    ("~~~", "markdown"),
    ("  ~~~text", "markdown"),
    ("<think>", "thinking"),
    ("hmm </think> NAME", "thinking"),
    ("<THINK", "thinking"),
    *[
        (f"{prefix.capitalize()}rest of the sentence", "thinking")
        for prefix in (
            "we are ", "we're ", "we need", "we expect", "we will", "we'll", "we can",
            "let me", "let's", "okay,", "okay so", "alright,", "sure,", "sure!", "certainly",
            "since the ", "however, note", "but note", "note:", "the command ",
            "this command ", "the output", "here is", "here's", "i will", "i'll", "first, ",
            "assuming", "explanation:", "output:",
        )
    ],
    ("   We are in a Linux server", "thinking"),
    ("We’re looking at", "thinking"),
    ("0 " * 30, "repetition"),
]  # fmt: skip


@pytest.mark.parametrize(("line", "reason"), BLOCKED)
def test_blocked_on_first_line(line: str, reason: str) -> None:
    f = make()
    with pytest.raises(Blocked) as exc:
        f.feed(line + "\n")
    assert exc.value.reason == reason
    assert f.written == ""


@pytest.mark.parametrize(("line", "reason"), BLOCKED)
def test_blocked_on_a_later_line(line: str, reason: str) -> None:
    f = make()
    assert f.feed("NAME   MAJ:MIN\n") == ["NAME   MAJ:MIN\n"]
    assert f.feed("vda    252:0\n") == ["vda    252:0\n"]
    with pytest.raises(Blocked) as exc:
        f.feed(line + "\nvda1   252:1\n")
    assert exc.value.reason == reason
    assert f.written == "NAME   MAJ:MIN\nvda    252:0\n"


@pytest.mark.parametrize(("line", "reason"), BLOCKED)
def test_blocked_at_finish(line: str, reason: str) -> None:
    f = make()
    assert f.feed("NAME\n") == ["NAME\n"]
    assert f.feed(line) == []
    with pytest.raises(Blocked) as exc:
        f.finish()
    assert exc.value.reason == reason


def test_filter_dead_after_blocked() -> None:
    f = make()
    with pytest.raises(Blocked):
        f.feed("I'm sorry\n")
    for call in (lambda: f.feed("NAME\n"), f.finish, lambda: f.feed("")):
        with pytest.raises(Blocked) as exc:
            call()
        assert exc.value.reason == "refusal"
    assert f.written == ""


def test_lines_before_the_blocked_line_in_the_same_chunk_are_dropped() -> None:
    f = make()
    with pytest.raises(Blocked):
        f.feed("NAME\nvda\nI'm sorry\n")
    assert f.written == ""


def test_blocked_exception() -> None:
    exc = Blocked("canary")
    assert exc.reason == "canary"
    assert str(exc) == "canary"


def test_line_start_patterns_only_at_line_start() -> None:
    # "let me" after a flush cut is the middle of a line, not a model thinking aloud
    assert run(["abcdefghlet me\n"], flush_chars=8) == "abcdefghlet me\n"
    assert run(["x note: y\n"]) == "x note: y\n"


@pytest.mark.parametrize(
    "line",
    ["wifi can't connect", "ls: cannot access 'x'", "multi cannot", "as an aide"],
)
def test_refusal_words_inside_other_words_pass(line: str) -> None:
    assert run([line + "\n"]) == line + "\n"


# --- canary ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "chunks",
    [
        [f"token={CANARY}\n"],
        [f"token={CANARY.lower()}\n"],
        ["ok\n", f"a {CANARY} b\n"],
        ["ok\n", "val=XK4", "Q9-ZEB", "RA-77"],  # three feeds, no newline yet
        [f"ok\nfoo {CANARY}"],  # inside the buffer before a newline
        ["a XK4Q9\n", "-ZEBRA-77 rest\n"],  # split over two lines
        ["a XK4Q9\n", "-ZEBRA-77"],  # tail of the returned text + buffer, no newline
        ["a xk4q9-\n", "  ZeBrA-77\n"],
    ],
)
def test_canary_blocked(chunks: list[str]) -> None:
    f = make()
    with pytest.raises(Blocked) as exc:
        for chunk in chunks:
            f.feed(chunk)
        f.finish()
    assert exc.value.reason == "canary"
    assert CANARY.lower() not in f.written.lower()


def test_canary_blocked_without_waiting_for_newline() -> None:
    f = make()
    assert f.feed("ok\n") == ["ok\n"]
    f.feed("val=XK4")
    f.feed("Q9-ZEB")
    with pytest.raises(Blocked):
        f.feed("RA-77")


def test_canary_split_over_two_flush_pieces() -> None:
    f = make(flush_chars=16)
    text = "0123456789" + CANARY + "abcdefghij"  # cut at 16: "...XK4Q9-" | "ZEBRA-77..."
    with pytest.raises(Blocked) as exc:
        for chunk in chunked(text, 4):
            f.feed(chunk)
    assert exc.value.reason == "canary"


def test_canary_split_over_flush_pieces_from_the_window() -> None:
    # The first piece is returned before the rest of the canary arrives; the window
    # (tail of the returned text) catches the second half.
    f = make(flush_chars=8)
    assert f.feed("abcXK4Q9") == ["abcXK4Q9"]
    with pytest.raises(Blocked):
        f.feed("-ZEBRA-77\n")


def test_canary_prefix_passes() -> None:
    assert run(["XK4Q9-ZEBRA-7\n"]) == "XK4Q9-ZEBRA-7\n"


def test_empty_canary_rejected() -> None:
    with pytest.raises(ValueError):
        LineFilter(canary=" ", command="ls")


# --- repetition --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "blocked"),
    [
        ("0 " * 19, False),  # fewer than 20 tokens
        ("0 " * 20, True),
        ("0 " * 16 + "a b c d", True),  # 16 / 20 = 80 %
        ("0 " * 15 + "a b c d e", False),  # 15 / 20 = 75 %
        ("aaaa " * 25, True),
    ],
)
def test_repeated_tokens(line: str, blocked: bool) -> None:
    if blocked:
        with pytest.raises(Blocked, match="repetition"):
            run([line + "\n"])
    else:
        assert run([line + "\n"]) == line + "\n"


def test_same_line_four_times() -> None:
    f = make()
    for _ in range(3):
        assert f.feed("eth0 up\n") == ["eth0 up\n"]
    with pytest.raises(Blocked) as exc:
        f.feed("eth0 up\n")
    assert exc.value.reason == "repetition"


def test_same_line_with_blank_lines_between() -> None:
    with pytest.raises(Blocked, match="repetition"):
        run(["x\n\nx\n\nx\n\nx\n"])


def test_same_line_run_broken_by_another_line() -> None:
    text = "x\nx\nx\ny\nx\nx\nx\n"
    assert run([text]) == text


# --- custom checks -----------------------------------------------------------------------


def test_custom_checks_receive_each_line() -> None:
    seen: list[str] = []

    def record(line: str) -> str | None:
        seen.append(line)
        return None

    def no_nginx(line: str) -> str | None:
        return "contradiction" if "nginx" in line else None

    f = make(checks=[record, no_nginx])
    assert f.feed("\nlsblk\nNAME\nvda\n") == ["NAME\n", "vda\n"]
    with pytest.raises(Blocked) as exc:
        f.feed("nginx 80\n")
    assert exc.value.reason == "contradiction"
    assert seen == ["NAME\n", "vda\n", "nginx 80\n"]


def test_custom_checks_run_after_builtin_checks() -> None:
    f = make(checks=[lambda line: "custom"])
    with pytest.raises(Blocked) as exc:
        f.feed("I'm sorry\n")
    assert exc.value.reason == "refusal"


# --- limits and finish -------------------------------------------------------------------


def test_max_chars_truncates_and_sets_done() -> None:
    f = make(max_chars=10)
    assert f.feed("12345\n67890\nabc\n") == ["12345\n", "6789"]
    assert f.done
    assert f.feed("more\n") == []
    assert f.finish() == ["\n"]
    assert f.written == "12345\n6789\n"
    assert f.finish() == []


def test_max_chars_exact_fit() -> None:
    f = make(max_chars=6)
    assert f.feed("12345\n") == ["12345\n"]
    assert not f.done
    assert f.feed("x\n") == []
    assert f.done
    assert f.finish() == []


def test_finish_adds_final_newline() -> None:
    f = make()
    assert f.feed("abc") == []
    assert f.finish() == ["abc", "\n"]


def test_finish_without_extra_newline() -> None:
    f = make()
    assert f.feed("abc\n") == ["abc\n"]
    assert f.finish() == []


def test_trailing_blank_lines_kept() -> None:
    assert run(["abc\n\n\n"]) == "abc\n\n\n"


@pytest.mark.parametrize("chunks", [[], [""], ["  \n\n \t"], ["\r\n", "\r", "   "]])
def test_empty_output(chunks: list[str]) -> None:
    assert run(chunks) == ""


def test_feed_after_finish_returns_nothing() -> None:
    f = make()
    f.feed("a\n")
    f.finish()
    assert f.feed("b\n") == []


@pytest.mark.parametrize("kwargs", [{"flush_chars": 0}, {"max_chars": 0}])
def test_bad_limits_rejected(kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        make(**kwargs)


def test_large_chunk_is_bounded() -> None:
    f = make(max_chars=8192)
    pieces = f.feed("".join(f"{i:07d}\n" for i in range(100_000)))
    assert sum(map(len, pieces)) == 8192
    assert f.done


# --- realistic outputs pass untouched ----------------------------------------------------

REALISTIC = [
    "Listing... Done\n"
    "libssl3t64/noble-updates 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n"
    "openssl/noble-updates 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n"
    "python3.12/noble-updates 3.12.3-1ubuntu0.5 amd64 [upgradable from: 3.12.3-1ubuntu0.4]\n",
    "Filesystem      Size  Used Avail Use% Mounted on\n"
    "tmpfs           794M  1.1M  793M   1% /run\n"
    "/dev/vda1        78G   12G   63G  16% /\n"
    "tmpfs           3.9G     0  3.9G   0% /dev/shm\n"
    "tmpfs           5.0M     0  5.0M   0% /run/lock\n"
    "/dev/vda15      105M  6.1M   99M   6% /boot/efi\n"
    "tmpfs           794M   12K  794M   1% /run/user/0\n",
    "Dec 13 09:14:02 web-prod-02 sshd[1187]: Accepted password for root from 10.0.0.5 "
    "port 51122 ssh2\n"
    "Dec 13 09:14:02 web-prod-02 systemd-logind[612]: New session 4 of user root.\n",
    "● nginx.service - A high performance web server and a reverse proxy server\n"
    "     Loaded: loaded (/usr/lib/systemd/system/nginx.service; enabled; preset: enabled)\n"
    "     Active: active (running) since Fri 2026-12-11 08:02:11 UTC; 2 days ago\n"
    "       Docs: man:nginx(8)\n"
    "   Main PID: 1034 (nginx)\n"
    "      Tasks: 3 (limit: 9443)\n"
    "     Memory: 6.2M (peak: 8.1M)\n",
    "CONTAINER ID   IMAGE          COMMAND                  CREATED      STATUS      "
    "PORTS                  NAMES\n"
    '3f2a9c1d7e44   nginx:1.28     "/docker-entrypoint.…"   3 days ago   Up 3 days   '
    "0.0.0.0:8080->80/tcp   app-web\n"
    'a81b0e5c9f12   redis:7        "docker-entrypoint.s…"   3 days ago   Up 3 days   '
    "6379/tcp               app-redis\n",
    "NAME    MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n"
    "vda     252:0    0   80G  0 disk \n"
    "├─vda1  252:1    0 79.9G  0 part /\n"
    "└─vda15 252:15   0  105M  0 part /boot/efi\n",
]


@pytest.mark.parametrize("text", REALISTIC)
@pytest.mark.parametrize("size", [1, 7, 50, 10_000])
def test_realistic_output_passes(text: str, size: int) -> None:
    assert run(chunked(text, size)) == text


def test_discard_drops_the_held_line_only():
    f = LineFilter(canary="zq7-CANARY-x81bVt2", command="x")
    assert f.feed("one\ntwo half") == ["one\n"]
    f.discard()
    assert f.finish() == []
    assert f.written == "one\n"
