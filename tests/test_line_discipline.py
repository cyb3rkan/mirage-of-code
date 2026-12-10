from mirage.ssh.line_discipline import (
    Bell,
    ClearScreen,
    Echo,
    EndOfFile,
    Interrupt,
    Line,
    LineDiscipline,
)


def lines(actions):
    return [a for a in actions if isinstance(a, Line)]


def echoed(actions):
    return "".join(a.text for a in actions if isinstance(a, Echo))


def test_typing_echoes_and_enter_completes_line():
    ld = LineDiscipline()
    actions, stats = ld.feed("ls -la\r")
    assert echoed(actions) == "ls -la\r\n"
    assert lines(actions) == [Line("ls -la", pasted=False)]
    assert stats.chars == 7


def test_keystrokes_in_separate_chunks():
    ld = LineDiscipline()
    for ch in "id":
        actions, stats = ld.feed(ch)
        assert echoed(actions) == ch
        assert stats.chars == 1
    actions, _ = ld.feed("\r")
    assert lines(actions) == [Line("id")]


def test_crlf_counts_as_one_enter():
    ld = LineDiscipline()
    actions, _ = ld.feed("a\r\nb\r\n")
    assert [line.text for line in lines(actions)] == ["a", "b"]


def test_cr_and_lf_split_across_chunks():
    ld = LineDiscipline()
    actions1, _ = ld.feed("a\r")
    actions2, _ = ld.feed("\nb\r")
    assert [line.text for line in lines(actions1) + lines(actions2)] == ["a", "b"]


def test_backspace_erases_and_is_counted():
    ld = LineDiscipline()
    actions, stats = ld.feed("lz\x7fs\r")
    assert lines(actions) == [Line("ls")]
    assert "\b \b" in echoed(actions)
    assert stats.backspaces == 1


def test_backspace_on_empty_line_prints_nothing():
    ld = LineDiscipline()
    actions, stats = ld.feed("\x08")
    assert actions == []
    assert stats.backspaces == 1


def test_ctrl_c_cancels_line():
    ld = LineDiscipline()
    actions, _ = ld.feed("rm -rf /\x03")
    assert Interrupt() in actions
    assert ld.buffer == ""
    actions, _ = ld.feed("\r")
    assert lines(actions) == [Line("")]


def test_ctrl_d_only_on_empty_line():
    ld = LineDiscipline()
    actions, _ = ld.feed("ab\x04")
    assert EndOfFile() not in actions
    ld.reset()
    actions, _ = ld.feed("\x04")
    assert actions == [EndOfFile()]


def test_tab_rings_bell_and_is_counted():
    ld = LineDiscipline()
    actions, stats = ld.feed("ca\t")
    assert Bell() in actions
    assert stats.tabs == 1
    assert ld.buffer == "ca"


def test_arrow_keys_are_swallowed_and_counted():
    ld = LineDiscipline()
    actions, stats = ld.feed("\x1b[A\x1b[B\x1bOC\x1b[1;5D")
    assert actions == []
    assert stats.arrows == 4
    assert ld.buffer == ""


def test_escape_sequence_split_across_chunks():
    ld = LineDiscipline()
    _, s1 = ld.feed("\x1b")
    _, s2 = ld.feed("[")
    actions, s3 = ld.feed("Ax")
    assert s1.arrows + s2.arrows + s3.arrows == 1
    assert ld.buffer == "x"
    assert echoed(actions) == "x"


def test_bracketed_paste_marks_line_and_keeps_newlines():
    ld = LineDiscipline()
    actions, stats = ld.feed("\x1b[200~echo a\recho b\x1b[201~")
    assert stats.paste is True
    assert lines(actions) == []  # pasted newlines do not execute until Enter
    assert ld.buffer == "echo a\necho b"
    actions, _ = ld.feed("\r")
    assert lines(actions) == [Line("echo a\necho b", pasted=True)]


def test_typed_line_after_paste_is_not_pasted():
    ld = LineDiscipline()
    ld.feed("\x1b[200~x\x1b[201~\r")
    actions, _ = ld.feed("id\r")
    assert lines(actions) == [Line("id", pasted=False)]


def test_ctrl_u_and_ctrl_w():
    ld = LineDiscipline()
    ld.feed("cat /etc/passwd")
    ld.feed("\x17")
    assert ld.buffer == "cat "
    ld.feed("\x15")
    assert ld.buffer == ""


def test_ctrl_l_clears_screen():
    ld = LineDiscipline()
    actions, _ = ld.feed("ls\x0c")
    assert ClearScreen() in actions
    assert ld.buffer == "ls"


def test_other_control_characters_ignored():
    ld = LineDiscipline()
    _, stats = ld.feed("a\x01\x02b")
    assert ld.buffer == "ab"
    assert stats.controls == 2


def test_max_line_length():
    ld = LineDiscipline(max_line=5)
    actions, _ = ld.feed("abcdefg")
    assert ld.buffer == "abcde"
    assert Bell() in actions


def test_unicode_input():
    ld = LineDiscipline()
    actions, _ = ld.feed("echo şifre\r")
    assert lines(actions) == [Line("echo şifre")]
