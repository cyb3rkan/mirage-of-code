"""Who the shell runs as: ``sudo cmd`` for one command, ``sudo -i`` / ``su`` for a new
interactive shell on top of the login shell (docs/SPEC.md §11 M6b).

A nested shell is a frame: what to restore when it exits (``exit``, ``logout``,
Ctrl+D). bash prints "logout" when a login shell ends (``sudo -i``, ``su -``) and
"exit" for the others (``sudo -s``, ``su``, ``sudo bash``).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from mirage.engine.state import ROOT_ALIASES, SKEL_ALIASES, ShellState
from mirage.persona.loader import Persona, User

MAX_FRAMES = 8  # sudo -i inside sudo -i ...: bounded (a real shell would go on)


@dataclass
class Frame:
    user: User
    gids: set[int]
    cwd: str
    env: dict[str, str | None]
    variables: dict[str, str]
    model_vars: set[str]
    aliases: dict[str, str]
    model_aliases: set[str]
    top_shell: str
    umask: int
    search_as: tuple[int, set[int]] | None
    login: bool  # the nested shell is a login shell ("logout" when it ends)


def groups_of(persona: Persona, user: User) -> set[int]:
    return {user.gid} | {g.gid for g in persona.groups if user.name in g.members}


def _become(state: ShellState, user: User) -> None:
    state.user = user
    state.gids = groups_of(state.persona, user)
    state.fs.search_as = (user.uid, state.gids)
    state.umask = 0o022 if user.uid == 0 else 0o002  # pam_umask (USERGROUPS_ENAB)


def push(
    state: ShellState, user: User, *, login: bool, env: dict[str, str | None], cwd: str
) -> bool:
    """Start an interactive shell as ``user`` on top of the current one. False if
    the nesting limit is reached (the current shell stays)."""
    if len(state.frames) >= MAX_FRAMES:
        return False
    state.frames.append(
        Frame(
            user=state.user,
            gids=set(state.gids),
            cwd=state.cwd,
            env=dict(state.env),
            variables=dict(state.variables),
            model_vars=set(state.model_vars),
            aliases=dict(state.aliases),
            model_aliases=set(state.model_aliases),
            top_shell=state.top_shell,
            umask=state.umask,
            search_as=state.fs.search_as,
            login=login,
        )
    )
    _become(state, user)
    state.env = env
    state.variables = {}
    # interactive bash reads ~/.bashrc of its HOME (root: /root/.bashrc)
    state.aliases = dict(ROOT_ALIASES if user.uid == 0 else SKEL_ALIASES)
    state.top_shell = "-bash" if login else "bash"
    state.shell_name = state.top_shell
    state.cwd = cwd
    state.env["PWD"] = cwd
    return True


def pop(state: ShellState) -> str:
    """The nested shell at the top ends: back to the one that started it. Returns
    what bash prints as it goes ("logout" or "exit")."""
    frame = state.frames.pop()
    assert isinstance(frame, Frame)  # noqa: S101
    state.user, state.gids = frame.user, frame.gids
    state.cwd, state.env = frame.cwd, frame.env
    state.variables, state.aliases = frame.variables, frame.aliases
    state.model_vars, state.model_aliases = frame.model_vars, frame.model_aliases
    state.top_shell = frame.top_shell
    state.shell_name = frame.top_shell
    state.umask = frame.umask
    state.fs.search_as = frame.search_as
    return "logout" if frame.login else "exit"


@contextmanager
def running_as(state: ShellState, user: User, env: dict[str, str | None]) -> Iterator[None]:
    """One command as another user (``sudo id``): identity and environment are
    restored afterwards; the working directory stays."""
    saved = (state.user, state.gids, state.env, state.umask, state.fs.search_as, state.cwd)
    frames = len(state.frames)
    _become(state, user)
    state.env = env
    try:
        yield
    finally:
        if len(state.frames) > frames:
            # the command started a shell (sudo bash, sudo su -): it stays, and its
            # exit goes back to who ran sudo, not to the command's identity
            first = state.frames[frames]
            assert isinstance(first, Frame)  # noqa: S101
            first.user, first.gids, first.env = saved[0], set(saved[1]), dict(saved[2])
            first.umask, first.search_as, first.cwd = saved[3], saved[4], saved[5]
        else:
            state.user, state.gids, state.env, state.umask, state.fs.search_as, state.cwd = saved
