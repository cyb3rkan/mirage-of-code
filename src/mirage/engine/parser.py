"""Parse tokens into lists, pipelines and simple commands (T3, hand-written).

Supported: ``;`` / newline, ``&&``, ``||``, ``|``, ``|&``, ``!``, background
``&``, subshells ``( ... )``, groups ``{ ...; }``, assignments, redirections
(``< > >> >| &> &>> N> N>> N< N>&M >&M``), aliases (interactive shells).

Unsupported (bash-like error + ``mirage.syntax.unsupported`` event): here-docs and
here-strings, process substitution, function definitions, ``if``/``for``/
``while``/``until``/``case``/``select``/``function``/``[[``/``coproc``/``time``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from mirage.engine.lexer import (
    Incomplete,
    Lit,
    Op,
    ShellSyntaxError,
    Token,
    UnsupportedSyntax,
    Word,
    line_of,
    near,
    tokenize,
)

COMPOUND_KEYWORDS = frozenset({"if", "for", "while", "until", "case", "select", "function",
                               "[[", "coproc", "time"})  # fmt: skip
CLOSING_KEYWORDS = frozenset({"then", "else", "elif", "fi", "do", "done", "esac", "in", "}", "]]"})
REDIRECT_OPS = frozenset({"<", ">", ">>", ">|", "&>", "&>>", ">&", "<&"})
UNSUPPORTED_REDIRECTS = {"<<": "here-document", "<<-": "here-document", "<<<": "here-string",
                         "<>": "read-write redirection", "<(": "process substitution",
                         ">(": "process substitution"}  # fmt: skip
SEPARATORS = frozenset({";", "\n", "&"})
MAX_ALIAS_EXPANSIONS = 16
MAX_NESTING = 32  # ( ( ( ... ) ) ): the recursive parser must stay far from Python's limit


@dataclass(frozen=True, slots=True)
class Redirect:
    fd: int  # file descriptor being redirected
    op: str  # "<", ">", ">>", "&>", "&>>", ">&" (dup), "<&" (dup)
    target: Word


@dataclass
class Simple:
    assignments: list[tuple[str, Word]] = field(default_factory=list)
    words: list[Word] = field(default_factory=list)
    redirects: list[Redirect] = field(default_factory=list)
    line: int = 1


@dataclass
class Group:
    body: list[AndOr]
    subshell: bool  # ( ... ) runs in a copy of the shell state; { ...; } does not
    redirects: list[Redirect] = field(default_factory=list)
    line: int = 1


Command = Simple | Group


@dataclass
class Pipeline:
    commands: list[Command]
    negate: bool = False


@dataclass
class AndOr:
    first: Pipeline
    rest: list[tuple[str, Pipeline]] = field(default_factory=list)
    background: bool = False


def _assignment(word: Word) -> tuple[str, Word] | None:
    """``NAME=value`` (the name must be unquoted literal text)."""
    first = word.parts[0] if word.parts else None
    if not isinstance(first, Lit) or first.quoted or "=" not in first.text:
        return None
    name, _, rest = first.text.partition("=")
    if not name or not (name[0].isalpha() or name[0] == "_"):
        return None
    if not name.replace("_", "a").isalnum() or not name.isascii():
        return None
    value_parts = ((Lit(rest, False),) if rest else ()) + word.parts[1:]
    return name, Word(value_parts, word.start, word.end)


class _Parser:
    def __init__(self, text: str, tokens: list[Token], aliases: dict[str, str]) -> None:
        self.text = text
        self.tokens = tokens
        self.pos = 0
        self.aliases = aliases
        self.alias_count = 0
        self.expanded: set[str] = set()  # the aliases that were used
        self.depth = 0  # open ( / { groups

    # --- token helpers --------------------------------------------------------------

    def peek(self) -> Token | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def next(self) -> Token | None:
        token = self.peek()
        self.pos += 1
        return token

    def is_op(self, token: Token | None, *texts: str) -> bool:
        return isinstance(token, Op) and (not texts or token.text in texts)

    def line(self, token: Token | None) -> int:
        return (
            line_of(self.text, token.start)
            if token is not None
            else line_of(self.text, len(self.text))
        )

    def token_text(self, token: Token | None) -> str:
        if token is None or self.is_op(token, "\n"):
            return "newline"
        if isinstance(token, Op):
            return token.text
        return self.text[token.start : token.end]

    def unexpected(self, token: Token | None) -> ShellSyntaxError:
        if token is None:
            raise Incomplete()
        return ShellSyntaxError(near(self.token_text(token)), line=self.line(token))

    def skip_newlines(self) -> None:
        while self.is_op(self.peek(), "\n"):
            self.pos += 1

    def keyword(self, token: Token | None) -> str | None:
        return token.plain if isinstance(token, Word) else None

    # --- grammar ----------------------------------------------------------------------

    def script(self, closing: str | None = None) -> list[AndOr]:
        """A list of and-or lists, until the end or ``closing`` (")" or "}")."""
        items: list[AndOr] = []
        while True:
            while self.is_op(self.peek(), "\n"):
                self.pos += 1
            token = self.peek()
            if token is None:
                if closing is not None:
                    raise Incomplete()
                return items
            if closing == ")" and self.is_op(token, ")"):
                return items
            if closing == "}" and self.keyword(token) == "}":
                return items
            if self.is_op(token, ";", "&", ";;", ";&", ";;&", "|", "||", "&&", "|&", ")"):
                raise self.unexpected(token)
            item = self.and_or()
            sep = self.peek()
            if self.is_op(sep, "&"):
                item.background = True
                self.pos += 1
            elif self.is_op(sep, ";", "\n"):
                self.pos += 1
            elif (
                sep is not None
                and not (closing == ")" and self.is_op(sep, ")"))
                and not (closing == "}" and self.keyword(sep) == "}")
            ):
                raise self.unexpected(sep)
            items.append(item)

    def and_or(self) -> AndOr:
        result = AndOr(self.pipeline())
        while self.is_op(self.peek(), "&&", "||"):
            op = self.next()
            self.skip_newlines()
            if self.peek() is None:
                raise Incomplete()
            result.rest.append((op.text, self.pipeline()))  # type: ignore[union-attr]
        return result

    def pipeline(self) -> Pipeline:
        negate = False
        if self.keyword(self.peek()) == "!":
            self.pos += 1
            negate = True
        commands = [self.command()]
        while self.is_op(self.peek(), "|", "|&"):
            op = self.next()
            if op.text == "|&":  # type: ignore[union-attr]
                one = Word((Lit("1", False),), op.start, op.end)  # type: ignore[union-attr]
                commands[-1].redirects.append(Redirect(2, ">&", one))
            self.skip_newlines()
            if self.peek() is None:
                raise Incomplete()
            commands.append(self.command())
        return Pipeline(commands, negate)

    def command(self) -> Command:
        self.expand_alias()
        token = self.peek()
        word = self.keyword(token)
        if self.is_op(token, "(") or word == "{":
            return self.group(token, subshell=word != "{")
        if word in COMPOUND_KEYWORDS:
            raise UnsupportedSyntax(f"keyword {word}", near(word), line=self.line(token))
        if word in CLOSING_KEYWORDS:
            raise ShellSyntaxError(near(word), line=self.line(token))
        return self.simple()

    def group(self, token: Token | None, *, subshell: bool) -> Group:
        """``( list )`` or ``{ list; }`` (nesting bounded: the parser is recursive)."""
        closing = ")" if subshell else "}"
        if self.depth >= MAX_NESTING:
            raise UnsupportedSyntax(
                "deep nesting", near("(" if subshell else "{"), line=self.line(token)
            )
        self.depth += 1
        self.pos += 1
        body = self.script(closing=closing)
        if not body:
            raise ShellSyntaxError(near(closing), line=self.line(self.peek()))
        self.pos += 1  # the closing ")" or "}"
        self.depth -= 1
        group = Group(body, subshell=subshell, line=self.line(token))
        self.redirects_into(group.redirects)
        return group

    def expand_alias(self) -> None:
        token = self.peek()
        name = self.keyword(token)
        if name is None or name not in self.aliases or self.alias_count >= MAX_ALIAS_EXPANSIONS:
            return
        self.alias_count += 1
        self.expanded.add(name)
        assert isinstance(token, Word)  # noqa: S101 - keyword() checked it
        replacement = [
            Word(t.parts, token.start, token.end)
            if isinstance(t, Word)
            else Op(t.text, token.start, token.end)
            for t in tokenize(self.aliases[name])
        ]
        self.tokens[self.pos : self.pos + 1] = replacement
        if self.keyword(self.peek()) != name:  # "ls" -> "ls --color=auto" must not loop
            self.expand_alias()

    def redirects_into(self, redirects: list[Redirect]) -> None:
        while self.redirect(redirects):
            pass

    def redirect(self, redirects: list[Redirect]) -> bool:
        token = self.peek()
        if not isinstance(token, Op):
            return False
        text = token.text
        digits = (
            "".join(c for c in text if (c.isascii() and c.isdigit()))
            if (text[:1].isascii() and text[:1].isdigit())
            else ""
        )
        op = text[len(digits) :]
        if op in UNSUPPORTED_REDIRECTS:
            raise UnsupportedSyntax(UNSUPPORTED_REDIRECTS[op], near(op), line=self.line(token))
        if op not in REDIRECT_OPS:
            return False
        self.pos += 1
        target = self.peek()
        if not isinstance(target, Word):
            if target is None:
                raise ShellSyntaxError(near("newline"), line=self.line(token))
            raise self.unexpected(target)
        self.pos += 1
        default_fd = 0 if op in ("<", "<&") else 1
        redirects.append(Redirect(int(digits) if digits else default_fd, op, target))
        return True

    def simple(self) -> Simple:
        cmd = Simple(line=self.line(self.peek()))
        while True:
            token = self.peek()
            if token is None:
                break
            if isinstance(token, Word):
                assignment = _assignment(token) if not cmd.words else None
                if assignment is not None:
                    cmd.assignments.append(assignment)
                else:
                    cmd.words.append(token)
                self.pos += 1
                continue
            if self.redirect(cmd.redirects):
                continue
            if token.text == "(":
                after = self.tokens[self.pos + 1] if self.pos + 1 < len(self.tokens) else None
                if len(cmd.words) == 1 and not cmd.redirects and self.is_op(after, ")"):
                    raise UnsupportedSyntax("function definition", near("("), line=self.line(token))
                if len(cmd.words) == 1 and not cmd.redirects:
                    raise ShellSyntaxError(near(self.token_text(after)), line=self.line(token))
                raise ShellSyntaxError(near("("), line=self.line(token))
            if token.text in ("<(", ">("):
                raise UnsupportedSyntax("process substitution", near("("), line=self.line(token))
            break
        if not cmd.words and not cmd.assignments and not cmd.redirects:
            raise self.unexpected(self.peek())
        return cmd


def parse(
    text: str, aliases: dict[str, str] | None = None, expanded: set[str] | None = None
) -> list[AndOr]:
    """Parse ``text`` (may contain newlines). Raises Incomplete / ShellSyntaxError.
    The names of the aliases it used are added to ``expanded``."""
    tokens = tokenize(text)
    if tokens and isinstance(tokens[-1], Op) and tokens[-1].text in ("|", "&&", "||", "|&"):
        raise Incomplete()
    parser = _Parser(text, tokens, aliases or {})
    items = parser.script()
    if expanded is not None:
        expanded |= parser.expanded
    return items
