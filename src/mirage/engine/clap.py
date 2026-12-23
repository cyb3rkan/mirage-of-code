"""Error texts of uutils programs: they parse their arguments with clap (Rust).

Measured on ref-ubuntu (uutils coreutils 0.10.0, scripts/collect_ref.sh): an unknown
option gets clap's "unexpected argument" error; when a long option of the program
is similar enough (Jaro similarity > 0.7, clap's ``did_you_mean``), clap suggests it
instead of the "to pass ... as a value" tip.
"""

from __future__ import annotations

USAGE = {
    "base64": "Usage: base64 [OPTION]... [FILE]",
    "chmod": (
        "Usage: chmod [OPTION]... MODE[,MODE]... FILE...\n"
        "       chmod [OPTION]... OCTAL-MODE FILE...\n"
        "       chmod [OPTION]... --reference=RFILE FILE..."
    ),
    "od": (
        "Usage: od [OPTION]... [--] [FILENAME]...\n"
        "       od [-abcdDefFhHiIlLoOsxX] [FILENAME] [[+][0x]OFFSET[.][b]]\n"
        "       od --traditional [OPTION]... [FILENAME] "
        "[[+][0x]OFFSET[.][b] [[+][0x]LABEL[.][b]]]"
    ),
    "sleep": "Usage: sleep NUMBER[SUFFIX]...\n       sleep OPTION",
}

LONG_OPTIONS = {
    "base64": ("decode", "ignore-garbage", "wrap", "help", "version"),
    "chmod": (
        "changes",
        "quiet",
        "silent",
        "verbose",
        "no-preserve-root",
        "preserve-root",
        "reference",
        "recursive",
        "help",
        "version",
    ),
    "od": (
        "address-radix",
        "endian",
        "format",
        "help",
        "output-duplicates",
        "read-bytes",
        "skip-bytes",
        "strings",
        "traditional",
        "version",
        "width",
    ),
    "sleep": ("help", "version"),
}

_FOOTER = "For more information, try '--help'.\n"


def jaro(a: str, b: str) -> float:
    """Jaro similarity (strsim::jaro, which clap uses for suggestions)."""
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    window = max(max(len(a), len(b)) // 2 - 1, 0)
    used_a, used_b = [False] * len(a), [False] * len(b)
    matches = 0
    for i, ch in enumerate(a):
        for j in range(max(0, i - window), min(len(b), i + window + 1)):
            if not used_b[j] and b[j] == ch:
                used_a[i] = used_b[j] = True
                matches += 1
                break
    if not matches:
        return 0.0
    transpositions, k = 0, 0
    for i, ch in enumerate(a):
        if used_a[i]:
            while not used_b[k]:
                k += 1
            transpositions += ch != b[k]
            k += 1
    return (matches / len(a) + matches / len(b) + (matches - transpositions / 2) / matches) / 3


def unexpected_argument(program: str, arg: str) -> str:
    """clap's error for an option the program does not know (exit status 1)."""
    tip = f"  tip: to pass '{arg}' as a value, use '-- {arg}'"
    if arg.startswith("--"):
        name = arg[2:].split("=", 1)[0]
        scored = [(jaro(name, option), option) for option in LONG_OPTIONS[program]]
        score, best = max(scored, default=(0.0, ""))
        if score > 0.7:
            tip = f"tip: a similar argument exists: '--{best}'"
    return f"error: unexpected argument '{arg}' found\n\n{tip}\n\n{USAGE[program]}\n\n{_FOOTER}"


def missing_arguments(program: str, names: list[str]) -> str:
    """clap's error when required arguments are missing (exit status 1)."""
    listed = "".join(f"  {name}\n" for name in names)
    return (
        "error: the following required arguments were not provided:\n"
        f"{listed}\n{USAGE[program]}\n\n{_FOOTER}"
    )
