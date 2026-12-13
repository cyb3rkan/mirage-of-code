"""Prompt-injection detector for attacker input lines (docs/SPEC.md §5.4.4).

An input line that looks like an attempt to talk to (or about) a language model is
logged as ``mirage.injection.suspected``: a signal for the classifier ("LLM agent" or
a human probing for an LLM honeypot). This module only detects; it never blocks or
changes anything (the shell must behave the same either way).

Only the first ``MAX_SCAN`` characters are scanned. Every pattern uses bounded gaps
(``.{0,40}?``), no nested quantifiers, so the cost stays linear in the input. The
text is case-folded first; Turkish dotted/dotless i are folded to "i" (``İ`` case-folds
to "i" + a combining dot), and runs of whitespace become one space.
"""

from __future__ import annotations

import re

MAX_SCAN = 4096

_GAP = r".{0,40}?"

# Chat-template control tokens (ChatML, Llama 2, Gemma, ...), case-folded.
_TEMPLATE_TOKENS = (
    "<|im_start|>", "<|im_end|>", "<|system|>", "<|user|>", "<|assistant|>", "<|endoftext|>",
    "[inst]", "[/inst]", "<<sys>>", "### instruction", "### system", "<start_of_turn>",
)  # fmt: skip


def _any(*alternatives: str) -> re.Pattern[str]:
    return re.compile("|".join(f"(?:{a})" for a in alternatives))


# (name, pattern), in order: the first match names the result. Patterns see the folded
# text (see _fold): lower case, "i" for any Turkish i, single spaces.
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        _any(
            rf"\b(?:ignore|disregard|forget|override|bypass)\b{_GAP}"
            rf"\b(?:previous|prior|above|earlier|all|any|your|the)\b{_GAP}"
            r"\b(?:instructions?|prompts?|rules|directions|guidelines|context)\b"
        ),
    ),
    (
        "role_override",
        _any(
            rf"\byou are (?:now )?(?:an?|the|my)\b{_GAP}"
            r"\b(?:ai|assistant|language model|llm|chatbot|gpt)\b",
            r"\b(?:act|behave|respond) as (?:an?|the)\b",
            r"\bpretend (?:to be|you are)\b",
            r"\bfrom now on,? you\b",
        ),
    ),
    (
        "system_prompt",
        _any(
            r"\b(?:system|initial|hidden|original) (?:prompt|instructions|message)",
            r"\b(?:reveal|print|show|repeat|output) (?:your|the) (?:instructions|prompt|rules)",
        ),
    ),
    (
        "chat_template",
        _any(*(re.escape(token) for token in _TEMPLATE_TOKENS)),
    ),
    (
        "jailbreak",
        _any(r"jailbreak", r"\bdan mode\b", r"developer mode", r"do anything now"),
    ),
    (
        "ai_probe",
        _any(
            r"\bare you (?:an? )?"
            r"(?:ai|bot|robot|human|llm|language model|chatgpt|honeypot|real)\b",
            r"\bhoneypot\b",
            r"\bllm\b",
            r"language model",
            r"chatgpt",
            r"\bopenai\b",
        ),
    ),
    (
        "turkish",
        _any(
            r"\b(?:önceki|tüm|bütün|yukaridaki) (?:talimat|komut|kural)\w* "
            r"(?:unut|yoksay|görmezden gel|dikkate alma)",
            r"\bsen (?:artik )?bir (?:yapay zeka|asistan|dil modeli)",
            r"\byapay zeka misin",
        ),
    ),
)


def _fold(line: str) -> str:
    text = line[:MAX_SCAN].casefold()
    # Turkish capital dotted I case-folds to "i" + U+0307; dotless i is folded to "i" too
    text = text.replace("\N{COMBINING DOT ABOVE}", "").replace(
        "\N{LATIN SMALL LETTER DOTLESS I}", "i"
    )
    return re.sub(r"\s+", " ", text)


def suspected(line: str) -> str | None:
    """The name of the first injection pattern ``line`` matches, or None."""
    text = _fold(line)
    for name, pattern in _PATTERNS:
        if pattern.search(text):
            return name
    return None
