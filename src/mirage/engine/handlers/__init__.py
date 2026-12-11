"""Persona handlers (docs/SPEC.md §5.2): common commands whose output is computed
from persona facts. Output formats were measured on ref-ubuntu.

A handler that meets options it does not model raises :class:`Unhandled` before
writing anything; the router then treats the command as "pending" (LLM in M3)
instead of printing something wrong.
"""

from __future__ import annotations


class Unhandled(Exception):
    """The handler does not model these arguments."""
