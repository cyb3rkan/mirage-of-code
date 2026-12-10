"""mirage-of-code: an LLM-assisted SSH honeypot."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("mirage")
except PackageNotFoundError:  # pragma: no cover - source tree without an installed package
    __version__ = "0.0.0"
