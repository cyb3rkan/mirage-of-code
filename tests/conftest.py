import asyncio
import json
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PERSONA_DIR = REPO_ROOT / "data" / "personas" / "web-prod-02"


def read_events(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


async def wait_for_event(path: Path, eventid: str, *, within: float = 5.0, **match) -> dict:
    """Poll the JSONL log until an event with ``eventid`` (and matching fields) appears."""
    deadline = time.monotonic() + within
    while True:
        for event in read_events(path):
            if event["eventid"] == eventid and all(event.get(k) == v for k, v in match.items()):
                return event
        if time.monotonic() > deadline:
            raise AssertionError(f"event {eventid} {match} not found in {read_events(path)}")
        await asyncio.sleep(0.02)
