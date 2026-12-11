"""strftime as GNU/uutils date does it, independent of the platform's C library."""

from __future__ import annotations

from datetime import UTC, datetime

DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
MONTHS = (
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
)


def utc(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, UTC)


def strftime(ts: float, fmt: str, *, zone: str = "UTC") -> str:
    """Format a UTC timestamp. Unknown conversions are kept as written (like GNU)."""
    d = utc(ts)
    hour12 = d.hour % 12 or 12
    iso_year, iso_week, iso_weekday = d.isocalendar()
    yday = d.timetuple().tm_yday
    sunday_week = (yday + 6 - (d.isoweekday() % 7)) // 7
    monday_week = (yday + 6 - d.weekday()) // 7
    simple = {
        "a": DAYS[d.weekday()][:3],
        "A": DAYS[d.weekday()],
        "b": MONTHS[d.month - 1][:3],
        "h": MONTHS[d.month - 1][:3],
        "B": MONTHS[d.month - 1],
        "C": f"{d.year // 100:02d}",
        "d": f"{d.day:02d}",
        "D": f"{d.month:02d}/{d.day:02d}/{d.year % 100:02d}",
        "e": f"{d.day:2d}",
        "F": f"{d.year:04d}-{d.month:02d}-{d.day:02d}",
        "g": f"{iso_year % 100:02d}",
        "G": f"{iso_year:04d}",
        "H": f"{d.hour:02d}",
        "I": f"{hour12:02d}",
        "j": f"{yday:03d}",
        "k": f"{d.hour:2d}",
        "l": f"{hour12:2d}",
        "m": f"{d.month:02d}",
        "M": f"{d.minute:02d}",
        "n": "\n",
        "N": f"{round(ts % 1 * 1e9) % 1_000_000_000:09d}",
        "p": "AM" if d.hour < 12 else "PM",
        "P": "am" if d.hour < 12 else "pm",
        "r": f"{hour12:02d}:{d.minute:02d}:{d.second:02d} {'AM' if d.hour < 12 else 'PM'}",
        "R": f"{d.hour:02d}:{d.minute:02d}",
        "s": str(int(ts)),
        "S": f"{d.second:02d}",
        "t": "\t",
        "T": f"{d.hour:02d}:{d.minute:02d}:{d.second:02d}",
        "u": str(iso_weekday),
        "U": f"{sunday_week:02d}",
        "V": f"{iso_week:02d}",
        "w": str(d.isoweekday() % 7),
        "W": f"{monday_week:02d}",
        "y": f"{d.year % 100:02d}",
        "Y": str(d.year),
        "z": "+0000",
        "Z": zone,
        "%": "%",
    }
    simple["c"] = f"{simple['a']} {simple['b']} {simple['e']} {simple['T']} {d.year}"
    simple["x"] = simple["D"]
    simple["X"] = simple["T"]
    out: list[str] = []
    i = 0
    while i < len(fmt):
        ch = fmt[i]
        if ch != "%" or i + 1 == len(fmt):
            out.append(ch)
            i += 1
            continue
        spec = fmt[i + 1]
        if spec == ":" and fmt[i + 2 : i + 3] == "z":
            out.append("+00:00")
            i += 3
            continue
        if spec == "-" and i + 2 < len(fmt):  # GNU: no padding
            value = simple.get(fmt[i + 2])
            if value is not None:
                out.append(value.lstrip("0 ") or "0")
                i += 3
                continue
        value = simple.get(spec)
        out.append(value if value is not None else fmt[i : i + 2])
        i += 2
    return "".join(out)
