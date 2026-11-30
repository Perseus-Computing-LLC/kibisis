"""Stdlib-only relative-date annotation anchored on a message's calendar date.

Used by the AML adapter at Search render time when ``resolve_dates=True`` so a
reader seeing a remembered turn can place relative expressions ("yesterday",
"last weekend", "three weeks ago") on the calendar without modifying stored
vault content.
"""

from __future__ import annotations

import datetime as _dt
import re
from typing import Optional

_MONTHS = (
    "january", "february", "march", "april", "may", "june",
    "july", "august", "september", "october", "november", "december",
)
_WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_NUMBER_WORDS = {
    "a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11,
    "twelve": 12, "a couple of": 2, "couple of": 2,
}
_NUM = r"(?:\d{1,3}|" + "|".join(sorted(_NUMBER_WORDS, key=len, reverse=True)) + r")"
_UNIT = r"(?:days?|weeks?|months?|years?)"
_RELATIVE = re.compile(
    r"\b(?:"
    r"(?P<dby>the day before yesterday)|(?P<dat>the day after tomorrow)|(?P<yd>yesterday)|(?P<ln>last night)"
    r"|(?P<tm>tomorrow)"
    rf"|(?P<ago>(?P<ago_n>{_NUM})\s+(?P<ago_u>{_UNIT})\s+ago)"
    rf"|(?P<fn>(?P<fn_n>{_NUM})\s+(?P<fn_u>{_UNIT})\s+from now)"
    r"|(?P<we>(?P<we_r>last|next|this)\s+weekend)"
    r"|(?P<wk>(?P<wk_r>last|next|this)\s+week)"
    r"|(?P<mo>(?P<mo_r>last|next|this)\s+month)"
    r"|(?P<yr>(?P<yr_r>last|next|this)\s+year)"
    r"|(?P<wd>last\s+(?P<wd_d>" + "|".join(_WEEKDAYS) + r"))"
    r")\b",
    re.IGNORECASE,
)


def _day(d: _dt.date) -> str:
    return f"{d.day} {_MONTHS[d.month - 1].capitalize()} {d.year}"


def _span(a: _dt.date, b: _dt.date) -> str:
    if (a.year, a.month) == (b.year, b.month):
        return f"{a.day}-{b.day} {_MONTHS[a.month - 1].capitalize()} {a.year}"
    if a.year == b.year:
        return f"{a.day} {_MONTHS[a.month - 1].capitalize()} - {_day(b)}"
    return f"{_day(a)} - {_day(b)}"


def _shift_months(d: _dt.date, months: int) -> _dt.date:
    y, m = divmod(d.year * 12 + d.month - 1 + months, 12)
    return _dt.date(y, m + 1, 1)


def _count(word: str) -> int:
    normalized = " ".join(word.lower().split())
    return int(normalized) if normalized.isdigit() else _NUMBER_WORDS[normalized]


def _offset(anchor: _dt.date, n: int, unit: str) -> str:
    unit = unit.lower().rstrip("s")
    if unit == "day":
        return _day(anchor + _dt.timedelta(days=n))
    if unit == "week":
        return _day(anchor + _dt.timedelta(weeks=n))
    if unit == "month":
        d = _shift_months(anchor, n)
        return f"{_MONTHS[d.month - 1].capitalize()} {d.year}"
    year = anchor.year + n
    if not _dt.MINYEAR <= year <= _dt.MAXYEAR:
        raise ValueError("year out of range")
    return str(year)


def _resolve(match: "re.Match[str]", anchor: _dt.date) -> Optional[str]:
    g = match.group
    try:
        if g("dby"):
            return _day(anchor - _dt.timedelta(days=2))
        if g("dat"):
            return _day(anchor + _dt.timedelta(days=2))
        if g("yd") or g("ln"):
            return _day(anchor - _dt.timedelta(days=1))
        if g("tm"):
            return _day(anchor + _dt.timedelta(days=1))
        if g("ago"):
            return _offset(anchor, -_count(g("ago_n")), g("ago_u"))
        if g("fn"):
            return _offset(anchor, _count(g("fn_n")), g("fn_u"))
        if g("we"):
            saturday = anchor + _dt.timedelta(days=5 - anchor.weekday())
            rel = g("we_r").lower()
            if rel == "last":
                saturday -= _dt.timedelta(days=7)
            elif rel == "next":
                saturday += _dt.timedelta(days=7)
            return _span(saturday, saturday + _dt.timedelta(days=1))
        if g("wk"):
            monday = anchor - _dt.timedelta(days=anchor.weekday())
            monday += _dt.timedelta(days={"last": -7, "next": 7}.get(g("wk_r").lower(), 0))
            return "week of " + _day(monday)
        if g("mo"):
            d = _shift_months(anchor, {"last": -1, "next": 1}.get(g("mo_r").lower(), 0))
            return f"{_MONTHS[d.month - 1].capitalize()} {d.year}"
        if g("yr"):
            year = anchor.year + {"last": -1, "next": 1}.get(g("yr_r").lower(), 0)
            if not _dt.MINYEAR <= year <= _dt.MAXYEAR:
                return None
            return str(year)
        if g("wd"):
            back = (anchor.weekday() - _WEEKDAYS.index(g("wd_d").lower())) % 7 or 7
            return _day(anchor - _dt.timedelta(days=back))
    except (OverflowError, ValueError):
        return None
    return None


def resolve_relative_dates(text: str, anchor: Optional[_dt.date]) -> str:
    """Append the resolved calendar date in brackets after each relative time expression in ``text``.

    Expressions already followed by `` [`` are left unchanged so calling this twice is a no-op.
    Out-of-range calendar shifts are skipped rather than raising.
    """
    if anchor is None or not text:
        return text

    def annotate(match: "re.Match[str]") -> str:
        if text[match.end():match.end() + 2] == " [":
            return match.group(0)
        resolved = _resolve(match, anchor)
        return f"{match.group(0)} [{resolved}]" if resolved else match.group(0)

    return _RELATIVE.sub(annotate, text)
