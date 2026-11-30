"""Exchange session calendar used by calendar-aware entry rules.

The built-in ``NYSE`` calendar lists full-day closures and 1:00 p.m. ET early closes as published on
https://www.nyse.com/markets/hours-calendars (2026-2028, read 2026-11-29) plus the 2025 schedule
(including the 2025-01-09 national day of mourning closure). Outside the covered years the calendar is
*unknown*: :class:`MarketCalendarUnknownError` is raised and callers must fail closed.

Unscheduled closures (e.g. a national day of mourning) can be added through
``RiskPolicy.extra_market_holidays`` / ``RiskPolicy.extra_early_closes`` without a release.

``WEEKDAYS`` is the legacy, holiday-unaware calendar (every Monday-Friday is a regular 09:30-16:00 session).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, time, timedelta
from typing import Iterable, Mapping, Optional

NYSE_COVERED_YEARS: frozenset[int] = frozenset({2025, 2026, 2027, 2028})

NYSE_HOLIDAYS: frozenset[date] = frozenset(
    date(*d)
    for d in (
        # 2025
        (2025, 1, 1), (2025, 1, 9), (2025, 1, 20), (2025, 2, 17), (2025, 4, 18), (2025, 5, 26),
        (2025, 6, 19), (2025, 7, 4), (2025, 9, 1), (2025, 11, 27), (2025, 12, 25),
        # 2026
        (2026, 1, 1), (2026, 1, 19), (2026, 2, 16), (2026, 4, 3), (2026, 5, 25), (2026, 6, 19),
        (2026, 7, 3), (2026, 9, 7), (2026, 11, 26), (2026, 12, 25),
        # 2027
        (2027, 1, 1), (2027, 1, 18), (2027, 2, 15), (2027, 3, 26), (2027, 5, 31), (2027, 6, 18),
        (2027, 7, 5), (2027, 9, 6), (2027, 11, 25), (2027, 12, 24),
        # 2028 (no New Year's Day holiday: Jan 1 2028 is a Saturday)
        (2028, 1, 17), (2028, 2, 21), (2028, 4, 14), (2028, 5, 29), (2028, 6, 19), (2028, 7, 4),
        (2028, 9, 4), (2028, 11, 23), (2028, 12, 25),
    )
)

_ONE_PM = time(13, 0)
NYSE_EARLY_CLOSES: Mapping[date, time] = {
    date(2025, 7, 3): _ONE_PM,
    date(2025, 11, 28): _ONE_PM,
    date(2025, 12, 24): _ONE_PM,
    date(2026, 11, 27): _ONE_PM,
    date(2026, 12, 24): _ONE_PM,
    date(2027, 11, 26): _ONE_PM,
    date(2028, 7, 3): _ONE_PM,
    date(2028, 11, 24): _ONE_PM,
}

SUPPORTED_CALENDARS = ("NYSE", "WEEKDAYS")


class MarketCalendarUnknownError(ValueError):
    """Raised when a date falls outside the years the calendar covers (callers must fail closed)."""


@dataclass(frozen=True)
class ExchangeCalendar:
    """Deterministic exchange session calendar (dates are exchange-local, i.e. America/New_York for NYSE)."""

    name: str
    holidays: frozenset[date] = field(default_factory=frozenset)
    early_closes: Mapping[date, time] = field(default_factory=dict)
    covered_years: Optional[frozenset[int]] = None  # None = every year (WEEKDAYS)
    regular_open: time = time(9, 30)
    regular_close: time = time(16, 0)

    def _check_covered(self, day: date) -> None:
        if self.covered_years is not None and day.year not in self.covered_years:
            raise MarketCalendarUnknownError(
                f"{self.name} calendar does not cover {day.year} (covered: {sorted(self.covered_years)})"
            )

    def is_session(self, day: date) -> bool:
        self._check_covered(day)
        return day.weekday() < 5 and day not in self.holidays

    def next_session(self, day: date) -> date:
        """First session strictly after ``day``."""
        x = day
        for _ in range(14):
            x = x + timedelta(days=1)
            if self.is_session(x):
                return x
        raise MarketCalendarUnknownError(f"no {self.name} session within 14 days after {day}")

    def previous_session(self, day: date) -> date:
        """Last session strictly before ``day``."""
        x = day
        for _ in range(14):
            x = x - timedelta(days=1)
            if self.is_session(x):
                return x
        raise MarketCalendarUnknownError(f"no {self.name} session within 14 days before {day}")

    def trading_session_for(self, day: date) -> date:
        """The session an order entered on ``day`` would trade in: ``day`` itself or the next session."""
        return day if self.is_session(day) else self.next_session(day)

    def is_last_session_of_week(self, day: date) -> bool:
        """True when the session ``day`` trades in is the last session of its ISO week.

        Example: with Thanksgiving Thursday closed, Wednesday is not last (Friday follows), but the
        Friday half-day is. When Good Friday is closed, Thursday is the last session of the week.
        """
        session = self.trading_session_for(day)
        return self.next_session(session).isocalendar()[:2] != session.isocalendar()[:2]

    def close_time(self, day: date) -> time:
        """Exchange-local close time of the session ``day`` (raises ValueError if not a session)."""
        if not self.is_session(day):
            raise ValueError(f"{day} is not a {self.name} session")
        return self.early_closes.get(day, self.regular_close)

    def is_early_close(self, day: date) -> bool:
        return self.is_session(day) and day in self.early_closes


def get_calendar(
    name: str = "NYSE",
    *,
    extra_holidays: Iterable[date] = (),
    extra_early_closes: Optional[Mapping[date, time]] = None,
) -> ExchangeCalendar:
    """Return a calendar by name, optionally extended with unscheduled closures / early closes."""
    key = name.strip().upper()
    extra_h = frozenset(extra_holidays)
    extra_ec = dict(extra_early_closes or {})
    if key == "NYSE":
        return ExchangeCalendar(
            name="NYSE",
            holidays=NYSE_HOLIDAYS | extra_h,
            early_closes={**NYSE_EARLY_CLOSES, **extra_ec},
            covered_years=NYSE_COVERED_YEARS,
        )
    if key == "WEEKDAYS":
        return ExchangeCalendar(name="WEEKDAYS", holidays=extra_h, early_closes=extra_ec, covered_years=None)
    raise ValueError(f"Unknown market calendar {name!r}; supported: {SUPPORTED_CALENDARS}")
