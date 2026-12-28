"""
Silence on a Challenge — spec v0.3 §12.2 (and the bound of §8.2).

A Challenge that gets no answer (the connection fails or times out, or what comes
back is not a JSON-RPC response) establishes nothing by itself. Silence counts as a
Proof the target cannot produce only when the Challenger has retried over a bounded
period and still received none:

- the period runs from the first attempt: by default 300 seconds, and never more than
  300 seconds (``SILENCE_PERIOD_SECONDS``), the bound a caller uses to read a missing
  commit (§8.2): a configured 900 behaves as 300;
- at least three attempts: the first, at least one between, and the last no earlier than
  the end of the period, with no two consecutive attempts more than half the period
  apart. The default schedule backs off: at the start, after a sixth of the period,
  at half of it, and at its end (0, 50, 150, and 300 seconds of the default period);
- each attempt is a freshly signed Challenge (a new nonce, ``iat`` and ``exp``,
  within the lifetime of §7.5);
- every attempt falls inside the Task's retention window, checked at the last attempt.

An answer ends the period at once: the Proof, ``-32001`` or ``-32002`` is decisive and
not retried; ``-32003`` to ``-32007``, a transport the challenger's own policy refused
(§7.7), and a canceled Challenge leave it undetermined.

``Silence`` is the challenger's record of the attempts: its evidence of the silence,
and what it keeps across a restart (journaled with its pending work) so that a period
interrupted by a crash resumes where it stood rather than restarts or counts. An
attempt more than half the period after the one before it, as after a long stop,
cannot show that the silence lasted: the period starts again from it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

SILENCE_PERIOD_SECONDS = 300.0
"""The default period of retries, and its cap (spec §12.2, §8.2)."""

SILENCE_MIN_ATTEMPTS = 3
"""At least three attempts: the first, one between, and the last at the period's end."""

# The default schedule, as fractions of the period from the first attempt: the waits
# (1/6, 1/3, 1/2 of the period) grow, and none exceeds half the period.
_SCHEDULE = (0.0, 1.0 / 6.0, 0.5, 1.0)

# Clocks and sums of waits in floating point: an attempt this close to the end of the
# period is at its end.
_TOLERANCE = 1e-3


def silence_period(configured: float | None) -> float:
    """
    The period of retries for a configured value (seconds): 300 when not configured
    or not positive, and never more than 300 (spec §12.2).
    """
    if configured is None or configured <= 0:
        return SILENCE_PERIOD_SECONDS
    return min(float(configured), SILENCE_PERIOD_SECONDS)


@dataclass
class Silence:
    """
    A challenger's record of the unanswered attempts of one Challenge (spec §12.2): the
    Task challenged, the period, and the time (epoch seconds) of each attempt that got
    no answer. JSON-serializable (``to_json``, ``from_json``) for a journal.
    """

    task_id: str
    period: float = SILENCE_PERIOD_SECONDS
    attempts: list[float] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.period = silence_period(self.period)

    @property
    def first(self) -> float | None:
        return self.attempts[0] if self.attempts else None

    @property
    def last(self) -> float | None:
        return self.attempts[-1] if self.attempts else None

    def record(self, at: float) -> None:
        """
        Record an attempt at ``at`` that got no answer. One more than half the period
        after the one before cannot show that the silence lasted between them: the
        period starts again from it.
        """
        if self.attempts and at - self.attempts[-1] > self.period / 2:
            self.attempts = [at]
        else:
            self.attempts.append(at)

    @property
    def established(self) -> bool:
        """
        Whether the attempts span the whole period: at least three, the last no earlier
        than the period's end (consecutive attempts are never more than half the period
        apart, ``record``). Whether the silence counts also needs every attempt inside
        the retention window (``ATPClient.committed_within_retention`` at ``last``).
        """
        first, last = self.first, self.last
        return (
            first is not None
            and last is not None
            and len(self.attempts) >= SILENCE_MIN_ATTEMPTS
            and last >= first + self.period - _TOLERANCE
        )

    def next_at(self) -> float | None:
        """
        When the next attempt is due (epoch seconds), or ``None`` once the silence is
        established. The next point of the default schedule after the last attempt,
        never more than half the period after it.
        """
        first, last = self.first, self.last
        if first is None or last is None:
            return None
        if self.established:
            return None
        due = next(
            (first + f * self.period for f in _SCHEDULE if first + f * self.period > last),
            first + self.period,
        )
        return min(due, last + self.period / 2)

    def to_json(self) -> dict[str, Any]:
        return {"task_id": self.task_id, "period": self.period, "attempts": list(self.attempts)}

    @classmethod
    def from_json(cls, value: dict[str, Any]) -> Silence:
        return cls(
            task_id=str(value["task_id"]),
            period=float(value.get("period", SILENCE_PERIOD_SECONDS)),
            attempts=[float(a) for a in value.get("attempts") or []],
        )

    def describe(self) -> str:
        """The attempts as a challenger reports them: their times, none answered."""
        times = ", ".join(
            datetime.fromtimestamp(a, tz=UTC).isoformat().replace("+00:00", "Z")
            for a in self.attempts
        )
        return f"{len(self.attempts)} Challenges of {self.task_id} unanswered ({times})"


__all__ = ["SILENCE_MIN_ATTEMPTS", "SILENCE_PERIOD_SECONDS", "Silence", "silence_period"]
