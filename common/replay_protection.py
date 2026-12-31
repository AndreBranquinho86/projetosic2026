"""Strict in-order sequence tracking for each independent traffic direction."""
from dataclasses import dataclass
from threading import Lock

from .constants import MAX_SEQUENCE_NUMBER


class ReplayError(ValueError):
    """Duplicate, stale, out-of-order or exhausted sequence number."""


@dataclass
class SequenceCounter:
    next_value: int = 0

    def take(self) -> int:
        if self.next_value > MAX_SEQUENCE_NUMBER:
            raise ReplayError("Sequence number exhausted; establish a new session.")
        value = self.next_value
        self.next_value += 1
        return value


class ReplayWindow:
    """The BLE protocol currently requires strict ordering; no reordering is accepted."""
    def __init__(self) -> None:
        self._expected = 0
        self._lock = Lock()

    @property
    def expected(self) -> int:
        return self._expected

    def check_and_advance(self, sequence: int) -> None:
        with self._lock:
            if not isinstance(sequence, int) or isinstance(sequence, bool):
                raise ReplayError("Sequence number must be an integer.")
            if sequence != self._expected:
                raise ReplayError(
                    f"Unexpected sequence number {sequence}; expected {self._expected}."
                )
            if sequence > MAX_SEQUENCE_NUMBER:
                raise ReplayError("Sequence number exceeds protocol limit.")
            self._expected += 1
