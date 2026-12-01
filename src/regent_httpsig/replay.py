"""Replay guard — refuse a valid signature presented a second time.

A verified signature proves that the key holder signed the covered message;
it does not prove the message is new. Until it expires anyone who saw it can
present it again (RFC 9421 §7.2.2; draft-ietf-webbotauth-httpsig-protocol-01
§4.1 and Appendix C.6). The verifier asks a :class:`ReplayGuard` one question
after everything else has passed: *is this the first use of this key, which
stays valid until this time?*

What counts as "the same" is decided by the verifier, not the guard: the
scheme, the keyid and the whole signature base (every covered component value
plus ``@signature-params``, so ``created``, ``expires`` and any ``nonce``).
Not the ``Signature`` bytes — an ECDSA signature has a twin that verifies too,
so a guard keyed on the bytes is walked around by rewriting them — and not the
label, which RFC 9421 lets intermediaries change.

:class:`InMemoryReplayGuard` is bounded and **per process**: two workers or
two hosts each accept a signature once. For more than one process implement
the protocol over a shared store (e.g. Redis ``SET key 1 NX EXAT until``).
"""

from __future__ import annotations

import heapq
import threading
import time
from collections.abc import Callable
from typing import Protocol, runtime_checkable

__all__ = ["InMemoryReplayGuard", "ReplayGuard", "ReplayGuardFull"]


@runtime_checkable
class ReplayGuard(Protocol):
    async def first_use(self, key: str, until: int) -> bool:
        """Atomically: ``True`` and remember ``key`` until the unix time
        ``until`` if it has not been seen (or its entry has lapsed); ``False``
        if it has. Raise when the answer is unknown (store unavailable, full):
        the verifier then refuses the request rather than accept it unchecked."""
        ...


class ReplayGuardFull(RuntimeError):
    """Every slot holds a signature that is still valid; nothing may be evicted
    without letting that signature be replayed, so the guard refuses."""


class InMemoryReplayGuard:
    """A bounded, single-process :class:`ReplayGuard`.

    Entries live until their ``until`` and are purged as time passes. At
    ``max_entries`` live entries it raises :class:`ReplayGuardFull` instead of
    evicting one early (fail closed): size it for your peak rate of verified
    requests times the longest validity you accept (``wba_max_validity_seconds``
    / ``signature_window_seconds``)."""

    def __init__(self, max_entries: int = 100_000, *,
                 clock: Callable[[], float] = time.time) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be at least 1")
        self._max = max_entries
        self._clock = clock
        self._seen: dict[str, int] = {}
        self._expiry: list[tuple[int, str]] = []
        self._lock = threading.Lock()  # first_use may be called from several threads

    def __len__(self) -> int:
        return len(self._seen)

    def _purge(self, now: int) -> None:
        while self._expiry and self._expiry[0][0] <= now:
            until, key = heapq.heappop(self._expiry)
            if self._seen.get(key) == until:
                del self._seen[key]

    async def first_use(self, key: str, until: int) -> bool:
        with self._lock:
            now = int(self._clock())
            self._purge(now)
            if key in self._seen:
                return False
            if len(self._seen) >= self._max:
                raise ReplayGuardFull(f"{self._max} signatures are still valid")
            self._seen[key] = int(until)
            heapq.heappush(self._expiry, (int(until), key))
            return True
