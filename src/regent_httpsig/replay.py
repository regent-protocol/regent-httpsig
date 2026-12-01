"""Replay guard — refuse a valid signature presented a second time.

A verified signature proves that the key holder signed the covered message;
it does not prove the message is new. Until it expires anyone who saw it can
present it again (RFC 9421 §7.2.2; draft-ietf-webbotauth-httpsig-protocol-01
§4.1 and Appendix C.6). The verifier asks a :class:`ReplayGuard` one question
after everything else has passed: *is this the first use of this key, which
stays valid until this time, from this partition?*

What counts as "the same" is decided by the verifier, not the guard: the
scheme, the keyid and the whole signature base (every covered component value
plus ``@signature-params``, so ``created``, ``expires`` and any ``nonce``).
Not the ``Signature`` bytes — an ECDSA signature has a twin that verifies too,
so a guard keyed on the bytes is walked around by rewriting them — and not the
label, which RFC 9421 lets intermediaries change.

The guard holds state on behalf of unauthenticated signers, so -01 Appendix
C.6 asks for both retention and admission to be bounded:

- **Retention**: with a guard configured the verifier admits a signature only
  ``replay_window_seconds`` (300 by default) after its ``created`` and asks
  the guard to remember it until ``min(expires, created + window + 1)``.
- **Admission**: every call names a *partition* — the host that vouches for
  the key (the Web Bot Auth directory's host, the AAuth issuer's, the AAuth
  server's), as the ASCII name httpx connects to (IDNA 2008), lowercase,
  without a trailing dot; scheme and port
  ignored. Anyone can mint keys, keyids, JWK Set URLs and ports on their own
  host, but they all land in one partition, and :class:`InMemoryReplayGuard`
  lets one partition hold only ``max_share`` of its capacity. A partition
  that overflows is refused; the others are not.

What remains:

- A signer controlling many hosts (subdomains count: each is a host, and no
  public-suffix list is consulted) takes one share per host. ``1 / max_share``
  of them, each at its cap and all within one window, fill the whole guard,
  which then refuses everybody new until entries expire. That takes
  ``max_entries`` verified signatures per window — a volumetric attack for a
  rate limit in front of the service, not something a per-request check stops.
- Co-tenants of one shared host (object storage, a platform serving per-agent
  JWK Sets) share one partition, so one tenant can exhaust it for the others.

The knobs are ``max_share`` and ``max_entries`` here, and a rate limit in front.

:class:`InMemoryReplayGuard` is **per process**: two workers or two hosts each
accept a signature once. For more than one process implement the protocol over
a shared store (e.g. Redis ``SET key 1 NX EXAT until`` plus a per-partition
counter that expires with the window).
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
    async def first_use(self, key: str, *, until: int, partition: str) -> bool:
        """Atomically: ``True`` and remember ``key`` until the unix time
        ``until`` if it has not been seen (or its entry has lapsed); ``False``
        if it has. ``partition`` names who vouches for the key; a guard should
        bound how much of its state one partition can hold. Raise
        :class:`ReplayGuardFull` when it cannot remember the key (that
        partition, or the whole guard, is full), or any other exception when
        the answer is unknown: the verifier then refuses the request rather
        than accept it unchecked."""
        ...


class ReplayGuardFull(RuntimeError):
    """The guard cannot remember another signature without forgetting one that
    is still valid (which would let it be replayed), so it refuses. ``partition``
    is the partition that is full, or ``None`` when the whole guard is."""

    def __init__(self, message: str, partition: str | None = None) -> None:
        super().__init__(message)
        self.partition = partition


class InMemoryReplayGuard:
    """A bounded, single-process :class:`ReplayGuard`.

    Entries live until their ``until`` and are purged as time passes. One
    partition may hold at most ``max_share`` of ``max_entries`` live entries;
    beyond that its new signatures raise :class:`ReplayGuardFull` and other
    partitions are unaffected. When all ``max_entries`` are live it raises for
    everybody (fail closed) — never evicting a live entry early. Size it so
    that ``max_entries * max_share`` exceeds your busiest legitimate host's
    verified requests per ``replay_window_seconds``."""

    def __init__(self, max_entries: int = 100_000, *, max_share: float = 0.1,
                 clock: Callable[[], float] = time.time) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be at least 1")
        if not 0 < max_share <= 1:
            raise ValueError("max_share must be in (0, 1]")
        self._max = max_entries
        self._per_partition = max(1, int(max_entries * max_share))
        self._clock = clock
        self._seen: dict[str, tuple[int, str]] = {}  # key -> (until, partition)
        self._expiry: list[tuple[int, str]] = []
        self._counts: dict[str, int] = {}
        self._lock = threading.Lock()  # first_use may be called from several threads

    def __len__(self) -> int:
        return len(self._seen)

    def _purge(self, now: int) -> None:
        while self._expiry and self._expiry[0][0] <= now:
            until, key = heapq.heappop(self._expiry)
            entry = self._seen.get(key)
            if entry is not None and entry[0] == until:
                del self._seen[key]
                left = self._counts[entry[1]] - 1
                if left:
                    self._counts[entry[1]] = left
                else:
                    del self._counts[entry[1]]

    async def first_use(self, key: str, *, until: int, partition: str) -> bool:
        with self._lock:
            now = int(self._clock())
            self._purge(now)
            if key in self._seen:
                return False
            if self._counts.get(partition, 0) >= self._per_partition:
                raise ReplayGuardFull(
                    f"{self._per_partition} signatures from this partition are still valid",
                    partition)
            if len(self._seen) >= self._max:
                raise ReplayGuardFull(f"{self._max} signatures are still valid")
            self._seen[key] = (int(until), partition)
            self._counts[partition] = self._counts.get(partition, 0) + 1
            heapq.heappush(self._expiry, (int(until), key))
            return True
