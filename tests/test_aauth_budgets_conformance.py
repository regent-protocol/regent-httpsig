"""AAuth Budgets conformance set (openid/aauth-budgets#8): the resource-side cases.

The cases are data, in ``vectors/aauth-budgets-conformance.json``, written from the
shared set before this library was run against them. This file only drives
``InMemoryMeter`` and ``build_usage_response`` through each case's steps on a fixed
clock. The person server's side of each case is in the file as ``ps_context`` and is
not tested here.
"""

from __future__ import annotations

import asyncio
import json
import pathlib
from typing import Any

import pytest

import regent_httpsig.budget as budget_module
import regent_httpsig.usage as usage_module
from regent_httpsig import (
    BudgetClaim,
    InMemoryMeter,
    InsufficientBudget,
    TokenRevoked,
    build_usage_response,
)
from regent_httpsig.budget import Reservation

VECTORS = (pathlib.Path(__file__).resolve().parent.parent
           / "vectors" / "aauth-budgets-conformance.json")
CASES: list[dict[str, Any]] = json.loads(VECTORS.read_text())["cases"]

ISS = "https://ps.example"
SUB = "person-1"
ORIGIN = 1_767_225_600  # 2026-01-01T00:00:00Z; t in the vectors counts from here

# Cases this release does not meet yet, with the expectation kept as written.
_OPEN_B14 = ("0.8.1 gives the current as_of while a request is still open on a revoked "
             "or expired token (CHANGELOG 0.8.1, Known, unchanged; issue 8, case B14)")
KNOWN_OPEN = {
    "B8b": _OPEN_B14,
    "B14-revoked-open": _OPEN_B14,
    "B14-exp-open": _OPEN_B14,
    "B14-same-second": _OPEN_B14,
}


class _Clock:
    """Stands in for the ``time`` module in budget.py and usage.py; the steps move it."""

    def __init__(self) -> None:
        self.t = 0.0

    def time(self) -> float:
        return ORIGIN + self.t

    def monotonic(self) -> float:
        return 1_000.0 + self.t


def _key(resource: str) -> tuple[str, str, str]:
    return (ISS, SUB, f"https://{resource.lower()}.example")


def _outcome(result: object) -> str:
    if isinstance(result, Reservation):
        return "reserved"
    if isinstance(result, TokenRevoked):
        return "revoked"
    assert isinstance(result, InsufficientBudget)
    return "insufficient"


async def _run(case: dict[str, Any], clock: _Clock) -> None:
    meters: dict[str, InMemoryMeter] = {}
    where: dict[str, str] = {}  # token -> resource
    exps: dict[str, float] = {}  # token -> exp, in t
    held: dict[str, Reservation] = {}
    lost: dict[str, tuple[str, int]] = {}  # race -> (token, the cost that was refused)

    async def reserve(token: str, cost: int) -> object:
        return await meters[where[token]].reserve(_key(where[token]), token, cost)

    for n, step in enumerate(case["steps"]):
        clock.t = float(step["t"])
        op = step["op"]
        at = f"{case['id']} step {n} ({op} at t={step['t']})"
        if op == "grant":
            token, resource = step["token"], step.get("resource", "X")
            where[token], exps[token] = resource, step["exp"]
            meter = meters.setdefault(resource, InMemoryMeter())
            claim = BudgetClaim(amount=step["amount"], unit="USD", decimals=2)
            await meter.observe_grant(_key(resource), token, claim, ORIGIN + step["exp"])
        elif op == "reserve":
            result = await reserve(step["token"], step["cost"])
            assert _outcome(result) == step["expect"], at
            if "expect_remaining" in step:
                assert isinstance(result, InsufficientBudget), at
                assert result.remaining == step["expect_remaining"], at
            if "as" in step:
                assert isinstance(result, Reservation), at
                held[step["as"]] = result
        elif op == "commit":
            res = held[step["handle"]]
            await meters[where[res.jti]].commit(res, step["actual"])
        elif op == "release":
            res = held[step["handle"]]
            await meters[where[res.jti]].release(res)
        elif op == "revoke":
            # The path the revocation endpoint takes: a signed {jti, exp} from the issuer.
            token = step["token"]
            await meters[where[token]].record_revocation(ISS, token, ORIGIN + exps[token])
        elif op == "race":
            token, costs = step["token"], step["costs"]
            results = await asyncio.gather(*(reserve(token, cost) for cost in costs))
            granted = [r for r in results if isinstance(r, Reservation)]
            assert len(granted) == step["expect_granted"], at
            refused = [c for c, r in zip(costs, results, strict=True)
                       if not isinstance(r, Reservation)]
            if refused:
                lost[step["as"]] = (token, refused[0])
        elif op == "retry_refused":
            token, cost = lost[step["race"]]
            assert _outcome(await reserve(token, cost)) == step["expect"], at
        elif op == "record":
            token = step["token"]
            record = await meters[where[token]].consumed_record(_key(where[token]), token)
            want = step["expect"]
            assert record == (None if want is None else {"jti": token, "consumed": want}), at
        elif op == "read":
            doc = await build_usage_response(
                meters[step.get("resource", "X")], iss=ISS, aud=ISS, unit="USD",
                decimals=2, scope_key="sub", scope_value=SUB, jkts=[])
            want = step["expect"]
            as_of = doc["as_of"] - ORIGIN
            if "all_time" in want:
                assert doc.get("usage", {}).get("all_time") == want["all_time"], at
            if "as_of_lt" in want:
                assert as_of < want["as_of_lt"], f"{at}: as_of is t={as_of}"
            if "as_of_gt" in want:
                assert as_of > want["as_of_gt"], f"{at}: as_of is t={as_of}"
        else:
            pytest.fail(f"{at}: unknown op")


def _params() -> list[Any]:
    params = []
    for case in CASES:
        marks = []
        if case["id"] in KNOWN_OPEN:
            marks.append(pytest.mark.xfail(reason=KNOWN_OPEN[case["id"]], strict=True))
        params.append(pytest.param(case, id=case["id"], marks=marks))
    return params


@pytest.mark.parametrize("case", _params())
def test_conformance_case(case: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _Clock()
    monkeypatch.setattr(budget_module, "time", clock)
    monkeypatch.setattr(usage_module, "time", clock)
    asyncio.run(_run(case, clock))


def test_every_case_names_its_source_and_credit() -> None:
    ids = [case["id"] for case in CASES]
    assert len(ids) == len(set(ids))
    for case in CASES:
        assert case["source"].startswith("https://github.com/openid/aauth-budgets/issues/8")
        assert case["credit"] and case["steps"], case["id"]
    assert set(KNOWN_OPEN) <= set(ids)
