"""Replay guard — a valid signature presented a second time within its validity.

Without a guard nothing changes (issue #2: "same request presented twice →
verified twice", the documented default). With one, the second presentation
of what was signed — the key plus the whole signature base, so relabelling or
re-encoding the Signature value does not help — is refused on both paths.
"""

from __future__ import annotations

import base64
import time
from typing import Any

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import regent_httpsig.verify as verify_mod
from regent_httpsig import (
    EgressSigner,
    HttpsigConfig,
    HttpsigVerifier,
    InMemoryReplayGuard,
    ReplayGuardFull,
    ServerSigner,
    VerificationError,
    VerifiedSignature,
    generate_seed,
)
from regent_httpsig.jwk import b64url
from regent_httpsig.sign import sign_request
from regent_httpsig.verify import _register_fully_specified_algs

URL = "https://api.example/v1/orders"
ISS = "https://issuer.example"
RFC_JWK = {"kty": "OKP", "crv": "Ed25519", "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}


def _fetch(docs: dict[str, dict[str, Any]]):
    async def fetch(url: str) -> dict[str, Any] | None:
        return docs.get(url)

    return fetch


def _verifier(docs: dict[str, dict[str, Any]], monkeypatch: pytest.MonkeyPatch,
              config: HttpsigConfig | None = None, **kw: Any) -> HttpsigVerifier:
    verifier = HttpsigVerifier(config, **kw)
    monkeypatch.setattr(verifier, "_fetch_json", _fetch(docs))
    return verifier


def _error(result: Any) -> VerificationError:
    assert isinstance(result, VerificationError), result
    return result


class Recording(InMemoryReplayGuard):
    def __init__(self, **kw: Any) -> None:
        super().__init__(**kw)
        self.calls: list[tuple[str, int]] = []

    async def first_use(self, key: str, until: int) -> bool:
        self.calls.append((key, until))
        return await super().first_use(key, until)


# ── the in-memory guard ──────────────────────────────────────────────────────


async def test_guard_first_use_then_replay_then_expiry() -> None:
    now = [1000]
    guard = InMemoryReplayGuard(clock=lambda: now[0])
    assert await guard.first_use("a", until=1060) is True
    assert await guard.first_use("a", until=1060) is False
    assert await guard.first_use("b", until=1060) is True
    now[0] = 1060  # the signature itself is refused from here on; the entry may go
    assert await guard.first_use("a", until=1120) is True


async def test_guard_is_bounded_and_fails_closed() -> None:
    now = [1000]
    guard = InMemoryReplayGuard(max_entries=2, clock=lambda: now[0])
    assert await guard.first_use("a", until=1010)
    assert await guard.first_use("b", until=1100)
    with pytest.raises(ReplayGuardFull):
        await guard.first_use("c", until=1100)  # full of live entries: refuse, never evict
    now[0] = 1010  # "a" has expired and makes room
    assert await guard.first_use("c", until=1100)
    assert len(guard) == 2


# ── Web Bot Auth: issue #2's replay fixture (CC0) ────────────────────────────

FIXTURE = {
    "Signature-Agent": '"https://agent.example"',
    "Signature-Input": 'sig1=("@authority" "signature-agent");alg="ed25519";keyid="poqkLGiymh_'
                       'W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";nonce="ESbu1iR/bv5yKm2qCPasDBGi9sfomz7'
                       'BKJJqLIuv9zrDmCsulZakfvenHrG8qFbHDbmYAI0VANYq584jhJo8AA==";tag="web-bot-'
                       'auth";created=1790900000;expires=1790900060',
    "Signature": "sig1=:r6Hbi5VqdPMfIsFJ3RDD5tJaKvfJCfVTjx4uZOkoRNUAGxcLtucR+kd1giws7LBMqE4rMS3v"
                 "fHMd5RNqo+ZjDw==:",
}
FIXTURE_URL = "https://receiver.example/protected/resource"
FIXTURE_DOCS = {"https://agent.example/.well-known/http-message-signatures-directory":
                {"keys": [RFC_JWK]}}


async def test_without_a_guard_a_replay_still_verifies(monkeypatch) -> None:
    """The default is unchanged — and documented as such in the README."""
    monkeypatch.setattr(verify_mod, "_now", lambda: 1790900000)
    verifier = _verifier(FIXTURE_DOCS, monkeypatch)
    for _ in range(2):
        assert isinstance(await verifier.verify_detailed("GET", FIXTURE_URL, FIXTURE),
                          VerifiedSignature)


async def test_issue2_replay_is_refused_with_a_guard(monkeypatch) -> None:
    monkeypatch.setattr(verify_mod, "_now", lambda: 1790900000)
    guard = Recording(clock=lambda: 1790900000)
    verifier = _verifier(FIXTURE_DOCS, monkeypatch, replay_guard=guard)
    assert isinstance(await verifier.verify_detailed("GET", FIXTURE_URL, FIXTURE),
                      VerifiedSignature)
    err = _error(await verifier.verify_detailed("GET", FIXTURE_URL, FIXTURE))
    assert err.code == "invalid_signature" and "already used" in err.detail
    assert [until for _, until in guard.calls] == [1790900060] * 2  # kept until `expires`
    # Relabelling the member does not make it new: the label is not signed.
    relabelled = {k: v.replace("sig1=", "other=", 1) if k != "Signature-Agent" else v
                  for k, v in FIXTURE.items()}
    assert "already used" in _error(
        await verifier.verify_detailed("GET", FIXTURE_URL, relabelled)).detail


async def test_wba_one_signature_with_another_body(monkeypatch) -> None:
    """The security review's case: one captured signature, presented again with a
    different body. The guard refuses the second presentation, whatever the body."""
    signer = EgressSigner(seed=generate_seed(), signature_agent="https://bot.example")
    docs = {"https://bot.example/.well-known/http-message-signatures-directory":
            signer.directory()}
    verifier = _verifier(docs, monkeypatch, replay_guard=InMemoryReplayGuard())
    headers = signer.sign("POST", URL)
    assert isinstance(await verifier.verify_detailed("POST", URL, headers, b'{"a":1}'),
                      VerifiedSignature)
    _error(await verifier.verify_detailed("POST", URL, headers, b'{"a":2}'))


async def test_a_refused_request_does_not_use_up_the_signature(monkeypatch) -> None:
    signer = EgressSigner(seed=generate_seed(), signature_agent="https://bot.example")
    docs = {"https://bot.example/.well-known/http-message-signatures-directory":
            signer.directory()}
    guard = Recording()
    verifier = _verifier(docs, monkeypatch, replay_guard=guard)
    headers = signer.sign("POST", URL)
    _error(await verifier.verify_detailed("POST", "https://elsewhere.example/v1/orders", headers))
    assert guard.calls == []
    assert isinstance(await verifier.verify_detailed("POST", URL, headers), VerifiedSignature)


async def test_a_broken_guard_fails_closed(monkeypatch) -> None:
    class Down:
        async def first_use(self, key: str, until: int) -> bool:
            raise ConnectionError("store unreachable")

    signer = EgressSigner(seed=generate_seed(), signature_agent="https://bot.example")
    docs = {"https://bot.example/.well-known/http-message-signatures-directory":
            signer.directory()}
    verifier = _verifier(docs, monkeypatch, replay_guard=Down())
    err = _error(await verifier.verify_detailed("GET", URL, signer.sign("GET", URL)))
    assert err.code == "invalid_signature" and "replay guard" in err.detail


# ── AAuth ────────────────────────────────────────────────────────────────────


def _issuer() -> tuple[Ed25519PrivateKey, dict[str, Any], dict[str, dict[str, Any]]]:
    priv = Ed25519PrivateKey.generate()
    jwk = {"kty": "OKP", "crv": "Ed25519", "kid": "iss-1", "alg": "Ed25519",
           "x": b64url(priv.public_key().public_bytes_raw())}
    docs = {f"{ISS}/.well-known/aauth-agent.json": {"issuer": ISS, "jwks_uri": f"{ISS}/jwks"},
            f"{ISS}/jwks": {"keys": [jwk]}}
    return priv, jwk, docs


def _token(issuer_priv: Ed25519PrivateKey, cnf: dict[str, Any]) -> str:
    _register_fully_specified_algs()
    now = int(time.time())
    return pyjwt.encode({"iss": ISS, "sub": "agent-42", "iat": now, "exp": now + 600,
                         "dwk": "aauth-agent.json", "cnf": {"jwk": cnf}},
                        issuer_priv, algorithm="Ed25519",
                        headers={"typ": "aa-agent+jwt", "kid": "iss-1"})


async def test_aauth_replay_is_refused_with_the_closest_existing_code(monkeypatch) -> None:
    """No new Signature-Error code: a replay is invalid_signature, the code -11
    §11.3.4 gives a signature that verifies but is no longer acceptable (created
    outside the window) — the agent's remedy, signing again, is the same."""
    issuer_priv, _jwk, docs = _issuer()
    agent = EgressSigner(seed=generate_seed(), signature_agent=ISS)
    now = int(time.time())
    headers = agent.sign_aauth("POST", URL, {"Host": "api.example"},
                               token=_token(issuer_priv, agent.public_jwk), created=now)
    guard = Recording()
    verifier = _verifier(docs, monkeypatch, replay_guard=guard)
    assert isinstance(await verifier.verify_detailed("POST", URL, headers), VerifiedSignature)
    err = _error(await verifier.verify_detailed("POST", URL, headers))
    assert err.code == "invalid_signature" and "already used" in err.detail
    assert err.headers() == {"Signature-Error": "error=invalid_signature"}
    assert guard.calls[0][1] == now + 60 + 1  # the end of the 60-second `created` window


async def test_aauth_ecdsa_signature_rewritten_is_still_a_replay(monkeypatch) -> None:
    """Why the guard keys on what was signed and not on the Signature bytes: an
    ECDSA signature (r, s) has a twin (r, n - s) that verifies too, so a guard
    keyed on the Signature value is walked around by rewriting it."""
    issuer_priv, _jwk, docs = _issuer()
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    nums = ec_priv.public_key().public_numbers()
    cnf = {"kty": "EC", "crv": "P-256", "alg": "ES256",
           "x": b64url(nums.x.to_bytes(32, "big")), "y": b64url(nums.y.to_bytes(32, "big"))}
    headers = sign_request(ec_priv, "POST", URL,
                           {"Host": "api.example",
                            "Signature-Key": f'sig=jwt;jwt="{_token(issuer_priv, cnf)}"'},
                           covered=("@method", "@authority", "@path", "signature-key"))
    raw = base64.b64decode(headers["Signature"].split(":")[1])
    r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    twin = r.to_bytes(32, "big") + (order - s).to_bytes(32, "big")
    rewritten = {**headers, "Signature": f"sig=:{base64.b64encode(twin).decode()}:"}

    plain = _verifier(docs, monkeypatch)
    assert isinstance(await plain.verify_detailed("POST", URL, rewritten), VerifiedSignature)
    verifier = _verifier(docs, monkeypatch, replay_guard=InMemoryReplayGuard())
    assert isinstance(await verifier.verify_detailed("POST", URL, headers), VerifiedSignature)
    assert "already used" in _error(await verifier.verify_detailed("POST", URL, rewritten)).detail


async def test_server_signature_replay_is_refused(monkeypatch) -> None:
    ps = ServerSigner(seed=generate_seed(), server_id="https://ps.example",
                      dwk="aauth-person.json")
    docs = {"https://ps.example/.well-known/aauth-person.json":
            {"issuer": "https://ps.example", "jwks_uri": "https://ps.example/j"},
            "https://ps.example/j": ps.jwks()}
    verifier = _verifier(docs, monkeypatch, HttpsigConfig(trusted_ps={"https://ps.example": ""}),
                         replay_guard=InMemoryReplayGuard())
    body = b'{"jti":"t","exp":1}'
    headers = ps.sign("POST", "https://api.example/revoke", body=body)
    first = await verifier.verify_server("POST", "https://api.example/revoke", headers, body)
    assert isinstance(first, VerifiedSignature)
    again = await verifier.verify_server("POST", "https://api.example/revoke", headers, body)
    assert _error(again).code == "invalid_signature"
