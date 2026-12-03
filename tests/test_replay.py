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
    async def fetch(url: str, **_: Any) -> dict[str, Any] | None:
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
        self.calls: list[tuple[str, int, str]] = []

    async def first_use(self, key: str, *, until: int, partition: str) -> bool:
        self.calls.append((key, until, partition))
        return await super().first_use(key, until=until, partition=partition)


# ── the in-memory guard ──────────────────────────────────────────────────────


async def test_guard_first_use_then_replay_then_expiry() -> None:
    now = [1000]
    guard = InMemoryReplayGuard(clock=lambda: now[0])
    assert await guard.first_use("a", until=1060, partition="p") is True
    assert await guard.first_use("a", until=1060, partition="p") is False
    assert await guard.first_use("b", until=1060, partition="p") is True
    now[0] = 1060  # the signature itself is refused from here on; the entry may go
    assert await guard.first_use("a", until=1120, partition="p") is True


async def test_guard_is_bounded_and_fails_closed() -> None:
    now = [1000]
    guard = InMemoryReplayGuard(max_entries=2, max_share=1, clock=lambda: now[0])
    assert await guard.first_use("a", until=1010, partition="p")
    assert await guard.first_use("b", until=1100, partition="q")
    with pytest.raises(ReplayGuardFull) as full:
        await guard.first_use("c", until=1100, partition="r")  # refuse, never evict
    assert full.value.partition is None  # the whole guard
    now[0] = 1010  # "a" has expired and makes room
    assert await guard.first_use("c", until=1100, partition="r")
    assert len(guard) == 2


async def test_guard_caps_one_partition_and_only_that_one() -> None:
    now = [1000]
    guard = InMemoryReplayGuard(max_entries=10, max_share=0.2, clock=lambda: now[0])
    assert await guard.first_use("a1", until=1100, partition="https://a.example")
    assert await guard.first_use("a2", until=1200, partition="https://a.example")
    with pytest.raises(ReplayGuardFull) as full:
        await guard.first_use("a3", until=1200, partition="https://a.example")
    assert full.value.partition == "https://a.example"
    assert await guard.first_use("b1", until=1200, partition="https://b.example")
    assert await guard.first_use("a2", until=1200, partition="https://a.example") is False
    now[0] = 1100  # a1 expires: the partition has room again
    assert await guard.first_use("a3", until=1200, partition="https://a.example")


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
    assert [c[1] for c in guard.calls] == [1790900060] * 2  # kept until `expires`
    assert guard.calls[0][2] == "agent.example"  # the partition: the directory host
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
        async def first_use(self, key: str, *, until: int, partition: str) -> bool:
            raise ConnectionError("store unreachable")

    signer = EgressSigner(seed=generate_seed(), signature_agent="https://bot.example")
    docs = {"https://bot.example/.well-known/http-message-signatures-directory":
            signer.directory()}
    verifier = _verifier(docs, monkeypatch, replay_guard=Down())
    err = _error(await verifier.verify_detailed("GET", URL, signer.sign("GET", URL)))
    assert err.code == "invalid_signature" and "replay guard" in err.detail


async def test_concurrent_presentations_one_wins(monkeypatch) -> None:
    """Twenty copies of one request verified at once: exactly one is accepted."""
    import asyncio

    signer = EgressSigner(seed=generate_seed(), signature_agent="https://bot.example")
    docs = {"https://bot.example/.well-known/http-message-signatures-directory":
            signer.directory()}
    verifier = _verifier(docs, monkeypatch, replay_guard=InMemoryReplayGuard())
    headers = signer.sign("GET", URL)
    results = await asyncio.gather(*(verifier.verify_detailed("GET", URL, headers)
                                     for _ in range(20)))
    assert sum(isinstance(r, VerifiedSignature) for r in results) == 1


def test_guard_check_and_record_is_atomic_across_threads() -> None:
    """first_use from several threads (sync frameworks run handlers in a thread
    pool, each with its own event loop): one key, one True. `until` yields the
    GIL when it is converted — between the check and the record — so a
    check-then-record that is not under the lock races every time."""
    import asyncio
    import threading

    class SlowUntil:
        def __int__(self) -> int:
            time.sleep(0.002)
            return 2000

    guard = InMemoryReplayGuard(clock=lambda: 1000.0)
    answers: list[bool] = []
    start = threading.Barrier(8)

    def worker() -> None:
        start.wait()
        until: Any = SlowUntil()
        answers.append(asyncio.run(guard.first_use("k", until=until, partition="p")))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(answers) == [False] * 7 + [True]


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
    assert guard.calls[0][2] == "issuer.example"  # the partition: the issuer host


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


# ── flooding: one signer must not be able to make the guard refuse another ────
# Review finding: with its own key and https origin an attacker signed many
# requests (fresh nonce each, `expires` a week ahead), each remembered for
# 25 hours; once the guard was full every other agent was refused for a day.


ATTACKER = "https://attacker.example"
ATTACKER_DIR = ATTACKER + "/.well-known/http-message-signatures-directory"
BOT = "https://bot.example"
BOT_DIR = BOT + "/.well-known/http-message-signatures-directory"


async def test_one_origin_cannot_lock_out_another(monkeypatch) -> None:
    from test_web_bot_auth import Bot, wba_sign

    attacker, victim = Bot(), Bot()
    verifier = _verifier({ATTACKER_DIR: attacker.directory(), BOT_DIR: victim.directory()},
                         monkeypatch, replay_guard=InMemoryReplayGuard(max_entries=50))
    now = int(time.time())
    outcomes = []
    for i in range(50):
        h = wba_sign(attacker, "GET", URL, agent=f'"{ATTACKER}"', created=now,
                     expires=now + 7 * 86400, nonce=f"n{i}")
        outcomes.append(await verifier.verify_detailed("GET", URL, h))
    refused = [o for o in outcomes if isinstance(o, VerificationError)]
    assert refused and all("replay guard" in o.detail for o in refused)
    legit = wba_sign(victim, "GET", URL, created=now, expires=now + 60)
    assert isinstance(await verifier.verify_detailed("GET", URL, legit), VerifiedSignature)


async def test_many_keys_and_urls_under_one_origin_share_one_cap(monkeypatch) -> None:
    """Minting keyids (several keys in the directory, or one JWK Set URL per
    key, -01 §5.5) does not escape the cap: the partition is the origin."""
    from test_web_bot_auth import Bot, wba_sign

    bots = [Bot() for _ in range(10)]
    docs: dict[str, dict[str, Any]] = {
        ATTACKER_DIR: {"keys": [{**b.jwk, "kid": b.keyid} for b in bots[:5]]}}
    for i, b in enumerate(bots[5:]):
        docs[f"{ATTACKER}/k{i}/jwks.json"] = b.directory()
    guard = InMemoryReplayGuard(max_entries=50)  # one origin may hold 5
    verifier = _verifier(docs, monkeypatch, replay_guard=guard)
    now = int(time.time())
    accepted = 0
    for i, b in enumerate(bots):
        agent = f'"{ATTACKER}"' if i < 5 else f'"{ATTACKER}/k{i - 5}/jwks.json"'
        for n in range(3):
            h = wba_sign(b, "GET", URL, agent=agent, created=now, expires=now + 60,
                         nonce=f"{i}-{n}")
            accepted += isinstance(await verifier.verify_detailed("GET", URL, h),
                                   VerifiedSignature)
    assert accepted == 5


async def test_admission_window_bounds_what_the_guard_must_remember(monkeypatch) -> None:
    """With a guard, a signature is admitted only replay_window_seconds (300 by
    default) after `created`, and remembered until min(expires, created + 301)."""
    from test_web_bot_auth import Bot, wba_sign

    bot = Bot()
    now = int(time.time())
    monkeypatch.setattr(verify_mod, "_now", lambda: now)
    week = now + 7 * 86400
    old = wba_sign(bot, "GET", URL, agent=f'"{BOT}"', created=now - 301, expires=week)
    fresh = wba_sign(bot, "GET", URL, agent=f'"{BOT}"', created=now - 299, expires=week)
    guard = Recording()
    guarded = _verifier({BOT_DIR: bot.directory()}, monkeypatch, replay_guard=guard)
    err = _error(await guarded.verify_detailed("GET", URL, old))
    assert "replay window" in err.detail
    assert isinstance(await guarded.verify_detailed("GET", URL, fresh), VerifiedSignature)
    assert guard.calls[-1][1] == now - 299 + 301
    # Without a guard the age rule is unchanged (max_age_hours).
    plain = _verifier({BOT_DIR: bot.directory()}, monkeypatch)
    assert isinstance(await plain.verify_detailed("GET", URL, old), VerifiedSignature)


async def test_aauth_agents_of_one_issuer_share_one_cap(monkeypatch) -> None:
    """On the AAuth path the partition is the issuer: an issuer that mints many
    agents (keys) is capped; another issuer's agent is still admitted."""
    def issuer_docs(iss: str) -> tuple[Ed25519PrivateKey, dict[str, dict[str, Any]]]:
        priv = Ed25519PrivateKey.generate()
        jwk = {"kty": "OKP", "crv": "Ed25519", "kid": "iss-1", "alg": "Ed25519",
               "x": b64url(priv.public_key().public_bytes_raw())}
        return priv, {f"{iss}/.well-known/aauth-agent.json": {"issuer": iss,
                                                               "jwks_uri": f"{iss}/jwks"},
                      f"{iss}/jwks": {"keys": [jwk]}}

    def token(priv: Ed25519PrivateKey, iss: str, agent: EgressSigner) -> str:
        _register_fully_specified_algs()
        now = int(time.time())
        return pyjwt.encode({"iss": iss, "sub": agent.keyid, "iat": now, "exp": now + 600,
                             "dwk": "aauth-agent.json", "cnf": {"jwk": agent.public_jwk}},
                            priv, algorithm="Ed25519",
                            headers={"typ": "aa-agent+jwt", "kid": "iss-1"})

    evil_priv, evil_docs = issuer_docs(ATTACKER)
    good_priv, good_docs = issuer_docs(ISS)
    verifier = _verifier({**evil_docs, **good_docs}, monkeypatch,
                         replay_guard=InMemoryReplayGuard(max_entries=20))  # 2 per issuer
    accepted = 0
    for _ in range(20):
        agent = EgressSigner(seed=generate_seed(), signature_agent=ATTACKER)
        h = agent.sign_aauth("POST", URL, {"Host": "api.example"},
                             token=token(evil_priv, ATTACKER, agent))
        accepted += isinstance(await verifier.verify_detailed("POST", URL, h), VerifiedSignature)
    assert accepted == 2
    agent = EgressSigner(seed=generate_seed(), signature_agent=ISS)
    h = agent.sign_aauth("POST", URL, {"Host": "api.example"}, token=token(good_priv, ISS, agent))
    assert isinstance(await verifier.verify_detailed("POST", URL, h), VerifiedSignature)


async def test_ten_ports_of_one_host_are_one_partition(monkeypatch) -> None:
    """Re-review finding: with the partition at scheme://host:port, one host
    serving TLS on ten ports was ten partitions — at max_share=0.1 the whole
    guard. The partition is the host alone: ports, case and a trailing dot do
    not make another one."""
    from test_web_bot_auth import Bot, wba_sign

    attacker, victim = Bot(), Bot()
    spellings = [f"https://attacker.example:{8440 + i}" for i in range(8)]
    spellings += ["https://ATTACKER.example", "https://attacker.example."]
    docs = {f"{s.lower()}/.well-known/http-message-signatures-directory": attacker.directory()
            for s in spellings}
    docs[BOT_DIR] = victim.directory()
    verifier = _verifier(docs, monkeypatch, replay_guard=InMemoryReplayGuard(max_entries=100))
    now = int(time.time())
    accepted = 0
    for s in spellings:
        for n in range(10):
            h = wba_sign(attacker, "GET", URL, agent=f'"{s}"', created=now, expires=now + 60,
                         nonce=f"{s}{n}")
            accepted += isinstance(await verifier.verify_detailed("GET", URL, h),
                                   VerifiedSignature)
    assert accepted == 10  # one host, one share of the guard
    legit = wba_sign(victim, "GET", URL, created=now, expires=now + 60)
    assert isinstance(await verifier.verify_detailed("GET", URL, legit), VerifiedSignature)


def test_partition_is_the_host_alone() -> None:
    from regent_httpsig.verify import _partition

    assert {_partition(u) for u in (
        "https://bücher.example", "https://XN--BCHER-KVA.example.", "https://bücher.example:8443",
        "http://xn--bcher-kva.example/agents/1/jwks.json",
    )} == {"xn--bcher-kva.example"}


async def test_idna_2003_does_not_fold_another_host_into_a_partition(monkeypatch) -> None:
    """Re-review finding: the partition used Python's IDNA 2003 codec (ß -> ss)
    while httpx connects to the IDNA 2008 name, so the issuer
    https://straße.example (fetched from xn--strae-oqa.example, another host)
    shared the partition of https://strasse.example and could exhaust it. The
    partition is now the host httpx actually connects to."""
    import httpx

    from regent_httpsig.verify import _partition

    assert httpx.URL("https://straße.example/").raw_host == b"xn--strae-oqa.example"
    assert _partition("https://straße.example") != _partition("https://strasse.example")
    _register_fully_specified_algs()
    docs: dict[str, dict[str, Any]] = {}
    keys: dict[str, Ed25519PrivateKey] = {}
    for iss in ("https://straße.example", "https://strasse.example"):
        keys[iss] = priv = Ed25519PrivateKey.generate()
        docs[f"{iss}/.well-known/aauth-agent.json"] = {"issuer": iss, "jwks_uri": f"{iss}/j"}
        docs[f"{iss}/j"] = {"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "Ed25519",
                                      "kid": "k",
                                      "x": b64url(priv.public_key().public_bytes_raw())}]}
    verifier = _verifier(docs, monkeypatch, replay_guard=InMemoryReplayGuard(max_entries=100))

    def signed(iss: str) -> dict[str, str]:
        agent = EgressSigner(seed=generate_seed(), signature_agent=iss)
        now = int(time.time())
        token = pyjwt.encode({"iss": iss, "sub": "a", "iat": now, "exp": now + 600,
                              "dwk": "aauth-agent.json", "cnf": {"jwk": agent.public_jwk}},
                             keys[iss], algorithm="Ed25519",
                             headers={"typ": "aa-agent+jwt", "kid": "k"})
        return agent.sign_aauth("POST", URL, {"Host": "api.example"}, token=token)

    for _ in range(10):  # the other issuer's partition is full
        r = await verifier.verify_detailed("POST", URL, signed("https://straße.example"))
        assert isinstance(r, VerifiedSignature), r
    victim = await verifier.verify_detailed("POST", URL, signed("https://strasse.example"))
    assert isinstance(victim, VerifiedSignature), victim


async def test_what_remains_co_tenants_of_one_host_share_a_partition(monkeypatch) -> None:
    """Not prevented, documented: -01 lets a JWK Set live at any path, but the
    partition is the host, so tenants of one shared host (object storage, a
    platform serving per-agent JWK Sets) share one share of the guard, and one
    of them can exhaust it for the others."""
    from test_web_bot_auth import Bot, wba_sign

    attacker, victim = Bot(), Bot()
    host = "https://agents.platform.example"
    docs = {f"{host}/t/attacker/jwks.json": attacker.directory(),
            f"{host}/t/victim/jwks.json": victim.directory()}
    verifier = _verifier(docs, monkeypatch, replay_guard=InMemoryReplayGuard(max_entries=100))
    covered = ('"@authority"', '"signature-agent";key="sig1"')
    for n in range(10):
        h = wba_sign(attacker, "GET", URL, agent=f'sig1="{host}/t/attacker/jwks.json"',
                     covered=covered, nonce=str(n))
        assert isinstance(await verifier.verify_detailed("GET", URL, h), VerifiedSignature)
    h = wba_sign(victim, "GET", URL, agent=f'sig1="{host}/t/victim/jwks.json"', covered=covered)
    assert "for this host" in _error(await verifier.verify_detailed("GET", URL, h)).detail


async def test_what_remains_many_hosts_can_fill_the_whole_guard(monkeypatch) -> None:
    """Not prevented, only made expensive: as many hosts as the share allows (10
    at the default — subdomains count, each is a host), each at its cap within
    one replay window, fill the guard, and then it refuses everybody new until
    entries expire (≤ 306 s)."""
    from test_web_bot_auth import Bot, wba_sign

    origins = [f"https://a{i}.attacker.example" for i in range(10)]
    bots = [Bot() for _ in origins]
    victim = Bot()
    docs = {f"{o}/.well-known/http-message-signatures-directory": b.directory()
            for o, b in zip(origins, bots, strict=True)}
    docs[BOT_DIR] = victim.directory()
    verifier = _verifier(docs, monkeypatch, replay_guard=InMemoryReplayGuard(max_entries=50))
    now = int(time.time())
    for o, b in zip(origins, bots, strict=True):
        for n in range(5):
            h = wba_sign(b, "GET", URL, agent=f'"{o}"', created=now, expires=now + 60,
                         nonce=str(n))
            assert isinstance(await verifier.verify_detailed("GET", URL, h), VerifiedSignature)
    legit = wba_sign(victim, "GET", URL, created=now, expires=now + 60)
    assert "replay guard" in _error(await verifier.verify_detailed("GET", URL, legit)).detail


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
