"""Web Bot Auth on the verifier, against draft-ietf-webbotauth-httpsig-protocol-01.

-01 §5.2: a signature MUST cover ``@authority`` or ``@target-uri`` and the
``Signature-Agent`` member it is attributed to, and MUST carry ``created``,
``expires``, ``keyid`` (the key thumbprint) and ``tag="web-bot-auth"``.
§5.2.1: ``Signature-Agent`` is a Dictionary of https URL strings; the legacy
bare String is still accepted. §5.5: the member value is resolved directly as
a JWK Set (the -01 change); a bare origin keeps resolving to the well-known
directory, which is what deployed signers send. ``expires`` has no grace.

Signatures are built by hand here (signature base and all) so the tests do
not lean on the signer under test; the crypto is real, only the directory
documents are served from a dict.
"""

from __future__ import annotations

import base64
import hashlib
import time
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import regent_httpsig.verify as verify_mod
from regent_httpsig import (
    EgressSigner,
    HttpsigConfig,
    HttpsigVerifier,
    VerificationError,
    VerifiedSignature,
    generate_seed,
)
from regent_httpsig.jwk import b64url, jwk_thumbprint
from regent_httpsig.sfv import SFDictionary

BOT = "https://bot.example"
DIRECTORY = BOT + "/.well-known/http-message-signatures-directory"
URL = "https://api.example/v1/orders"
T = 1_790_900_000  # a fixed verifier clock for the boundary tests

AUTHORITY_AND_AGENT = ('"@authority"', '"signature-agent"')
def money() -> HttpsigConfig:
    """What the README tells a relying party that moves money to set."""
    return HttpsigConfig(
        wba_required_components=("@method", "@authority", "@path", "signature-agent",
                                 "content-digest"),
        wba_max_validity_seconds=300,
    )


class Bot:
    def __init__(self) -> None:
        self.key = Ed25519PrivateKey.generate()
        self.jwk = {"kty": "OKP", "crv": "Ed25519",
                    "x": b64url(self.key.public_key().public_bytes_raw())}
        self.keyid = jwk_thumbprint(self.jwk)

    def directory(self) -> dict[str, Any]:
        return {"keys": [{**self.jwk, "kid": self.keyid}]}


def _value(component: str, method: str, url: str, headers: dict[str, str]) -> str:
    name, _, param = component.partition(";")
    name = name.strip('"')
    parts = urlsplit(url)
    derived = {"@method": method, "@authority": parts.netloc, "@path": parts.path,
               "@target-uri": url}
    if name in derived:
        return derived[name]
    value = next(v for k, v in headers.items() if k.lower() == name).strip()
    if param.startswith("key="):
        node = SFDictionary()
        node.parse(value.encode())
        return str(node[param[4:].strip('"')])
    return value


def wba_sign(bot: Bot, method: str, url: str, *, covered: tuple[str, ...] = AUTHORITY_AND_AGENT,
             created: int | None = None, expires: int | None | str = "default",
             label: str = "sig1", agent: str = f'"{BOT}"', tag: str = "web-bot-auth",
             keyid: str | None = None, headers: dict[str, str] | None = None,
             nonce: str | None = None) -> dict[str, str]:
    """A Web Bot Auth signature over exactly ``covered`` (serialized identifiers)."""
    created = int(time.time()) if created is None else created
    exp = created + 60 if expires == "default" else expires
    out = {"Signature-Agent": agent, **(headers or {})}
    params = f";created={created}"
    if exp is not None:
        params += f";expires={exp}"
    params += f';keyid="{keyid or bot.keyid}"'
    if nonce:
        params += f';nonce="{nonce}"'
    params += f';tag="{tag}"'
    inner = "(" + " ".join(covered) + ")" + params
    lines = [f"{c}: {_value(c, method, url, out)}" for c in covered]
    lines.append(f'"@signature-params": {inner}')
    signature = base64.b64encode(bot.key.sign("\n".join(lines).encode())).decode()
    out["Signature-Input"] = f"{label}={inner}"
    out["Signature"] = f"{label}=:{signature}:"
    return out


def _verifier(docs: dict[str, dict[str, Any]], monkeypatch: pytest.MonkeyPatch,
              config: HttpsigConfig | None = None) -> HttpsigVerifier:
    verifier = HttpsigVerifier(config)

    async def fetch(url: str, **_: Any) -> dict[str, Any] | None:
        return docs.get(url)

    monkeypatch.setattr(verifier, "_fetch_json", fetch)
    return verifier


def _clock(monkeypatch: pytest.MonkeyPatch, now: int) -> None:
    monkeypatch.setattr(verify_mod, "_now", lambda: now)


def _error(result: Any) -> VerificationError:
    assert isinstance(result, VerificationError), result
    return result


def _ok(result: Any) -> VerifiedSignature:
    assert isinstance(result, VerifiedSignature), result
    return result


# ── covered components (F3) ──────────────────────────────────────────────────


async def test_a_signature_that_covers_nothing_is_refused(monkeypatch) -> None:
    """0.7.x accepted a signature with an empty component list — made "for" a GET
    to some other site — on any method and path here."""
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    headers = wba_sign(bot, "GET", "https://some-other-site.example/", covered=())
    for method in ("GET", "POST"):
        err = _error(await verifier.verify_detailed(method, URL, headers))
        assert err.code == "invalid_input"
        assert err.required_input == ("@authority", "signature-agent")


async def test_authority_must_be_covered(monkeypatch) -> None:
    """@method, @path and signature-agent but no @authority: a request the bot
    sent to another site (same path) must not verify here."""
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    other = "https://some-other-site.example/v1/orders"
    headers = wba_sign(bot, "POST", other,
                       covered=('"@method"', '"@path"', '"signature-agent"'))
    err = _error(await verifier.verify_detailed("POST", URL, headers))
    assert err.code == "invalid_input" and "@authority" in err.detail


async def test_target_uri_stands_in_for_authority(monkeypatch) -> None:
    """-01 §5.2: at least one of @authority / @target-uri."""
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    headers = wba_sign(bot, "GET", URL, covered=('"@target-uri"', '"signature-agent"'))
    sig = _ok(await verifier.verify_detailed("GET", URL, headers))
    assert sig.agent == BOT and sig.keyid == bot.keyid
    # ...and for a stricter relying party it also stands in for @path.
    strict = _verifier({DIRECTORY: bot.directory()}, monkeypatch,
                       HttpsigConfig(wba_required_components=("@authority", "@path",
                                                              "signature-agent")))
    _ok(await strict.verify_detailed("GET", URL, headers))


async def test_the_signature_agent_member_must_be_covered(monkeypatch) -> None:
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    headers = wba_sign(bot, "GET", URL, covered=('"@authority"',))
    err = _error(await verifier.verify_detailed("GET", URL, headers))
    assert err.code == "invalid_input" and "signature-agent" in err.detail
    # Leaving it out of the configured list does not lift the rule: an uncovered
    # member cannot be attributed (-01 §5.2.2).
    loose = _verifier({DIRECTORY: bot.directory()}, monkeypatch,
                      HttpsigConfig(wba_required_components=("@authority",)))
    assert _error(await loose.verify_detailed("GET", URL, headers)).code == "invalid_input"


async def test_relying_party_can_require_method_and_path(monkeypatch) -> None:
    bot = Bot()
    docs = {DIRECTORY: bot.directory()}
    minimal = wba_sign(bot, "POST", URL)
    err = _error(await _verifier(docs, monkeypatch, money()).verify_detailed("POST", URL, minimal))
    assert err.code == "invalid_input"
    assert err.required_input == ("@method", "@authority", "@path", "signature-agent")
    full = wba_sign(bot, "POST", URL, covered=('"@method"', '"@authority"', '"@path"',
                                               '"signature-agent"'))
    _ok(await _verifier(docs, monkeypatch, money()).verify_detailed("POST", URL, full))


async def test_body_binding_when_the_relying_party_asks_for_it(monkeypatch) -> None:
    """0.7.x accepted one signature with any body. With content-digest required,
    a request with a body must cover it and the digest must match the body."""
    bot = Bot()
    docs = {DIRECTORY: bot.directory()}
    verifier = _verifier(docs, monkeypatch, money())
    base = ('"@method"', '"@authority"', '"@path"', '"signature-agent"')
    body = b'{"item":"mine"}'
    unbound = wba_sign(bot, "POST", URL, covered=base)
    err = _error(await verifier.verify_detailed("POST", URL, unbound, body))
    assert err.code == "invalid_input" and "content-digest" in err.detail
    digest = "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"
    bound = wba_sign(bot, "POST", URL, covered=(*base, '"content-digest"'),
                     headers={"Content-Digest": digest})
    _ok(await verifier.verify_detailed("POST", URL, bound, body))
    swapped = _error(await verifier.verify_detailed("POST", URL, bound, b'{"item":"theirs"}'))
    assert swapped.code == "invalid_signature" and "Content-Digest" in swapped.detail
    # A GET without a body needs no digest.
    get = wba_sign(bot, "GET", URL, covered=('"@method"', '"@authority"', '"@path"',
                                             '"signature-agent"'))
    _ok(await verifier.verify_detailed("GET", URL, get))


# ── created / expires ────────────────────────────────────────────────────────


async def test_expired_one_second_ago_is_refused() -> None:
    """Issue #2: 0.7.x applied the upstream 5-second skew to `expires`, so a
    signature checked 1 s after it still verified. Real clock, no patching."""
    bot = Bot()
    verifier = HttpsigVerifier()
    verifier._fetch_json = _static({DIRECTORY: bot.directory()})  # type: ignore[method-assign]
    now = int(time.time())
    headers = wba_sign(bot, "GET", URL, created=now - 60, expires=now - 1)
    err = _error(await verifier.verify_detailed("GET", URL, headers))
    assert err.code == "invalid_signature" and "expired" in err.detail


@pytest.mark.parametrize(("now", "verified"), [(T + 59, True), (T + 60, False), (T + 61, False)])
async def test_expires_has_no_grace(monkeypatch, now: int, verified: bool) -> None:
    """Checked at or after `expires` → refused; one second before → accepted."""
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    headers = wba_sign(bot, "GET", URL, created=T, expires=T + 60)
    _clock(monkeypatch, now)
    result = await verifier.verify_detailed("GET", URL, headers)
    assert isinstance(result, VerifiedSignature) is verified, result


@pytest.mark.parametrize(("ahead", "verified"), [(5, True), (6, False)])
async def test_created_ahead_of_the_clock_has_a_small_tolerance(
        monkeypatch, ahead: int, verified: bool) -> None:
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    headers = wba_sign(bot, "GET", URL, created=T + ahead, expires=T + 300)
    _clock(monkeypatch, T)
    result = await verifier.verify_detailed("GET", URL, headers)
    if verified:
        _ok(result)
    else:
        assert _error(result).code == "clock_skew"


async def test_expires_is_required_by_default(monkeypatch) -> None:
    """0.7.x let a signature without `expires` live 25 hours. -01 makes it a MUST."""
    bot = Bot()
    docs = {DIRECTORY: bot.directory()}
    headers = wba_sign(bot, "GET", URL, created=T - 3600, expires=None)
    _clock(monkeypatch, T)
    err = _error(await _verifier(docs, monkeypatch).verify_detailed("GET", URL, headers))
    assert err.code == "invalid_signature" and "expires" in err.detail
    # Opting out restores the old rule: the age is still bounded by max_age_hours.
    lax = HttpsigConfig(wba_require_expires=False)
    _ok(await _verifier(docs, monkeypatch, lax).verify_detailed("GET", URL, headers))
    day_old = wba_sign(bot, "GET", URL, created=T - (25 * 3600 + 1), expires=None)
    stale = await _verifier(docs, monkeypatch, lax).verify_detailed("GET", URL, day_old)
    assert _error(stale).code == "invalid_signature"


@pytest.mark.parametrize(("validity", "verified"), [(300, True), (301, False)])
async def test_max_validity(monkeypatch, validity: int, verified: bool) -> None:
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch,
                         HttpsigConfig(wba_max_validity_seconds=300))
    headers = wba_sign(bot, "GET", URL, created=T, expires=T + validity)
    _clock(monkeypatch, T + 1)
    result = await verifier.verify_detailed("GET", URL, headers)
    assert isinstance(result, VerifiedSignature) is verified, result


async def test_max_age_hours_bounds_created_even_when_expires_is_later(monkeypatch) -> None:
    """A documented deviation: -01 sets no upper bound on validity (it only
    RECOMMENDS ≤ 24 h), but max_age_hours (25) bounds the age of `created`
    whatever `expires` says — the draft's own vectors expire in 2124, and -01
    §6.9 forbids treating such a signature as a long-lived credential. A
    relying party that accepts longer signatures raises max_age_hours."""
    bot = Bot()
    headers = wba_sign(bot, "GET", URL, created=T - 26 * 3600, expires=T + 7 * 86400)
    _clock(monkeypatch, T)
    default = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    assert "25 hours" in _error(await default.verify_detailed("GET", URL, headers)).detail
    longer = _verifier({DIRECTORY: bot.directory()}, monkeypatch,
                       HttpsigConfig(max_age_hours=8 * 24))
    _ok(await longer.verify_detailed("GET", URL, headers))


async def test_default_validity_is_not_capped(monkeypatch) -> None:
    """-01 only RECOMMENDS expires ≤ 24 h after created; the default does not
    refuse a longer one (max_age_hours still bounds the age of `created`)."""
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    headers = wba_sign(bot, "GET", URL, created=T, expires=T + 7 * 86400)
    _clock(monkeypatch, T + 60)
    _ok(await verifier.verify_detailed("GET", URL, headers))


# ── Signature-Agent forms ────────────────────────────────────────────────────


async def test_dictionary_member_keyed_by_label(monkeypatch) -> None:
    """The -01 form: Signature-Agent: sig1="https://…", covered with ;key="sig1"."""
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    headers = wba_sign(bot, "GET", URL, agent=f'sig1="{BOT}"',
                       covered=('"@authority"', '"signature-agent";key="sig1"'))
    sig = _ok(await verifier.verify_detailed("GET", URL, headers))
    assert sig.agent == BOT and sig.label == "sig1"


async def test_dictionary_member_under_another_key(monkeypatch) -> None:
    """The architecture -05 example keys the member "agent2" under label "sig2"."""
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    headers = wba_sign(bot, "GET", URL, label="sig2", agent=f'agent2="{BOT}"',
                       covered=('"@authority"', '"signature-agent";key="agent2"'))
    assert _ok(await verifier.verify_detailed("GET", URL, headers)).agent == BOT


async def test_attributed_to_the_covered_member_only(monkeypatch) -> None:
    """-01 §5.2.2: never attribute a signature to a member it does not cover.
    0.7.x took the FIRST member, whatever the signature covered."""
    bot = Bot()
    decoy = Bot()
    docs = {DIRECTORY: bot.directory(),
            "https://decoy.example/.well-known/http-message-signatures-directory":
                decoy.directory()}
    verifier = _verifier(docs, monkeypatch)
    headers = wba_sign(bot, "GET", URL, agent=f'a="https://decoy.example", sig1="{BOT}"',
                       covered=('"@authority"', '"signature-agent";key="sig1"'))
    assert _ok(await verifier.verify_detailed("GET", URL, headers)).agent == BOT


async def test_never_attributed_to_the_uncovered_member_keyed_by_the_label(monkeypatch) -> None:
    """Signature sig1 covers member agent2 (the bot). Member sig1 — keyed by the
    label but NOT covered — names a decoy whose directory republishes the bot's
    public key. The label's own member wins only when it is covered."""
    bot = Bot()
    docs = {DIRECTORY: bot.directory(),
            "https://decoy.example/.well-known/http-message-signatures-directory":
                {"keys": [bot.jwk]}}
    verifier = _verifier(docs, monkeypatch)
    headers = wba_sign(bot, "GET", URL, label="sig1",
                       agent=f'sig1="https://decoy.example", agent2="{BOT}"',
                       covered=('"@authority"', '"signature-agent";key="agent2"'))
    assert _ok(await verifier.verify_detailed("GET", URL, headers)).agent == BOT


@pytest.mark.parametrize(("age", "verified"), [(300, True), (301, False)])
async def test_max_validity_without_expires(monkeypatch, age: int, verified: bool) -> None:
    """With expires optional, wba_max_validity_seconds bounds the age of created."""
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch,
                         HttpsigConfig(wba_require_expires=False, wba_max_validity_seconds=300))
    headers = wba_sign(bot, "GET", URL, created=T - age, expires=None)
    _clock(monkeypatch, T)
    result = await verifier.verify_detailed("GET", URL, headers)
    assert isinstance(result, VerifiedSignature) is verified, result


async def test_a_member_with_parameters_is_ignored(monkeypatch) -> None:
    """-01 §5.2.1: members MUST NOT carry parameters; a verifier MUST ignore one."""
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    headers = wba_sign(bot, "GET", URL, agent=f'sig1="{BOT}";v=1',
                       covered=('"@authority"', '"signature-agent";key="sig1"'))
    assert _error(await verifier.verify_detailed("GET", URL, headers)).code == "invalid_input"


async def test_member_value_resolved_directly_as_a_jwk_set(monkeypatch) -> None:
    """-01 §5.5: a URL with a path is the JWK Set itself; the identifier is that
    URL with the query dropped. A bare origin keeps the well-known directory."""
    bot = Bot()
    jwks = f"{BOT}/agents/7/jwks.json"
    verifier = _verifier({f"{jwks}?v=2": bot.directory()}, monkeypatch)
    headers = wba_sign(bot, "GET", URL, agent=f'sig1="{jwks}?v=2"',
                       covered=('"@authority"', '"signature-agent";key="sig1"'))
    sig = _ok(await verifier.verify_detailed("GET", URL, headers))
    assert sig.agent == jwks


async def test_one_jwk_set_url_one_identifier_whatever_the_spelling() -> None:
    """-01 §5.5 compares identifiers after RFC 3986 §6.2.2 normalisation so an
    agent cannot mint one identifier per spelling: dot segments are removed,
    percent-encoded unreserved characters decoded, hex digits uppercased.
    0.8.0 as first built reported '/x/../k/jwks.json' as a second identifier
    while fetching the same document."""
    bot = Bot()
    fetched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        fetched.append(str(request.url))
        return httpx.Response(200, json=bot.directory())

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = HttpsigVerifier(HttpsigConfig(insecure_hosts=frozenset({"bot.example"})),
                               http_client=client)
    agents = set()
    for path in ("/k/jwks.json", "/x/../k/jwks.json", "/./k/jwks.json", "/%6B/jwks.json",
                 "/k/./jwks.json"):
        h = wba_sign(bot, "GET", URL, agent=f'sig1="{BOT}{path}"',
                     covered=('"@authority"', '"signature-agent";key="sig1"'))
        agents.add(_ok(await verifier.verify_detailed("GET", URL, h)).agent)
    await client.aclose()
    assert agents == {f"{BOT}/k/jwks.json"}
    assert set(fetched) == {f"{BOT}/k/jwks.json"}


async def test_claims_say_exactly_where_the_key_came_from(monkeypatch) -> None:
    """sig.agent is an identifier (no query); claims keep the URL that was
    fetched and the key it gave, so a relying party can store both."""
    bot = Bot()
    jwks = f"{BOT}/agents/7/jwks.json?v=2"
    verifier = _verifier({jwks: bot.directory(), DIRECTORY: bot.directory()}, monkeypatch)
    direct = wba_sign(bot, "GET", URL, agent=f'sig1="{jwks}"',
                      covered=('"@authority"', '"signature-agent";key="sig1"'))
    sig = _ok(await verifier.verify_detailed("GET", URL, direct))
    assert sig.claims["directory"] == jwks
    assert sig.claims["jwk"] == {"kty": "OKP", "crv": "Ed25519", "x": bot.jwk["x"]}
    assert jwk_thumbprint(sig.claims["jwk"]) == sig.keyid
    legacy = _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    assert legacy.claims["directory"] == DIRECTORY


@pytest.mark.parametrize("agent", [
    '"https://BOT.example:443/"',  # normalized: case, default port, empty path
    '"https://bot.example/"',
])
async def test_origin_identifiers_are_normalized(monkeypatch, agent: str) -> None:
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch,
                         HttpsigConfig(trusted_agents=frozenset({BOT})))
    sig = _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL, agent=agent)))
    assert sig.agent == BOT and sig.trusted is True


@pytest.mark.parametrize("agent", [
    '"http://bot.example"',  # -01 §5.2.1: the scheme MUST be https
    '"https://chatgpt.com@bot.example"',  # userinfo: reads as one host, fetches another
    "sig1=bot",  # a token, not a String
])
async def test_unusable_signature_agent_values_are_refused(monkeypatch, agent: str) -> None:
    bot = Bot()
    docs = {DIRECTORY: bot.directory(),
            "http://bot.example/.well-known/http-message-signatures-directory": bot.directory(),
            "https://chatgpt.com@bot.example/.well-known/http-message-signatures-directory":
                bot.directory()}
    verifier = _verifier(docs, monkeypatch)
    covered = (('"@authority"', '"signature-agent";key="sig1"') if agent.startswith("sig1")
               else AUTHORITY_AND_AGENT)
    headers = wba_sign(bot, "GET", URL, agent=agent, covered=covered)
    _error(await verifier.verify_detailed("GET", URL, headers))


async def test_directory_must_answer_200(monkeypatch) -> None:
    """-01 §5.5: any status but 200 is a discovery failure (0.7.x took any 2xx)."""
    bot = Bot()
    status = {"code": 203}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status["code"], json=bot.directory())

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = HttpsigVerifier(HttpsigConfig(insecure_hosts=frozenset({"bot.example"})),
                               http_client=client)
    headers = wba_sign(bot, "GET", URL)
    _error(await verifier.verify_detailed("GET", URL, headers))
    status["code"] = 200
    verifier._cache.clear()
    _ok(await verifier.verify_detailed("GET", URL, headers))
    await client.aclose()


async def test_a_failed_refetch_keeps_the_cached_keys() -> None:
    """-01 §6.10 MUST: a directory that fails to resolve is not evidence and must
    not evict a cached entry, or an operator's outage revokes its keys at every
    verifier at once. A directory that resolves without the key is evidence."""
    bot = Bot()
    answer: dict[str, Any] = {"status": 200, "doc": bot.directory()}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(answer["status"], json=answer["doc"])

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = HttpsigVerifier(HttpsigConfig(insecure_hosts=frozenset({"bot.example"}),
                                             cache_ttl=0.0, negative_cache_ttl=0.0),
                               http_client=client)
    _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    for status in (503, 404):  # the cache entry has expired; the refetch fails
        answer["status"] = status
        _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    answer.update(status=200, doc={"keys": []})  # resolves, key gone: evidence
    _error(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    answer["status"] = 503  # and the empty set is now what a failure falls back to
    _error(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    await client.aclose()


async def test_the_stale_copy_has_a_limit(monkeypatch) -> None:
    """Review finding: while refetches fail (5xx, timeout, the directory host
    under DoS) a key the operator removed kept verifying for ever. The last good
    copy is served for at most wba_max_stale_seconds after it went stale."""
    bot = Bot()
    answer = {"status": 200}
    clock = [1000.0]
    monkeypatch.setattr(verify_mod, "_monotonic", lambda: clock[0])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(answer["status"], json=bot.directory())

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = HttpsigVerifier(HttpsigConfig(insecure_hosts=frozenset({"bot.example"}),
                                             cache_ttl=10, negative_cache_ttl=1,
                                             wba_max_stale_seconds=60),
                               http_client=client)
    _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    answer["status"] = 503  # the key is removed upstream, and every refetch fails
    for t in (1011, 1040, 1069):  # stale since 1010; served until 1010 + 60
        clock[0] = t
        _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    for t in (1071, 1200, 100_000):
        clock[0] = t
        _error(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    await client.aclose()


async def test_the_stale_copy_ends_with_its_allowance_not_the_negative_cache(monkeypatch) -> None:
    """A long negative_cache_ttl does not stretch the stale allowance: the copy
    stops being served at fetched + cache_ttl + wba_max_stale_seconds, also
    when the answer comes from a cached negative entry."""
    bot = Bot()
    answer = {"status": 200}
    clock = [1000.0]
    monkeypatch.setattr(verify_mod, "_monotonic", lambda: clock[0])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(answer["status"], json=bot.directory())

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = HttpsigVerifier(HttpsigConfig(insecure_hosts=frozenset({"bot.example"}),
                                             cache_ttl=10, negative_cache_ttl=1000,
                                             wba_max_stale_seconds=60),
                               http_client=client)
    _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    answer["status"] = 503
    clock[0] = 1011  # refetch fails: stale served, negative entry until 2011
    _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    clock[0] = 1069  # a negative-cache hit, still inside the allowance
    _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    for t in (1070, 1500):  # still a negative-cache hit, but past the allowance
        clock[0] = t
        _error(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    await client.aclose()


def _aauth_issuer_over_http(monkeypatch, answer: dict[str, Any]):
    """An AAuth issuer served through a mock transport (so the cache is real)."""
    import jwt as pyjwt

    from regent_httpsig import EgressSigner, generate_seed
    from regent_httpsig.verify import _register_fully_specified_algs

    _register_fully_specified_algs()
    iss = "https://issuer.example"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/aauth-agent.json":
            return httpx.Response(200, json={"issuer": iss, "jwks_uri": f"{iss}/jwks"})
        return httpx.Response(answer["status"], json={"keys": answer["keys"]})

    def sign(priv: Ed25519PrivateKey, kid: str) -> dict[str, str]:
        agent = EgressSigner(seed=generate_seed(), signature_agent=iss)
        now = int(time.time())
        token = pyjwt.encode({"iss": iss, "sub": "a", "iat": now, "exp": now + 600,
                              "dwk": "aauth-agent.json", "cnf": {"jwk": agent.public_jwk}},
                             priv, algorithm="Ed25519", headers={"typ": "aa-agent+jwt", "kid": kid})
        return agent.sign_aauth("POST", URL, {"Host": "api.example"}, token=token)

    def jwk(priv: Ed25519PrivateKey, kid: str) -> dict[str, str]:
        return {"kty": "OKP", "crv": "Ed25519", "alg": "Ed25519", "kid": kid,
                "x": b64url(priv.public_key().public_bytes_raw())}

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return client, sign, jwk


async def test_aauth_issuer_keys_keep_the_07_failure_behaviour(monkeypatch) -> None:
    """-01 §6.10 is about Web Bot Auth directories. An AAuth issuer's JWKS keeps
    0.7.x behaviour: once its cache entry expires, a failed refetch fails."""
    clock = [1000.0]
    monkeypatch.setattr(verify_mod, "_monotonic", lambda: clock[0])
    old = Ed25519PrivateKey.generate()
    answer: dict[str, Any] = {"status": 200}
    client, sign, jwk = _aauth_issuer_over_http(monkeypatch, answer)
    answer["keys"] = [jwk(old, "k1")]
    verifier = HttpsigVerifier(HttpsigConfig(cache_ttl=10, negative_cache_ttl=1),
                               http_client=client)
    monkeypatch.setattr(verify_mod, "assert_public_url", _no_dns)
    _ok(await verifier.verify_detailed("POST", URL, sign(old, "k1")))
    answer["status"] = 503
    clock[0] = 1011
    _error(await verifier.verify_detailed("POST", URL, sign(old, "k1")))
    await client.aclose()


async def test_aauth_issuer_rotation_refetches_the_jwks(monkeypatch) -> None:
    """A token naming a kid the cached JWKS lacks makes the verifier refetch it
    once (key rotation, -11 §11.4). This catches _cache_forget becoming a no-op:
    the cache is real here, not a mocked fetch."""
    old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    answer: dict[str, Any] = {"status": 200}
    client, sign, jwk = _aauth_issuer_over_http(monkeypatch, answer)
    answer["keys"] = [jwk(old, "k1")]
    verifier = HttpsigVerifier(http_client=client)  # default cache_ttl: 600 s
    monkeypatch.setattr(verify_mod, "assert_public_url", _no_dns)
    _ok(await verifier.verify_detailed("POST", URL, sign(old, "k1")))
    answer["keys"] = [jwk(old, "k1"), jwk(new, "k2")]  # the issuer rotates
    _ok(await verifier.verify_detailed("POST", URL, sign(new, "k2")))
    await client.aclose()


async def _no_dns(url: str, allow_hosts: frozenset[str] = frozenset()) -> None:
    return None


async def test_a_stale_copy_served_to_web_bot_auth_never_reaches_aauth(monkeypatch) -> None:
    """Round-3 finding: the cache is shared by URL. A Web Bot Auth request whose
    Signature-Agent names an AAuth issuer's JWKS URL made a failed refetch store
    the stale JWKS as a fresh entry, and the AAuth path then read it as a hit and
    accepted a token signed with a key the issuer had already removed."""
    clock = [1000.0]
    monkeypatch.setattr(verify_mod, "_monotonic", lambda: clock[0])
    monkeypatch.setattr(verify_mod, "assert_public_url", _no_dns)
    old = Ed25519PrivateKey.generate()
    answer: dict[str, Any] = {"status": 200}
    client, sign, jwk = _aauth_issuer_over_http(monkeypatch, answer)
    answer["keys"] = [jwk(old, "k1")]
    verifier = HttpsigVerifier(HttpsigConfig(cache_ttl=10, negative_cache_ttl=5),
                               http_client=client)
    probe = Bot()  # any Web Bot Auth signature that reaches the directory fetch
    nudge = wba_sign(probe, "GET", URL, agent='sig1="https://issuer.example/jwks"',
                     covered=('"@authority"', '"signature-agent";key="sig1"'))
    signed = sign(old, "k1")
    await verifier.verify_detailed("GET", URL, nudge)
    _ok(await verifier.verify_detailed("POST", URL, signed))
    answer.update(status=503, keys=[])  # the issuer removed k1; its JWKS now fails
    clock[0] = 1011  # the cached JWKS has expired
    await verifier.verify_detailed("GET", URL, nudge)  # a failed refetch on the WBA path
    _error(await verifier.verify_detailed("POST", URL, signed))
    await client.aclose()


async def test_an_aauth_refetch_does_not_take_away_a_directorys_stale_copy(monkeypatch) -> None:
    """Round-4 finding: during an outage of a Web Bot Auth directory, an attacker
    with their own issuer whose jwks_uri points at that directory sent a token
    with an unknown kid; the forced refetch deleted the cache entry, stale copy
    included, and the directory's own signatures started failing. A forced
    refetch now only expires the entry, so the bounded stale copy survives."""
    import jwt as pyjwt

    from regent_httpsig import EgressSigner, generate_seed
    from regent_httpsig.verify import _register_fully_specified_algs

    _register_fully_specified_algs()
    clock = [1000.0]
    monkeypatch.setattr(verify_mod, "_monotonic", lambda: clock[0])
    monkeypatch.setattr(verify_mod, "assert_public_url", _no_dns)
    bot = Bot()
    evil = "https://evil.example"
    down = {"value": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == DIRECTORY:
            return httpx.Response(503 if down["value"] else 200, json=bot.directory())
        if str(request.url) == f"{evil}/.well-known/aauth-agent.json":
            return httpx.Response(200, json={"issuer": evil, "jwks_uri": DIRECTORY})
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = HttpsigVerifier(HttpsigConfig(cache_ttl=10, negative_cache_ttl=5),
                               http_client=client)
    _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    down["value"] = True
    clock[0] = 1011  # the directory is down; its stale copy is served
    _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    agent = EgressSigner(seed=generate_seed(), signature_agent=evil)
    now = int(time.time())
    token = pyjwt.encode({"iss": evil, "sub": "x", "iat": now, "exp": now + 600,
                          "dwk": "aauth-agent.json", "cnf": {"jwk": agent.public_jwk}},
                         Ed25519PrivateKey.generate(), algorithm="Ed25519",
                         headers={"typ": "aa-agent+jwt", "kid": "nope"})
    attack = agent.sign_aauth("POST", URL, {"Host": "api.example"}, token=token)
    assert _error(await verifier.verify_detailed("POST", URL, attack)).code == "unknown_key"
    _ok(await verifier.verify_detailed("GET", URL, wba_sign(bot, "GET", URL)))
    await client.aclose()


BASE = ('"@method"', '"@authority"', '"@path"', '"signature-agent"')


@pytest.mark.parametrize("framing", [{"Content-Length": "15"},
                                     {"Transfer-Encoding": "chunked"}])
async def test_a_body_is_seen_without_being_passed(monkeypatch, framing: dict[str, str]) -> None:
    """Review finding: with content-digest required, a request whose body was not
    passed and that sent no Content-Digest counted as bodiless, so nothing was
    required. Content-Length > 0 or Transfer-Encoding now says there is a body."""
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch, money())
    headers = wba_sign(bot, "POST", URL, covered=BASE, headers=framing)
    err = _error(await verifier.verify_detailed("POST", URL, headers))
    assert err.code == "invalid_input" and "content-digest" in err.detail


async def test_a_required_digest_that_cannot_be_checked_is_refused(monkeypatch) -> None:
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch, money())
    body = b'{"item":"mine"}'
    digest = "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"
    headers = wba_sign(bot, "POST", URL, covered=(*BASE, '"content-digest"'),
                       headers={"Content-Digest": digest, "Content-Length": str(len(body))})
    _ok(await verifier.verify_detailed("POST", URL, headers, body))
    err = _error(await verifier.verify_detailed("POST", URL, headers))  # body not passed
    assert err.code == "invalid_signature" and "not passed" in err.detail


async def test_content_length_zero_is_no_body(monkeypatch) -> None:
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch, money())
    headers = wba_sign(bot, "POST", URL, covered=BASE, headers={"Content-Length": "0"})
    _ok(await verifier.verify_detailed("POST", URL, headers))


async def test_a_passed_body_decides_over_the_framing(monkeypatch) -> None:
    """Re-review finding (a regression on e45c347): an empty chunked request whose
    actual body (b"") was passed still counted as having a body because of
    Transfer-Encoding. When the body is passed, the body decides; the framing
    headers count only when it is not."""
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch, money())
    headers = wba_sign(bot, "POST", URL, covered=BASE, headers={"Transfer-Encoding": "chunked"})
    _ok(await verifier.verify_detailed("POST", URL, headers, b""))


async def test_aauth_passed_empty_body_with_chunked_framing(monkeypatch) -> None:
    import jwt as pyjwt

    from regent_httpsig import EgressSigner, generate_seed
    from regent_httpsig.verify import _register_fully_specified_algs

    _register_fully_specified_algs()
    iss = "https://issuer.example"
    ipriv = Ed25519PrivateKey.generate()
    ijwk = {"kty": "OKP", "crv": "Ed25519", "kid": "k", "alg": "Ed25519",
            "x": b64url(ipriv.public_key().public_bytes_raw())}
    docs = {f"{iss}/.well-known/aauth-agent.json": {"issuer": iss, "jwks_uri": f"{iss}/j"},
            f"{iss}/j": {"keys": [ijwk]}}
    agent = EgressSigner(seed=generate_seed(), signature_agent=iss)
    now = int(time.time())
    token = pyjwt.encode({"iss": iss, "sub": "a", "iat": now, "exp": now + 600,
                          "dwk": "aauth-agent.json", "cnf": {"jwk": agent.public_jwk}},
                         ipriv, algorithm="Ed25519", headers={"typ": "aa-agent+jwt", "kid": "k"})
    headers = agent.sign_aauth("POST", URL, {"Host": "api.example",
                                              "Transfer-Encoding": "chunked"}, token=token)
    _ok(await _verifier(docs, monkeypatch).verify_detailed("POST", URL, headers, b""))


async def test_aauth_body_not_passed_is_refused(monkeypatch) -> None:
    """Same rule on the AAuth path: -11 requires the digest to be covered when
    there is a body, and a digest nobody checks binds nothing."""
    import jwt as pyjwt

    from regent_httpsig import EgressSigner, generate_seed
    from regent_httpsig.verify import _register_fully_specified_algs

    _register_fully_specified_algs()
    iss = "https://issuer.example"
    ipriv = Ed25519PrivateKey.generate()
    ijwk = {"kty": "OKP", "crv": "Ed25519", "kid": "k", "alg": "Ed25519",
            "x": b64url(ipriv.public_key().public_bytes_raw())}
    docs = {f"{iss}/.well-known/aauth-agent.json": {"issuer": iss, "jwks_uri": f"{iss}/j"},
            f"{iss}/j": {"keys": [ijwk]}}
    agent = EgressSigner(seed=generate_seed(), signature_agent=iss)
    now = int(time.time())
    token = pyjwt.encode({"iss": iss, "sub": "a", "iat": now, "exp": now + 600,
                          "dwk": "aauth-agent.json", "cnf": {"jwk": agent.public_jwk}},
                         ipriv, algorithm="Ed25519", headers={"typ": "aa-agent+jwt", "kid": "k"})
    body = b'{"sku":"x"}'
    headers = agent.sign_aauth("POST", URL, {"Host": "api.example"}, token=token, body=body)
    verifier = _verifier(docs, monkeypatch)
    _ok(await verifier.verify_detailed("POST", URL, headers, body))
    err = _error(await verifier.verify_detailed("POST", URL, headers))
    assert err.code == "invalid_signature" and "not passed" in err.detail


def _orders_app(verifier: HttpsigVerifier) -> Any:
    from fastapi import FastAPI

    from regent_httpsig.fastapi import RequiredSignatureDep, attach

    app = FastAPI()
    attach(app, verifier)

    @app.get("/v1/orders")
    async def orders(sig: VerifiedSignature = RequiredSignatureDep) -> dict[str, str]:
        return {"agent": sig.agent}

    return app


def test_fastapi_public_origins_keep_another_sites_signature_out(monkeypatch) -> None:
    """Re-review finding (also in 0.7): the FastAPI layer built the verified URL
    from the client's Host header, so a signature made for another site
    (covering @authority = that site) verified here when replayed with that
    site's Host. With public_origins set, the URL comes from this service's own
    origin and any other Host is refused before verification."""
    from fastapi.testclient import TestClient

    bot = Bot()
    config = HttpsigConfig(public_origins=frozenset({"https://api.example"}))
    client = TestClient(_orders_app(_verifier({DIRECTORY: bot.directory()}, monkeypatch,
                                              config)))
    theirs = wba_sign(bot, "GET", "https://other-site.example/v1/orders")
    for host in ("other-site.example", "api.example"):
        r = client.get("/v1/orders", headers={**theirs, "Host": host})
        assert r.status_code == 401, (host, r.text)
    refused = client.get("/v1/orders", headers={**theirs, "Host": "other-site.example"})
    assert "public origin" in refused.json()["detail"]["detail"]
    ours = wba_sign(bot, "GET", "https://api.example/v1/orders")
    # The test client speaks plain http with no X-Forwarded-Proto: the scheme
    # comes from the configured origin, not from the connection.
    r = client.get("/v1/orders", headers={**ours, "Host": "api.example:443"})
    assert r.status_code == 200 and r.json() == {"agent": BOT}


def test_fastapi_without_public_origins_trusts_the_host_header(monkeypatch) -> None:
    """The documented default (unchanged from 0.7): without public_origins the
    URL is rebuilt from Host and X-Forwarded-Proto, so the proxy in front must
    pass only this service's own names."""
    from fastapi.testclient import TestClient

    bot = Bot()
    client = TestClient(_orders_app(_verifier({DIRECTORY: bot.directory()}, monkeypatch)))
    theirs = wba_sign(bot, "GET", "http://other-site.example/v1/orders")
    r = client.get("/v1/orders", headers={**theirs, "Host": "other-site.example"})
    assert r.status_code == 200


def test_fastapi_layer_hands_the_body_over(monkeypatch) -> None:
    """With content-digest required, RequiredSignatureDep reads the body and the
    digest is checked: the same headers with another body are refused."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from regent_httpsig.fastapi import RequiredSignatureDep, attach

    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch, money())
    app = FastAPI()
    attach(app, verifier)

    @app.post("/v1/orders")
    async def orders(sig: VerifiedSignature = RequiredSignatureDep) -> dict[str, str]:
        return {"agent": sig.agent}

    body = b'{"item":"mine"}'
    digest = "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"
    headers = wba_sign(bot, "POST", "http://testserver/v1/orders",
                       covered=('"@method"', '"@authority"', '"@path"', '"signature-agent"',
                                '"content-digest"'),
                       headers={"Content-Digest": digest})
    client = TestClient(app)
    assert client.post("/v1/orders", headers=headers, content=body).json() == {"agent": BOT}
    other = client.post("/v1/orders", headers=headers, content=b'{"item":"theirs"}')
    assert other.status_code == 401
    assert other.headers["Signature-Error"] == "error=invalid_signature"


async def test_egress_signer_meets_the_money_profile(monkeypatch) -> None:
    """The library's own signer covers @method @authority @path signature-agent
    with a 5-minute expiry, so it passes the stricter settings unchanged."""
    signer = EgressSigner(seed=generate_seed(), signature_agent=BOT)
    verifier = _verifier({DIRECTORY: signer.directory()}, monkeypatch, money())
    _ok(await verifier.verify_detailed("GET", URL, signer.sign("GET", URL)))


# ── draft -01 Appendix E.2 vectors (RFC 9421 B.1.4 test key) ─────────────────

RFC_JWK = {"kty": "OKP", "crv": "Ed25519", "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}
RFC_KEYID = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
RFC_DIRECTORY = {"keys": [{**RFC_JWK, "kid": RFC_KEYID}]}
VECTOR_URL = "https://example.com/foo?param=Value&Pet=dog"
VECTOR_DOCS = {"https://signature-agent.test/.well-known/http-message-signatures-directory":
               RFC_DIRECTORY}


async def test_draft01_e21_dictionary_vector(monkeypatch) -> None:
    headers = {
        "Host": "example.com",
        "Signature-Agent": 'sig2="https://signature-agent.test"',
        "Signature-Input": 'sig2=("@authority" "signature-agent";key="sig2")'
                           f';created=1735689600;keyid="{RFC_KEYID}";alg="ed25519"'
                           ";expires=4889289600"
                           ';nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PV'
                           'VLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"',
        "Signature": "sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3z"
                     "QgDMAzjiXtLVfqE00xnABCQ==:",
    }
    _clock(monkeypatch, 1735689600 + 10)
    sig = _ok(await _verifier(VECTOR_DOCS, monkeypatch).verify_detailed("POST", VECTOR_URL,
                                                                         headers))
    assert sig.agent == "https://signature-agent.test" and sig.keyid == RFC_KEYID


async def test_draft01_e22_legacy_string_vector(monkeypatch) -> None:
    headers = {
        "Host": "example.com",
        "Signature-Agent": '"https://signature-agent.test"',
        "Signature-Input": 'sig2=("@authority" "signature-agent")'
                           f';created=1735689600;keyid="{RFC_KEYID}";alg="ed25519"'
                           ";expires=1735693200"
                           ';nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25Mw'
                           'G7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth"',
        "Signature": "sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZ"
                     "Dsi6nJKuHxUi/5Syp3rLWBA==:",
    }
    verifier = _verifier(VECTOR_DOCS, monkeypatch)
    _clock(monkeypatch, 1735689600 + 10)
    _ok(await verifier.verify_detailed("POST", VECTOR_URL, headers))
    _clock(monkeypatch, 1735693200)  # at `expires`
    _error(await verifier.verify_detailed("POST", VECTOR_URL, headers))


# ── issue #2 interop fixtures (CC0, https://marketfauna.com/wba-fixtures/) ───
# Legacy sf-string Signature-Agent, ("@authority" "signature-agent"), 60 s
# validity, signed with the RFC 9421 B.1.4 test key; each case at its own clock.

_FIXTURE_AGENT = '"https://agent.example"'
_FIXTURE_DOCS = {"https://agent.example/.well-known/http-message-signatures-directory":
                 {"keys": [RFC_JWK]}}
_FIXTURE_URL = "https://receiver.example/protected/resource"


def _fixture_input(nonce: str, *, keyid: str = RFC_KEYID, tag: str = "web-bot-auth",
                   created: int = 1790900000) -> str:
    return (f'sig1=("@authority" "signature-agent");alg="ed25519";keyid="{keyid}"'
            f';nonce="{nonce}";tag="{tag}";created={created};expires={created + 60}')


ISSUE2_FIXTURES = [
    # (name, url presented at, Signature-Agent, Signature-Input, Signature, clock, verified)
    ("valid", _FIXTURE_URL, _FIXTURE_AGENT,
     _fixture_input("ESbu1iR/bv5yKm2qCPasDBGi9sfomz7BKJJqLIuv9zrDmCsulZakfvenHrG8qFbHDbmYAI0VANY"
                    "q584jhJo8AA=="),
     "r6Hbi5VqdPMfIsFJ3RDD5tJaKvfJCfVTjx4uZOkoRNUAGxcLtucR+kd1giws7LBMqE4rMS3vfHMd5RNqo+ZjDw==",
     1790900000, True),
    ("tampered-authority", "https://other.example/protected/resource", _FIXTURE_AGENT,
     _fixture_input("rOiMWfBMl8xGmw2KyItfkx1u8wzFXBvI0uzM4CiIcyPTdpVenXe5DAOokNVLfjtl9Knu8YLq+cb"
                    "ojPe3nQDZUw=="),
     "2xuOSGQfksoaUkkFA02dBITag6wvkmlTsl75kSsyXfQwLj5VBdnmLPQPziRsJiASJMSMXHVnUqYEr6C2Su7fAw==",
     1790900000, False),
    ("expired", _FIXTURE_URL, _FIXTURE_AGENT,
     _fixture_input("j6/CS13pu3i7urw2by/B4hSwY1N8heCproANklMN115QX9fmdf2WLGaHFb938pxrI/fHZSQLfqp"
                    "rbl7/U+6qxQ=="),
     "7zPu3mohS6gsVHD454o1yycYLSI0Zu7eBRRgPaX5hcQJCMBqSkWATV3rA1xyb8ruF4WZLILb0J+lSIbJzEl+Bg==",
     1790900061, False),
    ("created-in-future", _FIXTURE_URL, _FIXTURE_AGENT,
     _fixture_input("JHxehamwP+WdS9IhnlPdjEfJZofyRcJCcKcR7V1plPKqYTFa51a1pPJk1jDIIVIKprzHrurIFlC"
                    "16nkretZkmA==", created=1790900600),
     "oa+QI0Nj+5wKylJf1W5YyCaipR66JMjhXKi9Yi21SthBImLmCsTUWXvDgrSVkutYv6sEwnQ35Ary0LU6Vnm3DA==",
     1790900000, False),
    ("unknown-keyid", _FIXTURE_URL, _FIXTURE_AGENT,
     _fixture_input("eFjwGjfUml+0q0418WBaOuEYTzhfuYLiTMaqdCN8B1KwjrVM19d/TA4OQipZGe2Xe47TiuY64pg"
                    "8Pbs/nqOJCw==", keyid="S8I4OaPCvhZqY-5jXMqeK3Is2UEOUNl0XySbWn8Bahk"),
     "3EnAxyh84DBifCLY7yaWhiksYqeIV4cQlADgSUIWujqoOGMIkBYJ6smxFE7Rva2f1gNTSSv5+HetvFwDFp12Cw==",
     1790900000, False),
    ("signature-agent-swapped", _FIXTURE_URL, '"https://impostor.example"',
     _fixture_input("qlg70Q4LhR+hwZthSPBTmx/jLoBbVQrdjM6jesiaXlAxGtcYVp6IHR4LuEaTLJS2OMxFzhCQG3l"
                    "BeAqBCDtyQw=="),
     "k4gpT3tcWS9bvRx6/ChkcMq2/BtnKVV6j8GIoYfAtYhi0xnAKmMz/v4kF9E3CRlVThOwUcElIWyaKSMlNtuhAg==",
     1790900000, False),
    ("wrong-tag", _FIXTURE_URL, _FIXTURE_AGENT,
     _fixture_input("mYRTK+T54v1ST1U+MOtAORErj1NpbrEH17h0o69TuH0bc5gGCn0sbDFRjPiRNL1VIqVtce41GxU"
                    "DPnfgZJ2sxw==", tag="other"),
     "R0ZZT7j4A2CgCBvmDX3FzO0mi/xz9Ka9GliWOB5vWnMnzgRfXtf3uAt1S2AOP6azIXNbALfKpWvWvugRCPEKBQ==",
     1790900000, False),
]


@pytest.mark.parametrize(("name", "url", "agent", "sig_input", "signature", "now", "verified"),
                         ISSUE2_FIXTURES, ids=[f[0] for f in ISSUE2_FIXTURES])
async def test_issue2_fixtures(monkeypatch, name: str, url: str, agent: str, sig_input: str,
                               signature: str, now: int, verified: bool) -> None:
    headers = {"Signature-Agent": agent, "Signature-Input": sig_input,
               "Signature": f"sig1=:{signature}:"}
    _clock(monkeypatch, now)
    result = await _verifier(_FIXTURE_DOCS, monkeypatch).verify_detailed("GET", url, headers)
    assert isinstance(result, VerifiedSignature) is verified, (name, result)


def _static(docs: dict[str, dict[str, Any]]):
    async def fetch(url: str, **_: Any) -> dict[str, Any] | None:
        return docs.get(url)

    return fetch
