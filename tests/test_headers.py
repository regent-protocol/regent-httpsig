"""One header name, one value: both readers must see the same thing.

Review finding: the verifier's own checks took the FIRST case-insensitive
match of a header, the upstream RFC 9421 verifier the LAST. A case-preserving
mapping (a request carrying both ``Signature-Input`` and ``signature-input``)
let the checks read one value while the math verified another: an expired
signature was accepted, required components were bypassed, and a victim's
signature was attributed to another origin. The AAuth path had the same hole.

Now the mapping is normalised once, before either reader sees it, and a header
the verification depends on that arrives under two spellings is refused.
"""

from __future__ import annotations

import time
from typing import Any

import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from regent_httpsig import (
    EgressSigner,
    HttpsigConfig,
    VerificationError,
    VerifiedSignature,
    generate_seed,
)
from regent_httpsig.jwk import b64url
from regent_httpsig.verify import _register_fully_specified_algs
from test_web_bot_auth import BOT, DIRECTORY, URL, Bot, _verifier, wba_sign

ATTACKER = "https://attacker.example"


def _refused(result: Any) -> VerificationError:
    assert isinstance(result, VerificationError), result
    assert "two spellings" in result.detail, result
    return result


async def test_an_expired_signature_is_not_revived_by_a_second_spelling(monkeypatch) -> None:
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    now = int(time.time())
    captured = wba_sign(bot, "GET", URL, created=now - 7200, expires=now - 7140)
    assert isinstance(await verifier.verify_detailed("GET", URL, captured), VerificationError)
    fake = (f'sig1=("@authority" "signature-agent");created={now};expires={now + 60}'
            f';keyid="{bot.keyid}";tag="web-bot-auth"')
    forged = {"Signature-Agent": f'"{BOT}"', "Signature-Input": fake,
              "signature-input": captured["Signature-Input"],
              "Signature": captured["Signature"]}
    _refused(await verifier.verify_detailed("GET", URL, forged))


async def test_required_components_are_not_bypassed_by_a_second_spelling(monkeypatch) -> None:
    bot = Bot()
    strict = HttpsigConfig(wba_required_components=("@method", "@authority", "@path",
                                                    "signature-agent"))
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch, strict)
    now = int(time.time())
    elsewhere = wba_sign(bot, "GET", "https://other-site.example/x",
                         covered=('"signature-agent"',), created=now, expires=now + 60)
    fake = (f'sig1=("@method" "@authority" "@path" "signature-agent");created={now}'
            f';expires={now + 60};keyid="{bot.keyid}";tag="web-bot-auth"')
    forged = {"Signature-Agent": f'"{BOT}"', "Signature-Input": fake,
              "signature-input": elsewhere["Signature-Input"],
              "Signature": elsewhere["Signature"]}
    _refused(await verifier.verify_detailed("POST", URL, forged))


async def test_a_victims_signature_is_not_attributed_to_another_origin(monkeypatch) -> None:
    victim = Bot()
    docs = {DIRECTORY: victim.directory(),
            f"{ATTACKER}/.well-known/http-message-signatures-directory": {"keys": [victim.jwk]}}
    verifier = _verifier(docs, monkeypatch)
    captured = wba_sign(victim, "GET", URL)
    forged = {"Signature-Agent": f'"{ATTACKER}"', "signature-agent": captured["Signature-Agent"],
              "Signature-Input": captured["Signature-Input"],
              "Signature": captured["Signature"]}
    _refused(await verifier.verify_detailed("GET", URL, forged))


async def test_a_covered_field_under_two_spellings_is_refused(monkeypatch) -> None:
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    headers = wba_sign(bot, "GET", URL, headers={"X-Intent": "browse"},
                       covered=('"@authority"', '"signature-agent"', '"x-intent"'))
    assert isinstance(await verifier.verify_detailed("GET", URL, headers), VerifiedSignature)
    _refused(await verifier.verify_detailed("GET", URL, {**headers, "x-intent": "buy"}))


async def test_an_unrelated_header_under_two_spellings_does_not_matter(monkeypatch) -> None:
    bot = Bot()
    verifier = _verifier({DIRECTORY: bot.directory()}, monkeypatch)
    headers = {**wba_sign(bot, "GET", URL), "X-Trace": "a", "x-trace": "b"}
    assert isinstance(await verifier.verify_detailed("GET", URL, headers), VerifiedSignature)


async def test_aauth_path_has_one_reader_too(monkeypatch) -> None:
    """The same hole on the AAuth path since 0.7.0: a stale signature (outside
    the 60-second window) passed with a fresh Signature-Input beside it."""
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
    stale = agent.sign_aauth("POST", URL, {"Host": "api.example"}, token=token,
                             created=now - 3600)
    verifier = _verifier(docs, monkeypatch)
    assert isinstance(await verifier.verify_detailed("POST", URL, stale), VerificationError)
    fake = f'sig=("@method" "@authority" "@path" "signature-key");created={now}'
    forged = {**stale, "Signature-Input": fake, "signature-input": stale["Signature-Input"]}
    _refused(await verifier.verify_detailed("POST", URL, forged))
    # verify_server() reads through the same normalisation.
    _refused(await verifier.verify_server("POST", URL, forged))
