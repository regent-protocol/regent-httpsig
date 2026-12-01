"""JWK members: strict base64url, one thumbprint per key.

0.7.x decoded key members with Python's lenient base64 decoder and hashed the
member strings as received, so one Ed25519 key had many spellings (unused
trailing bits, ``=`` padding, the standard alphabet, stray characters) and
each spelling had its own RFC 7638 thumbprint — its own keyid, its own
"agent". Now keys are loaded only from canonical base64url (RFC 7515 §2:
the URL-safe alphabet, no padding; RFC 4648 §3.5: zero pad bits), and the
thumbprint is computed over the canonical re-encoding of the key material.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from regent_httpsig import (
    EgressSigner,
    HttpsigVerifier,
    VerificationError,
    VerifiedSignature,
    generate_seed,
    jwk_thumbprint,
    load_ed25519_jwk,
)
from regent_httpsig.jwk import b64url, b64url_decode_strict
from regent_httpsig.sign import sign_request
from regent_httpsig.verify import _register_fully_specified_algs

B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
BOT = "https://bot.example"
URL = "https://api.example/v1/orders"
ISS = "https://issuer.example"

# RFC 7638 §3.1: the example RSA key and its thumbprint.
RFC7638_JWK = {
    "kty": "RSA",
    "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_B"
         "JECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FD"
         "W2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vM"
         "QFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
    "e": "AQAB",
    "alg": "RS256",
    "kid": "2011-04-29",
}
RFC7638_THUMBPRINT = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


def same_bytes_spellings(x: str) -> list[str]:
    """Other spellings that Python's lenient decoder turns into the same bytes."""
    last = B64URL.index(x[-1])  # 43 characters carry 258 bits: 2 unused in the last one
    out = [x[:-1] + B64URL[(last & ~3) | bits] for bits in range(4) if bits != (last & 3)]
    out.append(x + "=")
    if "-" in x or "_" in x:
        out.append(x.replace("-", "+").replace("_", "/"))
    return out


def garbled_spellings(x: str) -> list[str]:
    """Spellings with characters outside any base64 alphabet (0.7.x dropped them)."""
    return [x[:10] + "\n" + x[10:] + "===", x[:20] + "!!!!" + x[20:]]


def _signer() -> EgressSigner:
    return EgressSigner(seed=generate_seed(), signature_agent=BOT)


def test_rfc7638_example_thumbprint() -> None:
    assert jwk_thumbprint(RFC7638_JWK) == RFC7638_THUMBPRINT
    padded = {**RFC7638_JWK, "n": RFC7638_JWK["n"] + "=", "e": "AQAB="}
    assert jwk_thumbprint(padded) == RFC7638_THUMBPRINT  # canonical re-encoding


def test_one_key_one_thumbprint_whatever_the_spelling() -> None:
    """The security review's case: 0.7.x gave 8 keyids for one key."""
    jwk = {k: _signer().public_jwk[k] for k in ("kty", "crv", "x")}
    canonical = jwk_thumbprint(jwk)
    for x in same_bytes_spellings(jwk["x"]):
        assert jwk_thumbprint({**jwk, "x": x}) == canonical, x
    for x in garbled_spellings(jwk["x"]):
        with pytest.raises(ValueError):
            jwk_thumbprint({**jwk, "x": x})


def test_keys_load_only_from_canonical_base64url() -> None:
    jwk = {k: _signer().public_jwk[k] for k in ("kty", "crv", "x")}
    raw = load_ed25519_jwk(jwk).public_bytes_raw()
    for x in [*same_bytes_spellings(jwk["x"]), *garbled_spellings(jwk["x"])]:
        with pytest.raises(ValueError):
            load_ed25519_jwk({**jwk, "x": x})
    with pytest.raises(ValueError):  # 31 bytes: canonical, but not an Ed25519 key
        load_ed25519_jwk({**jwk, "x": b64url(raw[:31])})


@pytest.mark.parametrize(("value", "size", "ok"), [
    ("AQAB", None, True),
    ("AQAB", 3, True),
    ("AQAB", 4, False),         # exact length
    ("AQAB=", None, False),     # padding
    ("AQA", None, True),
    ("AQB", None, False),       # non-zero unused bits: the same 2 bytes are "AQA"
    ("+/8", None, False),       # standard alphabet
    ("A", None, False),         # impossible length
    ("", None, True),
])
def test_strict_decoder(value: str, size: int | None, ok: bool) -> None:
    if ok:
        assert b64url(b64url_decode_strict(value, size=size)) == value
    else:
        with pytest.raises(ValueError):
            b64url_decode_strict(value, size=size)


async def test_web_bot_auth_directory_with_a_respelled_key_is_refused(monkeypatch) -> None:
    """0.7.x: the same key, respelled in a directory, verified under a new keyid
    (a "revoked" key became a brand-new agent). The real directories checked on
    1 December 2026 (chatgpt.com, Cloudflare's research demo) are canonical, so
    no leniency is kept for directories."""
    signer = _signer()
    alt_x = same_bytes_spellings(signer.public_jwk["x"])[0]
    alt = {"kty": "OKP", "crv": "Ed25519", "x": alt_x}
    # The keyid 0.7.x computed for that spelling: a hash of the member as received.
    as_received = json.dumps(alt, separators=(",", ":"), sort_keys=True).encode()
    old_keyid = b64url(hashlib.sha256(as_received).digest())
    assert old_keyid != signer.keyid
    verifier = HttpsigVerifier()

    async def fetch(url: str) -> dict[str, Any] | None:
        return {"keys": [{**alt, "kid": old_keyid}]}

    monkeypatch.setattr(verifier, "_fetch_json", fetch)
    for keyid in (old_keyid, signer.keyid):
        headers = wba_sign_as(signer, keyid)
        result = await verifier.verify_detailed("GET", URL, headers)
        assert isinstance(result, VerificationError), (keyid, result)


async def test_directory_key_selected_by_kid_label_reports_the_thumbprint(monkeypatch) -> None:
    """Google-Agent's directory (fetched 1 December 2026) labels its keys with
    short kids ("mhxuPw"), not thumbprints. -01 §5.5 has verifiers match keyid
    against kid; a signer using the label as keyid must verify, and keyid is
    still reported as the thumbprint. A thumbprint match wins over a kid."""
    signer, other = _signer(), _signer()
    directory = {"keys": [{**signer.public_jwk, "kid": "mhxuPw"},
                          {**other.public_jwk, "kid": signer.keyid}]}  # a kid that lies
    verifier = HttpsigVerifier()

    async def fetch(url: str) -> dict[str, Any] | None:
        return directory

    monkeypatch.setattr(verifier, "_fetch_json", fetch)
    for keyid in ("mhxuPw", signer.keyid):
        sig = await verifier.verify_detailed("GET", URL, wba_sign_as(signer, keyid))
        assert isinstance(sig, VerifiedSignature) and sig.keyid == signer.keyid, (keyid, sig)


def wba_sign_as(signer: EgressSigner, keyid: str) -> dict[str, str]:
    """EgressSigner's Web Bot Auth signature, but under a chosen keyid."""
    from datetime import datetime, timedelta

    from http_message_signatures import HTTPMessageSigner

    from regent_httpsig.sfv import ED25519, Message
    from regent_httpsig.sign import _Resolver

    message = Message("GET", URL, {"Signature-Agent": f'"{BOT}"'})
    now = datetime.now()
    HTTPMessageSigner(signature_algorithm=ED25519, key_resolver=_Resolver(signer._key)).sign(
        message, key_id=keyid, label="sig1", tag="web-bot-auth", created=now,
        expires=now + timedelta(minutes=5),
        covered_component_ids=("@method", "@authority", "@path", "signature-agent"))
    return dict(message.headers)


def _issuer() -> tuple[Ed25519PrivateKey, dict[str, dict[str, Any]]]:
    priv = Ed25519PrivateKey.generate()
    jwk = {"kty": "OKP", "crv": "Ed25519", "kid": "iss-1", "alg": "Ed25519",
           "x": b64url(priv.public_key().public_bytes_raw())}
    return priv, {f"{ISS}/.well-known/aauth-agent.json": {"issuer": ISS, "jwks_uri": f"{ISS}/j"},
                  f"{ISS}/j": {"keys": [jwk]}}


def _token(priv: Ed25519PrivateKey, cnf: dict[str, Any]) -> str:
    _register_fully_specified_algs()
    now = int(time.time())
    return pyjwt.encode({"iss": ISS, "sub": "agent-42", "iat": now, "exp": now + 600,
                         "dwk": "aauth-agent.json", "cnf": {"jwk": cnf}},
                        priv, algorithm="Ed25519", headers={"typ": "aa-agent+jwt", "kid": "iss-1"})


def _verifier(docs: dict[str, dict[str, Any]], monkeypatch) -> HttpsigVerifier:
    verifier = HttpsigVerifier()

    async def fetch(url: str) -> dict[str, Any] | None:
        return docs.get(url)

    monkeypatch.setattr(verifier, "_fetch_json", fetch)
    return verifier


async def test_aauth_token_per_spelling_is_refused(monkeypatch) -> None:
    """0.7.x: one private key, a token per spelling of cnf.jwk.x, four
    registrable identities. Now only the canonical spelling verifies."""
    issuer_priv, docs = _issuer()
    agent = _signer()
    verifier = _verifier(docs, monkeypatch)
    canonical = agent.sign_aauth("POST", URL, {"Host": "api.example"},
                                 token=_token(issuer_priv, agent.public_jwk))
    sig = await verifier.verify_detailed("POST", URL, canonical)
    assert isinstance(sig, VerifiedSignature) and sig.keyid == agent.keyid
    for x in same_bytes_spellings(agent.public_jwk["x"])[:3]:
        token = _token(issuer_priv, {**agent.public_jwk, "x": x})
        headers = agent.sign_aauth("POST", URL, {"Host": "api.example"}, token=token)
        err = await verifier.verify_detailed("POST", URL, headers)
        assert isinstance(err, VerificationError) and err.code == "invalid_key", (x, err)


async def test_aauth_ec_key_members_are_strict_too(monkeypatch) -> None:
    issuer_priv, docs = _issuer()
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    nums = ec_priv.public_key().public_numbers()
    cnf = {"kty": "EC", "crv": "P-256", "alg": "ES256",
           "x": b64url(nums.x.to_bytes(32, "big")), "y": b64url(nums.y.to_bytes(32, "big"))}
    verifier = _verifier(docs, monkeypatch)
    for key, expect_ok in ((cnf, True), ({**cnf, "y": cnf["y"] + "="}, False)):
        token = _token(issuer_priv, key)
        headers = sign_request(ec_priv, "POST", URL,
                               {"Host": "api.example", "Signature-Key": f'sig=jwt;jwt="{token}"'},
                               covered=("@method", "@authority", "@path", "signature-key"))
        result = await verifier.verify_detailed("POST", URL, headers)
        if expect_ok:
            assert isinstance(result, VerifiedSignature) and result.keyid == jwk_thumbprint(cnf)
        else:
            assert isinstance(result, VerificationError) and result.code == "invalid_key"
