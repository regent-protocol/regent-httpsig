"""JWK helpers — RFC 7638 thumbprints (RFC 8037 A.3 for Ed25519) and key loading.

Key material is read only from canonical base64url (RFC 7515 §2: the URL-safe
alphabet, no padding; RFC 4648 §3.5: the unused bits of the last character are
zero) of the exact length the key type needs. A lenient decoder lets one key
be written many ways, and a thumbprint over the member as written then gives
that one key many keyids. The thumbprint is therefore computed over the
canonical re-encoding of the key material, so every spelling of the same
bytes has the same thumbprint, and loading refuses all but the canonical one.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

__all__ = [
    "b64url",
    "b64url_decode",
    "b64url_decode_strict",
    "check_jwk_members",
    "jwk_thumbprint",
    "load_ed25519_jwk",
]

_B64URL = re.compile(r"[A-Za-z0-9_-]*")
_ANY_B64_SPELLING = re.compile(r"[A-Za-z0-9_+/-]*=*")
_REQUIRED_BY_KTY = {  # RFC 7638 §3.2, RFC 8037 §2
    "OKP": ("crv", "kty", "x"),
    "EC": ("crv", "kty", "x", "y"),
    "RSA": ("e", "kty", "n"),
}
_KEY_MATERIAL = {"OKP": ("x",), "EC": ("x", "y"), "RSA": ("e", "n")}
_OKP_SIZES = {"Ed25519": 32, "Ed448": 57, "X25519": 32, "X448": 56}
_EC_SIZES = {"P-256": 32, "P-384": 48, "P-521": 66}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(data: str) -> bytes:
    """Lenient decoding, for this library's own secrets (seeds). Never use it on
    key material that came from someone else: see :func:`b64url_decode_strict`."""
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def b64url_decode_strict(data: Any, *, size: int | None = None) -> bytes:
    """Decode canonical base64url only: the URL-safe alphabet, no padding, zero
    pad bits (re-encoding gives back exactly ``data``), and ``size`` bytes if
    given. Anything else raises :class:`ValueError`."""
    if not isinstance(data, str) or not _B64URL.fullmatch(data) or len(data) % 4 == 1:
        raise ValueError("not base64url (URL-safe alphabet, no padding)")
    raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    if b64url(raw) != data:
        raise ValueError("non-canonical base64url (unused bits must be zero)")
    if size is not None and len(raw) != size:
        raise ValueError(f"expected {size} bytes, got {len(raw)}")
    return raw


def _canonical(value: Any) -> str:
    """The canonical base64url of whatever bytes ``value`` spells (padding, the
    standard alphabet and non-zero unused bits are tolerated here, and only
    here); characters outside both alphabets raise."""
    if not isinstance(value, str) or not _ANY_B64_SPELLING.fullmatch(value):
        raise ValueError("key member is not base64url")
    body = value.rstrip("=").replace("+", "-").replace("/", "_")
    if len(body) % 4 == 1:
        raise ValueError("key member has an impossible base64url length")
    return b64url(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _canonical_uint(value: Any) -> str:
    """An RSA integer member (``n``, ``e``) in its minimum octets (RFC 7518
    §6.3.1): leading zero octets spell the same integer, so they are dropped."""
    raw = b64url_decode(_canonical(value))
    return b64url(raw.lstrip(b"\x00") or b"\x00")


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 JWK thumbprint (RFC 8037 A.3 for OKP): sha256 over the canonical
    JSON of the required members, base64url without padding. Key material
    (OKP ``x``, EC ``x``/``y``, RSA ``n``/``e``) enters as its canonical
    re-encoding — for RSA the integer in its minimum octets — so one key has
    one thumbprint however its JWK spells it.

    This is the keyid form Web Bot Auth uses — e.g. the RFC test key's thumbprint
    is ``poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U``."""
    kty = str(jwk.get("kty", ""))
    members = _REQUIRED_BY_KTY.get(kty)
    if not members:
        raise ValueError(f"unsupported kty {jwk.get('kty')!r}")
    values = {m: jwk[m] for m in members}
    for m in _KEY_MATERIAL[kty]:
        values[m] = _canonical_uint(values[m]) if kty == "RSA" else _canonical(values[m])
    canonical = json.dumps(values, separators=(",", ":"), sort_keys=True)
    return b64url(hashlib.sha256(canonical.encode()).digest())


def check_jwk_members(jwk: dict[str, Any]) -> None:
    """Raise :class:`ValueError` unless every key-material member is canonical
    base64url of the right size: OKP ``x`` and EC ``x``/``y`` exactly the
    curve's size, RSA ``n``/``e`` in the minimum number of octets (RFC 7518
    §6.3.1)."""
    kty, crv = jwk.get("kty"), jwk.get("crv")
    if kty == "OKP":
        b64url_decode_strict(jwk.get("x"), size=_OKP_SIZES.get(str(crv)))
    elif kty == "EC":
        size = _EC_SIZES.get(str(crv))
        b64url_decode_strict(jwk.get("x"), size=size)
        b64url_decode_strict(jwk.get("y"), size=size)
    elif kty == "RSA":
        for m in ("n", "e"):
            raw = b64url_decode_strict(jwk.get(m))
            if not raw or raw[0] == 0:
                raise ValueError(f"RSA {m} is empty or not in minimal octets")
    else:
        raise ValueError(f"unsupported kty {kty!r}")


def load_ed25519_jwk(jwk: dict[str, Any]) -> Ed25519PublicKey:
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or "x" not in jwk:
        raise ValueError("only OKP/Ed25519 JWKs are supported")
    return Ed25519PublicKey.from_public_bytes(b64url_decode_strict(jwk["x"], size=32))
