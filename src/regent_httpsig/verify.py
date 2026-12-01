"""Inbound agent-identity verification — RFC 9421 HTTP Message Signatures.

Two schemes are accepted side by side (both ride the same ``Signature`` /
``Signature-Input`` headers; the difference is where the public key comes from):

- **Web Bot Auth** (draft-ietf-webbotauth-httpsig-protocol-01): the agent
  signs with ``tag="web-bot-auth"`` and names, in ``Signature-Agent``, where
  its Ed25519 JWK Set is published. Both wire forms of ``Signature-Agent`` are
  accepted: the sf-dictionary (a member covered with ``;key=``) and the legacy
  bare sf-string OpenAI's Cloud browser sends. A bare origin
  (``"https://chatgpt.com"``) resolves to
  ``{origin}/.well-known/http-message-signatures-directory`` as in every draft
  before -01; any other URL is fetched directly as the JWK Set (-01 §5.5).
  The signature must cover ``@authority`` (or ``@target-uri``) and the member
  it is attributed to, and carry ``expires`` (-01 §5.2); ``expires`` has no
  grace.
- **AAuth** (draft-hardt-oauth-aauth-protocol-11): the agent carries a JWT in
  the ``Signature-Key`` header under the ``jwt`` scheme — an agent token
  (``typ: aa-agent+jwt``), a person token (``aa-person+jwt``) or an auth token
  (``aa-auth+jwt``, the budget carrier). The issuer's JWKS, discovered through
  ``{iss}/.well-known/{dwk}``, verifies the token; the token's ``cnf.jwk``
  verifies the request signature (proof of possession). Servers (a PS or AS
  calling a resource's usage or revocation endpoint) sign under the ``jwks_uri``
  scheme with ``id``, ``dwk`` and ``kid``; :meth:`HttpsigVerifier.verify` accepts
  that scheme only from a server pinned in ``trusted_ps``. Requires the
  ``[aauth]`` extra.

``VerifiedSignature.keyid`` is always the RFC 7638 thumbprint of the key that
verified the signature. It is an identity only together with ``scheme``.

Failures are typed, not silent: :meth:`HttpsigVerifier.verify_detailed` returns
a :class:`VerificationError` carrying the ``Signature-Error`` code of
draft-hardt-httpbis-signature-key (``invalid_signature``, ``clock_skew``,
``expired_jwt``, ``revoked_jwt``, ``unsupported_scheme``, …) exactly as -11
§11.3.4 assigns them, so a resource can answer ``401`` with the header the
agent needs. :meth:`HttpsigVerifier.verify` keeps the old ``None``-on-failure
contract for callers that only want a yes or no.

Directory fetches are SSRF-guarded (https-only, public-IP-only, size-capped,
no redirects) and cached per verifier instance.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from http_message_signatures import HTTPMessageVerifier  # type: ignore[attr-defined]

from regent_httpsig.config import HttpsigConfig
from regent_httpsig.jwk import b64url, check_jwk_members, jwk_thumbprint, load_ed25519_jwk
from regent_httpsig.netguard import NotPublicURL, assert_public_url
from regent_httpsig.replay import ReplayGuard, ReplayGuardFull
from regent_httpsig.sfv import (
    ED25519,
    DictKeyComponentResolver,
    Message,
    StaticKeyResolver,
    parse_covered_components,
    parse_signature_input,
    parse_signature_key,
    signature_agent_member,
)

__all__ = [
    "AAUTH_ACCEPT_ALGS",
    "AAUTH_ACCEPT_SCHEMES",
    "HttpsigVerifier",
    "VerificationError",
    "VerifiedSignature",
    "WBA_TAG",
]

logger = logging.getLogger("regent_httpsig")

WBA_TAG = "web-bot-auth"
WBA_DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"
# Web Bot Auth: how far `created` may be ahead of our clock (the upstream
# library's tolerance, kept). `expires` gets none.
WBA_CLOCK_SKEW_SECONDS = 5
# Components @target-uri contains, so covering it covers them (-01 §5.2).
_TARGET_URI_PARTS = frozenset({"@scheme", "@authority", "@path", "@query"})
_BODY_COMPONENTS = ("content-digest", "content-type")
AAUTH_METADATA_PATH = "/.well-known/aauth-agent.json"
AAUTH_PERSON_METADATA_PATH = "/.well-known/aauth-person.json"
AAUTH_JWT_TYP = "aa-agent+jwt"
AAUTH_PERSON_TYP = "aa-person+jwt"
AAUTH_AUTH_TYP = "aa-auth+jwt"  # PS/AS-issued auth tokens — the budget carrier
# The well-known documents a server may sign under (§11.3.2).
SERVER_DWKS = ("aauth-person.json", "aauth-access.json", "aauth-agent.json", "aauth-resource.json")
# -11 §11.5.2: person and auth tokens live at most one hour. No tolerance.
PERSON_TOKEN_MAX_LIFETIME = 3600
# What this verifier accepts, as advertised on Signature-Error responses.
AAUTH_ACCEPT_SCHEMES: tuple[str, ...] = ("jwt", "jwks_uri")
AAUTH_ACCEPT_ALGS: tuple[str, ...] = ("Ed25519", "ES256", "RS256")

# JOSE alg → (RFC 9421 signature algorithm, key type, curve)
_ALG_TABLE: dict[str, tuple[str, str, str | None]] = {
    "Ed25519": ("ED25519", "OKP", "Ed25519"),
    "ES256": ("ECDSA_P256_SHA256", "EC", "P-256"),
    "RS256": ("RSA_V1_5_SHA256", "RSA", None),
}

RevocationCheck = Callable[[str, str], Awaitable[bool]]


def _now() -> int:
    """The verifier's clock in whole seconds — the one place time is read, so
    every `created`/`expires`/`exp` decision uses the same instant."""
    return int(time.time())


def _monotonic() -> float:
    """The directory cache's clock (one place, so its expiry can be tested)."""
    return time.monotonic()


def _covers(covered: list[str], component: str, *, target_uri: bool = False) -> bool:
    if component in covered:
        return True
    return target_uri and component in _TARGET_URI_PARTS and "@target-uri" in covered


def _split_agent_url(value: str) -> tuple[str, str, str] | None:
    """A ``Signature-Agent`` URL → ``(scheme, fetch URL, identifier)``, or None
    when it is not an absolute http(s) URL with a host and no userinfo.

    A bare origin (empty path or ``/``) and the well-known directory URL itself
    both resolve to ``{origin}/.well-known/http-message-signatures-directory``
    and are identified by the origin — what every Web Bot Auth signer sends
    today, and the identifier 0.7 reported. Any other URL is the JWK Set itself
    (-01 §5.5), identified by the URL without its query. Identifiers are
    normalized as -01 §5.5 asks (RFC 3986 §6.2.2 and §6.2.3: scheme and host
    lowercase, default port dropped, percent-encoded unreserved characters
    decoded and other escapes uppercased, dot segments removed) so one key set
    is not reported under several spellings; the normalized URL is fetched."""
    try:
        parts = urlsplit(value.strip())
        scheme = parts.scheme.lower()
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return None
    if scheme not in ("https", "http") or not host or "@" in parts.netloc:
        return None
    default = 443 if scheme == "https" else 80
    hostport = f"[{host}]" if ":" in host else host
    if port is not None and port != default:
        hostport += f":{port}"
    origin = f"{scheme}://{hostport}"
    path = _normalize_path(parts.path)
    if path in ("", "/", WBA_DIRECTORY_PATH):
        return scheme, origin + WBA_DIRECTORY_PATH, origin
    fetch = origin + path + (f"?{parts.query}" if parts.query else "")
    return scheme, fetch, origin + path


_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_PERCENT = re.compile(r"%([0-9A-Fa-f]{2})")


def _normalize_path(path: str) -> str:
    """RFC 3986 §6.2.2 for a path: percent-encoding (unreserved characters
    decoded, other escapes in uppercase hex), then §5.2.4 dot-segment removal."""
    def escape(match: re.Match[str]) -> str:
        char = chr(int(match.group(1), 16))
        return char if char in _UNRESERVED else "%" + match.group(1).upper()

    path = _PERCENT.sub(escape, path)
    if not path.startswith("/"):
        return path
    segments = path.split("/")[1:]
    out: list[str] = []
    for i, segment in enumerate(segments):
        last = i == len(segments) - 1
        if segment in (".", ".."):
            if segment == ".." and out:
                out.pop()
            if last:
                out.append("")
            continue
        out.append(segment)
    return "/" + "/".join(out)


def _register_fully_specified_algs() -> None:
    """Register 'Ed25519' (RFC 9864 fully-specified) with PyJWT — same math as
    the polymorphic 'EdDSA', which AAuth -11 forbids implementations to accept."""
    import contextlib

    import jwt as pyjwt
    from jwt.algorithms import OKPAlgorithm

    with contextlib.suppress(ValueError):  # already registered = fine
        pyjwt.register_algorithm("Ed25519", OKPAlgorithm())


@dataclass
class VerifiedSignature:
    """A successfully verified inbound signature."""

    scheme: str  # "web-bot-auth" | "aauth" | "aauth-person" | "aauth-auth" | "aauth-server"
    agent: str  # WBA: Signature-Agent origin; AAuth: the token issuer / the server id
    # RFC 7638 / RFC 8037 A.3 thumbprint of the key that verified the signature,
    # in every scheme. It names a key, not who holds it: treat it as an identity
    # only together with `scheme` (and `agent`) — a Web Bot Auth key, an AAuth
    # cnf key and a server key are different things even when one party holds all.
    keyid: str
    trusted: bool  # agent/issuer is on the configured trust list
    sub: str | None = None  # AAuth agent id (token `sub`)
    label: str = ""
    # AAuth: token claims (redacted). Web Bot Auth: "directory" (the URL the key
    # was fetched from, query included) and "jwk" (the key, RFC 7638 members).
    claims: dict[str, Any] = field(default_factory=dict)

    def context(self) -> dict[str, Any]:
        """A flat dict suitable for logging / policy engines / audit trails."""
        out: dict[str, Any] = {
            "signed_agent": True,
            "signature_scheme": self.scheme,
            "signature_agent": self.agent,
            "signature_keyid": self.keyid,
            "signature_trusted": self.trusted,
        }
        if self.sub:
            out["signature_sub"] = self.sub
        return out


@dataclass
class VerificationError:
    """Why a signed request was refused — the ``Signature-Error`` vocabulary of
    draft-hardt-httpbis-signature-key, assigned as AAuth -11 §11.3.4 assigns it.
    ``headers()`` is what a 401 carries; ``problem()`` is the RFC 9457 body."""

    code: str
    detail: str = ""
    accept_schemes: tuple[str, ...] = ()
    accept_algs: tuple[str, ...] = ()
    required_input: tuple[str, ...] = ()
    token_typ: str | None = None  # the AAuth token typ, once known (jwt scheme only)

    def headers(self) -> dict[str, str]:
        value = f"error={self.code}"
        if self.required_input:
            inner = " ".join(f'"{c}"' for c in self.required_input)
            value += f", required_input=({inner})"
        out = {"Signature-Error": value}
        if self.accept_schemes:
            out["Accept-Signature-Scheme"] = ", ".join(self.accept_schemes)
        if self.accept_algs:
            out["Accept-Signature-Alg"] = ", ".join(self.accept_algs)
        return out

    def problem(self, status: int = 401) -> dict[str, Any]:
        return {
            "type": f"urn:ietf:params:sig-error:{self.code}",
            "title": self.code.replace("_", " "),
            "status": status,
            "detail": self.detail or self.code,
            "error": self.code,
        }


class _KeyidOptionalParams(dict):  # type: ignore[type-arg]
    """RFC 9421 makes ``keyid`` OPTIONAL, but the upstream verifier reads
    ``params["keyid"]`` unconditionally. On the AAuth path the key comes from
    the Signature-Key header, so conforming signers omit keyid (§11.3.3.2).
    Returning None for a missing keyid routes resolution to our
    StaticKeyResolver default WITHOUT adding the key to the params — iteration
    is unchanged, so the reconstructed signature base stays byte-identical."""

    def __getitem__(self, key: str) -> Any:
        if key == "keyid" and key not in self:
            return None
        return super().__getitem__(key)


class _KeyidOptionalVerifier(HTTPMessageVerifier):
    def validate_created_and_expires(self, sig_input: Any, max_age: Any = None) -> None:
        """No-op: `created` and `expires` were judged in ``_check_signature_input``
        (the -11 window on the AAuth path, the -01 rules on the Web Bot Auth
        path) with the drafts' own error codes. The upstream rule — 5 seconds
        of skew applied to `expires` too — must not pre-empt or loosen them."""

    def _verify_one(self, *, label: Any, sig_input: Any, signature: Any,
                    message: Any, max_age: Any) -> Any:
        if "keyid" not in sig_input.params:
            sig_input.params = _KeyidOptionalParams(sig_input.params)
        return super()._verify_one(  # type: ignore[no-untyped-call]
            label=label, sig_input=sig_input, signature=signature,
            message=message, max_age=max_age,
        )


def _partition(url: str) -> str:
    """The replay guard's partition: the host alone — the ASCII host httpx
    actually connects to (IDNA 2008, as httpx encodes it), lowercase, trailing
    dot stripped; scheme and port ignored, so one host does not become several
    partitions by serving on several ports or spellings. Python's own ``idna``
    codec (IDNA 2003) is not used: it folds ß into ss and so merges hosts
    httpx keeps apart."""
    try:
        host = httpx.URL(url.strip()).raw_host.decode("ascii")
    except Exception:  # noqa: BLE001 — not a URL httpx would connect to
        try:
            host = urlsplit(url.strip()).hostname or ""
        except ValueError:
            host = ""
    return host.rstrip(".").lower() or url


def _keys_from_jwks(doc: dict[str, Any]) -> dict[str, Ed25519PublicKey]:
    keys: dict[str, Ed25519PublicKey] = {}
    for jwk in list(doc.get("keys") or [])[:10]:
        try:
            keys[jwk_thumbprint(jwk)] = load_ed25519_jwk(jwk)
        except Exception:  # noqa: BLE001 — skip non-Ed25519 / malformed keys
            continue
    return keys


def _wba_select(doc: dict[str, Any], keyid: str) -> tuple[str, Ed25519PublicKey] | None:
    """The directory key a Web Bot Auth ``keyid`` names → ``(thumbprint, key)``.

    -01 §5.2 makes keyid the key's thumbprint, and §5.5 has the verifier match
    it against ``kid``, which at the well-known URI MUST be that thumbprint.
    Deployed directories do not all follow that (Google-Agent's kids are short
    labels), so a thumbprint match comes first and a ``kid`` match second. The
    lookup stays within this one directory, and the thumbprint — never the
    label — is what the caller reports."""
    keys = _keys_from_jwks(doc)
    if keyid in keys:
        return keyid, keys[keyid]
    for jwk in list(doc.get("keys") or [])[:10]:
        if isinstance(jwk, dict) and jwk.get("kid") == keyid:
            try:
                thumbprint = jwk_thumbprint(jwk)
            except Exception:  # noqa: BLE001
                return None
            return (thumbprint, keys[thumbprint]) if thumbprint in keys else None
    return None


class _Refused(Exception):
    """Internal: carries a VerificationError out of the AAuth path."""

    def __init__(self, error: VerificationError) -> None:
        super().__init__(error.code)
        self.error = error


def _refuse(code: str, detail: str = "", **extra: Any) -> _Refused:
    return _Refused(VerificationError(code, detail, **extra))


def _load_public_key(jwk: dict[str, Any]) -> tuple[Any, Any]:
    """Return ``(public key object, http_message_signatures algorithm)`` for a JWK
    whose ``alg`` is fully specified. Raises _Refused with the -11 code."""
    from http_message_signatures import algorithms as hms_algs

    alg = jwk.get("alg")
    if not isinstance(alg, str) or alg not in _ALG_TABLE:
        raise _refuse("unsupported_algorithm",
                      f"key alg {alg!r} is absent, polymorphic or not implemented",
                      accept_algs=AAUTH_ACCEPT_ALGS)
    hms_name, kty, crv = _ALG_TABLE[alg]
    if jwk.get("kty") != kty or (crv is not None and jwk.get("crv") != crv):
        raise _refuse("invalid_key", f"key type disagrees with alg {alg}")
    try:
        check_jwk_members(jwk)  # canonical base64url only: one key, one keyid
        if alg == "Ed25519":
            key: Any = load_ed25519_jwk(jwk)
        else:
            import jwt as pyjwt

            key = pyjwt.PyJWK({k: v for k, v in jwk.items() if k != "alg"}).key
    except Exception as exc:  # noqa: BLE001
        raise _refuse("invalid_key", f"cannot parse key: {str(exc)[:80]}") from exc
    return key, getattr(hms_algs, hms_name)


class HttpsigVerifier:
    """Verify RFC 9421-signed agent requests (Web Bot Auth + AAuth).

    Instances are cheap and hold their own directory cache; create one per
    application and reuse it. ``http_client`` is optional — pass your app's
    shared :class:`httpx.AsyncClient` to reuse its pool. ``is_revoked(iss,
    jti)`` is how the application tells the verifier about revocations it has
    received (§11.12.5): a token it says yes for is answered ``revoked_jwt``.
    ``replay_guard`` (opt-in, see :mod:`regent_httpsig.replay`) refuses a
    signature presented a second time within its validity, on every path;
    without one a valid signature can be replayed until it expires.

    Usage::

        verifier = HttpsigVerifier()
        sig = await verifier.verify("POST", "https://api.example/v1/orders", headers)
        if sig:
            print(sig.agent)   # e.g. "https://chatgpt.com"
    """

    def __init__(
        self,
        config: HttpsigConfig | None = None,
        *,
        http_client: httpx.AsyncClient | None = None,
        is_revoked: RevocationCheck | None = None,
        replay_guard: ReplayGuard | None = None,
    ) -> None:
        self.config = config or HttpsigConfig()
        self._replay_guard = replay_guard
        self._http = http_client
        self._owns_client = http_client is None
        self._is_revoked = is_revoked
        # url -> (expires_monotonic, parsed JSON | None for negative entries,
        #         monotonic time until which a Web Bot Auth reader may be served
        #         the last good copy, that last good copy). A failed refetch is
        #         always stored as a negative entry: the stale copy is handed out
        #         only to stale_ok readers, never to the AAuth path.
        self._cache: dict[
            str, tuple[float, dict[str, Any] | None, float, dict[str, Any] | None]] = {}

    async def verify(
        self, method: str, url: str, headers: Mapping[str, str],
        body: bytes | None = None,
    ) -> VerifiedSignature | None:
        """Verify the request's signature. ``None`` when there is no ``Signature``
        header, the signature is invalid, or the signer's keys cannot be (safely)
        fetched — never raises on untrusted input. Use :meth:`verify_detailed`
        to learn why."""
        result = await self.verify_detailed(method, url, headers, body)
        return result if isinstance(result, VerifiedSignature) else None

    async def verify_detailed(
        self, method: str, url: str, headers: Mapping[str, str],
        body: bytes | None = None,
    ) -> VerifiedSignature | VerificationError | None:
        """Like :meth:`verify`, but a failure comes back as a
        :class:`VerificationError` (``None`` only when no ``Signature`` header is
        present at all). ``body`` enables the body rules: on the AAuth path,
        when given and non-empty, ``content-digest`` and ``content-type`` must be
        covered (-11); on the Web Bot Auth path ``content-digest`` must be
        covered when ``wba_required_components`` lists it. Whenever a covered
        ``Content-Digest`` and the body are both present, the digest must match."""
        if not any(str(k).lower() == "signature" for k in headers):
            return None
        try:
            hdrs = _normalize_headers(headers)
            if "signature-key" in hdrs:
                return await self._verify_signature_key(method, url, hdrs, body)
            result = await self._verify_web_bot_auth(method, url, hdrs, body)
            logger.info("httpsig verified scheme=%s agent=%s keyid=%s trusted=%s",
                        result.scheme, result.agent, result.keyid[:16], result.trusted)
            return result
        except _Refused as exc:
            logger.info("httpsig refused: %s %s", exc.error.code, exc.error.detail[:160])
            return exc.error
        except Exception as exc:  # noqa: BLE001 — belt and braces
            logger.warning("httpsig verify error: %s", str(exc)[:200])
            return VerificationError("invalid_signature", "verifier error")

    async def verify_server(
        self, method: str, url: str, headers: Mapping[str, str],
        body: bytes | None = None, *, allowed_dwk: tuple[str, ...] = SERVER_DWKS,
    ) -> VerifiedSignature | VerificationError:
        """Verify a request a *server* signed under the ``jwks_uri`` scheme
        (§11.3.2): a PS or AS at a revocation or usage endpoint. The caller is
        identified by ``id``; ``trusted`` says whether it is a configured PS.
        Unlike :meth:`verify`, a server missing from ``trusted_ps`` is verified
        too (``trusted=False``) — the endpoint decides whether to accept it."""
        try:
            hdrs = _normalize_headers(headers)
            members = parse_signature_key(_header(hdrs, "signature-key"))
            if not members:
                raise _refuse("invalid_signature", "Signature-Key header missing or malformed")
            label, scheme, params = members[0]
            if scheme != "jwks_uri":
                raise _refuse("unsupported_scheme",
                              f"scheme {scheme!r}; servers sign under jwks_uri",
                              accept_schemes=("jwks_uri",))
            dwk = str(params.get("dwk") or "")
            if dwk not in allowed_dwk:
                raise _refuse("invalid_key", f"dwk {dwk!r} is not accepted here")
            return await self._verify_server_scheme(method, url, hdrs, body, label, params)
        except _Refused as exc:
            logger.info("httpsig server refused: %s %s", exc.error.code, exc.error.detail[:160])
            return exc.error
        except Exception as exc:  # noqa: BLE001
            logger.warning("httpsig server verify error: %s", str(exc)[:200])
            return VerificationError("invalid_signature", "verifier error")

    async def aclose(self) -> None:
        if self._owns_client and self._http is not None:
            await self._http.aclose()
            self._http = None

    # ── directory fetching (SSRF-guarded, cached) ────────────────────────────

    def _cache_get(self, url: str) -> tuple[bool, dict[str, Any] | None]:
        entry = self._cache.get(url)
        if entry and entry[0] > _monotonic():
            return True, entry[1]
        return False, None

    def _cache_put(self, url: str, doc: dict[str, Any] | None, ttl: float,
                   stale_until: float = 0.0, last_good: dict[str, Any] | None = None) -> None:
        if url not in self._cache and len(self._cache) >= self.config.cache_max_entries:
            # Evict the soonest-to-expire entry; bounds memory against keyid spam.
            self._cache.pop(min(self._cache, key=lambda k: self._cache[k][0]), None)
        self._cache[url] = (_monotonic() + ttl, doc, stale_until, last_good)

    def _cache_forget(self, url: str) -> None:
        """Force the next read to refetch ``url`` (AAuth key rotation). The
        entry is expired, not deleted: the last good copy and its allowance
        stay for Web Bot Auth readers of the same URL, so a stranger's token
        with an unknown kid cannot take a directory's stale copy away."""
        entry = self._cache.get(url)
        if entry is not None:
            self._cache[url] = (0.0, None, entry[2], entry[3])

    async def _fetch_json(self, url: str, *, stale_ok: bool = False) -> dict[str, Any] | None:
        """Fetch an attacker-nameable identity document safely: https-only
        (except allow-listed dev hosts), public-IP-only, size-capped, cached.

        ``stale_ok`` (Web Bot Auth directories, -01 §6.10): a failed refetch is
        not evidence, so the last good copy keeps being served — for at most
        ``wba_max_stale_seconds`` after it went stale, after which a failed
        refetch is a failure. Only a successful fetch replaces the copy,
        including one that no longer lists a key, which is how a removed key
        stops verifying. Without it (AAuth issuer and server JWKS) a failure
        is a failure, as in 0.7: a failed refetch is stored as a negative
        entry for every reader, and the stale copy is decided per read, so it
        never reaches a reader that did not ask for it."""
        cfg = self.config
        now = _monotonic()
        entry = self._cache.get(url)
        stale_until, last_good = (entry[2], entry[3]) if entry else (0.0, None)
        stale = last_good if stale_ok and now < stale_until else None
        if entry and entry[0] > now:
            return entry[1] if entry[1] is not None else stale
        try:
            parsed = urlsplit(url)
            if parsed.scheme != "https" and parsed.hostname not in cfg.insecure_hosts:
                raise NotPublicURL("identity directories must be https")
            await assert_public_url(url, cfg.insecure_hosts)
            if self._http is None:
                self._http = httpx.AsyncClient()
            resp = await self._http.get(
                url,
                timeout=cfg.fetch_timeout,
                follow_redirects=False,
                headers={"accept": "application/json"},
            )
            if resp.status_code != 200:  # -01 §5.5: anything else is a discovery failure
                raise ValueError(f"status {resp.status_code}, not 200")
            if len(resp.content) > cfg.max_directory_bytes:
                raise ValueError("directory too large")
            doc = resp.json()
            if not isinstance(doc, dict):
                raise ValueError("directory is not a JSON object")
        except Exception as exc:  # noqa: BLE001 — any failure = unverifiable, not fatal
            logger.info("directory fetch failed url=%s: %s", url, str(exc)[:200])
            # Negative for everyone; the last good copy rides along for
            # stale_ok readers, each read checking its allowance.
            self._cache_put(url, None, cfg.negative_cache_ttl, stale_until, last_good)
            return stale
        self._cache_put(url, doc, cfg.cache_ttl,
                        now + cfg.cache_ttl + cfg.wba_max_stale_seconds, doc)
        return doc

    async def _jwks_key(self, jwks_url: str, kid: str | None) -> dict[str, Any]:
        """The JWK with ``kid`` from the JWKS at ``jwks_url``; on an unknown kid the
        document is refetched once (key rotation, §11.4). A JWKS of exactly one
        key serves a header that names no kid."""
        for attempt in (0, 1):
            jwks = await self._fetch_json(jwks_url)
            keys = list((jwks or {}).get("keys") or [])[:10]
            if kid is None and len(keys) == 1 and isinstance(keys[0], dict):
                return keys[0]
            for k in keys:
                if isinstance(k, dict) and k.get("kid") == kid:
                    return k
            if attempt == 0:
                self._cache_forget(jwks_url)
        raise _refuse("unknown_key", f"kid {kid!r} is not in the issuer's JWKS")

    async def _issuer_jwks_url(self, iss: str, dwk: str, *, override: str | None = None) -> str:
        """Resolve ``{iss}/.well-known/{dwk}`` to its ``jwks_uri`` (§11.4), checking
        the document's ``issuer`` against ``iss`` (issuer_missing / issuer_mismatch)."""
        if override:
            return override
        metadata = await self._fetch_json(iss.rstrip("/") + "/.well-known/" + dwk)
        if not metadata:
            raise _refuse("issuer_missing",
                          f"metadata at {iss}/.well-known/{dwk} is unavailable")
        issuer = metadata.get("issuer")
        if not isinstance(issuer, str) or not issuer:
            raise _refuse("issuer_missing", "metadata document has no issuer")
        if issuer != iss:
            raise _refuse("issuer_mismatch",
                          "metadata issuer differs from the identity it was fetched under")
        jwks_url = metadata.get("jwks_uri")
        if not isinstance(jwks_url, str) or not jwks_url:
            raise _refuse("issuer_missing", "metadata document has no jwks_uri")
        return jwks_url

    # ── Web Bot Auth ─────────────────────────────────────────────────────────

    async def _verify_web_bot_auth(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None,
    ) -> VerifiedSignature:
        """draft-ietf-webbotauth-httpsig-protocol-01 §5.4: the first signature
        tagged ``web-bot-auth`` is checked on its own — components and times
        first (no fetch for a signature that would be refused anyway), then
        the covered ``Signature-Agent`` member is resolved, then the math."""
        inputs = parse_signature_input(_header(headers, "signature-input"))
        label = next((lbl for lbl, (_, p) in inputs.items() if p.get("tag") == WBA_TAG), None)
        if label is None:
            raise _refuse("invalid_signature", f'no signature is tagged "{WBA_TAG}"')
        params = self._check_signature_input(headers, label, body, wba=True)
        keyid = params.get("keyid")
        if not isinstance(keyid, str) or not keyid:
            raise _refuse("invalid_signature", "keyid parameter is required")
        fetch_url, agent = self._wba_directory(headers, label)
        directory = await self._fetch_json(fetch_url, stale_ok=True)
        if not directory:
            raise _refuse("invalid_signature", f"key directory {fetch_url} is unavailable")
        selected = _wba_select(directory, keyid)
        if selected is None:
            raise _refuse("invalid_signature", f"keyid {keyid[:16]}… is not in {fetch_url}")
        keyid, key = selected  # from here on keyid is the thumbprint of the key
        base = await self._verify_pop(method, url, headers, label, key, ED25519,
                                      "Web Bot Auth signature failed", tag=WBA_TAG)
        await self._check_replay(WBA_TAG, keyid, base, self._valid_until(params, wba=True),
                                 agent)
        trusted = any((_split_agent_url(t) or ("", "", t))[2] == agent
                      for t in self.config.trusted_agents)
        # Where the key came from, exactly: `agent` is the identifier (query
        # dropped, -01 §5.5); the URL fetched and the key it gave are kept here
        # so a relying party can record both.
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url(key.public_bytes_raw())}
        return VerifiedSignature(scheme=WBA_TAG, agent=agent, keyid=keyid,
                                 trusted=trusted, label=label,
                                 claims={"directory": fetch_url, "jwk": jwk})

    def _wba_directory(self, headers: dict[str, str], label: str) -> tuple[str, str]:
        """-01 §5.2.1/§5.2.2: the ``Signature-Agent`` member this signature
        covers → ``(fetch URL, identifier)``. Never "the first member": a
        signature is attributed only to a member it covers. The member keyed
        by the signature's own label wins; the legacy bare String counts as one
        member covered by ``"signature-agent"`` without ``;key=``."""
        field_value = _header(headers, "signature-agent")
        covered = [p for name, p in parse_covered_components(
            _header(headers, "signature-input")).get(label, []) if name == "signature-agent"]
        keys = [str(p["key"]) for p in covered if "key" in p]
        candidates: list[str | None] = sorted(keys, key=lambda k: k != label)
        if any("key" not in p for p in covered):  # the whole field is covered
            candidates += [None, label]
        member = next((m for k in candidates
                       if (m := signature_agent_member(field_value, k)) is not None), None)
        if member is None:
            raise _refuse("invalid_input",
                          "signature covers no usable Signature-Agent member (an https URL "
                          "string, no parameters)", required_input=self._wba_required())
        located = _split_agent_url(member)
        host = urlsplit(member.strip()).hostname
        if located is None or (located[0] != "https" and host not in self.config.insecure_hosts):
            raise _refuse("invalid_key", "Signature-Agent is not an https URL with a host "
                                         "and no userinfo")
        return located[1], located[2]

    def _wba_required(self) -> tuple[str, ...]:
        required = tuple(self.config.wba_required_components)
        return required if "signature-agent" in required else (*required, "signature-agent")

    # ── AAuth: the Signature-Key header (§11.3) ──────────────────────────────

    async def _verify_signature_key(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None,
    ) -> VerifiedSignature:
        members = parse_signature_key(_header(headers, "signature-key"))
        if not members:
            raise _refuse("invalid_signature", "Signature-Key header is malformed")
        label, scheme, params = members[0]
        if scheme == "jwt":
            return await self._verify_jwt_scheme(method, url, headers, body, label, params)
        if scheme == "jwks_uri":
            # A server names its own kid: on the generic path only a pinned
            # server is an identity (verify_server() is the explicit entry).
            server_id = str(params.get("id") or "")
            cfg = self.config
            if server_id not in cfg.trusted_ps and not cfg.allow_unpinned_servers:
                raise _refuse("invalid_key", f"server {server_id or '(no id)'} is not a "
                              "configured PS/AS (trusted_ps)")
            return await self._verify_server_scheme(method, url, headers, body, label, params)
        raise _refuse("unsupported_scheme", f"scheme {scheme!r} is not accepted",
                      accept_schemes=AAUTH_ACCEPT_SCHEMES)

    def _check_signature_input(
        self, headers: dict[str, str], label: str, body: bytes | None, *, wba: bool = False,
    ) -> dict[str, Any]:
        """Covered components and times of signature ``label``; returns its params.

        One check, two profiles. AAuth -11: §11.3.3.1 components (+ the body
        components when there is a body), §11.3.4 step 3 ``created`` window.
        Web Bot Auth -01 §5.2: ``wba_required_components`` (``@target-uri``
        standing in for the parts it contains), ``created`` at most
        ``WBA_CLOCK_SKEW_SECONDS`` ahead and at most ``max_age_hours`` old,
        ``expires`` required by default, ``wba_max_validity_seconds``. Both:
        no grace on ``expires`` (refused at or after it), and a covered
        ``Content-Digest`` is checked against the body when the body is given."""
        inputs = parse_signature_input(_header(headers, "signature-input"))
        if label not in inputs:
            raise _refuse("invalid_signature", f"Signature-Input has no member {label!r}")
        covered, params = inputs[label]
        cfg = self.config
        has_body = _has_body(headers, body)
        if wba:
            required = [c for c in self._wba_required() if c not in _BODY_COMPONENTS or has_body]
        else:
            required = list(cfg.required_components)
            if has_body:
                required += list(_BODY_COMPONENTS)
        missing = [c for c in required if not _covers(covered, c, target_uri=wba)]
        if missing:
            raise _refuse("invalid_input", f"signature does not cover {', '.join(missing)}",
                          required_input=tuple(required))
        now = _now()
        created, expires = params.get("created"), params.get("expires")
        if not isinstance(created, int):
            raise _refuse("invalid_signature", "created parameter is required")
        if expires is not None and not isinstance(expires, int):
            raise _refuse("invalid_signature", "expires parameter is not an integer")
        if wba:
            self._check_wba_times(created, expires, now)
        else:
            window = int(cfg.signature_window_seconds)
            if created > now + window:
                raise _refuse("clock_skew", "signature created ahead of the server's clock")
            if created < now - window:
                raise _refuse("invalid_signature",
                              "signature created outside the validity window")
        if expires is not None and expires <= now:
            raise _refuse("invalid_signature", "signature has expired")
        if self._replay_guard is not None and created < now - int(cfg.replay_window_seconds):
            # With a guard, admission is bounded too (-01 Appendix C.6): the guard
            # never has to remember anyone's signature longer than the window.
            raise _refuse("invalid_signature", f"signature created more than "
                          f"{cfg.replay_window_seconds} s ago (replay window)")
        if "content-digest" in required and body is None:
            # Required and covered, but nothing to check it against: a digest
            # nobody compares with the body binds nothing.
            raise _refuse("invalid_signature", "the request has a body that was not passed "
                          "to the verifier, so its Content-Digest cannot be checked")
        if body is not None and "content-digest" in covered:
            digest = _header(headers, "content-digest")
            expected = "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"
            if digest.replace(" ", "") != expected:
                raise _refuse("invalid_signature", "Content-Digest does not match the body")
        return params

    def _check_wba_times(self, created: int, expires: int | None, now: int) -> None:
        cfg = self.config
        if created > now + WBA_CLOCK_SKEW_SECONDS:
            raise _refuse("clock_skew", "signature created ahead of the server's clock")
        if created < now - int(cfg.max_age_hours) * 3600:
            raise _refuse("invalid_signature",
                          f"signature created more than {cfg.max_age_hours} hours ago")
        limit = cfg.wba_max_validity_seconds
        if expires is None:
            if cfg.wba_require_expires:
                raise _refuse("invalid_signature", "expires parameter is required")
            if limit is not None and now - created > limit:
                raise _refuse("invalid_signature", f"signature is older than {limit} s")
        elif limit is not None and expires - created > limit:
            raise _refuse("invalid_signature",
                          f"signature validity {expires - created} s exceeds {limit} s")

    async def _verify_pop(
        self, method: str, url: str, headers: dict[str, str], label: str,
        key: Any, algorithm: Any, detail: str, *, tag: str | None = None,
    ) -> str:
        """Verify the HTTP Message Signature labelled ``label`` with ``key``
        (with ``tag``: only that signature, which must carry the tag). Returns
        the signature base that verified — what the replay guard keys on."""
        message = Message(method, url, headers)
        verifier = _KeyidOptionalVerifier(
            signature_algorithm=algorithm,
            key_resolver=StaticKeyResolver({}, default=key),
            component_resolver_class=DictKeyComponentResolver,
        )
        selection: dict[str, Any] = {"expect_tag": tag, "expect_label": label} if tag else {}
        try:
            # created/expires were judged in _check_signature_input with our own
            # codes; the library's max_age is set wide so it cannot pre-empt them.
            results = await asyncio.to_thread(
                verifier.verify, message, max_age=timedelta(days=365), **selection,
            )
        except Exception as exc:  # noqa: BLE001
            raise _refuse("invalid_signature", f"{detail}: {str(exc)[:120]}") from exc
        result = next((r for r in results if str(r.label) == label), None)
        if result is None:
            raise _refuse("invalid_signature", f"no verified signature labelled {label!r}")
        # covered_components is the whole base, "@signature-params" line included.
        return "\n".join(f"{k}: {v}" for k, v in result.covered_components.items())

    def _valid_until(self, params: dict[str, Any], *, wba: bool) -> int:
        """The first second at which this signature is refused on time grounds —
        how long the replay guard must remember it."""
        created = int(params["created"])
        cfg = self.config
        bounds = [created + int(cfg.replay_window_seconds) + 1]  # the admission window
        if wba:
            bounds.append(created + int(cfg.max_age_hours) * 3600 + 1)
            if params.get("expires") is None and cfg.wba_max_validity_seconds is not None:
                bounds.append(created + int(cfg.wba_max_validity_seconds) + 1)
        else:
            bounds.append(created + int(cfg.signature_window_seconds) + 1)
        if isinstance(params.get("expires"), int):
            bounds.append(int(params["expires"]))
        return min(bounds)

    async def _check_replay(self, scheme: str, keyid: str, base: str, until: int,
                            vouched_by: str) -> None:
        """Ask the replay guard, last: only a fully verified signature is recorded.

        The key is the scheme, the keyid and the signature base — not the
        Signature bytes (an ECDSA signature (r, s) has a twin (r, n-s) that
        verifies too) and not the label (not signed). The partition is the
        host of ``vouched_by`` (the directory URL, the issuer, the server):
        however many keys, JWK Set URLs or ports one party uses on its host,
        they share one partition and one cap.

        A replay is answered ``invalid_signature``: no Signature-Error code
        names replay, and -11 §11.3.4 already uses ``invalid_signature`` for a
        signature that verifies but is no longer acceptable (created outside the
        window) — the agent's remedy, signing the request again, is the same. A
        guard that fails or is full is a refusal too: an unchecked signature is
        not accepted."""
        if self._replay_guard is None:
            return
        digest = hashlib.sha256(f"{scheme}\n{keyid}\n{base}".encode()).hexdigest()
        try:
            fresh = await self._replay_guard.first_use(digest, until=until,
                                                       partition=_partition(vouched_by))
        except ReplayGuardFull as exc:
            scope = "for this host" if exc.partition is not None else "for every host"
            raise _refuse("invalid_signature",
                          f"replay guard full {scope} (signatures still valid); refused "
                          "rather than accepted unchecked") from exc
        except Exception as exc:  # noqa: BLE001
            raise _refuse("invalid_signature",
                          f"replay guard unavailable ({type(exc).__name__}); refused rather "
                          "than accepted unchecked") from exc
        if not fresh:
            raise _refuse("invalid_signature", "this signature was already used (replay)")

    def _signature_params(self, headers: dict[str, str], label: str) -> dict[str, Any]:
        return parse_signature_input(_header(headers, "signature-input"))[label][1]

    async def _verify_jwt_scheme(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None,
        label: str, params: dict[str, Any],
    ) -> VerifiedSignature:
        try:
            import jwt as pyjwt  # the [aauth] extra
        except ImportError as exc:
            raise _refuse("unsupported_scheme",
                          "pyjwt is not installed (pip install 'regent-httpsig[aauth]')",
                          accept_schemes=("jwks_uri",)) from exc
        token = str(params.get("jwt") or "")
        if not token:
            raise _refuse("invalid_jwt", "jwt parameter is empty")
        self._check_signature_input(headers, label, body)
        _register_fully_specified_algs()
        try:
            header = pyjwt.get_unverified_header(token)
            unverified = pyjwt.decode(token, options={"verify_signature": False})
        except Exception as exc:  # noqa: BLE001
            raise _refuse("invalid_jwt", "token is malformed") from exc

        typ = header.get("typ")
        try:
            return await self._verify_jwt_token(method, url, headers, label, token,
                                                header, unverified, typ)
        except _Refused as exc:
            exc.error.token_typ = typ if isinstance(typ, str) else None
            raise

    async def _verify_jwt_token(
        self, method: str, url: str, headers: dict[str, str], label: str,
        token: str, header: dict[str, Any], unverified: dict[str, Any], typ: Any,
    ) -> VerifiedSignature:
        import jwt as pyjwt

        # §11.5.2 step 1: typ first.
        cfg = self.config
        jwks_override: str | None = None
        expected_dwks: tuple[str, ...]
        audience: str | None = None
        if typ == AAUTH_JWT_TYP:
            scheme, expected_dwks = "aauth", ("aauth-agent.json",)
        elif typ == AAUTH_PERSON_TYP:
            if not cfg.resource_url:
                raise _refuse("invalid_key",
                              "person tokens are not accepted here (resource_url unset)")
            scheme, expected_dwks = "aauth-person", ("aauth-person.json",)
            audience = cfg.resource_url
        elif typ == AAUTH_AUTH_TYP:
            if not cfg.resource_url or not cfg.trusted_ps:
                raise _refuse("invalid_key",
                              "auth tokens are not accepted here (resource_url/trusted_ps unset)")
            scheme, expected_dwks = "aauth-auth", ("aauth-person.json", "aauth-access.json")
            audience = cfg.resource_url
        else:
            raise _refuse("invalid_jwt", f"typ {typ!r} is not an AAuth token type")

        alg = header.get("alg")
        allowed = list(AAUTH_ACCEPT_ALGS)
        if not cfg.require_fully_specified_algs:
            allowed.append("EdDSA")
        if alg not in allowed:
            raise _refuse("unsupported_algorithm", f"token alg {alg!r}",
                          accept_algs=AAUTH_ACCEPT_ALGS)

        iss = str(unverified.get("iss") or "")
        dwk = str(unverified.get("dwk") or "")
        dev = bool(iss) and urlsplit(iss).hostname in cfg.insecure_hosts
        if not iss or (not iss.startswith("https://") and not dev):
            raise _refuse("invalid_jwt", "iss is not an https server identifier")
        if dwk not in expected_dwks:
            raise _refuse("invalid_jwt", f"dwk {dwk!r} is not {' or '.join(expected_dwks)}")
        if typ == AAUTH_AUTH_TYP:
            # The resource pins its PS/AS: the issuer must be configured.
            override = cfg.trusted_ps.get(iss)
            if override is None:
                raise _refuse("invalid_key", f"issuer {iss} is not a configured PS/AS")
            jwks_override = override or None

        # 1) The issuer's key, discovered through its metadata (or the pinned URL).
        jwks_url = await self._issuer_jwks_url(iss, dwk, override=jwks_override)
        issuer_jwk = await self._jwks_key(jwks_url, header.get("kid"))
        key_alg = issuer_jwk.get("alg")
        if cfg.require_fully_specified_algs and key_alg != alg:
            raise _refuse("unsupported_algorithm", f"issuer key alg {key_alg!r} is not {alg}",
                          accept_algs=AAUTH_ACCEPT_ALGS)
        try:
            check_jwk_members(issuer_jwk)
            if key_alg in (None, "EdDSA") or alg == "Ed25519":
                issuer_key: Any = load_ed25519_jwk(issuer_jwk)
            else:
                issuer_key = pyjwt.PyJWK({k: v for k, v in issuer_jwk.items() if k != "alg"}).key
        except Exception as exc:  # noqa: BLE001
            raise _refuse("invalid_key", "issuer key cannot be parsed") from exc

        # 2) The token itself: signature, exp with no tolerance, iat bound by the window.
        try:
            claims = pyjwt.decode(
                token, key=issuer_key, algorithms=[alg], audience=audience,
                options={"require": ["iss", "sub", "exp", "iat"],
                         "verify_aud": audience is not None,
                         "verify_iat": False, "verify_exp": False},
            )
        except Exception as exc:  # noqa: BLE001
            raise _refuse("invalid_jwt", f"token does not verify: {str(exc)[:120]}") from exc
        now = _now()
        window = int(cfg.signature_window_seconds)
        try:
            exp, iat = int(claims["exp"]), int(claims["iat"])
        except (TypeError, ValueError) as exc:
            raise _refuse("invalid_jwt", "exp/iat are not integers") from exc
        if exp <= now:
            raise _refuse("expired_jwt", "token exp is in the past")
        if iat > now + window:
            raise _refuse("clock_skew", "token iat is ahead of the server's clock")
        lifetime = exp - iat
        short_lived = typ in (AAUTH_PERSON_TYP, AAUTH_AUTH_TYP)
        if short_lived and not 0 < lifetime <= PERSON_TOKEN_MAX_LIFETIME:
            raise _refuse("invalid_jwt", f"{typ} lifetime {lifetime}s exceeds one hour")
        jti = claims.get("jti")
        if (self._is_revoked is not None and isinstance(jti, str) and jti
                and await self._is_revoked(iss, jti)):
            raise _refuse("revoked_jwt", "the issuer has withdrawn this token")

        # 3) Proof of possession: the request signature must verify against cnf.jwk.
        cnf_jwk = (claims.get("cnf") or {}).get("jwk")
        if not isinstance(cnf_jwk, dict):
            raise _refuse("invalid_key", "token carries no cnf.jwk")
        if not cfg.require_fully_specified_algs and "alg" not in cnf_jwk:
            cnf_jwk = {**cnf_jwk, "alg": "Ed25519"}
        pop_key, algorithm = _load_public_key(cnf_jwk)
        base = await self._verify_pop(method, url, headers, label, pop_key, algorithm,
                                      "proof of possession failed")
        keyid = jwk_thumbprint(cnf_jwk)
        await self._check_replay("aauth", keyid, base, self._valid_until(
            self._signature_params(headers, label), wba=False), iss)

        return VerifiedSignature(
            scheme=scheme,
            agent=iss,
            keyid=keyid,
            # An auth-token issuer is by definition a configured, trusted PS/AS.
            trusted=iss in cfg.trusted_agents or typ == AAUTH_AUTH_TYP,
            sub=str(claims.get("sub", "")),
            label=label,
            claims={
                k: claims[k]
                for k in ("iss", "sub", "exp", "iat", "ps", "aud", "jti", "dwk", "mission_s256",
                          "tenant", "budget")  # budgets: the envelope rides in the token
                if k in claims
            },
        )

    async def _verify_server_scheme(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None,
        label: str, params: dict[str, Any],
    ) -> VerifiedSignature:
        """§11.3.2 / Signature-Key §3.6: ``sig=jwks_uri;id=…;dwk=…;kid=…``."""
        server_id = str(params.get("id") or "")
        dwk = str(params.get("dwk") or "")
        kid = params.get("kid")
        cfg = self.config
        dev = bool(server_id) and urlsplit(server_id).hostname in cfg.insecure_hosts
        if not server_id or (not server_id.startswith("https://") and not dev):
            raise _refuse("invalid_key", "id is not an https server identifier")
        if dwk not in SERVER_DWKS:
            raise _refuse("invalid_key", f"dwk {dwk!r} is not an AAuth metadata document")
        if not isinstance(kid, str) or not kid:
            raise _refuse("invalid_key", "kid is required under the jwks_uri scheme")
        self._check_signature_input(headers, label, body)
        override = cfg.trusted_ps.get(server_id)
        jwks_url = await self._issuer_jwks_url(server_id, dwk, override=override or None)
        jwk = await self._jwks_key(jwks_url, kid)
        key, algorithm = _load_public_key(jwk)
        base = await self._verify_pop(method, url, headers, label, key, algorithm,
                                      "server signature failed")
        # The thumbprint of the key that verified, never the kid: the kid is a
        # label the server chose and may copy from anyone (claims["kid"]).
        keyid = jwk_thumbprint(jwk)
        await self._check_replay("aauth-server", keyid, base, self._valid_until(
            self._signature_params(headers, label), wba=False), server_id)
        return VerifiedSignature(
            scheme="aauth-server",
            agent=server_id,
            keyid=keyid,
            trusted=server_id in cfg.trusted_ps or server_id in cfg.trusted_agents,
            label=label,
            claims={"iss": server_id, "dwk": dwk, "kid": kid},
        )


# Fields the verification itself reads; any covered field is added per request.
_VERIFICATION_FIELDS = frozenset({
    "signature", "signature-input", "signature-agent", "signature-key",
    "content-digest", "content-type", "content-length", "transfer-encoding", "host",
})


def _normalize_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """The request's header mapping as ONE lowercase name per field — built once,
    before anything reads it, so the verifier's own checks and the RFC 9421
    library read the same single value.

    A case-preserving mapping can carry ``Signature-Input`` and
    ``signature-input`` side by side; read first-match by one reader and
    last-match by the other, that let the checks judge one value while the
    math verified another. A field the verification depends on (the signature
    fields, the body fields, ``host``, and every field a signature covers) that
    arrives under two spellings is refused; any other duplicate is harmless."""
    out: dict[str, str] = {}
    twice: set[str] = set()
    for key, value in headers.items():
        name = str(key).lower()
        if name in out:
            twice.add(name)
        out[name] = str(value)
    if twice:
        clash = sorted(twice & _VERIFICATION_FIELDS)
        if not clash:  # Signature-Input itself is single here, so it can be read
            covered = {c for comps, _ in parse_signature_input(
                out.get("signature-input", "")).values() for c in comps}
            clash = sorted(twice & covered)
        if clash:
            raise _refuse("invalid_signature",
                          f"header {clash[0]} arrives under two spellings")
    return out


def _has_body(headers: Mapping[str, str], body: bytes | None) -> bool:
    """Whether the request carries a body. When the caller passes the body, the
    body decides (an empty chunked request is bodiless). Only when it is not
    passed does the framing count: ``Content-Length`` above zero (or
    unreadable), ``Transfer-Encoding``, or a ``Content-Digest``."""
    if body is not None:
        return len(body) > 0
    if _header(headers, "transfer-encoding") or _header(headers, "content-digest"):
        return True
    length = _header(headers, "content-length").strip()
    if not length:
        return False
    try:
        return int(length) > 0
    except ValueError:
        return True


def _header(headers: Mapping[str, str], name: str) -> str:
    lname = name.lower()
    for k, v in headers.items():
        if k.lower() == lname:
            return v
    return ""
