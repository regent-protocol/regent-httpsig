"""Verifier configuration — a plain frozen dataclass, no framework coupling."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

__all__ = ["AAUTH_REQUIRED_COMPONENTS", "WBA_REQUIRED_COMPONENTS", "HttpsigConfig"]

# AAuth -11 §11.3.3.1: what every agent signature MUST cover. A request with a
# body to a PS/AS/revocation endpoint additionally covers content-digest and
# content-type; the verifier adds those when it is handed the body.
AAUTH_REQUIRED_COMPONENTS: tuple[str, ...] = ("@method", "@authority", "@path", "signature-key")

# draft-ietf-webbotauth-httpsig-protocol-01 §5.2: what every Web Bot Auth
# signature MUST cover — @authority (or @target-uri, which contains it) and the
# Signature-Agent member the signature is attributed to. Nothing more is
# required by the draft; @method/@path are SHOULD-level "narrowing" components.
WBA_REQUIRED_COMPONENTS: tuple[str, ...] = ("@authority", "signature-agent")


@dataclass(frozen=True)
class HttpsigConfig:
    """Configuration for :class:`regent_httpsig.HttpsigVerifier`.

    Defaults are production-safe and, on the AAuth path, follow -11 as
    published: a 60-second ``created`` window, fully-specified algorithms only,
    no clock-skew tolerance on ``exp``. On the Web Bot Auth path they are what
    draft-ietf-webbotauth-httpsig-protocol-01 requires and no more: a relying
    party that moves money tightens ``wba_required_components`` and
    ``wba_max_validity_seconds`` itself (see the README)."""

    # Origins/issuers you additionally mark as trusted (``VerifiedSignature.trusted``).
    # Verification itself never depends on this — it only annotates the result.
    trusted_agents: frozenset[str] = field(default_factory=frozenset)
    # Web Bot Auth only: reject signatures created earlier than this many hours ago,
    # whatever their `expires` says. Stricter than -01, which sets no upper bound
    # (it RECOMMENDS expires ≤ 24 h after created): kept so that a signature with a
    # far `expires` (the draft's own vectors expire in 2124) is not a long-lived
    # credential (-01 §6.9). Raise it to accept signatures meant to live longer.
    max_age_hours: int = 25
    # Web Bot Auth: covered components every signature must include. "@authority",
    # "@path", "@query" and "@scheme" are also satisfied by "@target-uri" (which
    # contains them; -01 §5.2 accepts either). "signature-agent" means the member
    # the signature is attributed to and is required whether listed or not
    # (-01 §5.2.2: never attribute a signature to a member it does not cover).
    # "content-digest" / "content-type" apply only to a request with a body and
    # need the body passed to verify(); the digest is then checked. For money:
    # ("@method", "@authority", "@path", "signature-agent", "content-digest").
    wba_required_components: tuple[str, ...] = WBA_REQUIRED_COMPONENTS
    # Web Bot Auth: -01 §5.2 makes `expires` a MUST. False accepts signatures
    # without it (their age is then bounded by max_age_hours only).
    wba_require_expires: bool = True
    # Web Bot Auth: the longest `expires - created` accepted, in seconds (without
    # `expires`: the longest age of `created`). None = no bound beyond
    # max_age_hours; -01 only RECOMMENDS at most 24 hours. For money: 300.
    wba_max_validity_seconds: int | None = None
    # Web Bot Auth directories only (-01 §6.10): when a refetch fails, the last
    # good copy keeps being served for at most this many seconds after it went
    # stale (cache_ttl after it was fetched); then a failed refetch is a failure.
    # Bounds how long a key the operator removed can verify while whoever can
    # make the refetch fail (an outage, a DoS of the directory host) keeps it so.
    # AAuth issuer and server JWKS are not served stale.
    wba_max_stale_seconds: float = 600.0
    # AAuth -11 §11.3.4 step 3: the signature validity window for `created`, in
    # seconds. Older than the window → invalid_signature; further ahead of our
    # clock → clock_skew. The same window bounds a token's `iat` (§11.5.2).
    # Advertise a different value in resource metadata as `signature_window`.
    signature_window_seconds: int = 60
    # AAuth -11 §11.3.3.1: covered components every agent signature must include.
    required_components: tuple[str, ...] = AAUTH_REQUIRED_COMPONENTS
    # Only with a replay guard (HttpsigVerifier(replay_guard=...)): a signature is
    # admitted at most this many seconds after its `created`, on both paths, and
    # the guard remembers it until min(expires, created + window + 1). This
    # bounds how long anyone's signatures occupy the guard (-01 Appendix C.6:
    # bound retention and admission). Without a guard it has no effect.
    replay_window_seconds: int = 300
    # Key-directory cache TTL (seconds); failures are cached for negative_cache_ttl.
    cache_ttl: float = 600.0
    negative_cache_ttl: float = 120.0
    cache_max_entries: int = 256
    # Directory fetching: timeout, response size cap, redirects are never followed.
    fetch_timeout: float = 5.0
    max_directory_bytes: int = 64 * 1024
    # Hosts exempt from the https-only + public-IP SSRF guard (local dev only —
    # e.g. frozenset({"localhost"})). Leave empty in production.
    insecure_hosts: frozenset[str] = field(default_factory=frozenset)
    # FastAPI layer only: this service's public origin(s), e.g.
    # frozenset({"https://api.example"}). When set, the URL a signature is
    # verified against is built from the configured origin that matches the
    # request's Host (scheme included), and a signed request whose Host matches
    # none of them is refused before verification. A host listed under both
    # http:// and https://: X-Forwarded-Proto decides, else https:// (never the
    # connection's own scheme), so a plain-http client with no proxy whose
    # signature covers @target-uri or @scheme is refused. Unset, the URL is rebuilt
    # from the client's Host and X-Forwarded-Proto, so a signature made for
    # another site verifies when replayed with that site's Host unless the
    # proxy in front passes only this service's names. Framework-free callers
    # pass verify() the URL of their own public origin themselves.
    public_origins: frozenset[str] = field(default_factory=frozenset)
    # AAuth -11 §11.3.1: JOSE algs must be fully-specified (RFC 9864); the
    # polymorphic "EdDSA" and keys without `alg` are refused. False is the
    # pre-cut-over behaviour kept only for private test rigs; -11 forbids it.
    require_fully_specified_algs: bool = True
    # This service's public URL (e.g. "https://api.example"). Required to accept
    # AAuth person tokens and auth tokens — their `aud` must name this resource.
    # None disables both paths.
    resource_url: str | None = None
    # AAuth auth tokens (typ "aa-auth+jwt" — the carrier of budget envelopes) and
    # signed server requests (the jwks_uri scheme, §11.3.2): issuer → JWKS URL
    # for each Person Server / Access Server this resource accepts. A resource has
    # an established relationship with its PS, so trust is pinned by
    # configuration. The value may be "" to discover the JWKS through the
    # issuer's metadata document ({id}/.well-known/{dwk}) instead of a fixed URL.
    # Empty (the default): auth tokens are refused, and verify()/verify_detailed()
    # refuse every jwks_uri server signature (invalid_key). verify_server() — the
    # explicit entry point for usage and revocation endpoints — still verifies a
    # server that is not listed here and reports it with trusted=False; the
    # endpoint decides whether to accept it.
    trusted_ps: Mapping[str, str] = field(default_factory=dict)
    # Let verify()/verify_detailed() accept a jwks_uri server signature from an
    # `id` that is not in trusted_ps (reported with trusted=False). Off by
    # default: a server names its own key, so an unpinned server signature
    # proves only that someone controls that https origin.
    allow_unpinned_servers: bool = False
