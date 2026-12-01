"""Server signatures through the FastAPI layer honour public_origins.

Round-3 finding: the README's usage-endpoint example verified the PS's
signature against ``str(request.url)`` — the client's Host — which bypasses
``HttpsigConfig.public_origins``. ``verify_server_request`` is the non-raising
helper the example now uses; ``require_server_signature`` goes through it.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from regent_httpsig import (
    HttpsigConfig,
    HttpsigVerifier,
    InMemoryMeter,
    ServerSigner,
    VerifiedSignature,
    generate_seed,
    make_usage_endpoint,
)
from regent_httpsig.fastapi import RequiredServerSignatureDep, attach, verify_server_request

PS = "https://ps.example"
ORIGIN = "https://api.example"


def _setup(monkeypatch: pytest.MonkeyPatch, origins: frozenset[str] = frozenset({ORIGIN}),
           ) -> tuple[ServerSigner, HttpsigVerifier, list[str]]:
    ps = ServerSigner(seed=generate_seed(), server_id=PS, dwk="aauth-person.json")
    docs = {f"{PS}/.well-known/aauth-person.json": {"issuer": PS, "jwks_uri": f"{PS}/j"},
            f"{PS}/j": ps.jwks()}
    verifier = HttpsigVerifier(HttpsigConfig(trusted_ps={PS: ""}, public_origins=origins))

    async def fetch(url: str, **_: Any) -> dict[str, Any] | None:
        return docs.get(url)

    monkeypatch.setattr(verifier, "_fetch_json", fetch)
    seen: list[str] = []
    real = verifier.verify_server

    async def spy(method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        seen.append(url)
        return await real(method, url, *args, **kwargs)

    monkeypatch.setattr(verifier, "verify_server", spy)
    return ps, verifier, seen


def test_require_server_signature_uses_public_origins(monkeypatch) -> None:
    ps, verifier, seen = _setup(monkeypatch)
    app = FastAPI()
    attach(app, verifier)

    @app.post("/revoke")
    async def revoke(sig: VerifiedSignature = RequiredServerSignatureDep) -> dict[str, str]:
        return {"server": sig.agent}

    client = TestClient(app)
    body = b'{"jti":"t","exp":1}'
    headers = ps.sign("POST", f"{ORIGIN}/revoke", body=body)
    ok = client.post("/revoke", headers={**headers, "Host": "api.example"}, content=body)
    assert ok.status_code == 200 and ok.json() == {"server": PS}
    assert seen == [f"{ORIGIN}/revoke"]  # the configured origin, not http://api.example
    foreign = client.post("/revoke", headers={**headers, "Host": "other-site.example"},
                          content=body)
    assert foreign.status_code == 401 and "public origin" in foreign.json()["detail"]["detail"]
    assert seen == [f"{ORIGIN}/revoke"]  # refused before verification


def test_usage_endpoint_example_honours_public_origins(monkeypatch) -> None:
    """The README's wiring: authenticate_ps=verify_server_request."""
    ps, verifier, seen = _setup(monkeypatch)
    handler = make_usage_endpoint(InMemoryMeter(), authenticate_ps=verify_server_request,
                                  unit="USD", decimals=2)
    app = FastAPI()
    attach(app, verifier)

    @app.post("/usage")
    async def usage(request: Request):  # type: ignore[no-untyped-def]
        return await handler(request)

    client = TestClient(app)
    body = json.dumps({"sub": "sub-1"}).encode()
    signed = ps.sign("POST", f"{ORIGIN}/usage", {"content-type": "application/json"}, body=body)
    ok = client.post("/usage", headers={**signed, "Host": "api.example"}, content=body)
    assert ok.status_code == 200, ok.text
    foreign = client.post("/usage", headers={**signed, "Host": "other-site.example"},
                          content=body)
    assert foreign.status_code == 401
    assert foreign.headers["Signature-Error"] == "error=invalid_signature"
    assert seen == [f"{ORIGIN}/usage"]


def test_scheme_is_chosen_when_both_http_and_https_are_configured(monkeypatch) -> None:
    """One host under both schemes: X-Forwarded-Proto picks, else https."""
    ps, verifier, seen = _setup(monkeypatch, frozenset({"https://api.example",
                                                        "http://api.example"}))
    app = FastAPI()
    attach(app, verifier)

    @app.post("/revoke")
    async def revoke(sig: VerifiedSignature = RequiredServerSignatureDep) -> dict[str, str]:
        return {"server": sig.agent}

    client = TestClient(app)
    body = b"{}"
    for proto, expected in (("https", "https://api.example/revoke"),
                            ("http", "http://api.example/revoke"),
                            (None, "https://api.example/revoke")):
        headers = ps.sign("POST", expected, body=body)
        extra = {"X-Forwarded-Proto": proto} if proto else {}
        r = client.post("/revoke", headers={**headers, **extra, "Host": "api.example"},
                        content=body)
        assert r.status_code == 200, (proto, r.text)
        assert seen[-1] == expected


def test_verify_server_request_takes_allowed_dwk(monkeypatch) -> None:
    """Same parameter and meaning as HttpsigVerifier.verify_server: an endpoint
    only an AS may call refuses a PS's signature (dwk aauth-person.json)."""
    import functools

    ps, verifier, seen = _setup(monkeypatch)
    only_as = functools.partial(verify_server_request, allowed_dwk=("aauth-access.json",))
    app = FastAPI()
    attach(app, verifier)
    for path, auth in (("/usage", verify_server_request), ("/as-only", only_as)):
        handler = make_usage_endpoint(InMemoryMeter(), authenticate_ps=auth,
                                      unit="USD", decimals=2)

        async def route(request: Request, handler: Any = handler) -> Any:
            return await handler(request)

        app.add_api_route(path, route, methods=["POST"])

    client = TestClient(app)
    body = json.dumps({"sub": "sub-1"}).encode()
    for path, status in (("/usage", 200), ("/as-only", 401)):
        signed = ps.sign("POST", f"{ORIGIN}{path}", {"content-type": "application/json"},
                         body=body)
        r = client.post(path, headers={**signed, "Host": "api.example"}, content=body)
        assert r.status_code == status, (path, r.text)
    assert r.headers["Signature-Error"] == "error=invalid_key"
