"""Minimal FastAPI service that knows which AI agent is calling.

Run:  pip install 'regent-httpsig[fastapi]' uvicorn
      uvicorn examples.fastapi_verify:app
"""

from fastapi import FastAPI

from regent_httpsig import HttpsigConfig, HttpsigVerifier
from regent_httpsig.fastapi import RequiredSignatureDep, SignatureDep, VerifiedSignature, attach

app = FastAPI()
attach(app, HttpsigVerifier(HttpsigConfig(
    trusted_agents=frozenset({"https://chatgpt.com", "https://operator.openai.com"}),
)))


@app.get("/whoami")
async def whoami(sig: VerifiedSignature | None = SignatureDep) -> dict:
    """Enrichment: works for everyone, tells signed agents apart."""
    if sig is None:
        return {"agent": None, "note": "unsigned request"}
    # keyid is the thumbprint of the key that signed; it identifies an agent only
    # together with the scheme (a Web Bot Auth key and an AAuth key are different
    # identities), so store and compare the pair, never keyid alone.
    return {"scheme": sig.scheme, "agent": sig.agent, "keyid": sig.keyid,
            "trusted": sig.trusted}


@app.post("/agents-only")
async def agents_only(sig: VerifiedSignature = RequiredSignatureDep) -> dict:
    """Authentication: unsigned callers get a 401 explaining how to sign."""
    if sig.scheme == "aauth-server":
        # A server (PS/AS) signature is not an agent; only pinned servers reach here.
        return {"server": sig.agent}
    return {"welcome": sig.agent, "scheme": sig.scheme}
