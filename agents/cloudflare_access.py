"""Validate Cloudflare Access JWT assertions for MIA's browser API routes."""
from __future__ import annotations

import os
from functools import lru_cache

import jwt
from jwt import PyJWKClient


TEAM_DOMAIN = os.getenv(
    "CF_ACCESS_TEAM_DOMAIN", "rough-night-9179.cloudflareaccess.com"
).strip().removeprefix("https://").rstrip("/")
AUDIENCE = os.getenv(
    "CF_ACCESS_AUD", "fef7ecc4795f916f6aaf16634f78ed288bbdcca3c21978b56ddf8e54ae411178"
).strip()
ISSUER = f"https://{TEAM_DOMAIN}"
JWKS_URL = f"{ISSUER}/cdn-cgi/access/certs"


@lru_cache(maxsize=1)
def _jwks_client() -> PyJWKClient:
    return PyJWKClient(JWKS_URL, cache_keys=True, timeout=5)


def verify_access_assertion(token: str) -> dict:
    """Verify Access signature, issuer, audience and standard time claims."""
    if not token:
        raise jwt.InvalidTokenError("Missing Cloudflare Access JWT")
    signing_key = _jwks_client().get_signing_key_from_jwt(token)
    claims = jwt.decode(
        token,
        signing_key.key,
        algorithms=["RS256"],
        audience=AUDIENCE,
        issuer=ISSUER,
        options={"require": ["exp", "iat", "iss", "aud"]},
        leeway=30,
    )
    if not isinstance(claims.get("email"), str) or not claims["email"].strip():
        raise jwt.InvalidTokenError("Cloudflare Access JWT has no email claim")
    return claims
