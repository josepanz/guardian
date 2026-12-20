"""Verificación de access tokens de guardian con PyJWT (sin librerías de guardian).

alg en lista cerrada, typ at+jwt, iss exacto, aud = recurso, exp/nbf con tolerancia de 30 s,
JWKS en caché con refresco limitado ante un kid desconocido, y se rechaza `cnf` (token atado).
"""
from __future__ import annotations

import json
import time
import urllib.request
from collections.abc import Callable
from typing import Any

import jwt

ISSUER = "https://auth.example.com"
AUDIENCE = "https://api.example.com"
ACR_LEVELS = ["urn:guardian:acr:1", "urn:guardian:acr:2", "urn:guardian:acr:3"]


class AuthError(Exception):
    """401 (con desafío opcional) o 403."""

    def __init__(self, status: int, www_authenticate: str | None = None) -> None:
        super().__init__("unauthorized" if status == 401 else "forbidden")
        self.status = status
        self.www_authenticate = www_authenticate


def _fetch_jwks(uri: str) -> dict[str, Any]:
    if not uri.startswith("https://"):
        raise ValueError("la JWKS debe pedirse por https")
    with urllib.request.urlopen(uri, timeout=5) as r:  # noqa: S310 (esquema validado arriba)
        return json.loads(r.read(1_000_000))


class JwksCache:
    """Caché de claves: TTL de 10 min y, ante un kid desconocido, una descarga cada 30 s como máximo."""

    def __init__(
        self,
        fetch: Callable[[], dict[str, Any]],
        ttl: float = 600.0,
        min_interval: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch, self._ttl, self._min, self._clock = fetch, ttl, min_interval, clock
        self._keys: dict[str, Any] = {}
        self._loaded_at: float | None = None

    def _refresh(self) -> None:
        # PyJWKSet ignora las claves que no soporta (p. ej. una AKP/ML-DSA) y falla si no queda ninguna usable.
        jwk_set = jwt.PyJWKSet.from_dict(self._fetch())
        self._keys = {k.key_id: k.key for k in jwk_set.keys if k.key_id is not None}
        self._loaded_at = self._clock()

    def get(self, kid: str) -> Any:
        now = self._clock()
        if self._loaded_at is None or now - self._loaded_at > self._ttl:
            self._refresh()
        elif kid not in self._keys and now - self._loaded_at >= self._min:
            self._refresh()
        key = self._keys.get(kid)
        if key is None:
            raise AuthError(401)
        return key


class Verifier:
    def __init__(self, cache: JwksCache | None = None, issuer: str = ISSUER, audience: str = AUDIENCE) -> None:
        self.issuer, self.audience = issuer, audience
        self.cache = cache or JwksCache(lambda: _fetch_jwks(f"{issuer}/.well-known/jwks.json"))

    def verify(self, token: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("typ") != "at+jwt" or not isinstance(header.get("kid"), str):
                raise AuthError(401)
            key = self.cache.get(header["kid"])
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=["ES256", "RS256"],  # lista cerrada: nunca "none" ni HS*
                issuer=self.issuer,
                audience=self.audience,
                leeway=30,  # segundos, <= 60
                options={"require": ["exp", "iat", "sub"]},
            )
        except jwt.PyJWTError as e:
            raise AuthError(401) from e
        if "cnf" in claims:  # atado a una clave (DPoP/mTLS): sin validar la prueba de posesión, se rechaza
            raise AuthError(401)
        return claims


def covers(granted: str, required: str) -> bool:
    """orders:* cubre orders:read; fuera de eso, igualdad exacta."""
    return granted == required or (granted.endswith(":*") and required.startswith(granted[:-1]))


def require_permission(claims: dict[str, Any], required: str) -> None:
    """403 si falta el permiso."""
    granted = claims.get("permissions")
    if not isinstance(granted, list) or not any(isinstance(g, str) and covers(g, required) for g in granted):
        raise AuthError(403)


def require_acr(claims: dict[str, Any], acr: str, max_age: int | None = None) -> None:
    """401 insufficient_user_authentication (RFC 9470) si el acr no alcanza o la autenticación es vieja."""
    need = ACR_LEVELS.index(acr) if acr in ACR_LEVELS else -1
    have_acr = claims.get("acr")
    have = ACR_LEVELS.index(have_acr) if have_acr in ACR_LEVELS else -1
    auth_time = claims.get("auth_time")
    stale = max_age is not None and (not isinstance(auth_time, int | float) or time.time() - auth_time > max_age)
    if need < 0 or have < need or stale:
        params = ['error="insufficient_user_authentication"', f'acr_values="{acr}"']
        if max_age is not None:
            params.append(f'max_age="{max_age}"')
        raise AuthError(401, "Bearer " + ", ".join(params))
