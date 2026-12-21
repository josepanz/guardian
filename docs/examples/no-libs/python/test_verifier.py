import json
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from guardian_verifier import AUDIENCE, ISSUER, AuthError, JwksCache, Verifier, require_acr, require_permission

PRIVATE = ec.generate_private_key(ec.SECP256R1())
JWK = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(PRIVATE.public_key()))
JWK.update({"kid": "k1", "alg": "ES256", "use": "sig"})
VERIFIER = Verifier(JwksCache(lambda: {"keys": [JWK]}))


def sign(extra=None, aud=AUDIENCE, exp_in=300, typ="at+jwt", key=PRIVATE, alg="ES256"):
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": aud, "sub": "user-1", "iat": now, "exp": now + exp_in,
              "permissions": ["orders:*"], **(extra or {})}
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": "k1", "typ": typ})


class VerifierTest(unittest.TestCase):
    def rejects(self, token, status=401):
        with self.assertRaises(AuthError) as ctx:
            VERIFIER.verify(token)
        self.assertEqual(ctx.exception.status, status)

    def test_valid(self):
        self.assertEqual(VERIFIER.verify(sign())["sub"], "user-1")

    def test_wrong_audience(self):
        self.rejects(sign(aud="https://otra-api.example.com"))

    def test_expired(self):
        self.rejects(sign(exp_in=-600))

    def test_wrong_alg_hs256(self):
        self.rejects(sign(key="0123456789abcdef0123456789abcdef", alg="HS256"))

    def test_alg_none(self):
        self.rejects(sign(key=None, alg="none"))

    def test_wrong_typ_and_cnf(self):
        self.rejects(sign(typ="JWT"))
        self.rejects(sign({"cnf": {"jkt": "x"}}))

    def test_permission_403_and_wildcard(self):
        claims = VERIFIER.verify(sign())
        require_permission(claims, "orders:read")
        with self.assertRaises(AuthError) as ctx:
            require_permission(claims, "invoices:read")
        self.assertEqual(ctx.exception.status, 403)

    def test_acr_step_up(self):
        claims = VERIFIER.verify(sign({"acr": "urn:guardian:acr:1"}))
        with self.assertRaises(AuthError) as ctx:
            require_acr(claims, "urn:guardian:acr:2")
        self.assertEqual(ctx.exception.status, 401)
        self.assertIn("insufficient_user_authentication", ctx.exception.www_authenticate)
        mfa = VERIFIER.verify(sign({"acr": "urn:guardian:acr:2", "auth_time": int(time.time())}))
        require_acr(mfa, "urn:guardian:acr:2", 300)

    def test_unknown_kid_refresh_is_rate_limited(self):
        calls = []
        now = [0.0]
        cache = JwksCache(lambda: calls.append(1) or {"keys": [JWK]}, clock=lambda: now[0])
        cache.get("k1")
        for _ in range(5):
            with self.assertRaises(AuthError):
                cache.get("desconocido")
        self.assertEqual(len(calls), 1)  # dentro de los 30 s no vuelve a descargar
        now[0] = 31.0
        with self.assertRaises(AuthError):
            cache.get("desconocido")
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
