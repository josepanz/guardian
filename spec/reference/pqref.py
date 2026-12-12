"""Referencia independiente de la parte post-cuantica (ML-KEM, ML-DSA, X-Wing, GHE-1, JWS hibrido).

Necesita `kyber-py` (FIPS 203) y `dilithium-py` (FIPS 204), instalables con
`pip install -r spec/reference/requirements-pq.txt`. Son implementaciones puras de Python de
referencia (no aptas para produccion): aca solo sirven para producir y chequear vectores. Su
salida se contrasta contra los KAT oficiales de NIST (ACVP) y contra los vectores del draft
X-Wing; ver `spec/vectors/pq/SOURCES.md`.

Igual que `ref.py`: cada evaluador `ev_*` recibe el `inputs` de un vector y devuelve el
`expected`; los rechazos son `GErr(code)`.
"""

from __future__ import annotations

import hashlib
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ref import (
    GErr,
    b64u,
    b64u_dec,
    has_control,
    hkdf_expand,
    hkdf_extract,
    json_strict,
    lp,
    sha256,
    unhex,
)

try:  # las libs PQ son opcionales para el resto del generador
    from dilithium_py.ml_dsa import ML_DSA_65
    from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024

    AVAILABLE = True
except ImportError:  # pragma: no cover - se informa desde generate.py
    AVAILABLE = False

MLKEM = {}
if AVAILABLE:
    MLKEM = {"ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024}

XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # "\./" "/^\"
MLDSA65_PK, MLDSA65_SIG, MLDSA65_SEED = 1952, 3309, 32
GRS_MLDSA_CTX = b"GRS1-MLDSA65"


# ---------------------------------------------------------------- X25519 / ML-DSA / ES256


def x25519_pub(sk: bytes) -> bytes:
    return (
        X25519PrivateKey.from_private_bytes(sk)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def x25519_dh(sk: bytes, pk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))


def mldsa65_keypair(seed: bytes):
    if len(seed) != MLDSA65_SEED:
        raise GErr("BAD_KEY_LENGTH")
    return ML_DSA_65.key_derive(seed)  # (pk, sk)


def mldsa65_sign_det(seed: bytes, msg: bytes, ctx: bytes) -> bytes:
    """Variante determinista de FIPS 204 (rnd = 0^32): permite comparar bytes."""
    _, sk = mldsa65_keypair(seed)
    return ML_DSA_65.sign(sk, msg, ctx=ctx, deterministic=True)


def mldsa65_verify(pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    if len(pk) != MLDSA65_PK or len(sig) != MLDSA65_SIG:
        return False
    try:
        return bool(ML_DSA_65.verify(pk, msg, sig, ctx=ctx))
    except Exception:
        return False


def es256_sign(scalar: int, msg: bytes) -> bytes:
    priv = ec.derive_private_key(scalar, ec.SECP256R1())
    der = priv.sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def es256_verify(x: bytes, y: bytes, msg: bytes, sig: bytes) -> bool:
    if len(sig) != 64:
        return False
    try:
        pub = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
        ).public_key()
        pub.verify(
            encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
            msg,
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------- KAT de NIST (ML-KEM, ML-DSA)


def _param(i):
    p = MLKEM.get(i["param"])
    if p is None:
        raise GErr("UNKNOWN_PARAMETER_SET")
    return p


def ev_mlkem_keygen(i):
    ek, dk = _param(i).key_derive(unhex(i["seed_hex"]))
    return {"ek_hex": ek.hex(), "dk_hex": dk.hex()}


def ev_mlkem_encaps(i):
    k, c = _param(i)._encaps_internal(unhex(i["ek_hex"]), unhex(i["m_hex"]))
    return {"c_hex": c.hex(), "k_hex": k.hex()}


def ev_mlkem_decaps(i):
    return {"k_hex": _param(i).decaps(unhex(i["dk_hex"]), unhex(i["c_hex"])).hex()}


def _dsa65(i):
    if i["param"] != "ML-DSA-65":
        raise GErr("UNKNOWN_PARAMETER_SET")


def ev_mldsa_keygen(i):
    _dsa65(i)
    pk, sk = mldsa65_keypair(unhex(i["seed_hex"]))
    return {"pk_hex": pk.hex(), "sk_hex": sk.hex()}


def ev_mldsa_sign_det(i):
    _dsa65(i)
    sk = unhex(i["sk_hex"])
    return {
        "signature_hex": ML_DSA_65.sign(
            sk, unhex(i["message_hex"]), ctx=unhex(i["context_hex"]), deterministic=True
        ).hex()
    }


def ev_mldsa_verify(i):
    _dsa65(i)
    ok = mldsa65_verify(
        unhex(i["pk_hex"]), unhex(i["message_hex"]), unhex(i["signature_hex"]), unhex(i["context_hex"])
    )
    return {"valid": ok}


# ---------------------------------------------------------------- X-Wing (draft-connolly-cfrg-xwing-kem-11)


def xwing_expand(sk: bytes):
    if len(sk) != 32:
        raise GErr("BAD_KEY_LENGTH")
    ex = hashlib.shake_256(sk).digest(96)
    ek_m, dk_m = ML_KEM_768.key_derive(ex[:64])
    sk_x = ex[64:96]
    return dk_m, sk_x, ek_m, x25519_pub(sk_x)


def xwing_combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def xwing_public_key(sk: bytes) -> bytes:
    _, _, ek_m, pk_x = xwing_expand(sk)
    return ek_m + pk_x


def xwing_encaps(pk: bytes, eseed: bytes):
    if len(pk) != 1216:
        raise GErr("BAD_KEY_LENGTH")
    if len(eseed) != 64:
        raise GErr("BAD_SEED_LENGTH")
    pk_m, pk_x = pk[:1184], pk[1184:]
    ek_x = eseed[32:]
    ct_x = x25519_pub(ek_x)
    ss_x = x25519_dh(ek_x, pk_x)
    ss_m, ct_m = ML_KEM_768._encaps_internal(pk_m, eseed[:32])
    return xwing_combiner(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def xwing_decaps(ct: bytes, sk: bytes) -> bytes:
    if len(ct) != 1120:
        raise GErr("BAD_CIPHERTEXT_LENGTH")
    dk_m, sk_x, _, pk_x = xwing_expand(sk)
    ct_m, ct_x = ct[:1088], ct[1088:]
    ss_m = ML_KEM_768.decaps(dk_m, ct_m)
    return xwing_combiner(ss_m, x25519_dh(sk_x, ct_x), ct_x, pk_x)


def ev_xwing_keygen(i):
    return {"pk_hex": xwing_public_key(unhex(i["seed_hex"])).hex()}


def ev_xwing_encaps(i):
    ss, ct = xwing_encaps(unhex(i["pk_hex"]), unhex(i["eseed_hex"]))
    return {"ct_hex": ct.hex(), "ss_hex": ss.hex()}


def ev_xwing_decaps(i):
    return {"ss_hex": xwing_decaps(unhex(i["ct_hex"]), unhex(i["seed_hex"])).hex()}


# ---------------------------------------------------------------- GHE-1

KEM_IDS = {
    "xwing": {"pk": 1216, "ct": 1120, "seed": 32, "eseed": 64},
    "mlkem1024": {"pk": 1568, "ct": 1568, "seed": 64, "eseed": 32},
}
GHE_SALT = sha256(b"guardian/ghe/1")
IV_LEN, TAG_LEN = 12, 16


def _kem(kem_id):
    k = KEM_IDS.get(kem_id)
    if k is None:
        raise GErr("UNKNOWN_KEM")
    return k


def ghe_public_key(kem_id: str, seed: bytes) -> bytes:
    k = _kem(kem_id)
    if len(seed) != k["seed"]:
        raise GErr("BAD_KEY_LENGTH")
    if kem_id == "xwing":
        return xwing_public_key(seed)
    return ML_KEM_1024.key_derive(seed)[0]


def _ghe_encaps(kem_id, pk, eseed):
    k = _kem(kem_id)
    if len(pk) != k["pk"]:
        raise GErr("BAD_KEY_LENGTH")
    if len(eseed) != k["eseed"]:
        raise GErr("BAD_SEED_LENGTH")
    if kem_id == "xwing":
        return xwing_encaps(pk, eseed)
    ss, ct = ML_KEM_1024._encaps_internal(pk, eseed)
    return ss, ct


def _ghe_decaps(kem_id, ct, seed):
    k = _kem(kem_id)
    if len(seed) != k["seed"]:
        raise GErr("BAD_KEY_LENGTH")
    if kem_id == "xwing":
        return xwing_decaps(ct, seed)
    return ML_KEM_1024.decaps(ML_KEM_1024.key_derive(seed)[1], ct)


def _ghe_context(ctx):
    if not isinstance(ctx, str) or ctx == "" or has_control(ctx) or len(ctx.encode()) > 255:
        raise GErr("INVALID_CONTEXT")


def ghe_info(kem_id: str, ctx: str) -> bytes:
    return b"ghe1" + lp(kem_id) + lp(ctx)


def ghe_key(ss: bytes, kem_id: str, ctx: str) -> bytes:
    return hkdf_expand(hkdf_extract(GHE_SALT, ss), ghe_info(kem_id, ctx), 32)


def ghe_aad(kem_id: str, ctx: str, kem_ct: bytes) -> bytes:
    return ghe_info(kem_id, ctx) + lp(kem_ct)


def ev_ghe_seal(i):
    kem_id = i["kem_id"]
    _ghe_context(i["context"])
    pk = ghe_public_key(kem_id, unhex(i["seed_hex"]))
    ss, ct = _ghe_encaps(kem_id, pk, unhex(i["eseed_hex"]))
    iv = unhex(i["iv_hex"])
    if len(iv) != IV_LEN:
        raise GErr("BAD_IV")
    key = ghe_key(ss, kem_id, i["context"])
    aad = ghe_aad(kem_id, i["context"], ct)
    body = AESGCM(key).encrypt(iv, unhex(i["plaintext_hex"]), aad)
    return {
        "public_key_hex": pk.hex(),
        "shared_secret_hex": ss.hex(),
        "key_hex": key.hex(),
        "aad_hex": aad.hex(),
        "envelope": f"ghe1.{kem_id}.{b64u(ct)}.{b64u(iv)}.{b64u(body)}",
    }


def ev_ghe_open(i):
    parts = i["envelope"].split(".")
    if len(parts) != 5 or parts[0] != "ghe1" or not re.fullmatch(r"[a-z0-9]{1,32}", parts[1]):
        raise GErr("BAD_FORMAT")
    kem_id = parts[1]
    try:
        ct, iv, body = b64u_dec(parts[2]), b64u_dec(parts[3]), b64u_dec(parts[4])
    except GErr:
        raise GErr("BAD_FORMAT")
    k = _kem(kem_id)
    allowed = i.get("allowed_kem_ids")
    if allowed is not None and kem_id not in allowed:
        raise GErr("KEM_NOT_ALLOWED")
    if len(ct) != k["ct"] or len(iv) != IV_LEN or len(body) < TAG_LEN:
        raise GErr("BAD_FORMAT")
    _ghe_context(i["context"])
    ss = _ghe_decaps(kem_id, ct, unhex(i["seed_hex"]))
    try:
        pt = AESGCM(ghe_key(ss, kem_id, i["context"])).decrypt(
            iv, body, ghe_aad(kem_id, i["context"], ct)
        )
    except Exception:
        raise GErr("DECRYPT_FAILED")
    return {"plaintext_hex": pt.hex()}


# ---------------------------------------------------------------- AKP (JWK de ML-DSA-65)


def akp_jwk(seed: bytes, kid: str, private: bool) -> dict:
    pk, _ = mldsa65_keypair(seed)
    jwk = {"kty": "AKP", "alg": "ML-DSA-65", "kid": kid, "use": "sig", "pub": b64u(pk)}
    if private:
        jwk["priv"] = b64u(seed)
    return jwk


def akp_thumbprint(jwk: dict) -> str:
    # RFC 7638: miembros requeridos en orden lexicografico, sin espacios.
    canon = json.dumps(
        {"alg": jwk["alg"], "kty": "AKP", "pub": jwk["pub"]}, separators=(",", ":"), ensure_ascii=False
    )
    return b64u(sha256(canon.encode("utf-8")))


def ev_akp_jwk(i):
    jwk = akp_jwk(unhex(i["seed_hex"]), i["kid"], True)
    pub = {k: v for k, v in jwk.items() if k != "priv"}
    return {"public_jwk": pub, "private_jwk": jwk, "thumbprint": akp_thumbprint(jwk)}


def ev_akp_import(i):
    """Valida un JWK AKP y devuelve la clave publica (y el thumbprint)."""
    jwk = i["jwk"]
    if not isinstance(jwk, dict) or jwk.get("kty") != "AKP":
        raise GErr("UNSUPPORTED_KEY")
    if jwk.get("alg") != "ML-DSA-65":
        raise GErr("UNSUPPORTED_ALG")
    try:
        pub = b64u_dec(jwk["pub"])
    except (GErr, KeyError, TypeError):
        raise GErr("BAD_KEY")
    if len(pub) != MLDSA65_PK:
        raise GErr("BAD_KEY_LENGTH")
    if "priv" in jwk:
        try:
            seed = b64u_dec(jwk["priv"])
        except (GErr, TypeError):
            raise GErr("BAD_KEY")
        if len(seed) != MLDSA65_SEED:
            raise GErr("BAD_KEY_LENGTH")
        if mldsa65_keypair(seed)[0] != pub:
            raise GErr("KEY_MISMATCH")
    return {"public_hex": pub.hex(), "thumbprint": akp_thumbprint(jwk)}


# ---------------------------------------------------------------- JWS hibrido

POLICIES = {"classic": ("ES256",), "hybrid": ("ES256", "ML-DSA-65"), "pq": ("ML-DSA-65",)}


def _hdr(alg, kid, typ):
    # Orden fijo de miembros y JSON compacto: lo que producen Node y Java.
    return json.dumps({"alg": alg, "kid": kid, "typ": typ}, separators=(",", ":"), ensure_ascii=False)


def _sign_alg(alg, key, msg):
    if alg == "ES256":
        return es256_sign(key["scalar"], msg)
    return mldsa65_sign_det(key["seed"], msg, b"")


def jws_sign_json(payload: bytes, typ: str, es: dict, pq: dict) -> str:
    p64 = b64u(payload)
    sigs = []
    for alg, key in (("ES256", es), ("ML-DSA-65", pq)):
        prot = b64u(_hdr(alg, key["kid"], typ).encode())
        sig = _sign_alg(alg, key, f"{prot}.{p64}".encode())
        sigs.append({"protected": prot, "signature": b64u(sig)})
    return json.dumps({"payload": p64, "signatures": sigs}, separators=(",", ":"))


def jws_sign_compact(alg: str, payload: bytes, typ: str, key: dict) -> str:
    h = b64u(_hdr(alg, key["kid"], typ).encode())
    p64 = b64u(payload)
    return f"{h}.{p64}.{b64u(_sign_alg(alg, key, f'{h}.{p64}'.encode()))}"


def jws_sign_compact_pqs(payload: bytes, typ: str, es: dict, pq: dict) -> str:
    p64 = b64u(payload)
    h0 = _hdr("ES256", es["kid"], typ)
    h0 = h0[:-1] + "," + json.dumps("pqk") + ":" + json.dumps(pq["kid"]) + "}"
    pqs = mldsa65_sign_det(pq["seed"], f"{b64u(h0.encode())}.{p64}".encode(), b"")
    h = h0[:-1] + ',"pqs":"' + b64u(pqs) + '"}'
    hb = b64u(h.encode())
    return f"{hb}.{p64}.{b64u(es256_sign(es['scalar'], f'{hb}.{p64}'.encode()))}"


_PQS_TAIL = re.compile(r'^(.*),"pqs":"([A-Za-z0-9_-]+)"\}\Z', re.S)  # \Z: sin tolerar un LF final


def _jws_keys(keys, kid, alg):
    k = keys.get(kid)
    if k is None:
        raise GErr("UNKNOWN_KID")
    if k["alg"] != alg:
        raise GErr("ALG_MISMATCH")
    return k


def _check_sig(alg, key, signing_input: bytes, sig: bytes) -> bool:
    if alg == "ES256":
        return es256_verify(unhex(key["x_hex"]), unhex(key["y_hex"]), signing_input, sig)
    return mldsa65_verify(unhex(key["public_hex"]), signing_input, sig, b"")


def _b64(s):
    if not isinstance(s, str):
        raise GErr("BAD_JWS")
    try:
        return b64u_dec(s)
    except GErr:
        raise GErr("BAD_JWS")


def _json(raw: bytes):
    try:
        return json_strict(raw)
    except GErr:
        raise GErr("BAD_JWS")


def _parse_protected(b64: str):
    raw = _b64(b64)
    h = _json(raw)
    if not isinstance(h, dict):
        raise GErr("BAD_JWS")
    if "crit" in h:
        raise GErr("UNSUPPORTED_CRIT")
    alg = h.get("alg")
    if alg not in ("ES256", "ML-DSA-65"):
        raise GErr("UNSUPPORTED_ALG")
    if not isinstance(h.get("kid"), str) or not isinstance(h.get("typ"), str):
        raise GErr("BAD_JWS")
    return h, raw


def jws_verify(token: str, keys: dict, policy: str):
    """Devuelve (payload_b64u, algoritmos verificados). Politica = conjunto de algs exigido."""
    required = POLICIES.get(policy)
    if required is None:
        raise GErr("UNKNOWN_PROFILE")
    entries = []  # (alg, kid, protected_b64, sig_bytes, extra_pq)
    pqs_check = None
    if token.lstrip().startswith("{"):
        doc = _json(token.encode("utf-8"))
        if not isinstance(doc, dict) or set(doc) != {"payload", "signatures"}:
            raise GErr("BAD_JWS")
        p64 = doc["payload"]
        sigs = doc["signatures"]
        if not isinstance(p64, str) or not isinstance(sigs, list) or not 1 <= len(sigs) <= 4:
            raise GErr("BAD_JWS")
        _b64(p64)
        typs = set()
        for s in sigs:
            if not isinstance(s, dict) or set(s) != {"protected", "signature"}:
                raise GErr("BAD_JWS")
            h, _ = _parse_protected(s["protected"])
            sig = _b64(s["signature"])
            typs.add(h["typ"])
            entries.append((h["alg"], h["kid"], s["protected"], sig))
        if len(typs) != 1:
            raise GErr("BAD_JWS")
        if len({e[0] for e in entries}) != len(entries):
            raise GErr("BAD_JWS")
    else:
        parts = token.split(".")
        if len(parts) != 3:
            raise GErr("BAD_JWS")
        h, raw = _parse_protected(parts[0])
        p64 = parts[1]
        _b64(p64)
        sig = _b64(parts[2])
        entries.append((h["alg"], h["kid"], parts[0], sig))
        if "pqs" in h:
            m = _PQS_TAIL.match(raw.decode("utf-8", errors="replace"))
            if m is None or not isinstance(h.get("pqk"), str) or h["alg"] != "ES256":
                raise GErr("BAD_JWS")
            h0 = m.group(1) + "}"
            pqs_sig = _b64(m.group(2))
            pqs_check = (h["pqk"], b64u(h0.encode()), pqs_sig)
    verified = []
    for alg in required:
        e = next((x for x in entries if x[0] == alg), None)
        if e is not None:
            key = _jws_keys(keys, e[1], alg)
            if not _check_sig(alg, key, f"{e[2]}.{p64}".encode(), e[3]):
                raise GErr("INVALID_SIGNATURE")
            verified.append(alg)
        elif alg == "ML-DSA-65" and pqs_check is not None:
            kid, h0b, sig = pqs_check
            key = _jws_keys(keys, kid, alg)
            # el ES256 del compacto cubre al header con pqs; aca se valida el pqs sobre h0.payload
            if not _check_sig(alg, key, f"{h0b}.{p64}".encode(), sig):
                raise GErr("INVALID_SIGNATURE")
            verified.append(alg)
        else:
            raise GErr("PQ_SIGNATURE_MISSING" if alg == "ML-DSA-65" else "CLASSIC_SIGNATURE_MISSING")
    return p64, verified


def ev_jws_verify(i):
    p64, algs = jws_verify(i["token"], i["keys"], i["policy"])
    return {"valid": True, "algorithms": algs, "payload_b64u": p64}


# ---------------------------------------------------------------- registro

PQ_OPS = {}
for _n, _f in list(globals().items()):
    if _n.startswith("ev_"):
        _k = _n[3:].replace("_", "-")
        PQ_OPS["ghe1" + _k[3:] if _k.startswith("ghe-") else _k] = _f
