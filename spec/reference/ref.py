"""Implementación de referencia de los algoritmos de guardian (solo stdlib y `cryptography`).

Es independiente de Node y de Java. Cada evaluador `ev_*` recibe el `inputs` de un vector
(JSON: los bytes van en hex con sufijo `_hex`) y devuelve el `expected`; los rechazos se
modelan con `GErr(code)`. Los códigos de error son parte del contrato (ver cada spec).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import unicodedata
import zlib
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


class GErr(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------- utilidades comunes


def unhex(s: str) -> bytes:
    return bytes.fromhex(s)


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64u_dec(s: str) -> bytes:
    """base64url estricto: sin padding, alfabeto exacto, forma canónica."""
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", s) or len(s) % 4 == 1:
        raise GErr("BAD_ENCODING")
    out = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64u(out) != s:
        raise GErr("BAD_ENCODING")
    return out


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hmac256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def ct_eq(a, b) -> bool:
    if isinstance(a, str):
        a = a.encode()
    if isinstance(b, str):
        b = b.encode()
    return hmac.compare_digest(a, b)


def lp(x) -> bytes:
    b = x if isinstance(x, (bytes, bytearray)) else x.encode("utf-8")
    if len(b) > 0xFFFF:
        raise GErr("LP_TOO_LONG")
    return len(b).to_bytes(2, "big") + bytes(b)


def lp_read(buf: bytes, pos: int):
    if pos + 2 > len(buf):
        raise GErr("BAD_HEADER")
    n = int.from_bytes(buf[pos : pos + 2], "big")
    if pos + 2 + n > len(buf):
        raise GErr("BAD_HEADER")
    return buf[pos + 2 : pos + 2 + n], pos + 2 + n


B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def b62(data: bytes, width: int) -> str:
    n = int.from_bytes(data, "big")
    if n >= 62**width:
        raise GErr("B62_OVERFLOW")
    out = []
    for _ in range(width):
        n, r = divmod(n, 62)
        out.append(B62[r])
    return "".join(reversed(out))


def b62_int(s: str) -> int:
    n = 0
    for c in s:
        n = n * 62 + B62.index(c)
    return n


def has_control(s: str) -> bool:
    return any(unicodedata.category(c) == "Cc" for c in s)


def reject_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise GErr("BAD_JSON")
        d[k] = v
    return d


def json_strict(s: bytes):
    try:
        return json.loads(s.decode("utf-8"), object_pairs_hook=reject_dups)
    except GErr:
        raise
    except Exception:
        raise GErr("BAD_JSON")


# ---------------------------------------------------------------- HKDF (RFC 5869)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac256(salt if salt else b"\x00" * 32, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 32:
        raise GErr("HKDF_LENGTH")
    t, okm, i = b"", b"", 1
    while len(okm) < length:
        t = hmac256(prk, t + info + bytes([i]))
        okm += t
        i += 1
    return okm[:length]


def ev_hkdf_extract(i):
    return {"prk_hex": hkdf_extract(unhex(i["salt_hex"]), unhex(i["ikm_hex"])).hex()}


def ev_hkdf(i):
    prk = hkdf_extract(unhex(i["salt_hex"]), unhex(i["ikm_hex"]))
    return {
        "prk_hex": prk.hex(),
        "okm_hex": hkdf_expand(prk, unhex(i["info_hex"]), i["length"]).hex(),
    }


# ---------------------------------------------------------------- GKD-1

PURPOSES = [
    "kek",
    "apikey",
    "apikey-lookup",
    "refresh",
    "captcha",
    "csrf",
    "otp",
    "webhook",
    "session",
    "audit-chain",
]
VERSION_STATES = ["active", "verify-only", "retired"]
_SEG_RE = re.compile(r"[a-z][a-z0-9-]{0,31}:.+", re.S)


def dec(v) -> str:
    if isinstance(v, bool) or not isinstance(v, int) or v < 1 or v > 0xFFFFFFFF:
        raise GErr("INVALID_VERSION")
    return str(v)


def check_segment(seg: str) -> None:
    if not isinstance(seg, str) or not _SEG_RE.fullmatch(seg) or has_control(seg):
        raise GErr("INVALID_SEGMENT")
    if len(seg.encode("utf-8")) > 255:
        raise GErr("INVALID_SEGMENT")


def gkd_prk(root: bytes) -> bytes:
    if len(root) < 32:
        raise GErr("ROOT_TOO_SHORT")
    return hkdf_extract(sha256(b"guardian/gkd/1"), root)


def gkd_k(root: bytes, purpose: str, v) -> bytes:
    prk = gkd_prk(root)
    if purpose not in PURPOSES:
        raise GErr("UNKNOWN_PURPOSE")
    info = b"gkd1" + lp("purpose") + lp(purpose) + lp(dec(v))
    return hkdf_expand(prk, info, 32)


def gkd_child(k: bytes, seg: str) -> bytes:
    check_segment(seg)
    return hkdf_expand(k, b"gkd1" + lp("child") + lp(seg), 32)


def gkd_sk(root: bytes, purpose: str, v, segs) -> bytes:
    k = gkd_k(root, purpose, v)
    for s in segs:
        k = gkd_child(k, s)
    return k


def ev_gkd_prk(i):
    return {"prk_hex": gkd_prk(unhex(i["root_hex"])).hex()}


def ev_gkd_derive(i):
    root = unhex(i["root_hex"])
    k = gkd_k(root, i["purpose"], i["version"])
    out = {"k_hex": k.hex()}
    for s in i["segments"]:
        k = gkd_child(k, s)
    out["key_hex"] = k.hex()
    return out


def ev_gkd_child(i):
    k = unhex(i["key_hex"])
    for s in i["segments"]:
        k = gkd_child(k, s)
    return {"key_hex": k.hex()}


def ev_gkd_all_purposes(i):
    root = unhex(i["root_hex"])
    return {"keys_hex": {p: gkd_k(root, p, i["version"]).hex() for p in PURPOSES}}


def ev_gkd_version_policy(i):
    st, op = i["state"], i["operation"]
    if st not in VERSION_STATES or op not in ("issue", "validate"):
        raise GErr("INVALID_ARGUMENT")
    if st == "retired":
        raise GErr("VERSION_RETIRED")
    if st == "verify-only" and op == "issue":
        raise GErr("VERSION_NOT_ACTIVE")
    return {"allowed": True}


# ---------------------------------------------------------------- GAK-1


def gak_secret(root, v, tenant, client, gen, kid: str, env: str) -> str:
    sk = gkd_sk(root, "apikey", v, ["tenant:" + tenant, "client:" + client, "gen:" + dec(gen)])
    return b62(hmac256(sk, b"gak1" + lp(kid) + lp(env)), 43)


def gak_generate(root, v, prefix, env, kid_bytes, tenant, client, gen):
    if not re.fullmatch(r"[a-z]{2,8}", prefix):
        raise GErr("BAD_PREFIX")
    if not re.fullmatch(r"[a-z0-9]{2,8}", env):
        raise GErr("BAD_ENV")
    if len(kid_bytes) != 12:
        raise GErr("BAD_KID")
    kid = b62(kid_bytes, 17)
    sk = gkd_sk(root, "apikey", v, ["tenant:" + tenant, "client:" + client, "gen:" + dec(gen)])
    secret = b62(hmac256(sk, b"gak1" + lp(kid) + lp(env)), 43)
    body = f"{prefix}_{env}_{kid}_{secret}"
    check = b62(zlib.crc32(body.encode()).to_bytes(4, "big"), 6)
    return {
        "sk_hex": sk.hex(),
        "kid": kid,
        "secret": secret,
        "crc": check,
        "key": f"{body}_{check}",
    }


def ev_gak_generate(i):
    return gak_generate(
        unhex(i["root_hex"]),
        i["version"],
        i["prefix"],
        i["env"],
        unhex(i["kid_hex"]),
        i["tenant"],
        i["client"],
        i["generation"],
    )


def gak_parse(key: str, prefix=None):
    parts = key.split("_") if isinstance(key, str) else []
    if len(parts) != 5:
        raise GErr("BAD_FORMAT")
    p, env, kid, secret, check = parts
    if not (
        re.fullmatch(r"[a-z]{2,8}", p)
        and re.fullmatch(r"[a-z0-9]{2,8}", env)
        and re.fullmatch(r"[0-9A-Za-z]{17}", kid)
        and re.fullmatch(r"[0-9A-Za-z]{43}", secret)
        and re.fullmatch(r"[0-9A-Za-z]{6}", check)
    ):
        raise GErr("BAD_FORMAT")
    if b62_int(kid) >= 1 << 96 or b62_int(secret) >= 1 << 256:
        raise GErr("BAD_FORMAT")
    expected = b62(zlib.crc32("_".join(parts[:4]).encode()).to_bytes(4, "big"), 6)
    if not ct_eq(expected, check):
        raise GErr("BAD_CRC")
    if prefix is not None and p != prefix:
        raise GErr("PREFIX_MISMATCH")
    return {"prefix": p, "env": env, "kid": kid, "secret": secret, "check": check}


def ev_gak_parse(i):
    return gak_parse(i["key"], i.get("prefix"))


def ev_gak_lookup(i):
    sk = gkd_sk(unhex(i["root_hex"]), "apikey-lookup", i["version"], [])
    return {"sk_hex": sk.hex(), "lookup_hex": hmac256(sk, i["credential"].encode()).hex()}


def ev_gak_validate(i):
    root, rec, now = unhex(i["root_hex"]), i["record"], i["now"]
    p = gak_parse(i["key"], i["prefix"])
    if p["env"] != rec["env"]:
        raise GErr("ENV_MISMATCH")
    if p["kid"] != rec["kid"]:
        raise GErr("KID_NOT_FOUND")
    if rec["status"] == "revoked":
        raise GErr("KEY_REVOKED")
    if rec["status"] != "active":
        raise GErr("KEY_INACTIVE")
    if rec.get("expires_at") is not None and now >= rec["expires_at"]:
        raise GErr("KEY_EXPIRED")
    if rec["master_key_state"] == "retired":
        raise GErr("VERSION_RETIRED")
    g = rec["generation"]
    args = (root, rec["version"], rec["tenant"], rec["client"])
    cur = gak_secret(*args, g, p["kid"], p["env"])
    prev = None
    if g > 1 and rec.get("grace_until") is not None:
        prev = gak_secret(*args, g - 1, p["kid"], p["env"])
    if ct_eq(cur, p["secret"]):
        return {"valid": True, "generation": g}
    if prev is not None and ct_eq(prev, p["secret"]):
        if now < rec["grace_until"]:
            return {"valid": True, "generation": g - 1}
        raise GErr("GENERATION_EXPIRED")
    raise GErr("INVALID_SECRET")


# ---------------------------------------------------------------- GRS-1

_UNRES = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
SCHEMES = {
    "GRS1-HMAC-SHA256": "hmac",
    "GRS1-ES256": "es256",
    "GRS1-ED25519": "ed25519",
    "GRS1-MLDSA65": "mldsa65",  # post-cuantico (spec/PQ-PROFILES.md); vectores en spec/vectors/pq/
}
SIG_LEN = {"hmac": 32, "es256": 64, "ed25519": 64, "mldsa65": 3309}


def pct_decode(s: str) -> bytes:
    raw, out, k = s.encode("utf-8"), bytearray(), 0
    while k < len(raw):
        c = raw[k]
        if c == 0x25:
            h = raw[k + 1 : k + 3]
            if len(h) != 2 or not re.fullmatch(rb"[0-9A-Fa-f]{2}", h):
                raise GErr("BAD_PERCENT_ENCODING")
            out.append(int(h, 16))
            k += 3
        else:
            out.append(c)
            k += 1
    return bytes(out)


def pct_encode(b: bytes) -> str:
    return "".join(chr(c) if c in _UNRES else "%%%02X" % c for c in b)


def canonical_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or has_control(path) or "#" in path:
        raise GErr("BAD_PATH")
    return "/".join(pct_encode(pct_decode(seg)) for seg in path.split("/"))


def canonical_query(q: str) -> str:
    if has_control(q) or "#" in q:
        raise GErr("BAD_QUERY")
    pairs = []
    for pair in q.split("&"):
        if pair == "":
            continue
        n, _, v = pair.partition("=")
        pairs.append((pct_encode(pct_decode(n)), pct_encode(pct_decode(v))))
    # Orden ESTABLE por nombre (bytes): los valores de una clave repetida conservan su orden de aparición.
    return "&".join(f"{n}={v}" for n, v in sorted(pairs, key=lambda p: p[0]))


def grs_canonical(req, signed, ts: str, nonce: str) -> str:
    method = req["method"].upper()
    if not re.fullmatch(r"[A-Z]+", method) or not method.isascii():
        raise GErr("BAD_METHOD")
    target = req["target"]
    path, _, query = target.partition("?")
    if "host" not in signed:
        raise GErr("HOST_NOT_SIGNED")
    lines = []
    for name in signed:
        found = [v for n, v in req["headers"] if n.lower() == name]
        if not found:
            raise GErr("MISSING_SIGNED_HEADER")
        if len(found) > 1:
            raise GErr("DUPLICATE_SIGNED_HEADER")
        val = found[0].strip(" \t")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in val):
            raise GErr("BAD_HEADER_VALUE")
        lines.append(f"{name}:{val}")
    body = bytes.fromhex(req["body_hex"])
    return "\n".join(
        [
            "GRS1",
            method,
            canonical_path(path),
            canonical_query(query),
            "\n".join(lines),
            ts,
            nonce,
            sha256(body).hex(),
        ]
    )


def grs_parse_auth(h: str):
    scheme, sp, rest = h.partition(" ")
    if sp != " " or scheme not in SCHEMES:
        raise GErr("UNSUPPORTED_SCHEME")
    params = {}
    for part in rest.split(","):
        k, eq, v = part.partition("=")
        if not eq or k in params or k not in ("kid", "ts", "nonce", "headers", "sig"):
            raise GErr("BAD_AUTHORIZATION")
        params[k] = v
    if len(params) != 5:
        raise GErr("BAD_AUTHORIZATION")
    if not re.fullmatch(r"[A-Za-z0-9._~-]{1,64}", params["kid"]):
        raise GErr("BAD_AUTHORIZATION")
    if not re.fullmatch(r"0|[1-9][0-9]{0,11}", params["ts"]):
        raise GErr("BAD_TS")
    try:
        if len(b64u_dec(params["nonce"])) != 16:
            raise GErr("BAD_NONCE")
    except GErr:
        raise GErr("BAD_NONCE")
    names = params["headers"].split(";")
    if (
        not all(re.fullmatch(r"[a-z0-9-]+", n) for n in names)
        or len(set(names)) != len(names)
        or "host" not in names
    ):
        raise GErr("BAD_SIGNED_HEADERS")
    try:
        sig = b64u_dec(params["sig"])
    except GErr:
        raise GErr("BAD_SIGNATURE_FORMAT")
    if len(sig) != SIG_LEN[SCHEMES[scheme]]:
        raise GErr("BAD_SIGNATURE_FORMAT")
    return {**params, "scheme": scheme, "alg": SCHEMES[scheme], "names": names, "sig": sig}


def _ec_pub(x: bytes, y: bytes):
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
    ).public_key()


def grs_sign_bytes(key, alg: str, canonical: str) -> bytes:
    msg = canonical.encode("utf-8")
    if alg == "hmac":
        return hmac256(unhex(key["key_hex"]), msg)
    if alg == "ed25519":
        return ed25519.Ed25519PrivateKey.from_private_bytes(unhex(key["seed_hex"])).sign(msg)
    if alg == "mldsa65":
        import pqref  # opcional: solo para los vectores post-cuanticos

        return pqref.mldsa65_sign_det(unhex(key["seed_hex"]), msg, pqref.GRS_MLDSA_CTX)
    if alg == "es256":
        priv = ec.derive_private_key(int(key["scalar_hex"], 16), ec.SECP256R1())
        der = priv.sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        r, s = decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    raise GErr("ALG_MISMATCH")


def ev_grs_hmac_key(i):
    if i["mode"] == "webhook":
        k = gkd_sk(unhex(i["root_hex"]), "webhook", i["version"], i["segments"])
        return {"key_hex": k.hex()}
    if i["mode"] == "apikey":
        # M = secreto de GAK-1 como entero de 32 bytes (lo conoce el cliente)
        m = b62_int(i["secret"]).to_bytes(32, "big")
        return {"key_hex": hkdf_expand(m, b"grs1" + lp("apikey-hmac"), 32).hex()}
    raise GErr("INVALID_ARGUMENT")


def ev_grs_canonical_path(i):
    return {"canonical": canonical_path(i["path"])}


def ev_grs_canonical_query(i):
    return {"canonical": canonical_query(i["query"])}


def ev_grs_canonical_request(i):
    return {
        "canonical": grs_canonical(i["request"], i["signed_headers"], i["ts"], i["nonce"]),
        "body_sha256_hex": sha256(unhex(i["request"]["body_hex"])).hex(),
    }


def ev_grs_sign(i):
    nonce = b64u(unhex(i["nonce_hex"]))
    canonical = grs_canonical(i["request"], i["signed_headers"], i["ts"], nonce)
    alg = SCHEMES[i["scheme"]]
    sig = b64u(grs_sign_bytes(i["key"], alg, canonical))
    auth = (
        f"{i['scheme']} kid={i['kid']},ts={i['ts']},nonce={nonce},"
        f"headers={';'.join(i['signed_headers'])},sig={sig}"
    )
    return {"nonce": nonce, "canonical": canonical, "signature": sig, "authorization": auth}


def grs_verify(i):
    p = grs_parse_auth(i["authorization"])
    key = i["keys"].get(p["kid"])
    if key is None:
        raise GErr("UNKNOWN_KID")
    if key["alg"] != p["alg"]:
        raise GErr("ALG_MISMATCH")
    if abs(i["now"] - int(p["ts"])) > i["skew"]:
        raise GErr("TS_OUT_OF_SKEW")
    canonical = grs_canonical(i["request"], p["names"], p["ts"], p["nonce"])
    msg = canonical.encode("utf-8")
    if p["alg"] == "hmac":
        ok = ct_eq(hmac256(unhex(key["key_hex"]), msg), p["sig"])
    elif p["alg"] == "mldsa65":
        import pqref

        ok = pqref.mldsa65_verify(unhex(key["public_hex"]), msg, p["sig"], pqref.GRS_MLDSA_CTX)
    else:
        try:
            if p["alg"] == "ed25519":
                ed25519.Ed25519PublicKey.from_public_bytes(unhex(key["public_hex"])).verify(
                    p["sig"], msg
                )
            else:
                pub = _ec_pub(unhex(key["x_hex"]), unhex(key["y_hex"]))
                r = int.from_bytes(p["sig"][:32], "big")
                s = int.from_bytes(p["sig"][32:], "big")
                pub.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
            ok = True
        except (InvalidSignature, ValueError):
            ok = False
    if not ok:
        raise GErr("INVALID_SIGNATURE")
    return {"valid": True, "kid": p["kid"], "nonce": p["nonce"]}


def ev_grs_verify(i):
    return grs_verify(i)


def ev_grs_verify_sequence(i):
    seen, results = {}, []
    for ev in i["events"]:
        try:
            r = grs_verify({**ev, "keys": i["keys"], "skew": i["skew"]})
            if not ev.get("store_available", True):
                raise GErr("STORE_UNAVAILABLE")
            k = (r["kid"], r["nonce"])
            if k in seen and seen[k] > ev["now"]:
                raise GErr("REPLAYED_NONCE")
            seen[k] = ev["now"] + 2 * i["skew"]
            results.append({"accepted": True})
        except GErr as e:
            results.append({"error": e.code})
    return {"results": results}


# ---------------------------------------------------------------- GEE-1


def _kek(root, v, context):
    try:
        check_segment("ctx:" + context)
    except GErr:
        raise GErr("INVALID_CONTEXT")
    return gkd_sk(root, "kek", v, ["ctx:" + context])


def _check_record_id(rid):
    if not isinstance(rid, str) or rid == "" or has_control(rid) or len(rid.encode()) > 255:
        raise GErr("INVALID_RECORD_ID")


def gee_aad(v, context, rid) -> bytes:
    return b"gee1" + lp(dec(v)) + lp(context) + lp(rid)


def ev_gee_encrypt(i):
    root, v = unhex(i["root_hex"]), i["version"]
    st = i["versions"].get(dec(v))
    if st is None:
        raise GErr("UNKNOWN_VERSION")
    if st != "active":
        raise GErr("VERSION_NOT_ACTIVE")
    iv = unhex(i["iv_hex"])
    if len(iv) != 12:
        raise GErr("BAD_IV")
    _check_record_id(i["record_id"])
    kek = _kek(root, v, i["context"])
    aad = gee_aad(v, i["context"], i["record_id"])
    ct = AESGCM(kek).encrypt(iv, unhex(i["plaintext_hex"]), aad)
    return {
        "kek_hex": kek.hex(),
        "aad_hex": aad.hex(),
        "blob": f"gee1.{dec(v)}.{b64u(iv)}.{b64u(ct)}",
    }


def ev_gee_decrypt(i):
    parts = i["blob"].split(".")
    if len(parts) != 4 or parts[0] != "gee1" or not re.fullmatch(r"[1-9][0-9]{0,9}", parts[1]):
        raise GErr("BAD_FORMAT")
    v = int(parts[1])
    if v > 0xFFFFFFFF:
        raise GErr("BAD_FORMAT")
    st = i["versions"].get(parts[1])
    if st is None:
        raise GErr("UNKNOWN_VERSION")
    if st == "retired":
        raise GErr("VERSION_RETIRED")
    try:
        iv, ct = b64u_dec(parts[2]), b64u_dec(parts[3])
    except GErr:
        raise GErr("BAD_FORMAT")
    if len(iv) != 12 or len(ct) < 16:
        raise GErr("BAD_FORMAT")
    _check_record_id(i["record_id"])
    kek = _kek(unhex(i["root_hex"]), v, i["context"])
    try:
        pt = AESGCM(kek).decrypt(iv, ct, gee_aad(v, i["context"], i["record_id"]))
    except InvalidTag:
        raise GErr("DECRYPT_FAILED")
    return {"plaintext_hex": pt.hex()}


# ---------------------------------------------------------------- GCT-1

GCT_FIELDS = ["v", "sid", "cid", "kind", "lvl", "act", "host", "ipH", "iat", "exp"]
GCT_MAX_TTL = 600
GCT_IAT_SKEW = 60


def _isint(x):
    return isinstance(x, int) and not isinstance(x, bool)


def gct_ip_hash(root, v, ip: str, date: str) -> str:
    ik = gkd_sk(root, "captcha", v, ["scope:ip"])
    return b64u(hmac256(ik, lp(ip) + lp(date))[:16])


def _utc_date(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")


def ev_gct_ip_hash(i):
    return {"ipH": gct_ip_hash(unhex(i["root_hex"]), i["version"], i["ip"], i["date"])}


def ev_gct_issue(i):
    p = i["payload"]
    if list(p.keys()) != GCT_FIELDS:
        raise GErr("BAD_PAYLOAD")
    root = unhex(i["root_hex"])
    pj = json.dumps(p, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    pb = b64u(pj)
    key = gkd_sk(root, "captcha", p["v"], ["site:" + p["sid"]])
    mac = hmac256(key, b"gct1." + pb.encode())
    return {
        "payload_json": pj.decode("utf-8"),
        "key_hex": key.hex(),
        "token": f"gct1.{pb}.{b64u(mac)}",
    }


def gct_verify(i):
    parts = i["token"].split(".")
    if len(parts) != 3 or parts[0] != "gct1":
        raise GErr("BAD_FORMAT")
    pj = b64u_dec(parts[1])
    p = json_strict(pj)
    if not isinstance(p, dict) or not _isint(p.get("v")) or not isinstance(p.get("sid"), str):
        raise GErr("BAD_PAYLOAD")
    st = i["versions"].get(str(p["v"]))
    if st is None:
        raise GErr("UNKNOWN_VERSION")
    if st == "retired":
        raise GErr("VERSION_RETIRED")
    root = unhex(i["root_hex"])
    key = gkd_sk(root, "captcha", p["v"], ["site:" + p["sid"]])
    if not ct_eq(hmac256(key, b"gct1." + parts[1].encode()), b64u_dec(parts[2])):
        raise GErr("INVALID_MAC")
    ok = (
        sorted(p.keys()) == sorted(GCT_FIELDS)
        and all(isinstance(p[k], str) for k in ("sid", "cid", "kind", "act", "host", "ipH"))
        and all(_isint(p[k]) for k in ("v", "lvl", "iat", "exp"))
        and p["cid"] != ""
    )
    if not ok:
        raise GErr("BAD_PAYLOAD")
    if p["sid"] != i["expected_site"]:
        raise GErr("SITE_MISMATCH")
    if p["exp"] <= p["iat"] or p["exp"] - p["iat"] > GCT_MAX_TTL:
        raise GErr("INVALID_TTL")
    now = i["now"]
    if now >= p["exp"]:
        raise GErr("EXPIRED")
    if p["iat"] > now + GCT_IAT_SKEW:
        raise GErr("NOT_YET_VALID")
    if i.get("expected_host") is not None and p["host"] != i["expected_host"]:
        raise GErr("HOST_MISMATCH")
    if i.get("ip") is not None:
        want = gct_ip_hash(root, p["v"], i["ip"], _utc_date(p["iat"]))
        if p["ipH"] == "" or not ct_eq(want, p["ipH"]):
            raise GErr("IP_MISMATCH")
    return {"payload": p}


def ev_gct_verify(i):
    return gct_verify(i)


def ev_gct_redeem_sequence(i):
    seen, res = set(), []
    for cid in i["cids"]:
        if cid in seen:
            res.append({"error": "REPLAYED_CID"})
        else:
            seen.add(cid)
            res.append({"accepted": True})
    return {"results": res}


# ---------------------------------------------------------------- GKB-1

GKB_ALGS = ["aes-256", "hmac-sha256", "ec-p256", "ed25519", "raw"]
GKB_USAGES = ["sign", "verify", "encrypt", "decrypt", "wrap", "unwrap", "derive", "mac"]
GKB_MODES = ["both", "generate-only", "verify-only"]
GKB_EXPORT = ["none", "trusted", "any"]
_GEN_USAGES = {"sign", "encrypt", "wrap", "derive"}
_VER_USAGES = {"verify", "decrypt", "unwrap"}
_OP_USAGE = {
    "sign": "sign",
    "verify": "verify",
    "encrypt": "encrypt",
    "decrypt": "decrypt",
    "wrap": "wrap",
    "unwrap": "unwrap",
    "derive": "derive",
    "mac-generate": "mac",
    "mac-verify": "mac",
}
_GEN_OPS = {"sign", "encrypt", "wrap", "derive", "mac-generate"}
_NOT_AFTER = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def not_after_epoch(s: str) -> int:
    if s == "":
        return -1
    if not _NOT_AFTER.fullmatch(s):
        raise GErr("INVALID_NOT_AFTER")
    try:
        return int(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        raise GErr("INVALID_NOT_AFTER")


def gkb_validate_header(h):
    if h["alg"] not in GKB_ALGS:
        raise GErr("INVALID_ALG")
    if h["usage"] not in GKB_USAGES:
        raise GErr("INVALID_USAGE")
    if h["mode"] not in GKB_MODES:
        raise GErr("INVALID_MODE")
    if h["exportability"] not in GKB_EXPORT:
        raise GErr("INVALID_EXPORTABILITY")
    dec(h["version"])
    kid = h["kid"]
    if kid == "" or has_control(kid) or len(kid.encode()) > 128:
        raise GErr("INVALID_KID")
    not_after_epoch(h["not_after"])
    if (h["usage"] in _GEN_USAGES and h["mode"] == "verify-only") or (
        h["usage"] in _VER_USAGES and h["mode"] == "generate-only"
    ):
        raise GErr("INCONSISTENT_ATTRIBUTES")


def gkb_header_bytes(h) -> bytes:
    gkb_validate_header(h)
    return b"GKB1" + b"".join(
        lp(x)
        for x in (
            h["alg"],
            h["usage"],
            h["mode"],
            h["exportability"],
            dec(h["version"]),
            h["kid"],
            h["not_after"],
        )
    )


def gkb_parse_header(b: bytes):
    if b[:4] != b"GKB1":
        raise GErr("BAD_HEADER")
    pos, fields = 4, []
    for _ in range(7):
        f, pos = lp_read(b, pos)
        try:
            fields.append(f.decode("utf-8"))
        except UnicodeDecodeError:
            raise GErr("BAD_HEADER")
    if pos != len(b):
        raise GErr("BAD_HEADER")
    if not re.fullmatch(r"[1-9][0-9]{0,9}", fields[4]):
        raise GErr("INVALID_VERSION")
    h = dict(
        zip(["alg", "usage", "mode", "exportability", "version", "kid", "not_after"], fields)
    )
    h["version"] = int(h["version"])
    gkb_validate_header(h)
    return h


def _key_len_ok(alg: str, n: int) -> bool:
    return {
        "aes-256": n == 32,
        "ec-p256": n == 32,
        "ed25519": n == 32,
        "hmac-sha256": 32 <= n <= 128,
        "raw": 1 <= n <= 1024,
    }[alg]


def _kbpk(root, v):
    return gkd_sk(root, "kek", v, ["ctx:gkb1"])


def ev_gkb_wrap(i):
    h = i["header"]
    st = i["versions"].get(dec(h["version"]))
    if st is None:
        raise GErr("UNKNOWN_VERSION")
    if st != "active":
        raise GErr("VERSION_NOT_ACTIVE")
    hb = gkb_header_bytes(h)
    key, iv = unhex(i["key_hex"]), unhex(i["iv_hex"])
    if not _key_len_ok(h["alg"], len(key)):
        raise GErr("INVALID_KEY_LENGTH")
    if len(iv) != 12:
        raise GErr("BAD_IV")
    kbpk = _kbpk(unhex(i["root_hex"]), h["version"])
    ct = AESGCM(kbpk).encrypt(iv, key, hb)
    return {
        "header_hex": hb.hex(),
        "kbpk_hex": kbpk.hex(),
        "block": f"gkb1.{b64u(hb)}.{b64u(iv)}.{b64u(ct)}",
    }


def ev_gkb_unwrap(i):
    parts = i["block"].split(".")
    if len(parts) != 4 or parts[0] != "gkb1":
        raise GErr("BAD_FORMAT")
    try:
        hb, iv, ct = b64u_dec(parts[1]), b64u_dec(parts[2]), b64u_dec(parts[3])
    except GErr:
        raise GErr("BAD_FORMAT")
    h = gkb_parse_header(hb)
    if len(iv) != 12 or len(ct) < 17:
        raise GErr("BAD_FORMAT")
    st = i["versions"].get(str(h["version"]))
    if st is None:
        raise GErr("UNKNOWN_VERSION")
    if st == "retired":
        raise GErr("VERSION_RETIRED")
    kbpk = _kbpk(unhex(i["root_hex"]), h["version"])
    try:
        key = AESGCM(kbpk).decrypt(iv, ct, hb)
    except InvalidTag:
        raise GErr("DECRYPT_FAILED")
    if not _key_len_ok(h["alg"], len(key)):
        raise GErr("INVALID_KEY_LENGTH")
    return {"header": h, "key_hex": key.hex()}


def ev_gkb_check_use(i):
    h, op, now = i["header"], i["operation"], i["now"]
    gkb_validate_header(h)
    na = not_after_epoch(h["not_after"])
    if na != -1 and now > na:
        raise GErr("EXPIRED")
    if op == "export":
        e = h["exportability"]
        if e == "none" or (e == "trusted" and not i.get("destination_trusted", False)):
            raise GErr("EXPORT_DENIED")
        return {"allowed": True}
    if op not in _OP_USAGE:
        raise GErr("INVALID_OPERATION")
    if _OP_USAGE[op] != h["usage"]:
        raise GErr("USAGE_VIOLATION")
    gen = op in _GEN_OPS
    if (gen and h["mode"] == "verify-only") or (not gen and h["mode"] == "generate-only"):
        raise GErr("MODE_VIOLATION")
    return {"allowed": True}


def kcv(key: bytes) -> str:
    return hmac256(key, b"gkb1-kcv").hex()[:6]


def ev_gkb_kcv(i):
    return {"kcv": kcv(unhex(i["key_hex"]))}


def ev_gkb_thumbprint(i):
    j = i["jwk"]
    if j.get("kty") == "EC" and j.get("crv") == "P-256":
        c = {"crv": j["crv"], "kty": "EC", "x": j["x"], "y": j["y"]}
    elif j.get("kty") == "OKP" and j.get("crv") == "Ed25519":
        c = {"crv": j["crv"], "kty": "OKP", "x": j["x"]}
    else:
        raise GErr("UNSUPPORTED_KEY")
    s = json.dumps(c, separators=(",", ":"), sort_keys=True)
    return {"canonical": s, "thumbprint": b64u(sha256(s.encode()))}


# ---------------------------------------------------------------- SSS-1


def gf_mul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r


def gf_inv(a: int) -> int:
    if a == 0:
        raise GErr("DIVISION_BY_ZERO")
    r, p = 1, a
    for _ in range(7):  # a^254
        p = gf_mul(p, p)
        r = gf_mul(r, p)
    return r


def ev_gf_mul(i):
    return {"product": gf_mul(i["a"], i["b"])}


def ev_gf_inv(i):
    return {"inverse": gf_inv(i["a"])}


def sss_checksum(secret: bytes) -> bytes:
    return hmac256(secret, b"sss1-checksum")[:4]


def sss_encode(set_id, k, n, x, cs, y) -> str:
    return "sss1." + b64u(b"\x01" + set_id + bytes([k, n, x]) + cs + y)


def sss_decode(s: str):
    if not isinstance(s, str) or not s.startswith("sss1."):
        raise GErr("INVALID_SHARE")
    try:
        raw = b64u_dec(s[5:])
    except GErr:
        raise GErr("INVALID_SHARE")
    if len(raw) < 12 + 16 or len(raw) > 12 + 1024 or raw[0] != 1:
        raise GErr("INVALID_SHARE")
    k, n, x = raw[5], raw[6], raw[7]
    if k < 2 or n < k or x < 1 or x > n:
        raise GErr("INVALID_SHARE")
    return {"set_id": raw[1:5], "k": k, "n": n, "x": x, "cs": raw[8:12], "y": raw[12:]}


def ev_sss_parse(i):
    p = sss_decode(i["share"])
    return {
        "set_id_hex": p["set_id"].hex(),
        "k": p["k"],
        "n": p["n"],
        "index": p["x"],
        "checksum_hex": p["cs"].hex(),
        "y_hex": p["y"].hex(),
    }


def ev_sss_split(i):
    secret, set_id, coeffs = unhex(i["secret_hex"]), unhex(i["set_id_hex"]), unhex(i["coefficients_hex"])
    k, n = i["k"], i["n"]
    if not (2 <= k <= n <= 255) or not (16 <= len(secret) <= 1024) or len(set_id) != 4:
        raise GErr("INVALID_PARAMS")
    if len(coeffs) != len(secret) * (k - 1):
        raise GErr("INVALID_PARAMS")
    cs = sss_checksum(secret)
    shares = []
    for x in range(1, n + 1):
        if i.get("emit") is not None and x not in i["emit"]:
            continue
        y = bytearray()
        for j, s0 in enumerate(secret):
            acc = 0
            for c in range(k - 1, 0, -1):  # Horner: a_{k-1}..a_1
                acc = gf_mul(acc ^ coeffs[j * (k - 1) + c - 1], x)
            y.append(acc ^ s0)
        shares.append({"index": x, "share": sss_encode(set_id, k, n, x, cs, bytes(y))})
    return {"checksum_hex": cs.hex(), "shares": shares}


def ev_sss_combine(i):
    ps = [sss_decode(s) for s in i["shares"]]
    ref = ps[0]
    for p in ps:
        if (p["set_id"], p["k"], p["n"], p["cs"], len(p["y"])) != (
            ref["set_id"],
            ref["k"],
            ref["n"],
            ref["cs"],
            len(ref["y"]),
        ):
            raise GErr("SET_MISMATCH")
    if len({p["x"] for p in ps}) != len(ps):
        raise GErr("DUPLICATE_INDEX")
    if len(ps) < ref["k"]:
        raise GErr("INSUFFICIENT_SHARES")
    use = sorted(ps, key=lambda p: p["x"])[: ref["k"]]
    secret = bytearray()
    for j in range(len(ref["y"])):
        acc = 0
        for a in use:
            num, den = 1, 1
            for b in use:
                if b is not a:
                    num = gf_mul(num, b["x"])
                    den = gf_mul(den, b["x"] ^ a["x"])
            acc ^= gf_mul(a["y"][j], gf_mul(num, gf_inv(den)))
        secret.append(acc)
    if not ct_eq(sss_checksum(bytes(secret)), ref["cs"]):
        raise GErr("CHECKSUM_MISMATCH")
    return {"secret_hex": bytes(secret).hex(), "kcv": kcv(bytes(secret))}


def ev_xor_split(i):
    root = unhex(i["root_hex"])
    rnd = [unhex(c) for c in i["random_components_hex"]]
    n = i["n"]
    if n < 2 or len(rnd) != n - 1 or not (16 <= len(root) <= 1024) or any(len(c) != len(root) for c in rnd):
        raise GErr("INVALID_PARAMS")
    last = bytearray(root)
    for c in rnd:
        last = bytearray(a ^ b for a, b in zip(last, c))
    comps = rnd + [bytes(last)]
    return {
        "components": [
            {
                "index": k + 1,
                "component": "xor1." + b64u(bytes([1, n, k + 1]) + c),
                "kcv": kcv(c),
            }
            for k, c in enumerate(comps)
        ],
        "root_kcv": kcv(root),
    }


def ev_xor_combine(i):
    ps = []
    for s in i["components"]:
        if not s.startswith("xor1."):
            raise GErr("INVALID_COMPONENT")
        try:
            raw = b64u_dec(s[5:])
        except GErr:
            raise GErr("INVALID_COMPONENT")
        if len(raw) < 3 + 16 or len(raw) > 3 + 1024 or raw[0] != 1 or raw[1] < 2 or not 1 <= raw[2] <= raw[1]:
            raise GErr("INVALID_COMPONENT")
        ps.append((raw[1], raw[2], raw[3:]))
    n = ps[0][0]
    if any(p[0] != n or len(p[2]) != len(ps[0][2]) for p in ps):
        raise GErr("SET_MISMATCH")
    if len({p[1] for p in ps}) != len(ps):
        raise GErr("DUPLICATE_INDEX")
    if len(ps) != n:
        raise GErr("INSUFFICIENT_COMPONENTS")
    root = bytearray(len(ps[0][2]))
    for _, _, c in ps:
        root = bytearray(a ^ b for a, b in zip(root, c))
    out = {"root_hex": bytes(root).hex(), "root_kcv": kcv(bytes(root))}
    if i.get("expected_kcv") is not None and not ct_eq(out["root_kcv"], i["expected_kcv"]):
        raise GErr("KCV_MISMATCH")
    return out


# ---------------------------------------------------------------- OTP

_HASHES = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


def hotp(secret: bytes, counter: int, digits: int, alg: str) -> str:
    if digits not in (6, 8) or alg not in _HASHES or len(secret) < 16 or counter < 0:
        raise GErr("INVALID_PARAMS")
    mac = hmac.new(secret, counter.to_bytes(8, "big"), _HASHES[alg]).digest()
    off = mac[-1] & 0x0F
    code = (int.from_bytes(mac[off : off + 4], "big") & 0x7FFFFFFF) % 10**digits
    return str(code).zfill(digits)


def ev_hotp(i):
    return {"code": hotp(unhex(i["secret_hex"]), i["counter"], i["digits"], i["algorithm"])}


def totp_step(t: int, period: int, t0: int = 0) -> int:
    if t < t0 or period < 1:
        raise GErr("INVALID_PARAMS")
    return (t - t0) // period


def ev_totp(i):
    step = totp_step(i["time"], i.get("period", 30))
    return {"step": step, "code": hotp(unhex(i["secret_hex"]), step, i["digits"], i["algorithm"])}


def ev_totp_validate(i):
    secret, d, alg = unhex(i["secret_hex"]), i["digits"], i["algorithm"]
    if not re.fullmatch(r"[0-9]{%d}" % d, i["code"]):
        raise GErr("INVALID_CODE_FORMAT")
    cur = totp_step(i["now"], i["period"])
    matched = None
    for s in range(max(cur - i["window"], 0), cur + i["window"] + 1):
        if ct_eq(hotp(secret, s, d, alg), i["code"]):
            matched = s
    if matched is None:
        raise GErr("INVALID_CODE")
    last = i.get("last_used_step")
    if last is not None and matched <= last:
        raise GErr("REPLAYED_STEP")
    return {"valid": True, "step": matched}


def ev_otp_hash(i):
    sk = gkd_sk(unhex(i["root_hex"]), "otp", i["version"], [])
    return {"hash": b64u(hmac256(sk, lp(i["challenge_id"]) + lp(i["code"])))}


def ev_otp_generate_code(i):
    d = i["digits"]
    if not 6 <= d <= 8:
        raise GErr("INVALID_PARAMS")
    limit = (2**32 // 10**d) * 10**d
    for n, r in enumerate(i["random_u32"], 1):
        if r < limit:
            return {"code": str(r % 10**d).zfill(d), "consumed": n}
    raise GErr("RANDOM_EXHAUSTED")


def ev_otp_check(i):
    st = i["state"]
    if st["consumed"]:
        raise GErr("ALREADY_USED")
    if st["attempts"] >= st["max_attempts"]:
        raise GErr("TOO_MANY_ATTEMPTS")
    if i["now"] >= st["expires_at"]:
        raise GErr("EXPIRED")
    h = ev_otp_hash({**i["hash_inputs"], "code": i["code"]})["hash"]
    if not ct_eq(h, st["hash"]):
        raise GErr("INVALID_CODE")
    return {"valid": True}


def ev_otp_resend(i):
    if i["now"] - i["last_sent_at"] < i["cooldown"]:
        raise GErr("COOLDOWN_ACTIVE")
    return {"allowed": True}


_RC_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def ev_recovery_generate(i):
    raw = unhex(i["random_hex"])
    if len(raw) != 10:
        raise GErr("INVALID_PARAMS")
    c = "".join(_RC_ALPHABET[b & 31] for b in raw)
    return {"code": f"{c[:5]}-{c[5:]}"}


def rc_normalize(code: str) -> str:
    n = code.replace("-", "").replace(" ", "").upper()
    if not re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{10}", n):
        raise GErr("INVALID_CODE_FORMAT")
    return n


def ev_recovery_normalize(i):
    return {"normalized": rc_normalize(i["code"])}


def ev_recovery_hash(i):
    n = rc_normalize(i["code"])
    salt = unhex(i["salt_hex"])
    if len(salt) != 16:
        raise GErr("INVALID_PARAMS")
    h = Argon2id(salt=salt, length=32, iterations=2, lanes=1, memory_cost=19456).derive(n.encode())
    b = lambda x: base64.b64encode(x).rstrip(b"=").decode()
    return {
        "hash_hex": h.hex(),
        "phc": f"$argon2id$v=19$m=19456,t=2,p=1${b(salt)}${b(h)}",
    }


# ---------------------------------------------------------------- TOKENS


def ev_refresh_hash(i):
    t = i["token"]
    if not t.startswith("grt1_"):
        raise GErr("BAD_FORMAT")
    try:
        ok = len(b64u_dec(t[5:])) == 32
    except GErr:
        ok = False
    if not ok:
        raise GErr("BAD_FORMAT")
    sk = gkd_sk(unhex(i["root_hex"]), "refresh", i["version"], [])
    return {"hash": b64u(hmac256(sk, lp(t)))}


def ev_refresh_sequence(i):
    store, revoked, res = {}, set(), []
    for t, fam, created in i["initial"]:
        store[t] = {"family": fam, "used": False, "created": created, "last": created}
    for ev in i["events"]:
        try:
            ev_refresh_hash({"token": ev["token"], "root_hex": i["root_hex"], "version": i["version"]})
            rec = store.get(ev["token"])
            if rec is None:
                raise GErr("INVALID_TOKEN")
            if rec["family"] in revoked:
                raise GErr("FAMILY_REVOKED")
            if ev["now"] - rec["created"] >= i["absolute_ttl"] or ev["now"] - rec["last"] >= i["idle_ttl"]:
                raise GErr("EXPIRED")
            if rec["used"]:
                revoked.add(rec["family"])
                raise GErr("REUSE_DETECTED")
            rec["used"] = True
            store[ev["next_token"]] = {
                "family": rec["family"],
                "used": False,
                "created": rec["created"],
                "last": ev["now"],
            }
            res.append({"accepted": True})
        except GErr as e:
            res.append({"error": e.code})
    return {"results": res}


def _csrf_key(root, v):
    return gkd_sk(root, "csrf", v, [])


def ev_csrf_issue(i):
    rnd = unhex(i["rand_hex"])
    if len(rnd) != 16 or i["sid"] == "":
        raise GErr("INVALID_PARAMS")
    mac = hmac256(_csrf_key(unhex(i["root_hex"]), i["version"]), lp(i["sid"]) + rnd)
    return {"token": f"{b64u(rnd)}.{b64u(mac)}"}


def ev_csrf_verify(i):
    parts = i["token"].split(".")
    if len(parts) != 2:
        raise GErr("BAD_FORMAT")
    try:
        rnd, mac = b64u_dec(parts[0]), b64u_dec(parts[1])
    except GErr:
        raise GErr("BAD_FORMAT")
    if len(rnd) != 16 or len(mac) != 32:
        raise GErr("BAD_FORMAT")
    root, ok = unhex(i["root_hex"]), False
    for v, st in i["versions"].items():
        if st in ("active", "verify-only"):
            ok |= ct_eq(hmac256(_csrf_key(root, int(v)), lp(i["sid"]) + rnd), mac)
    if not ok:
        raise GErr("INVALID_CSRF")
    return {"valid": True}


def ev_csrf_origin(i):
    origin, sfs = i.get("origin"), i.get("sec_fetch_site")
    if origin is not None:
        if origin in i["allowed_origins"]:
            return {"allowed": True}
        raise GErr("ORIGIN_DENIED")
    if sfs == "same-origin":
        return {"allowed": True}
    raise GErr("ORIGIN_MISSING")


def ev_cookie(i):
    kind, value, max_age, ss = i["kind"], i["value"], i["max_age"], i.get("same_site", "Strict")
    if kind == "access":
        name, path = "__Host-gdn_at", "/"
    elif kind == "refresh":
        name, path = "__Secure-gdn_rt", "/oauth2/token"
    else:
        raise GErr("INVALID_PARAMS")
    if ss not in ("Strict", "Lax") or not _isint(max_age) or max_age < 0:
        raise GErr("INVALID_PARAMS")
    if not re.fullmatch(r"[A-Za-z0-9._~-]*", value) or (value == "" and max_age != 0):
        raise GErr("INVALID_COOKIE_VALUE")
    return {"set_cookie": f"{name}={value}; Path={path}; Max-Age={max_age}; Secure; HttpOnly; SameSite={ss}"}


def ev_cors(i):
    for o in i["allowed_origins"]:
        if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?", o):
            raise GErr("BAD_ORIGIN_CONFIG")
    o = i.get("origin")
    if o is not None and o in i["allowed_origins"]:
        return {
            "headers": {
                "Access-Control-Allow-Origin": o,
                "Access-Control-Allow-Credentials": "true",
                "Vary": "Origin",
            }
        }
    return {"headers": {"Vary": "Origin"}}


JWT_REQUIRED = ["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "tid", "client_id"]


def ev_jwt_verify(i):
    parts = i["token"].split(".")
    if len(parts) != 3:
        raise GErr("BAD_FORMAT")
    try:
        h = json_strict(b64u_dec(parts[0]))
        p = json_strict(b64u_dec(parts[1]))
        sig = b64u_dec(parts[2])
    except GErr:
        raise GErr("BAD_FORMAT")
    if not isinstance(h, dict) or not isinstance(p, dict):
        raise GErr("BAD_FORMAT")
    if "crit" in h:
        raise GErr("UNSUPPORTED_CRIT")
    key = next((k for k in i["jwks"] if k["kid"] == h.get("kid")), None)
    if key is None:
        raise GErr("UNKNOWN_KID")
    if h.get("alg") != key["alg"]:
        raise GErr("ALG_MISMATCH")
    if h.get("typ") != "at+jwt":
        raise GErr("BAD_TYP")
    msg = (parts[0] + "." + parts[1]).encode()
    try:
        if key["alg"] == "EdDSA":
            ed25519.Ed25519PublicKey.from_public_bytes(b64u_dec(key["x"])).verify(sig, msg)
        else:
            if len(sig) != 64:
                raise GErr("INVALID_SIGNATURE")
            pub = _ec_pub(b64u_dec(key["x"]), b64u_dec(key["y"]))
            pub.verify(
                encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                msg,
                ec.ECDSA(hashes.SHA256()),
            )
    except InvalidSignature:
        raise GErr("INVALID_SIGNATURE")
    for c in JWT_REQUIRED:
        if c not in p:
            raise GErr("MISSING_CLAIM")
    if p["iss"] != i["issuer"]:
        raise GErr("BAD_ISSUER")
    aud = p["aud"] if isinstance(p["aud"], list) else [p["aud"]]
    if i["audience"] not in aud:
        raise GErr("BAD_AUDIENCE")
    now, lw = i["now"], i["leeway"]
    if not all(_isint(p[c]) for c in ("exp", "iat", "nbf")):
        raise GErr("BAD_CLAIM_TYPE")
    if now >= p["exp"] + lw:
        raise GErr("EXPIRED")
    if now < p["nbf"] - lw:
        raise GErr("NOT_YET_VALID")
    if p["iat"] > now + lw:
        raise GErr("IAT_IN_FUTURE")
    return {"valid": True, "sub": p["sub"], "jti": p["jti"]}


# ---------------------------------------------------------------- AUDIT-CHAIN

AC_GENESIS = "0" * 64
AC_OUTCOMES = ["success", "failure", "denied"]
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _ac_text(x, required: bool) -> str:
    if not isinstance(x, str) or (required and x == "") or has_control(x) or len(x.encode("utf-8")) > 1024:
        raise GErr("BAD_FORMAT")
    return x


def _ac_int(x, minimum: int) -> int:
    if isinstance(x, bool) or not isinstance(x, int) or x < minimum or x > 2**53 - 1:
        raise GErr("BAD_FORMAT")
    return x


_AC_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_AC_DETAIL_KEY = re.compile(r"[a-z][A-Za-z0-9]{0,31}")
AC_DETAIL_MAX_ENTRIES = 16
AC_DETAIL_VALUE_MAX = 128


def ac_detail(d) -> bytes:
    """Detalle tipado (ac2): entradas ordenadas por clave (bytes), cada una LP(clave) || LP(tag) || LP(valor)."""
    if not isinstance(d, dict) or len(d) > AC_DETAIL_MAX_ENTRIES:
        raise GErr("BAD_FORMAT")
    out = b""
    for k in sorted(d, key=lambda x: x.encode("utf-8") if isinstance(x, str) else b""):
        if not isinstance(k, str) or not _AC_DETAIL_KEY.fullmatch(k):
            raise GErr("BAD_FORMAT")
        v = d[k]
        if isinstance(v, bool):
            tag, val = "b", "true" if v else "false"
        elif isinstance(v, int):
            if abs(v) > 2**53 - 1:
                raise GErr("BAD_FORMAT")
            tag, val = "i", str(v)
        elif isinstance(v, str):
            if has_control(v) or len(v.encode("utf-8")) > AC_DETAIL_VALUE_MAX:
                raise GErr("BAD_FORMAT")
            tag, val = "s", v
        else:
            raise GErr("BAD_FORMAT")
        out += lp(k) + lp(tag) + lp(val)
    return out


def ac_canon(e: dict) -> bytes:
    if not isinstance(e.get("prev_hex"), str) or not _HEX64.fullmatch(e["prev_hex"]):
        raise GErr("BAD_FORMAT")
    if e.get("outcome") not in AC_OUTCOMES:
        raise GErr("BAD_FORMAT")
    base = (
        lp(e["prev_hex"])
        + lp(str(_ac_int(e["seq"], 1)))
        + lp(str(_ac_int(e["at"], 0)))
        + lp(_ac_text(e["actor"], True))
        + lp(_ac_text(e["action"], True))
        + lp(_ac_text(e["resource"], False))
        + lp(e["outcome"])
        + lp(_ac_text(e["reason"], False))
    )
    if "code" not in e:  # ac1: los eventos viejos no cambian
        return b"AC1" + base
    code = e["code"]
    if not isinstance(code, str) or not _AC_CODE.fullmatch(code):
        raise GErr("BAD_FORMAT")
    return b"AC2" + base + lp(code) + lp(_ac_text(e.get("trace_id", ""), False)) + lp(ac_detail(e.get("detail", {})))


def _ac_scope(scope) -> str:
    check_segment(scope)
    return scope


def ac_hash(root: bytes, version, scope: str, e: dict) -> str:
    canon = ac_canon(e)
    return hmac256(gkd_sk(root, "audit-chain", version, [_ac_scope(scope)]), canon).hex()


def ev_audit_chain_hash(i):
    st = i.get("state", "active")
    if st == "retired":
        raise GErr("VERSION_RETIRED")
    if st != "active":
        raise GErr("VERSION_NOT_ACTIVE")
    return {"hash_hex": ac_hash(unhex(i["root_hex"]), i["version"], i["scope"], i["event"])}


def ev_audit_chain_verify(i):
    root = unhex(i["root_hex"])
    states = i["versions"]
    anchor = i["anchor_hex"]
    if not isinstance(anchor, str) or not _HEX64.fullmatch(anchor):
        raise GErr("BAD_FORMAT")
    expected_seq, prev = i["start_seq"], anchor
    head = anchor
    for ev in i["events"]:
        for f in ("hash_hex", "prev_hex"):
            if not isinstance(ev.get(f), str) or not _HEX64.fullmatch(ev[f]):
                raise GErr("BAD_FORMAT")
        canon = ac_canon(ev)
        st = states.get(str(ev["version"]))
        if st is None:
            raise GErr("UNKNOWN_VERSION")
        if st == "retired":
            raise GErr("VERSION_RETIRED")
        if ev["seq"] != expected_seq:
            raise GErr("SEQ_GAP")
        if not ct_eq(ev["prev_hex"], prev):
            raise GErr("PREV_MISMATCH")
        k = gkd_sk(root, "audit-chain", ev["version"], [_ac_scope(i["scope"])])
        if not ct_eq(hmac256(k, canon).hex(), ev["hash_hex"]):
            raise GErr("HASH_MISMATCH")
        prev = head = ev["hash_hex"]
        expected_seq += 1
    return {"valid": True, "length": len(i["events"]), "head_hex": head}


# ---------------------------------------------------------------- REMOTE-VERIFIER

RV_REQUEST_KID = "gdn"
RV_RESPONSE_KID = "rv"
RV_NONCE_HEADER = "x-gdn-request-nonce"
RV_JSON = "application/json"


def rv_key(shared: bytes, direction: str) -> bytes:
    """K_dir = HKDF-Expand(shared, "rv1" || LP(direction), 32); el secreto compartido es de >= 32 bytes."""
    if len(shared) < 32:
        raise GErr("BAD_SHARED_SECRET")
    if direction not in ("request", "response"):
        raise GErr("BAD_DIRECTION")
    return hkdf_expand(shared, b"rv1" + lp(direction), 32)


def _rv_request(call, content_type, body_hex, extra=()):
    return {
        "method": call["method"],
        "target": call["target"],
        "headers": [["host", call["host"]], ["content-type", content_type], *extra],
        "body_hex": body_hex,
    }


def ev_rv_direction_key(i):
    return {"key_hex": rv_key(unhex(i["shared_hex"]), i["direction"]).hex()}


def ev_rv_sign_request(i):
    key = rv_key(unhex(i["shared_hex"]), "request")
    return ev_grs_sign(
        {
            "scheme": "GRS1-HMAC-SHA256",
            "kid": RV_REQUEST_KID,
            "ts": i["ts"],
            "nonce_hex": i["nonce_hex"],
            "signed_headers": ["host", "content-type"],
            "request": _rv_request(i["call"], RV_JSON, i["body_hex"]),
            "key": {"key_hex": key.hex()},
        }
    )


def ev_rv_verify_request(i):
    key = rv_key(unhex(i["shared_hex"]), "request")
    return grs_verify(
        {
            "request": _rv_request(i["call"], i["content_type"], i["body_hex"]),
            "authorization": i["authorization"],
            "keys": {RV_REQUEST_KID: {"alg": "hmac", "key_hex": key.hex()}},
            "now": i["now"],
            "skew": i["skew"],
        }
    )


def ev_rv_sign_response(i):
    key = rv_key(unhex(i["shared_hex"]), "response")
    extra = [[RV_NONCE_HEADER, i["request_nonce"]]]
    out = ev_grs_sign(
        {
            "scheme": "GRS1-HMAC-SHA256",
            "kid": RV_RESPONSE_KID,
            "ts": i["ts"],
            "nonce_hex": i["nonce_hex"],
            "signed_headers": ["host", "content-type", RV_NONCE_HEADER],
            "request": _rv_request(i["call"], i["content_type"], i["body_hex"], extra),
            "key": {"key_hex": key.hex()},
        }
    )
    return {**out, "request_nonce_header": i["request_nonce"]}


def ev_rv_verify_response(i):
    res = i["response"]
    if not res["authorization"] or not res["request_nonce_header"]:
        raise GErr("MISSING_RESPONSE_SIGNATURE")
    if not ct_eq(res["request_nonce_header"], i["request_nonce"]):
        raise GErr("NONCE_MISMATCH")
    key = rv_key(unhex(i["shared_hex"]), "response")
    extra = [[RV_NONCE_HEADER, res["request_nonce_header"]]]
    r = grs_verify(
        {
            "request": _rv_request(i["call"], res["content_type"], res["body_hex"], extra),
            "authorization": res["authorization"],
            "keys": {RV_RESPONSE_KID: {"alg": "hmac", "key_hex": key.hex()}},
            "now": i["now"],
            "skew": i["skew"],
        }
    )
    return r


# ---------------------------------------------------------------- CREDENTIAL-VERIFY

CV_TYPES = ("api_key", "basic", "grs1")
CV_FIELDS = {
    "api_key": {"credential"},
    "basic": {"credential"},
    "grs1": {"kid", "scheme", "canonical", "signature"},
}
CV_MAX_CACHE_TTL = 60


def _cv_ctrl(s: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def _cv_ip_ok(ip) -> bool:
    import ipaddress

    if not isinstance(ip, str) or not 1 <= len(ip) <= 45 or "%" in ip or "/" in ip:
        return False
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return True


def cv_parse_canonical(canonical: str) -> dict:
    parts = canonical.split("\n")
    if len(parts) < 8 or parts[0] != "GRS1":
        raise GErr("BAD_CANONICAL")
    method, path, _query = parts[1], parts[2], parts[3]
    headers, ts, nonce, body = parts[4:-3], parts[-3], parts[-2], parts[-1]
    if not re.fullmatch(r"[A-Z]+", method) or not method.isascii() or not path.startswith("/"):
        raise GErr("BAD_CANONICAL")
    names = []
    for line in headers:
        name, colon, _value = line.partition(":")
        if not colon or not re.fullmatch(r"[a-z0-9-]+", name):
            raise GErr("BAD_CANONICAL")
        names.append(name)
    if "host" not in names or not re.fullmatch(r"0|[1-9][0-9]{0,11}", ts):
        raise GErr("BAD_CANONICAL")
    if not re.fullmatch(r"[0-9a-f]{64}", body):
        raise GErr("BAD_CANONICAL")
    try:
        if len(b64u_dec(nonce)) != 16:
            raise GErr("BAD_CANONICAL")
    except GErr:
        raise GErr("BAD_CANONICAL")
    return {"method": method, "ts": ts, "nonce": nonce, "signed_headers": names}


def cv_check_request(req) -> dict:
    t = req.get("type") if isinstance(req, dict) else None
    if t not in CV_TYPES:
        raise GErr("BAD_TYPE")
    allowed = CV_FIELDS[t] | {"type", "client_ip"}
    if any(k not in allowed for k in req):
        raise GErr("UNKNOWN_FIELD")
    if any(not isinstance(req.get(k), str) for k in CV_FIELDS[t]):
        raise GErr("MISSING_FIELD")
    if t in ("api_key", "basic"):
        c = req["credential"]
        if not 1 <= len(c) <= 4096 or _cv_ctrl(c):
            raise GErr("BAD_CREDENTIAL")
    else:
        if not re.fullmatch(r"[A-Za-z0-9._~-]{1,64}", req["kid"]):
            raise GErr("BAD_KID")
        if req["scheme"] not in SCHEMES:
            raise GErr("BAD_SCHEME")
        sig = req["signature"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,4500}", sig) or len(sig) % 4 == 1:
            raise GErr("BAD_SIGNATURE")
        if not 1 <= len(req["canonical"]) <= 8192:
            raise GErr("BAD_CANONICAL")
        cv_parse_canonical(req["canonical"])
    if "client_ip" in req and not _cv_ip_ok(req["client_ip"]):
        raise GErr("BAD_CLIENT_IP")
    return {"valid": True, "type": t}


def ev_cv_request_check(i):
    return cv_check_request(i["request"])


def ev_cv_canonical_parse(i):
    return cv_parse_canonical(i["canonical"])


def ev_cv_grs_verify(i):
    req = i["request"]
    cv_check_request(req)
    if req["type"] != "grs1":
        raise GErr("BAD_TYPE")
    c = cv_parse_canonical(req["canonical"])
    try:
        sig = b64u_dec(req["signature"])
    except GErr:
        raise GErr("BAD_SIGNATURE_FORMAT")
    alg = SCHEMES[req["scheme"]]
    if len(sig) != SIG_LEN[alg]:
        raise GErr("BAD_SIGNATURE_FORMAT")
    key = i["keys"].get(req["kid"])
    if key is None:
        raise GErr("UNKNOWN_KID")
    if key["alg"] != alg:
        raise GErr("ALG_MISMATCH")
    if abs(i["now"] - int(c["ts"])) > i["skew"]:
        raise GErr("TS_OUT_OF_SKEW")
    msg = req["canonical"].encode("utf-8")
    if alg == "mldsa65":
        raise GErr("UNSUPPORTED_IN_REF")  # ML-DSA: vectores en spec/vectors/pq
    if alg == "hmac":
        ok = ct_eq(hmac256(unhex(key["key_hex"]), msg), sig)
    else:
        try:
            if alg == "ed25519":
                ed25519.Ed25519PublicKey.from_public_bytes(unhex(key["public_hex"])).verify(sig, msg)
            else:
                pub = _ec_pub(unhex(key["x_hex"]), unhex(key["y_hex"]))
                pub.verify(
                    encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                    msg,
                    ec.ECDSA(hashes.SHA256()),
                )
            ok = True
        except (InvalidSignature, ValueError):
            ok = False
    if not ok:
        raise GErr("INVALID_SIGNATURE")
    return {"valid": True, "kid": req["kid"], "nonce": c["nonce"]}


def ev_cv_cache_ttl(i):
    if i["type"] not in CV_TYPES:
        raise GErr("BAD_TYPE")
    ttl = 0 if i["type"] == "grs1" else min(max(i["configured_ttl"], 0), CV_MAX_CACHE_TTL)
    if i["exp"] is not None:
        ttl = min(ttl, max(0, i["exp"] - i["now"]))
    return {"cache_ttl": ttl}


def ev_cv_cache_key(i):
    if i["type"] == "grs1":
        raise GErr("NOT_CACHEABLE")
    if i["type"] not in CV_TYPES:
        raise GErr("BAD_TYPE")
    return {"key": b64u(sha256(b"cv1" + lp(i["type"]) + lp(i["credential"])))}


# ---------------------------------------------------------------- registro

OPS = {}
for _n, _f in list(globals().items()):
    if _n.startswith("ev_"):
        _k = _n[3:].replace("_", "-")
        for _p in ("gkd", "gak", "grs", "gee", "gct", "gkb", "sss"):
            if _k.startswith(_p + "-"):
                _k = _p + "1" + _k[3:]
        OPS[_k] = _f
