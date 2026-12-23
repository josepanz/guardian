#!/usr/bin/env python3
"""Generador de vectores de conformidad de guardian.

Uso:
  python spec/reference/generate.py           # regenera spec/vectors/*.json
  python spec/reference/generate.py --check   # regenera en memoria y falla si difiere de lo commiteado

Los vectores NUNCA se editan a mano. Toda aleatoriedad (IV, kid, nonce, coeficientes de Shamir,
bytes de OTP) entra como input explícito del vector; el código de producción no admite
aleatoriedad inyectada.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519  # noqa: E402

import ref  # noqa: E402
from ref import GErr, b64u, gak_generate, unhex  # noqa: E402

VECTORS_DIR = Path(__file__).resolve().parent.parent / "vectors"


class VF:
    """Colección de vectores de un algoritmo; el `expected` lo calcula la referencia."""

    def __init__(self, algo: str, spec: str, prefix: str):
        self.algo, self.spec, self.prefix, self.items = algo, spec, prefix, []

    def add(self, op: str, desc: str, inputs: dict, neg: bool = False, expect=None):
        try:
            exp = ref.OPS[op](inputs)
            if neg:
                raise AssertionError(f"{self.prefix} '{desc}': se esperaba rechazo")
        except GErr as e:
            if not neg:
                raise AssertionError(f"{self.prefix} '{desc}': rechazo inesperado {e.code}")
            exp = {"error": e.code}
        if expect is not None:
            assert exp == expect, f"{self.prefix} '{desc}': {exp} != {expect}"
        self.items.append(
            {
                "id": f"{self.prefix}-{len(self.items) + 1:03d}",
                "operation": op,
                "description": desc,
                "inputs": inputs,
                "expected": exp,
            }
        )
        return exp

    def doc(self):
        return {
            "algorithm": self.algo,
            "spec": self.spec,
            "format": 1,
            "vectors": self.items,
        }


def h(b: bytes) -> str:
    return b.hex()


def sh(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


ROOT = bytes(range(32))
ROOT2 = bytes(range(0x40, 0x80))  # 64 bytes
ROOT3 = sh("guardian-test-root-3")
V1 = {"1": "active"}


# ======================================================================= HKDF


def hkdf_vectors():
    v = VF("HKDF-SHA256 (sanidad del generador)", "spec/GKD-1.md", "hkdf")
    rfc = [
        (
            "RFC 5869 caso 1",
            "0b" * 22,
            "000102030405060708090a0b0c",
            "f0f1f2f3f4f5f6f7f8f9",
            42,
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        ),
        (
            "RFC 5869 caso 2 (entradas largas)",
            bytes(range(0x00, 0x50)).hex(),
            bytes(range(0x60, 0xB0)).hex(),
            bytes(range(0xB0, 0x100)).hex(),
            82,
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
        ),
        (
            "RFC 5869 caso 3 (salt e info vacíos)",
            "0b" * 22,
            "",
            "",
            42,
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        ),
    ]
    for desc, ikm, salt, info, ln, prk, okm in rfc:
        v.add(
            "hkdf",
            desc,
            {"salt_hex": salt, "ikm_hex": ikm, "info_hex": info, "length": ln},
            expect={"prk_hex": prk, "okm_hex": okm},
        )
    v.add(
        "hkdf-extract",
        "salt vacío equivale a 32 bytes de cero (HashLen)",
        {"salt_hex": "", "ikm_hex": "0b" * 22},
        expect={"prk_hex": ref.hkdf_extract(b"\x00" * 32, bytes.fromhex("0b" * 22)).hex()},
    )
    v.add(
        "hkdf",
        "longitud máxima 255 * 32 = 8160 bytes",
        {"salt_hex": "00", "ikm_hex": "01" * 32, "info_hex": "", "length": 8160},
    )
    v.add(
        "hkdf",
        "longitud 0 produce salida vacía",
        {"salt_hex": "00", "ikm_hex": "01" * 32, "info_hex": "", "length": 0},
    )
    v.add(
        "hkdf",
        "longitud 8161 se rechaza",
        {"salt_hex": "00", "ikm_hex": "01" * 32, "info_hex": "", "length": 8161},
        neg=True,
    )
    v.add(
        "hkdf",
        "info con codificación LP de dos campos",
        {
            "salt_hex": "",
            "ikm_hex": "02" * 32,
            "info_hex": (b"x1" + ref.lp("a") + ref.lp("bc")).hex(),
            "length": 32,
        },
    )
    # contraste independiente con la librería
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes

    for it in v.items:
        i = it["inputs"]
        if it["operation"] == "hkdf" and "error" not in it["expected"]:
            lib = HKDF(
                hashes.SHA256(), i["length"], unhex(i["salt_hex"]) or None, unhex(i["info_hex"])
            ).derive(unhex(i["ikm_hex"]))
            assert lib.hex() == it["expected"]["okm_hex"], it["id"]
    return v.doc()


# ======================================================================= GKD-1


def gkd_vectors():
    v = VF("GKD-1", "spec/GKD-1.md", "gkd1")
    r = h(ROOT)
    v.add("gkd1-prk", "PRK de una ROOT de 32 bytes", {"root_hex": r})
    v.add("gkd1-prk", "PRK de una ROOT de 64 bytes", {"root_hex": h(ROOT2)})
    v.add("gkd1-derive", "K(kek, 1) sin segmentos", {"root_hex": r, "purpose": "kek", "version": 1, "segments": []})
    v.add("gkd1-derive", "K(kek, 2): otra versión, otra clave", {"root_hex": r, "purpose": "kek", "version": 2, "segments": []})
    v.add("gkd1-all-purposes", "las 10 claves K(purpose, 1) de la lista cerrada", {"root_hex": r, "version": 1})
    v.add(
        "gkd1-derive",
        "SK(apikey, 1, [tenant, client, gen])",
        {"root_hex": r, "purpose": "apikey", "version": 1, "segments": ["tenant:acme", "client:9fK2xQ", "gen:3"]},
    )
    v.add(
        "gkd1-derive",
        "el orden de los segmentos importa (invertido)",
        {"root_hex": r, "purpose": "apikey", "version": 1, "segments": ["client:9fK2xQ", "tenant:acme", "gen:3"]},
    )
    v.add(
        "gkd1-derive",
        "segmento con unicode (UTF-8, sin normalizar)",
        {"root_hex": r, "purpose": "apikey", "version": 1, "segments": ["tenant:ñandú-日本"]},
    )
    v.add(
        "gkd1-derive",
        "ROOT de 64 bytes",
        {"root_hex": h(ROOT2), "purpose": "webhook", "version": 7, "segments": ["tenant:t1", "endpoint:e1"]},
    )
    v.add(
        "gkd1-derive",
        "valor de segmento que contiene ':' es válido",
        {"root_hex": r, "purpose": "session", "version": 1, "segments": ["client:a:b:c"]},
    )
    tenant = ref.ev_gkd_derive(
        {"root_hex": r, "purpose": "apikey", "version": 1, "segments": ["tenant:acme"]}
    )["key_hex"]
    v.add(
        "gkd1-child",
        "delegación de subárbol: desde SK del tenant se llega a la clave del cliente sin ROOT",
        {"key_hex": tenant, "segments": ["client:9fK2xQ", "gen:3"]},
        expect={
            "key_hex": ref.ev_gkd_derive(
                {"root_hex": r, "purpose": "apikey", "version": 1, "segments": ["tenant:acme", "client:9fK2xQ", "gen:3"]}
            )["key_hex"]
        },
    )
    for s in VERSION_POLICY:
        v.add("gkd1-version-policy", f"versión {s[0]}: operación {s[1]}", {"state": s[0], "operation": s[1]}, neg=s[2])
    neg = [
        ("ROOT de 31 bytes se rechaza", {"root_hex": h(ROOT[:31]), "purpose": "kek", "version": 1, "segments": []}),
        ("ROOT vacía se rechaza", {"root_hex": "", "purpose": "kek", "version": 1, "segments": []}),
        ("purpose fuera de la lista cerrada", {"root_hex": r, "purpose": "invent", "version": 1, "segments": []}),
        ("versión 0 se rechaza", {"root_hex": r, "purpose": "kek", "version": 0, "segments": []}),
        ("versión negativa se rechaza", {"root_hex": r, "purpose": "kek", "version": -1, "segments": []}),
        ("versión 2^32 se rechaza", {"root_hex": r, "purpose": "kek", "version": 2**32, "segments": []}),
        ("segmento vacío se rechaza", {"root_hex": r, "purpose": "apikey", "version": 1, "segments": [""]}),
        ("segmento con valor vacío ('tenant:') se rechaza", {"root_hex": r, "purpose": "apikey", "version": 1, "segments": ["tenant:"]}),
        ("segmento sin 'tipo:' se rechaza", {"root_hex": r, "purpose": "apikey", "version": 1, "segments": ["acme"]}),
        ("tipo con mayúsculas se rechaza", {"root_hex": r, "purpose": "apikey", "version": 1, "segments": ["Tenant:acme"]}),
        ("carácter de control en el valor se rechaza", {"root_hex": r, "purpose": "apikey", "version": 1, "segments": ["tenant:a\nb"]}),
        ("segmento de más de 255 bytes se rechaza", {"root_hex": r, "purpose": "apikey", "version": 1, "segments": ["tenant:" + "a" * 249]}),
    ]
    for d, i in neg:
        v.add("gkd1-derive", d, i, neg=True)
    return v.doc()


VERSION_POLICY = [
    ("active", "issue", False),
    ("active", "validate", False),
    ("verify-only", "validate", False),
    ("verify-only", "issue", True),
    ("retired", "validate", True),
    ("retired", "issue", True),
]


# ======================================================================= GAK-1


def gak_vectors():
    v = VF("GAK-1", "spec/GAK-1.md", "gak1")
    r = h(ROOT)
    kid_a = bytes(range(1, 13))

    def gen(**kw):
        d = {
            "root_hex": r,
            "version": 1,
            "prefix": "gdn",
            "env": "live",
            "kid_hex": h(kid_a),
            "tenant": "acme",
            "client": "c-001",
            "generation": 1,
        }
        d.update(kw)
        return d

    v.add("gak1-generate", "key derivada con el prefijo por defecto", gen())
    v.add("gak1-generate", "generación 2 cambia el secreto (mismo kid)", gen(generation=2))
    v.add("gak1-generate", "env test y prefijo configurado", gen(env="test", prefix="svc"))
    v.add("gak1-generate", "kid de ceros: relleno con '0' a la izquierda", gen(kid_hex="00" * 12))
    v.add("gak1-generate", "kid de 0xff: valor máximo de 96 bits", gen(kid_hex="ff" * 12))
    v.add("gak1-generate", "tenant y cliente con unicode", gen(tenant="ñandú", client="日本-7"))
    v.add("gak1-generate", "otra versión de master key", gen(version=9))
    v.add("gak1-generate", "prefijo de 1 letra se rechaza", gen(prefix="a"), neg=True)
    v.add("gak1-generate", "env con mayúsculas se rechaza", gen(env="LIVE"), neg=True)
    v.add("gak1-generate", "tenant vacío se rechaza", gen(tenant=""), neg=True)
    v.add("gak1-generate", "kid de 11 bytes se rechaza", gen(kid_hex="aa" * 11), neg=True)

    good = gak_generate(ROOT, 1, "gdn", "live", kid_a, "acme", "c-001", 1)["key"]
    v.add("gak1-parse", "key válida", {"key": good, "prefix": "gdn"})
    v.add("gak1-parse", "key válida sin exigir prefijo", {"key": good})
    last = good[-1]
    bad_crc = good[:-1] + ("0" if last != "0" else "1")
    v.add("gak1-parse", "CRC inválido (typo en el último carácter)", {"key": bad_crc, "prefix": "gdn"}, neg=True)
    v.add("gak1-parse", "typo en el secreto detectado por el CRC", {"key": good.replace("_live_", "_live_", 1)[:30] + ("A" if good[30] != "A" else "B") + good[31:], "prefix": "gdn"}, neg=True)
    v.add("gak1-parse", "faltan partes", {"key": "gdn_live_x", "prefix": "gdn"}, neg=True)
    v.add("gak1-parse", "una parte de más ('_' extra)", {"key": good + "_x", "prefix": "gdn"}, neg=True)
    v.add("gak1-parse", "prefijo en mayúsculas", {"key": good.replace("gdn_", "GDN_", 1)}, neg=True)
    v.add("gak1-parse", "carácter fuera de b62 en el secreto", {"key": good[:26] + "-" + good[27:], "prefix": "gdn"}, neg=True)
    v.add("gak1-parse", "prefijo distinto del configurado", {"key": good, "prefix": "svc"}, neg=True)
    v.add("gak1-parse", "cadena vacía", {"key": "", "prefix": "gdn"}, neg=True)

    v.add("gak1-lookup", "hash con clave del modo importado", {"root_hex": r, "version": 1, "credential": "external-credential-0001"})
    v.add("gak1-lookup", "modo importado: credencial con unicode", {"root_hex": r, "version": 2, "credential": "clave-ñ-日本"})

    def rec(**kw):
        d = {
            "kid": ref.b62(kid_a, 17),
            "env": "live",
            "version": 1,
            "master_key_state": "active",
            "tenant": "acme",
            "client": "c-001",
            "generation": 1,
            "status": "active",
            "expires_at": None,
            "grace_until": None,
        }
        d.update(kw)
        return d

    def key_of(g, **kw):
        return gak_generate(ROOT, 1, "gdn", kw.get("env", "live"), kid_a, "acme", "c-001", g)["key"]

    def val(key, record, now=1700000000):
        return {"root_hex": r, "record": record, "key": key, "now": now, "prefix": "gdn"}

    v.add("gak1-validate", "key vigente válida", val(key_of(1), rec()))
    v.add("gak1-validate", "master key verify-only sigue validando", val(key_of(1), rec(master_key_state="verify-only")))
    v.add("gak1-validate", "g-1 dentro de la gracia se acepta", val(key_of(1), rec(generation=2, grace_until=1700003600)))
    v.add("gak1-validate", "g actual se acepta con gracia abierta", val(key_of(2), rec(generation=2, grace_until=1700003600)))
    v.add("gak1-validate", "g-1 en el instante exacto de graceUntil se rechaza", val(key_of(1), rec(generation=2, grace_until=1700000000)), neg=True)
    v.add("gak1-validate", "g-1 pasada la gracia (generación vencida)", val(key_of(1), rec(generation=2, grace_until=1699990000)), neg=True)
    v.add("gak1-validate", "g-1 sin gracia configurada", val(key_of(1), rec(generation=2)), neg=True)
    v.add("gak1-validate", "g-2 nunca se acepta", val(key_of(1), rec(generation=3, grace_until=1700003600)), neg=True)
    v.add("gak1-validate", "key revocada", val(key_of(1), rec(status="revoked")), neg=True)
    v.add("gak1-validate", "key expirada (now == expires_at)", val(key_of(1), rec(expires_at=1700000000)), neg=True)
    v.add("gak1-validate", "key con expiración futura", val(key_of(1), rec(expires_at=1700000001)))
    v.add("gak1-validate", "master key retirada", val(key_of(1), rec(master_key_state="retired")), neg=True)
    v.add("gak1-validate", "env distinto del registro", val(key_of(1, env="test"), rec()), neg=True)
    v.add("gak1-validate", "kid distinto del registro", val(key_of(1), rec(kid="0" * 17)), neg=True)
    # secreto equivocado pero con formato y CRC válidos
    forged_body = good.rsplit("_", 2)[0] + "_" + "A" * 43
    forged = forged_body + "_" + ref.b62(__import__("zlib").crc32(forged_body.encode()).to_bytes(4, "big"), 6)
    v.add("gak1-validate", "secreto falso con CRC recalculado", val(forged, rec()), neg=True)
    v.add("gak1-validate", "CRC inválido se rechaza antes de tocar el registro", val(bad_crc, rec()), neg=True)
    return v.doc()


# ======================================================================= GRS-1

ES_D = int.from_bytes(sh("guardian-test-es256"), "big") % (2**255) + 1
ES_PRIV = ec.derive_private_key(ES_D, ec.SECP256R1())
_pn = ES_PRIV.public_key().public_numbers()
ES_X, ES_Y = _pn.x.to_bytes(32, "big"), _pn.y.to_bytes(32, "big")
ED_SEED = sh("guardian-test-ed25519")
ED_PUB = (
    ed25519.Ed25519PrivateKey.from_private_bytes(ED_SEED)
    .public_key()
    .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
)


def grs_vectors():
    v = VF("GRS-1", "spec/GRS-1.md", "grs1")
    r = h(ROOT)
    NONCE = bytes(range(16))
    TS = "1700000000"
    hk = ref.ev_grs_hmac_key({"mode": "webhook", "root_hex": r, "version": 1, "segments": ["tenant:acme", "endpoint:e1"]})["key_hex"]
    ak = ref.ev_grs_hmac_key({"mode": "apikey", "secret": gak_generate(ROOT, 1, "gdn", "live", bytes(range(1, 13)), "acme", "c-001", 1)["secret"]})["key_hex"]
    v.add("grs1-hmac-key", "clave HMAC de webhook = SK(webhook, v, [tenant, endpoint])", {"mode": "webhook", "root_hex": r, "version": 1, "segments": ["tenant:acme", "endpoint:e1"]})
    v.add("grs1-hmac-key", "clave HMAC de credencial GAK-1 a partir del secreto", {"mode": "apikey", "secret": gak_generate(ROOT, 1, "gdn", "live", bytes(range(1, 13)), "acme", "c-001", 1)["secret"]})

    for p, d in [
        ("/v1/items", "ruta simple"),
        ("/", "raíz"),
        ("/a/b//c/", "segmentos vacíos se conservan"),
        ("/caf%c3%a9/%7euser", "hex en minúscula se normaliza y '~' queda literal"),
        ("/ñandú/日本", "unicode crudo se codifica en UTF-8"),
        ("/a%2Fb/c d", "%2F queda dentro del segmento; el espacio se codifica"),
        ("/a/./b/../c", "no se normalizan segmentos de punto"),
    ]:
        v.add("grs1-canonical-path", d, {"path": p})
    v.add("grs1-canonical-path", "escape % incompleto se rechaza", {"path": "/a%2"}, neg=True)
    v.add("grs1-canonical-path", "ruta sin '/' inicial se rechaza", {"path": "a/b"}, neg=True)

    for q, d in [
        ("", "query vacía"),
        ("b=2&a=1", "orden por clave"),
        ("a=2&a=1&a=10", "query repetida: los valores conservan el orden de aparición (no se ordenan)"),
        ("b=1&a=2&b=0&a=1&c=9&b=2", "claves repetidas intercaladas: orden estable por clave, valores en su orden"),
        ("a=1&a=2", "valores repetidos en orden ascendente"),
        ("a=2&a=1", "los mismos valores repetidos en otro orden dan otro canonical"),
        ("a=1&&b=2&", "pares vacíos se ignoran"),
        ("flag&x=", "clave sin '=' equivale a valor vacío"),
        ("q=a+b&r=a%20b", "'+' literal se codifica %2B; %20 queda %20"),
        ("n=%C3%B1&m=ñ", "unicode codificado y crudo producen lo mismo"),
        ("k=a=b&k=a%3Db", "solo el primer '=' separa clave de valor"),
        ("z=1&Z=2&a=3", "orden bytewise: mayúsculas antes que minúsculas"),
    ]:
        v.add("grs1-canonical-query", d, {"query": q})
    v.add("grs1-canonical-query", "escape inválido se rechaza", {"query": "a=%zz"}, neg=True)

    def req(method="GET", target="/v1/items?limit=10", body=b"", headers=None):
        return {
            "method": method,
            "target": target,
            "headers": headers
            or [["Host", "api.example.com"], ["Content-Type", "application/json"], ["X-Trace", "  t-1  "]],
            "body_hex": h(body),
        }

    SH = ["host", "content-type"]
    v.add("grs1-canonical-request", "GET con body vacío", {"request": req(), "signed_headers": SH, "ts": TS, "nonce": b64u(NONCE)})
    v.add("grs1-canonical-request", "POST con body JSON", {"request": req("POST", "/v1/items", b'{"a":1}'), "signed_headers": SH, "ts": TS, "nonce": b64u(NONCE)})
    v.add("grs1-canonical-request", "método en minúscula se normaliza", {"request": req("post", "/v1/items", b"x"), "signed_headers": SH, "ts": TS, "nonce": b64u(NONCE)})
    v.add("grs1-canonical-request", "header con espacios se recorta; orden declarado", {"request": req(), "signed_headers": ["x-trace", "host"], "ts": TS, "nonce": b64u(NONCE)})
    v.add("grs1-canonical-request", "query repetida y unicode en la ruta", {"request": req("GET", "/v1/ñ?b=2&a=2&a=1"), "signed_headers": ["host"], "ts": TS, "nonce": b64u(NONCE)})
    v.add("grs1-canonical-request", "falta 'host' en los headers firmados", {"request": req(), "signed_headers": ["content-type"], "ts": TS, "nonce": b64u(NONCE)}, neg=True)
    v.add("grs1-canonical-request", "header firmado ausente en el request", {"request": req(), "signed_headers": ["host", "x-missing"], "ts": TS, "nonce": b64u(NONCE)}, neg=True)
    v.add("grs1-canonical-request", "header firmado repetido en el request", {"request": req(headers=[["Host", "a.example.com"], ["host", "b.example.com"]]), "signed_headers": ["host"], "ts": TS, "nonce": b64u(NONCE)}, neg=True)
    v.add("grs1-canonical-request", "LF dentro del valor de un header", {"request": req(headers=[["Host", "a.example.com\nx:y"]]), "signed_headers": ["host"], "ts": TS, "nonce": b64u(NONCE)}, neg=True)

    def sign_in(scheme, key, kid, rq, sh_=SH, ts=TS):
        return {"scheme": scheme, "kid": kid, "ts": ts, "nonce_hex": h(NONCE), "signed_headers": sh_, "request": rq, "key": key}

    hm = {"key_hex": hk}
    v.add("grs1-sign", "firma HMAC-SHA256 de un GET", sign_in("GRS1-HMAC-SHA256", hm, "wh-1", req()))
    v.add("grs1-sign", "firma HMAC-SHA256 de un POST con body", sign_in("GRS1-HMAC-SHA256", hm, "wh-1", req("POST", "/v1/items", b'{"a":1}')))
    v.add("grs1-sign", "firma HMAC con clave derivada de una credencial GAK-1", sign_in("GRS1-HMAC-SHA256", {"key_hex": ak}, "gk-1", req()))
    v.add("grs1-sign", "firma Ed25519 (determinista)", sign_in("GRS1-ED25519", {"seed_hex": h(ED_SEED)}, "ed-1", req()))

    keys = {
        "wh-1": {"alg": "hmac", "key_hex": hk},
        "es-1": {"alg": "es256", "x_hex": h(ES_X), "y_hex": h(ES_Y)},
        "ed-1": {"alg": "ed25519", "public_hex": h(ED_PUB)},
    }

    def signed(scheme, key, kid, rq=None, **kw):
        rq = rq or req()
        return ref.ev_grs_sign(sign_in(scheme, key, kid, rq, **kw))["authorization"]

    def vin(rq, auth, now=1700000000, skew=300):
        return {"request": rq, "authorization": auth, "keys": keys, "now": now, "skew": skew}

    a_h = signed("GRS1-HMAC-SHA256", hm, "wh-1")
    a_e = signed("GRS1-ES256", {"scalar_hex": f"{ES_D:064x}"}, "es-1")
    a_d = signed("GRS1-ED25519", {"seed_hex": h(ED_SEED)}, "ed-1")
    assert a_e == signed("GRS1-ES256", {"scalar_hex": f"{ES_D:064x}"}, "es-1")  # RFC 6979
    v.add("grs1-verify", "HMAC válida", vin(req(), a_h))
    v.add("grs1-verify", "ES256 válida (se verifica la firma dada; no se comparan bytes de firmas ECDSA)", vin(req(), a_e))
    v.add("grs1-verify", "Ed25519 válida", vin(req(), a_d))
    v.add("grs1-verify", "ts en el borde de la skew (now - ts == 300)", vin(req(), a_h, now=1700000300))
    v.add("grs1-verify", "ts un segundo fuera de la skew (pasado)", vin(req(), a_h, now=1700000301), neg=True)
    v.add("grs1-verify", "ts un segundo fuera de la skew (futuro)", vin(req(), a_h, now=1699999699), neg=True)
    v.add("grs1-verify", "skew configurable: 60 s rechaza lo que 300 s acepta", vin(req(), a_h, now=1700000100, skew=60), neg=True)
    sig_i = a_h.rindex("sig=") + 4
    tam = a_h[:sig_i] + ("A" if a_h[sig_i] != "A" else "B") + a_h[sig_i + 1 :]
    v.add("grs1-verify", "firma HMAC alterada", vin(req(), tam), neg=True)
    tam_e = a_e[:a_e.rindex("sig=") + 4] + ("A" if a_e[a_e.rindex("sig=") + 4] != "A" else "B") + a_e[a_e.rindex("sig=") + 5 :]
    v.add("grs1-verify", "firma ES256 alterada", vin(req(), tam_e), neg=True)
    v.add("grs1-verify", "firma Ed25519 con otro mensaje (body alterado)", vin(req("GET", "/v1/items?limit=10", b"x"), a_d), neg=True)
    v.add("grs1-verify", "query alterada tras firmar", vin(req("GET", "/v1/items?limit=11"), a_h), neg=True)
    a_rep = signed("GRS1-HMAC-SHA256", hm, "wh-1", req("GET", "/v1/items?a=1&a=2&b=0"))
    v.add("grs1-verify", "query con valores repetidos: misma firma y mismo orden de valores", vin(req("GET", "/v1/items?a=1&a=2&b=0"), a_rep))
    v.add("grs1-verify", "query con claves reordenadas (valores repetidos en el mismo orden) sigue válida", vin(req("GET", "/v1/items?b=0&a=1&a=2"), a_rep))
    v.add("grs1-verify", "query con los valores repetidos invertidos (a=2&a=1) invalida la firma", vin(req("GET", "/v1/items?a=2&a=1&b=0"), a_rep), neg=True)
    v.add("grs1-verify", "método alterado tras firmar", vin(req("DELETE", "/v1/items?limit=10"), a_h), neg=True)
    v.add("grs1-verify", "header firmado alterado", vin(req(headers=[["Host", "evil.example.com"], ["Content-Type", "application/json"]]), a_h), neg=True)
    v.add("grs1-verify", "kid desconocido", vin(req(), a_h.replace("kid=wh-1", "kid=nope")), neg=True)
    v.add("grs1-verify", "esquema asimétrico con kid de una clave HMAC", vin(req(), a_e.replace("kid=es-1", "kid=wh-1")), neg=True)
    v.add("grs1-verify", "esquema no soportado", vin(req(), a_h.replace("GRS1-HMAC-SHA256", "GRS1-MD5")), neg=True)
    v.add("grs1-verify", "parámetro repetido", vin(req(), a_h + ",kid=wh-1"), neg=True)
    v.add("grs1-verify", "'host' fuera de la lista firmada", vin(req(), a_h.replace("headers=host;content-type", "headers=content-type")), neg=True)
    v.add("grs1-verify", "nonce de longitud incorrecta", vin(req(), a_h.replace("nonce=AAECAwQFBgcICQoLDA0ODw", "nonce=AAEC")), neg=True)
    v.add("grs1-verify", "ts con cero a la izquierda", vin(req(), a_h.replace("ts=1700000000", "ts=01700000000")), neg=True)

    ev = lambda a, now=1700000000, store=True: {"now": now, "request": req(), "authorization": a, "store_available": store}
    n2 = ref.ev_grs_sign({**sign_in("GRS1-HMAC-SHA256", hm, "wh-1", req()), "nonce_hex": h(bytes(range(16, 32)))})["authorization"]
    v.add(
        "grs1-verify-sequence",
        "anti-replay: replay rechazado; firma inválida no consume el nonce; TTL = 2 x skew",
        {
            "keys": keys,
            "skew": 300,
            "events": [
                ev(a_h),
                ev(a_h, 1700000001),
                ev(tam, 1700000002),
                ev(n2, 1700000003),
                ev(n2, 1700000004),
                ev(a_h, 1700000601),
            ],
        },
        expect={
            "results": [
                {"accepted": True},
                {"error": "REPLAYED_NONCE"},
                {"error": "INVALID_SIGNATURE"},
                {"accepted": True},
                {"error": "REPLAYED_NONCE"},
                {"error": "TS_OUT_OF_SKEW"},
            ]
        },
    )
    v.add(
        "grs1-verify-sequence",
        "sin store de nonces: fallo cerrado (503), el nonce no queda consumido",
        {"keys": keys, "skew": 300, "events": [ev(a_h, store=False), ev(a_h)]},
        expect={"results": [{"error": "STORE_UNAVAILABLE"}, {"accepted": True}]},
    )
    v.add(
        "grs1-verify-sequence",
        "el nonce cubre toda la ventana de validez del ts: replay en el borde se rechaza y pasado el borde falla por skew",
        {"keys": keys, "skew": 300, "events": [ev(a_h, 1700000000), ev(a_h, 1700000300), ev(a_h, 1700000301)]},
        expect={"results": [{"accepted": True}, {"error": "REPLAYED_NONCE"}, {"error": "TS_OUT_OF_SKEW"}]},
    )
    return v.doc()


# ======================================================================= GEE-1


def gee_vectors():
    v = VF("GEE-1", "spec/GEE-1.md", "gee1")
    r = h(ROOT)
    IV = bytes(range(0xA0, 0xAC))
    CTX = "signing_key.private_key"

    def enc(**kw):
        d = {
            "root_hex": r,
            "version": 1,
            "versions": {"1": "active", "2": "active"},
            "context": CTX,
            "record_id": "rec-0001",
            "plaintext_hex": h(b"secret material"),
            "iv_hex": h(IV),
        }
        d.update(kw)
        return d

    def dec_in(blob, **kw):
        d = {"root_hex": r, "versions": {"1": "active", "2": "verify-only"}, "blob": blob, "context": CTX, "record_id": "rec-0001"}
        d.update(kw)
        return d

    e = v.add("gee1-encrypt", "cifrado básico (IV fijo: solo en vectores)", enc())
    blob = e["blob"]
    v.add("gee1-encrypt", "plaintext vacío: solo el tag de 16 bytes", enc(plaintext_hex=""))
    v.add("gee1-encrypt", "plaintext de 1 byte", enc(plaintext_hex="00"))
    v.add("gee1-encrypt", "plaintext de 1000 bytes", enc(plaintext_hex=h(bytes(i % 251 for i in range(1000)))))
    v.add("gee1-encrypt", "versión 2 de la master key", enc(version=2))
    v.add("gee1-encrypt", "contexto y recordId con unicode", enc(context="usuario.dirección", record_id="ñandú-日本"))
    v.add("gee1-encrypt", "otro recordId produce otro AAD", enc(record_id="rec-0002"))
    v.add("gee1-encrypt", "cifrar con una versión verify-only se rechaza", enc(version=2, versions={"2": "verify-only"}), neg=True)
    v.add("gee1-encrypt", "recordId vacío se rechaza", enc(record_id=""), neg=True)
    v.add("gee1-encrypt", "contexto vacío se rechaza", enc(context=""), neg=True)
    v.add("gee1-encrypt", "IV de 16 bytes se rechaza", enc(iv_hex="00" * 16), neg=True)

    v.add("gee1-decrypt", "descifrado correcto", dec_in(blob))
    v.add("gee1-decrypt", "versión verify-only todavía descifra", dec_in(ref.ev_gee_encrypt(enc(version=2))["blob"]))
    v.add("gee1-decrypt", "unicode en contexto y recordId", dec_in(ref.ev_gee_encrypt(enc(context="usuario.dirección", record_id="ñandú-日本"))["blob"], context="usuario.dirección", record_id="ñandú-日本"))
    v.add("gee1-decrypt", "recordId distinto (fila movida) falla", dec_in(blob, record_id="rec-0002"), neg=True)
    v.add("gee1-decrypt", "contexto distinto falla", dec_in(blob, context="signing_key.public_key"), neg=True)
    parts = blob.split(".")
    flip = lambda s: ("A" if s[0] != "A" else "B") + s[1:]
    v.add("gee1-decrypt", "ciphertext alterado", dec_in(".".join(parts[:3] + [flip(parts[3])])), neg=True)
    v.add("gee1-decrypt", "tag alterado (último carácter)", dec_in(blob[:-2] + ("A" if blob[-2] != "A" else "B") + blob[-1]), neg=True)
    v.add("gee1-decrypt", "versión reetiquetada (1 a 2) falla", dec_in(".".join([parts[0], "2"] + parts[2:])), neg=True)
    v.add("gee1-decrypt", "versión retirada se rechaza", dec_in(blob, versions={"1": "retired"}), neg=True)
    v.add("gee1-decrypt", "versión desconocida", dec_in(blob, versions={"2": "active"}), neg=True)
    v.add("gee1-decrypt", "identificador de formato distinto (gee2)", dec_in("gee2." + blob[5:]), neg=True)
    v.add("gee1-decrypt", "versión con cero a la izquierda", dec_in(".".join([parts[0], "01"] + parts[2:])), neg=True)
    v.add("gee1-decrypt", "parte de más", dec_in(blob + ".x"), neg=True)
    v.add("gee1-decrypt", "IV de 11 bytes", dec_in(".".join(parts[:2] + [b64u(IV[:11]), parts[3]])), neg=True)
    v.add("gee1-decrypt", "ciphertext menor que el tag", dec_in(".".join(parts[:3] + [b64u(b"\x00" * 15)])), neg=True)
    v.add("gee1-decrypt", "base64 con padding '='", dec_in(blob + "="), neg=True)
    return v.doc()


# ======================================================================= GCT-1


def gct_vectors():
    v = VF("GCT-1", "spec/GCT-1.md", "gct1")
    r = h(ROOT)
    IAT = 1700000000
    DATE = ref._utc_date(IAT)
    ipH = ref.gct_ip_hash(ROOT, 1, "203.0.113.7", DATE)

    def payload(**kw):
        d = {"v": 1, "sid": "site-123", "cid": "c-0001", "kind": "pow", "lvl": 1, "act": "login", "host": "example.com", "ipH": ipH, "iat": IAT, "exp": IAT + 300}
        d.update(kw)
        return d

    v.add("gct1-ip-hash", "ipH de una IPv4 y la fecha UTC", {"root_hex": r, "version": 1, "ip": "203.0.113.7", "date": DATE})
    v.add("gct1-ip-hash", "otro día cambia el ipH", {"root_hex": r, "version": 1, "ip": "203.0.113.7", "date": "2023-11-15"})
    v.add("gct1-ip-hash", "IPv6 en forma canónica RFC 5952", {"root_hex": r, "version": 1, "ip": "2001:db8::1", "date": DATE})
    v.add("gct1-issue", "emisión con IP ligada", {"root_hex": r, "payload": payload()})
    v.add("gct1-issue", "sid, host y act con unicode (JSON sin escapar)", {"root_hex": r, "payload": payload(sid="sitio-ñ", host="exámple.com", act="inicio-sesión")})
    v.add("gct1-issue", "ipH vacío: sin ligadura de IP", {"root_hex": r, "payload": payload(ipH="")})
    v.add("gct1-issue", "orden de campos incorrecto se rechaza", {"root_hex": r, "payload": dict(reversed(list(payload().items())))}, neg=True)

    def tok(**kw):
        return ref.ev_gct_issue({"root_hex": r, "payload": payload(**kw)})["token"]

    def ver(token, now=IAT + 10, **kw):
        d = {"root_hex": r, "versions": {"1": "active"}, "token": token, "now": now, "expected_site": "site-123", "expected_host": "example.com", "ip": "203.0.113.7"}
        d.update(kw)
        return d

    t = tok()
    v.add("gct1-verify", "token válido con sitio, host e IP", ver(t))
    v.add("gct1-verify", "token válido sin ligadura de IP", ver(tok(ipH=""), ip=None))
    v.add("gct1-verify", "now == exp: expirado", ver(t, now=IAT + 300), neg=True)
    v.add("gct1-verify", "un segundo antes de exp: válido", ver(t, now=IAT + 299))
    v.add("gct1-verify", "iat en el futuro más allá de 60 s", ver(t, now=IAT - 61), neg=True)
    v.add("gct1-verify", "iat en el futuro dentro de 60 s", ver(t, now=IAT - 60))
    v.add("gct1-verify", "TTL mayor a 600 s", ver(tok(exp=IAT + 601)), neg=True)
    v.add("gct1-verify", "exp <= iat", ver(tok(exp=IAT)), neg=True)
    v.add("gct1-verify", "sitio distinto del esperado", ver(t, expected_site="site-999"), neg=True)
    v.add("gct1-verify", "host distinto del esperado", ver(t, expected_host="other.example.com"), neg=True)
    v.add("gct1-verify", "IP distinta de la ligada", ver(t, ip="203.0.113.8"), neg=True)
    v.add("gct1-verify", "token con ipH vacío pero el servidor exige IP", ver(tok(ipH=""), ip="203.0.113.7"), neg=True)
    p = t.split(".")
    v.add("gct1-verify", "MAC alterado", ver(".".join(p[:2] + [("A" if p[2][0] != "A" else "B") + p[2][1:]])), neg=True)
    other = tok(cid="c-9999").split(".")
    v.add("gct1-verify", "payload de otro token con el MAC original", ver(".".join([p[0], other[1], p[2]])), neg=True)
    v.add("gct1-verify", "versión retirada", ver(t, versions={"1": "retired"}), neg=True)
    v.add("gct1-verify", "versión desconocida", ver(t, versions={"2": "active"}), neg=True)
    v.add("gct1-verify", "prefijo gct2", ver("gct2." + t[5:]), neg=True)
    v.add("gct1-verify", "faltan partes", ver(".".join(p[:2])), neg=True)
    v.add("gct1-verify", "payload que no es base64url", ver("gct1.@@@." + p[2]), neg=True)
    v.add("gct1-verify", "sid con unicode: el sitio se deriva del payload", ver(tok(sid="sitio-ñ"), expected_site="sitio-ñ"))
    v.add("gct1-redeem-sequence", "canje único por cid: el segundo canje se rechaza", {"cids": ["c-0001", "c-0002", "c-0001"]}, expect={"results": [{"accepted": True}, {"accepted": True}, {"error": "REPLAYED_CID"}]})
    return v.doc()


# ======================================================================= GKB-1


def gkb_vectors():
    v = VF("GKB-1", "spec/GKB-1.md", "gkb1")
    r = h(ROOT)
    IV = bytes(range(0xB0, 0xBC))
    KEY = bytes(range(0x20, 0x40))
    VS = {"1": "active", "2": "active"}

    def hd(**kw):
        d = {"alg": "aes-256", "usage": "encrypt", "mode": "both", "exportability": "none", "version": 1, "kid": "kek-2026-01", "not_after": ""}
        d.update(kw)
        return d

    def wrap(header=None, key=KEY, versions=VS, **kw):
        d = {"root_hex": r, "header": header or hd(), "key_hex": h(key), "iv_hex": h(IV), "versions": versions}
        d.update(kw)
        return d

    def unwrap(block, versions=None, now=1700000000):
        return {"root_hex": r, "versions": versions or {"1": "active", "2": "verify-only"}, "block": block, "now": now}

    b1 = v.add("gkb1-wrap", "clave AES-256 de cifrado, exportability none", wrap())["block"]
    b2 = v.add("gkb1-wrap", "clave HMAC con usage mac y notAfter", wrap(hd(alg="hmac-sha256", usage="mac", exportability="trusted", not_after="2030-01-01T00:00:00Z")))["block"]
    v.add("gkb1-wrap", "clave Ed25519 de firma, generate-only", wrap(hd(alg="ed25519", usage="sign", mode="generate-only", exportability="any")))
    v.add("gkb1-wrap", "kid con unicode y versión 2", wrap(hd(kid="clave-ñ-日本", version=2)))
    v.add("gkb1-wrap", "clave raw de 100 bytes", wrap(hd(alg="raw", usage="wrap"), key=bytes(range(100))))
    v.add("gkb1-wrap", "usage fuera de la lista", wrap(hd(usage="sign2")), neg=True)
    v.add("gkb1-wrap", "mode fuera de la lista", wrap(hd(mode="read-only")), neg=True)
    v.add("gkb1-wrap", "exportability fuera de la lista", wrap(hd(exportability="all")), neg=True)
    v.add("gkb1-wrap", "alg fuera de la lista", wrap(hd(alg="des")), neg=True)
    v.add("gkb1-wrap", "atributos inconsistentes: sign con verify-only", wrap(hd(alg="ed25519", usage="sign", mode="verify-only")), neg=True)
    v.add("gkb1-wrap", "atributos inconsistentes: verify con generate-only", wrap(hd(alg="ed25519", usage="verify", mode="generate-only")), neg=True)
    v.add("gkb1-wrap", "notAfter con formato inválido", wrap(hd(not_after="2030-01-01")), neg=True)
    v.add("gkb1-wrap", "kid vacío", wrap(hd(kid="")), neg=True)
    v.add("gkb1-wrap", "clave AES de 16 bytes", wrap(key=KEY[:16]), neg=True)
    v.add("gkb1-wrap", "envolver con versión verify-only", wrap(versions={"1": "verify-only"}), neg=True)

    v.add("gkb1-unwrap", "desenvuelve y devuelve header y clave", unwrap(b1))
    v.add("gkb1-unwrap", "versión verify-only desenvuelve", unwrap(ref.ev_gkb_wrap(wrap(hd(version=2)))["block"]))
    parts = b1.split(".")
    flip = lambda s: ("A" if s[0] != "A" else "B") + s[1:]
    v.add("gkb1-unwrap", "ciphertext alterado", unwrap(".".join(parts[:3] + [flip(parts[3])])), neg=True)
    hb = ref.b64u_dec(parts[1])
    # cambiar usage 'encrypt' por 'decrypt' (misma longitud): el header es AAD, debe fallar
    hb2 = hb.replace(b"encrypt", b"decrypt")
    v.add("gkb1-unwrap", "header alterado (usage encrypt a decrypt): falla la autenticación", unwrap(".".join([parts[0], b64u(hb2)] + parts[2:])), neg=True)
    v.add("gkb1-unwrap", "header con bytes de más", unwrap(".".join([parts[0], b64u(hb + b"\x00")] + parts[2:])), neg=True)
    v.add("gkb1-unwrap", "versión retirada", unwrap(b1, versions={"1": "retired"}), neg=True)
    v.add("gkb1-unwrap", "identificador distinto", unwrap("gkb2." + b1[5:]), neg=True)

    def use(header, op, now=1700000000, trusted=False):
        return {"header": header, "operation": op, "now": now, "destination_trusted": trusted}

    v.add("gkb1-check-use", "uso conforme: encrypt con usage encrypt", use(hd(), "encrypt"))
    v.add("gkb1-check-use", "mac both permite generar y verificar (generar)", use(hd(alg="hmac-sha256", usage="mac"), "mac-generate"))
    v.add("gkb1-check-use", "mac both permite generar y verificar (verificar)", use(hd(alg="hmac-sha256", usage="mac"), "mac-verify"))
    v.add("gkb1-check-use", "mac verify-only no puede generar", use(hd(alg="hmac-sha256", usage="mac", mode="verify-only"), "mac-generate"), neg=True)
    v.add("gkb1-check-use", "mac generate-only no puede verificar", use(hd(alg="hmac-sha256", usage="mac", mode="generate-only"), "mac-verify"), neg=True)
    v.add("gkb1-check-use", "clave de verificación no puede firmar", use(hd(alg="ed25519", usage="verify", mode="verify-only"), "sign"), neg=True)
    v.add("gkb1-check-use", "usage encrypt no sirve para decrypt", use(hd(), "decrypt"), neg=True)
    v.add("gkb1-check-use", "operación desconocida", use(hd(), "export-all"), neg=True)
    v.add("gkb1-check-use", "exportability none: export siempre denegado", use(hd(), "export", trusted=True), neg=True)
    v.add("gkb1-check-use", "exportability trusted a destino no confiable", use(hd(exportability="trusted"), "export"), neg=True)
    v.add("gkb1-check-use", "exportability trusted a destino confiable", use(hd(exportability="trusted"), "export", trusted=True))
    v.add("gkb1-check-use", "exportability any", use(hd(exportability="any"), "export"))
    v.add("gkb1-check-use", "notAfter vencido (now > notAfter)", use(hd(not_after="2023-11-14T22:13:20Z"), "encrypt", now=1700000001), neg=True)
    v.add("gkb1-check-use", "now == notAfter todavía es válido", use(hd(not_after="2023-11-14T22:13:20Z"), "encrypt", now=1700000000))

    v.add("gkb1-kcv", "KCV de una clave AES-256", {"key_hex": h(KEY)})
    v.add("gkb1-kcv", "KCV de una clave de ceros", {"key_hex": "00" * 32})
    v.add("gkb1-kcv", "KCV de una clave de 64 bytes", {"key_hex": h(ROOT2)})
    jx = b64u(ES_X)
    v.add("gkb1-thumbprint", "thumbprint RFC 7638 de una clave EC P-256", {"jwk": {"kty": "EC", "crv": "P-256", "x": jx, "y": b64u(ES_Y)}})
    v.add("gkb1-thumbprint", "thumbprint de una clave Ed25519 (OKP)", {"jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64u(ED_PUB)}})
    v.add("gkb1-thumbprint", "el orden y los miembros extra del JWK no cambian el thumbprint", {"jwk": {"y": b64u(ES_Y), "use": "sig", "kid": "x", "x": jx, "crv": "P-256", "kty": "EC"}})
    v.add("gkb1-thumbprint", "kty no soportado", {"jwk": {"kty": "RSA", "n": "AQAB", "e": "AQAB"}}, neg=True)
    return v.doc()


# ======================================================================= SSS-1


def sss_vectors():
    v = VF("SSS-1", "spec/SSS-1.md", "sss1")
    SID = "a1b2c3d4"
    S32 = ROOT
    S16 = bytes(range(0xF0, 0x100))

    def coeffs(n):
        return h(bytes((i * 37 + 11) % 256 for i in range(n)))

    for a, b, d in [(0x53, 0xCA, "0x53 * 0xCA = 1 (par inverso clásico de AES)"), (0x57, 0x83, "0x57 * 0x83 = 0xC1 (ejemplo de FIPS 197)"), (0x57, 0x13, "0x57 * 0x13 = 0xFE (FIPS 197)"), (0, 0xFF, "0 es absorbente"), (0xFF, 0xFF, "0xFF * 0xFF con reducción 0x11B")]:
        v.add("gf-mul", d, {"a": a, "b": b})
    v.add("gf-inv", "inverso de 1", {"a": 1})
    v.add("gf-inv", "inverso de 0x53", {"a": 0x53})
    v.add("gf-inv", "inverso de 0 se rechaza", {"a": 0}, neg=True)

    def split(secret, k, n, **kw):
        d = {"secret_hex": h(secret), "k": k, "n": n, "set_id_hex": SID, "coefficients_hex": coeffs(len(secret) * (k - 1))}
        d.update(kw)
        return d

    s23 = v.add("sss1-split", "k=2, n=3, secreto de 32 bytes", split(S32, 2, 3))
    s35 = v.add("sss1-split", "k=3, n=5, secreto de 32 bytes", split(S32, 3, 5))
    v.add("sss1-split", "k=n=2 (todos los shares necesarios)", split(S16, 2, 2))
    s16 = v.add("sss1-split", "secreto mínimo de 16 bytes, k=2, n=3", split(S16, 2, 3))
    v.add("sss1-split", "n=255: índices altos (se emiten solo 1, 2, 254 y 255)", split(S32, 2, 255, emit=[1, 2, 254, 255]))
    v.add("sss1-split", "k=5, n=7, secreto de 64 bytes", split(ROOT2, 5, 7))
    v.add("sss1-split", "coeficientes de ceros (polinomio constante): los shares repiten el secreto", split(S32, 2, 3, coefficients_hex="00" * 32))
    v.add("sss1-split", "k=1 se rechaza", split(S32, 1, 3, coefficients_hex=""), neg=True)
    v.add("sss1-split", "k mayor que n se rechaza", split(S32, 4, 3), neg=True)
    v.add("sss1-split", "n=256 se rechaza", split(S32, 2, 256), neg=True)
    v.add("sss1-split", "secreto de 15 bytes se rechaza", split(S32[:15], 2, 3), neg=True)
    v.add("sss1-split", "cantidad de coeficientes incorrecta", split(S32, 2, 3, coefficients_hex="00" * 31), neg=True)

    sh23 = [x["share"] for x in s23["shares"]]
    sh35 = [x["share"] for x in s35["shares"]]
    sh16 = [x["share"] for x in s16["shares"]]
    v.add("sss1-combine", "k=2: shares 1 y 2", {"shares": [sh23[0], sh23[1]]})
    v.add("sss1-combine", "k=2: shares 1 y 3 (otro subconjunto, mismo secreto)", {"shares": [sh23[0], sh23[2]]})
    v.add("sss1-combine", "k=2: shares 3 y 2 (el orden de entrada no importa)", {"shares": [sh23[2], sh23[1]]})
    v.add("sss1-combine", "k=3: shares 2, 4 y 5", {"shares": [sh35[1], sh35[3], sh35[4]]})
    v.add("sss1-combine", "k=3 con 5 shares: se usan los 3 de menor índice", {"shares": sh35})
    v.add("sss1-combine", "secreto de 16 bytes", {"shares": [sh16[1], sh16[2]]})
    v.add("sss1-combine", "k-1 shares: insuficientes", {"shares": [sh35[0], sh35[1]]}, neg=True)
    v.add("sss1-combine", "índice duplicado", {"shares": [sh23[0], sh23[0]]}, neg=True)
    v.add("sss1-combine", "shares de conjuntos distintos (set_id)", {"shares": [sh23[0], ref.ev_sss_split(split(S32, 2, 3, set_id_hex="00000000"))["shares"][1]["share"]]}, neg=True)
    v.add("sss1-combine", "shares de secretos de largo distinto", {"shares": [sh23[0], sh16[1]]}, neg=True)
    raw = ref.b64u_dec(sh23[1][5:])
    bad_y = bytearray(raw)
    bad_y[-1] ^= 1
    v.add("sss1-combine", "un byte alterado en y: falla el checksum HMAC", {"shares": [sh23[0], "sss1." + b64u(bytes(bad_y))]}, neg=True)
    badv = bytearray(raw)
    badv[0] = 2
    v.add("sss1-combine", "versión de share desconocida", {"shares": [sh23[0], "sss1." + b64u(bytes(badv))]}, neg=True)
    badx = bytearray(raw)
    badx[7] = 0
    v.add("sss1-combine", "índice 0 se rechaza", {"shares": [sh23[0], "sss1." + b64u(bytes(badx))]}, neg=True)
    v.add("sss1-combine", "share truncado", {"shares": [sh23[0], "sss1." + b64u(raw[:20])]}, neg=True)
    v.add("sss1-combine", "prefijo incorrecto", {"shares": [sh23[0], "sss2." + sh23[1][5:]]}, neg=True)
    v.add("sss1-parse", "campos de un share", {"share": sh23[0]})

    comps = [bytes(range(i, i + 32)) for i in (0x10, 0x50)]
    xs = v.add("xor-split", "n=3 componentes con KCV", {"root_hex": h(S32), "n": 3, "random_components_hex": [h(c) for c in comps]})
    cs = [c["component"] for c in xs["components"]]
    v.add("xor-split", "n=2 componentes", {"root_hex": h(S32), "n": 2, "random_components_hex": [h(comps[0])]})
    v.add("xor-split", "n=1 se rechaza", {"root_hex": h(S32), "n": 1, "random_components_hex": []}, neg=True)
    v.add("xor-combine", "los 3 componentes recuperan la ROOT", {"components": cs, "expected_kcv": xs["root_kcv"]})
    v.add("xor-combine", "el orden no importa", {"components": [cs[2], cs[0], cs[1]]})
    v.add("xor-combine", "falta un componente", {"components": cs[:2]}, neg=True)
    v.add("xor-combine", "KCV esperado incorrecto", {"components": cs, "expected_kcv": "000000"}, neg=True)
    v.add("xor-combine", "componente repetido", {"components": [cs[0], cs[0], cs[1]]}, neg=True)
    return v.doc()


# ======================================================================= OTP


def otp_vectors():
    v = VF("OTP (HOTP, TOTP, OTP de email/SMS, códigos de recuperación)", "spec/OTP.md", "otp")
    s1 = b"12345678901234567890"
    s256 = b"12345678901234567890123456789012"
    s512 = b"1234567890123456789012345678901234567890123456789012345678901234"
    rfc4226 = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
    for c, want in enumerate(rfc4226):
        v.add("hotp", f"RFC 4226 Apéndice D, contador {c}", {"secret_hex": h(s1), "counter": c, "digits": 6, "algorithm": "SHA1"}, expect={"code": want})
    rfc6238 = {
        "SHA1": (s1, ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"]),
        "SHA256": (s256, ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"]),
        "SHA512": (s512, ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"]),
    }
    times = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000]
    for alg, (sec, wants) in rfc6238.items():
        for t, want in zip(times, wants):
            v.add("totp", f"RFC 6238 Apéndice B, {alg}, T={t}", {"secret_hex": h(sec), "time": t, "period": 30, "digits": 8, "algorithm": alg}, expect={"step": t // 30, "code": want})
    v.add("totp", "6 dígitos con SHA-1 (se truncan los 6 últimos del código de 8)", {"secret_hex": h(s1), "time": 59, "period": 30, "digits": 6, "algorithm": "SHA1"}, expect={"step": 1, "code": "287082"})
    v.add("totp", "periodo de 60 s", {"secret_hex": h(s1), "time": 119, "period": 60, "digits": 6, "algorithm": "SHA1"})
    v.add("totp", "código con ceros a la izquierda", {"secret_hex": h(s1), "time": 1111111109, "period": 30, "digits": 8, "algorithm": "SHA1"}, expect={"step": 37037036, "code": "07081804"})
    v.add("hotp", "secreto menor a 16 bytes se rechaza", {"secret_hex": h(s1[:15]), "counter": 0, "digits": 6, "algorithm": "SHA1"}, neg=True)
    v.add("hotp", "7 dígitos no es un valor permitido", {"secret_hex": h(s1), "counter": 0, "digits": 7, "algorithm": "SHA1"}, neg=True)
    v.add("hotp", "SHA-384 no está permitido", {"secret_hex": h(s1), "counter": 0, "digits": 6, "algorithm": "SHA384"}, neg=True)

    def tv(code, now, last=None, **kw):
        d = {"secret_hex": h(s1), "algorithm": "SHA1", "digits": 8, "period": 30, "window": 1, "now": now, "code": code}
        if last is not None:
            d["last_used_step"] = last
        d.update(kw)
        return d

    T = 1111111109  # paso 37037036
    cur, prev, nxt = "07081804", None, None
    prev = ref.hotp(s1, T // 30 - 1, 8, "SHA1")
    nxt = ref.hotp(s1, T // 30 + 1, 8, "SHA1")
    old = ref.hotp(s1, T // 30 - 2, 8, "SHA1")
    v.add("totp-validate", "código del paso actual", tv(cur, T))
    v.add("totp-validate", "código del paso anterior (ventana +-1)", tv(prev, T), expect={"valid": True, "step": T // 30 - 1})
    v.add("totp-validate", "código del paso siguiente (ventana +-1)", tv(nxt, T), expect={"valid": True, "step": T // 30 + 1})
    v.add("totp-validate", "código de dos pasos atrás: fuera de la ventana", tv(old, T), neg=True)
    v.add("totp-validate", "mismo paso ya usado (anti-replay)", tv(cur, T, last=T // 30), neg=True)
    v.add("totp-validate", "paso anterior al último usado", tv(prev, T, last=T // 30), neg=True)
    v.add("totp-validate", "paso posterior al último usado", tv(nxt, T, last=T // 30))
    v.add("totp-validate", "código con longitud incorrecta", tv("0708180", T), neg=True)
    v.add("totp-validate", "código con caracteres no numéricos", tv("0708180a", T), neg=True)
    v.add("totp-validate", "ventana 0: solo el paso actual", tv(prev, T, window=0), neg=True)
    v.add("totp-validate", "código incorrecto", tv("00000000", T), neg=True)

    r = h(ROOT)
    v.add("otp-hash", "HMAC(SK(otp), LP(challengeId) || LP(code))", {"root_hex": r, "version": 1, "challenge_id": "ch-0001", "code": "123456"})
    v.add("otp-hash", "otro challenge, mismo código: otro hash", {"root_hex": r, "version": 1, "challenge_id": "ch-0002", "code": "123456"})
    v.add("otp-hash", "challengeId con unicode", {"root_hex": r, "version": 1, "challenge_id": "desafío-日本", "code": "00000000"})
    v.add("otp-generate-code", "primer u32 aceptado, 6 dígitos", {"digits": 6, "random_u32": [123456789]}, expect={"code": "456789", "consumed": 1})
    v.add("otp-generate-code", "rechazo por sesgo: u32 >= 4294000000 se descarta (6 dígitos)", {"digits": 6, "random_u32": [4294967295, 4294000000, 7]}, expect={"code": "000007", "consumed": 3})
    v.add("otp-generate-code", "8 dígitos: límite 4200000000", {"digits": 8, "random_u32": [4200000000, 4199999999]}, expect={"code": "99999999", "consumed": 2})
    v.add("otp-generate-code", "sin entropía suficiente", {"digits": 6, "random_u32": [4294967295]}, neg=True)
    v.add("otp-generate-code", "5 dígitos no permitido", {"digits": 5, "random_u32": [1]}, neg=True)

    hi = {"root_hex": r, "version": 1, "challenge_id": "ch-0001"}
    hh = ref.ev_otp_hash({**hi, "code": "123456"})["hash"]

    def chk(code, now=1700000100, **st):
        s = {"hash": hh, "expires_at": 1700000300, "attempts": 0, "max_attempts": 5, "consumed": False}
        s.update(st)
        return {"hash_inputs": hi, "state": s, "code": code, "now": now}

    v.add("otp-check", "código correcto dentro del TTL de 300 s", chk("123456"))
    v.add("otp-check", "código incorrecto", chk("654321"), neg=True)
    v.add("otp-check", "expirado (now == expires_at)", chk("123456", now=1700000300), neg=True)
    v.add("otp-check", "5 intentos agotados, aun con el código correcto", chk("123456", attempts=5), neg=True)
    v.add("otp-check", "4 intentos: todavía se evalúa", chk("123456", attempts=4))
    v.add("otp-check", "ya consumido (un solo uso)", chk("123456", consumed=True), neg=True)
    v.add("otp-resend", "dentro del cooldown de 60 s", {"last_sent_at": 1700000000, "now": 1700000059, "cooldown": 60}, neg=True)
    v.add("otp-resend", "cooldown cumplido", {"last_sent_at": 1700000000, "now": 1700000060, "cooldown": 60})

    v.add("recovery-generate", "código de recuperación de 10 símbolos", {"random_hex": "000102030405060708ff"})
    v.add("recovery-generate", "solo se usan los 5 bits bajos de cada byte", {"random_hex": "ffffffffffffffffffff"})
    v.add("recovery-normalize", "minúsculas y guion se normalizan", {"code": "abcde-fghjk"})
    v.add("recovery-normalize", "espacios se ignoran", {"code": " ABCDE FGHJK "})
    v.add("recovery-normalize", "alfabeto sin I, L, O, U", {"code": "ABCDE-FGHIL"}, neg=True)
    v.add("recovery-normalize", "largo incorrecto", {"code": "ABCDE-FGHJ"}, neg=True)
    v.add("recovery-hash", "Argon2id (m=19456 KiB, t=2, p=1) con sal fija (solo vectores)", {"code": "0123A-BCDEF", "salt_hex": "5a" * 16})
    v.add("recovery-hash", "el guion y las minúsculas no cambian el hash", {"code": "0123a bcdef", "salt_hex": "5a" * 16})
    return v.doc()


# ======================================================================= TOKENS


def tokens_vectors():
    v = VF("TOKENS (refresh, CSRF, cookies, CORS, JWT de acceso)", "spec/TOKENS.md", "tokens")
    r = h(ROOT)
    rt = lambda i: "grt1_" + b64u(bytes([i] * 32))
    t1, t2, t3 = rt(1), rt(2), rt(3)
    v.add("refresh-hash", "HMAC(SK(refresh), LP(token))", {"root_hex": r, "version": 1, "token": t1})
    v.add("refresh-hash", "otra versión de master key", {"root_hex": r, "version": 2, "token": t1})
    v.add("refresh-hash", "otro token, otro hash", {"root_hex": r, "version": 1, "token": t2})
    v.add("refresh-hash", "prefijo incorrecto", {"root_hex": r, "version": 1, "token": "grt2_" + t1[5:]}, neg=True)
    v.add("refresh-hash", "largo del cuerpo incorrecto (31 bytes)", {"root_hex": r, "version": 1, "token": "grt1_" + b64u(b"\x01" * 31)}, neg=True)
    base = {"root_hex": r, "version": 1, "absolute_ttl": 86400, "idle_ttl": 3600, "initial": [[t1, "fam-1", 1700000000]]}
    v.add(
        "refresh-sequence",
        "rotación y detección de reuso: el reuso revoca la familia entera",
        {**base, "events": [{"token": t1, "next_token": t2, "now": 1700000100}, {"token": t1, "next_token": t3, "now": 1700000200}, {"token": t2, "next_token": t3, "now": 1700000300}]},
        expect={"results": [{"accepted": True}, {"error": "REUSE_DETECTED"}, {"error": "FAMILY_REVOKED"}]},
    )
    v.add(
        "refresh-sequence",
        "cadena de rotaciones legítimas",
        {**base, "events": [{"token": t1, "next_token": t2, "now": 1700000100}, {"token": t2, "next_token": t3, "now": 1700000200}]},
        expect={"results": [{"accepted": True}, {"accepted": True}]},
    )
    v.add(
        "refresh-sequence",
        "TTL de inactividad: now - último uso >= idle_ttl",
        {**base, "events": [{"token": t1, "next_token": t2, "now": 1700003600}]},
        expect={"results": [{"error": "EXPIRED"}]},
    )
    v.add(
        "refresh-sequence",
        "TTL absoluto de la sesión, aunque haya actividad",
        {**base, "events": [{"token": t1, "next_token": t2, "now": 1700003000}, {"token": t2, "next_token": t3, "now": 1700086400}]},
        expect={"results": [{"accepted": True}, {"error": "EXPIRED"}]},
    )
    v.add("refresh-sequence", "token desconocido", {**base, "events": [{"token": t3, "next_token": t2, "now": 1700000100}]}, expect={"results": [{"error": "INVALID_TOKEN"}]})

    RND = bytes(range(16))
    c = v.add("csrf-issue", "token de doble envío firmado", {"root_hex": r, "version": 1, "sid": "sess-123", "rand_hex": h(RND)})["token"]
    v.add("csrf-issue", "sid con unicode", {"root_hex": r, "version": 1, "sid": "sesión-日本", "rand_hex": h(RND)})
    v.add("csrf-issue", "aleatorio de 15 bytes se rechaza", {"root_hex": r, "version": 1, "sid": "sess-123", "rand_hex": h(RND[:15])}, neg=True)
    cv = lambda tok, sid="sess-123", versions=None: {"root_hex": r, "versions": versions or {"1": "active"}, "token": tok, "sid": sid}
    v.add("csrf-verify", "token válido", cv(c))
    v.add("csrf-verify", "token emitido con una versión verify-only todavía valida", cv(c, versions={"1": "verify-only", "2": "active"}))
    v.add("csrf-verify", "sid de otra sesión", cv(c, sid="sess-999"), neg=True)
    v.add("csrf-verify", "MAC alterado", cv(c[:-2] + ("A" if c[-2] != "A" else "B") + c[-1]), neg=True)
    v.add("csrf-verify", "aleatorio alterado", cv(("A" if c[0] != "A" else "B") + c[1:]), neg=True)
    v.add("csrf-verify", "versión retirada", cv(c, versions={"1": "retired"}), neg=True)
    v.add("csrf-verify", "una sola parte", cv(c.split(".")[0]), neg=True)
    AO = ["https://app.example.com", "https://admin.example.com"]
    v.add("csrf-origin", "Origin en la allowlist", {"origin": "https://app.example.com", "allowed_origins": AO})
    v.add("csrf-origin", "Origin fuera de la allowlist", {"origin": "https://evil.example.org", "allowed_origins": AO}, neg=True)
    v.add("csrf-origin", "Origin 'null' nunca se acepta", {"origin": "null", "allowed_origins": AO}, neg=True)
    v.add("csrf-origin", "sin Origin y Sec-Fetch-Site same-origin", {"origin": None, "sec_fetch_site": "same-origin", "allowed_origins": AO})
    v.add("csrf-origin", "sin Origin y Sec-Fetch-Site cross-site", {"origin": None, "sec_fetch_site": "cross-site", "allowed_origins": AO}, neg=True)
    v.add("csrf-origin", "sin Origin ni Sec-Fetch-Site", {"origin": None, "allowed_origins": AO}, neg=True)
    v.add("csrf-origin", "la comparación es exacta: otro puerto", {"origin": "https://app.example.com:8443", "allowed_origins": AO}, neg=True)

    jwt_like = "aaa.bbb.ccc"
    v.add("cookie", "cookie de acceso (__Host-)", {"kind": "access", "value": jwt_like, "max_age": 600})
    v.add("cookie", "cookie de refresh (__Secure-, Path acotado)", {"kind": "refresh", "value": t1, "max_age": 2592000})
    v.add("cookie", "SameSite=Lax configurable", {"kind": "access", "value": jwt_like, "max_age": 600, "same_site": "Lax"})
    v.add("cookie", "borrado: valor vacío y Max-Age=0", {"kind": "refresh", "value": "", "max_age": 0})
    v.add("cookie", "SameSite=None se rechaza", {"kind": "access", "value": jwt_like, "max_age": 600, "same_site": "None"}, neg=True)
    v.add("cookie", "valor con ';' se rechaza", {"kind": "access", "value": "a;b", "max_age": 600}, neg=True)
    v.add("cookie", "valor vacío con Max-Age distinto de 0", {"kind": "access", "value": "", "max_age": 10}, neg=True)

    v.add("cors", "origen permitido: se refleja solo el origen exacto con credenciales", {"origin": "https://app.example.com", "allowed_origins": AO})
    v.add("cors", "origen no permitido: sin Access-Control-Allow-Origin", {"origin": "https://evil.example.org", "allowed_origins": AO})
    v.add("cors", "sin Origin", {"allowed_origins": AO})
    v.add("cors", "comodín en la config se rechaza", {"origin": "https://app.example.com", "allowed_origins": ["*"]}, neg=True)
    v.add("cors", "origen con path en la config se rechaza", {"origin": "https://app.example.com", "allowed_origins": ["https://app.example.com/x"]}, neg=True)

    NOW = 1700000100
    claims = {"iss": "https://auth.example.com", "sub": "user-1", "aud": "api://orders", "exp": 1700000600, "iat": 1700000000, "nbf": 1700000000, "jti": "jti-0001", "sid": "sess-123", "tid": "tenant-1", "client_id": "spa-1", "scope": "orders:read", "amr": ["pwd"], "acr": "1", "auth_time": 1700000000}

    def mk(alg, kid, payload, header_over=None, sign=True):
        hd = {"alg": alg, "kid": kid, "typ": "at+jwt"}
        hd.update(header_over or {})
        si = b64u(json.dumps(hd, separators=(",", ":")).encode()) + "." + b64u(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode())
        if not sign:
            return si + "."
        if alg == "ES256":
            sig = ref.grs_sign_bytes({"scalar_hex": f"{ES_D:064x}"}, "es256", "")  # placeholder, reemplazado abajo
            from cryptography.hazmat.primitives import hashes as H
            from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature as dd

            rr, ss = dd(ES_PRIV.sign(si.encode(), ec.ECDSA(H.SHA256(), deterministic_signing=True)))
            sig = rr.to_bytes(32, "big") + ss.to_bytes(32, "big")
        elif alg == "EdDSA":
            sig = ed25519.Ed25519PrivateKey.from_private_bytes(ED_SEED).sign(si.encode())
        else:
            import hmac as _h

            sig = _h.new(b"public-key-bytes", si.encode(), hashlib.sha256).digest()
        return si + "." + b64u(sig)

    jwks = [
        {"kid": "es-1", "kty": "EC", "crv": "P-256", "alg": "ES256", "x": b64u(ES_X), "y": b64u(ES_Y)},
        {"kid": "ed-1", "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": b64u(ED_PUB)},
    ]

    def jv(token, now=NOW, **kw):
        d = {"token": token, "jwks": jwks, "issuer": "https://auth.example.com", "audience": "api://orders", "now": now, "leeway": 0}
        d.update(kw)
        return d

    good = mk("ES256", "es-1", claims)
    v.add("jwt-verify", "ES256 válido", jv(good))
    v.add("jwt-verify", "EdDSA válido", jv(mk("EdDSA", "ed-1", claims)))
    v.add("jwt-verify", "aud como arreglo que contiene la audiencia", jv(mk("ES256", "es-1", {**claims, "aud": ["x", "api://orders"]})))
    v.add("jwt-verify", "exp == now: expirado", jv(good, now=1700000600), neg=True)
    v.add("jwt-verify", "leeway de 30 s tolera una expiración reciente", jv(good, now=1700000620, leeway=30))
    v.add("jwt-verify", "nbf en el futuro", jv(mk("ES256", "es-1", {**claims, "nbf": 1700000500})), neg=True)
    v.add("jwt-verify", "iat en el futuro", jv(mk("ES256", "es-1", {**claims, "iat": 1700000500, "nbf": 1700000000})), neg=True)
    v.add("jwt-verify", "issuer incorrecto", jv(mk("ES256", "es-1", {**claims, "iss": "https://evil.example.org"})), neg=True)
    v.add("jwt-verify", "audiencia incorrecta", jv(mk("ES256", "es-1", {**claims, "aud": "api://other"})), neg=True)
    v.add("jwt-verify", "falta un claim obligatorio (jti)", jv(mk("ES256", "es-1", {k: x for k, x in claims.items() if k != "jti"})), neg=True)
    v.add("jwt-verify", "alg none con firma vacía", jv(mk("none", "es-1", claims, sign=False)), neg=True)
    v.add("jwt-verify", "confusión de algoritmo: HS256 con la clave pública como secreto", jv(mk("HS256", "es-1", claims)), neg=True)
    v.add("jwt-verify", "alg del header distinto del de la clave (EdDSA con kid ES256)", jv(mk("EdDSA", "es-1", claims)), neg=True)
    v.add("jwt-verify", "kid desconocido", jv(mk("ES256", "nope", claims)), neg=True)
    v.add("jwt-verify", "typ distinto de at+jwt", jv(mk("ES256", "es-1", claims, {"typ": "JWT"})), neg=True)
    v.add("jwt-verify", "header crit no soportado", jv(mk("ES256", "es-1", claims, {"crit": ["exp"]})), neg=True)
    p = good.split(".")
    v.add("jwt-verify", "payload alterado con la firma original", jv(".".join([p[0], b64u(json.dumps({**claims, "sub": "admin"}, separators=(",", ":")).encode()), p[2]])), neg=True)
    v.add("jwt-verify", "firma alterada", jv(".".join(p[:2] + [("A" if p[2][0] != "A" else "B") + p[2][1:]])), neg=True)
    v.add("jwt-verify", "token con dos partes", jv(".".join(p[:2])), neg=True)
    return v.doc()


# ======================================================================= main

def audit_chain_vectors():
    v = VF("AUDIT-CHAIN (cadena de auditoría con hash encadenado)", "spec/AUDIT-CHAIN.md", "audit-chain")
    r = h(ROOT)
    G = ref.AC_GENESIS
    scope = "tenant:demo"

    def ev(seq, at, prev, actor="admin-1", action="key.rotate", resource="signing_key:k1", outcome="success", reason=""):
        return {"seq": seq, "at": at, "prev_hex": prev, "actor": actor, "action": action, "resource": resource, "outcome": outcome, "reason": reason}

    def hv(event, desc, version=1, sc=scope, state="active", neg=False, root=r):
        return v.add("audit-chain-hash", desc, {"root_hex": root, "version": version, "state": state, "scope": sc, "event": event}, neg=neg)

    e1 = ev(1, 1700000000, G)
    h1 = hv(e1, "primer evento: prev = GENESIS")["hash_hex"]
    e2 = ev(2, 1700000060, h1, actor="user-7", action="auth.denied", resource="", outcome="denied", reason="sign:MODE_VIOLATION")
    h2 = hv(e2, "evento encadenado, resource vacío")["hash_hex"]
    e3 = ev(3, 1700000120, h2, actor="sistema-日本", action="key.destroy", resource="signing_key:ñ")
    h3 = hv(e3, "unicode en actor y resource")["hash_hex"]
    hv(e1, "ámbito global", sc="scope:global")
    hv(e1, "otra versión de master key", version=2)
    hv(e1, "otra ROOT", root=h(ROOT2))
    hv(e1, "versión verify-only no emite", state="verify-only", neg=True)
    hv(e1, "versión retired no emite", state="retired", neg=True)
    hv(e1, "ámbito sin tipo:valor", sc="global", neg=True)
    hv({**e1, "prev_hex": "00"}, "prev de largo incorrecto", neg=True)
    hv({**e1, "prev_hex": "A" * 64}, "prev en mayúsculas", neg=True)
    hv({**e1, "seq": 0}, "seq 0", neg=True)
    hv({**e1, "at": -1}, "at negativo", neg=True)
    hv({**e1, "actor": ""}, "actor vacío", neg=True)
    hv({**e1, "action": ""}, "action vacía", neg=True)
    hv({**e1, "outcome": "ok"}, "outcome fuera de lista", neg=True)
    hv({**e1, "reason": "a\nb"}, "carácter de control en reason", neg=True)
    hv({**e1, "resource": "x" * 1025}, "campo de más de 1024 bytes", neg=True)

    chain = [{**e1, "version": 1, "hash_hex": h1}, {**e2, "version": 1, "hash_hex": h2}, {**e3, "version": 1, "hash_hex": h3}]
    base = {"root_hex": r, "versions": {"1": "active"}, "scope": scope, "start_seq": 1, "anchor_hex": G, "events": chain}

    def vv(desc, neg=False, expect=None, **over):
        return v.add("audit-chain-verify", desc, {**base, **over}, neg=neg, expect=expect)

    vv("cadena válida de 3 eventos", expect={"valid": True, "length": 3, "head_hex": h3})
    vv("tramo con ancla", start_seq=2, anchor_hex=h1, events=chain[1:], expect={"valid": True, "length": 2, "head_hex": h3})
    vv("tramo vacío devuelve el ancla", events=[], expect={"valid": True, "length": 0, "head_hex": G})
    vv("versión verify-only todavía valida", versions={"1": "verify-only", "2": "active"})
    vv("evento alterado (actor)", neg=True, events=[chain[0], {**chain[1], "actor": "user-8"}, chain[2]])
    vv("evento alterado (resultado)", neg=True, events=[{**chain[0], "outcome": "failure"}, chain[1], chain[2]])
    vv("prev roto", neg=True, events=[chain[0], {**chain[1], "prev_hex": G}, chain[2]])
    vv("evento intermedio borrado: hueco de seq", neg=True, events=[chain[0], chain[2]])
    vv("eventos reordenados", neg=True, events=[chain[1], chain[0], chain[2]])
    vv("la cadena no empieza en el ancla", neg=True, anchor_hex=h1)
    vv("ancla de otro tramo", neg=True, start_seq=2, anchor_hex=G, events=chain[1:])
    vv("ámbito equivocado", neg=True, scope="tenant:otro")
    vv("versión retired", neg=True, versions={"1": "retired"})
    vv("versión desconocida", neg=True, versions={"2": "active"})
    vv("hash con mayúsculas", neg=True, events=[{**chain[0], "hash_hex": h1.upper()}, chain[1], chain[2]])
    vv("ROOT distinta", neg=True, root_hex=h(ROOT2))

    # ---- ac2 (eventos con catálogo: code, trace_id y detail entran al MAC) ----
    TR = "4bf92f3577b34da6a3ce929d0e0e4736"

    def ev2(seq, at, prev, code, trace_id=TR, detail=None, **kw):
        e = ev(seq, at, prev, **kw)
        e.update({"code": code, "trace_id": trace_id, "detail": {} if detail is None else detail})
        return e

    a1 = ev2(4, 1700000180, h3, "LOGIN_FAILED", actor="anonymous", action="login", resource="client:web", outcome="failure",
             reason="LOGIN_FAILED", detail={"attempts": 3, "locked": False, "channel": "password"})
    ha1 = hv(a1, "ac2: code, trace_id y detail (string, entero y booleano)")["hash_hex"]
    a2 = ev2(5, 1700000240, ha1, "CONFIG_UPDATED", detail={"resource": "tenant", "verb": "update"})
    ha2 = hv(a2, "ac2 encadenado a otro ac2")["hash_hex"]
    hv(ev2(4, 1700000180, h3, "LOGIN_FAILED", trace_id="", detail={}, actor="anonymous", action="login", outcome="failure"),
       "ac2: trace_id y detail vacíos")
    hv(ev2(4, 1700000180, h3, "KEY_ROTATED", detail={"zeta": 1, "alfa": "x", "mid": True}), "ac2: el orden de las claves del detail no cambia el hash")
    hv(ev2(4, 1700000180, h3, "KEY_ROTATED", detail={"alfa": "x", "mid": True, "zeta": 1}), "ac2: mismas entradas en otro orden: mismo hash")
    hv(ev2(4, 1700000180, h3, "KEY_ROTATED", detail={"negativo": -5, "texto": "ñandú-日本"}), "ac2: entero negativo y unicode en el detail")
    hv({**a1, "code": "login_failed"}, "ac2: code en minúsculas", neg=True)
    hv({**a1, "code": ""}, "ac2: code vacío", neg=True)
    hv({**a1, "code": "A" * 65}, "ac2: code de más de 64", neg=True)
    hv({**a1, "detail": {"Mala": "x"}}, "ac2: clave del detail con mayúscula inicial", neg=True)
    hv({**a1, "detail": {"k": 1.5}}, "ac2: valor del detail que no es string, entero ni booleano", neg=True)
    hv({**a1, "detail": {"k": None}}, "ac2: valor nulo en el detail", neg=True)
    hv({**a1, "detail": {"k": "a\nb"}}, "ac2: carácter de control en un valor del detail", neg=True)
    hv({**a1, "detail": {"k": "x" * 129}}, "ac2: valor del detail de más de 128 bytes", neg=True)
    hv({**a1, "detail": {f"k{i}": i for i in range(17)}}, "ac2: más de 16 entradas en el detail", neg=True)
    hv({**a1, "detail": [1]}, "ac2: detail que no es un objeto", neg=True)
    hv({**a1, "trace_id": "a\nb"}, "ac2: carácter de control en trace_id", neg=True)

    mixed = chain + [{**a1, "version": 1, "hash_hex": ha1}, {**a2, "version": 1, "hash_hex": ha2}]
    vv("cadena mezclada ac1 y ac2", events=mixed, expect={"valid": True, "length": 5, "head_hex": ha2})
    vv("tramo ac2 con ancla ac1", start_seq=4, anchor_hex=h3, events=mixed[3:], expect={"valid": True, "length": 2, "head_hex": ha2})
    vv("ac2 alterado (code)", neg=True, events=chain + [{**mixed[3], "code": "LOGIN_BLOCKED"}, mixed[4]])
    vv("ac2 alterado (detail)", neg=True, events=chain + [{**mixed[3], "detail": {"attempts": 4, "locked": False, "channel": "password"}}, mixed[4]])
    vv("ac2 alterado (trace_id)", neg=True, events=chain + [mixed[3], {**mixed[4], "trace_id": "0" * 32}])
    vv("ac2 al que se le quita el code (queda como ac1)", neg=True, events=chain + [{k: x for k, x in mixed[3].items() if k != "code"}, mixed[4]])
    vv("ac1 al que se le agrega un code", neg=True, events=[{**chain[0], "code": "KEY_ROTATED"}, chain[1], chain[2]])
    return v.doc()


# ======================================================================= REMOTE-VERIFIER


def rv_vectors():
    v = VF("REMOTE-VERIFIER", "spec/REMOTE-VERIFIER.md", "rv")
    shared = sh("remote-verifier-shared-1")  # 32 bytes
    shared2 = ROOT2  # 64 bytes
    s = h(shared)
    N_REQ = bytes(range(16))
    N_RES = bytes(range(32, 48))
    TS = "1700000000"
    call = {"method": "POST", "target": "/verify", "host": "idp.example.com"}
    body = b'{"tenant":"acme","email":"ana@example.com","password":"correct horse"}'
    rbody = b'{"subject":"u-1","claims":{"email":"ana@example.com"}}'
    nonce = b64u(N_REQ)

    for sh_, d in [(shared, "secreto de 32 bytes"), (shared2, "secreto de 64 bytes")]:
        for direction in ("request", "response"):
            v.add("rv-direction-key", f"clave de dirección '{direction}' con {d}", {"shared_hex": h(sh_), "direction": direction})
    v.add("rv-direction-key", "secreto compartido de 31 bytes se rechaza", {"shared_hex": h(shared[:31]), "direction": "request"}, neg=True)
    v.add("rv-direction-key", "dirección desconocida se rechaza", {"shared_hex": s, "direction": "both"}, neg=True)
    k_req = ref.rv_key(shared, "request")
    k_res = ref.rv_key(shared, "response")
    assert k_req != k_res

    def sign_req(rq_call=call, rq_body=body, ts=TS, shared_hex=s):
        return {"shared_hex": shared_hex, "call": rq_call, "body_hex": h(rq_body), "ts": ts, "nonce_hex": h(N_REQ)}

    a_req = v.add("rv-sign-request", "pedido POST firmado con la clave de ida (kid gdn)", sign_req())["authorization"]
    v.add("rv-sign-request", "pedido con query en el target", sign_req({**call, "target": "/verify?tenant=acme&v=1"}))
    v.add("rv-sign-request", "pedido con cuerpo vacío", sign_req(rq_body=b""))
    v.add("rv-sign-request", "pedido firmado con un secreto de 64 bytes", sign_req(shared_hex=h(shared2)))
    v.add("rv-sign-request", "target sin '/' inicial se rechaza", sign_req({**call, "target": "verify"}), neg=True)

    def ver_req(auth, now=1700000000, skew=300, rq_call=call, rq_body=body, ct="application/json", shared_hex=s):
        return {"shared_hex": shared_hex, "call": rq_call, "content_type": ct, "body_hex": h(rq_body), "authorization": auth, "now": now, "skew": skew}

    v.add("rv-verify-request", "pedido válido", ver_req(a_req))
    v.add("rv-verify-request", "ts en el borde de la skew", ver_req(a_req, now=1700000300))
    v.add("rv-verify-request", "ts fuera de la skew", ver_req(a_req, now=1700000301), neg=True)
    v.add("rv-verify-request", "cuerpo alterado", ver_req(a_req, rq_body=body.replace(b"correct", b"wrong")), neg=True)
    v.add("rv-verify-request", "target alterado", ver_req(a_req, rq_call={**call, "target": "/other"}), neg=True)
    v.add("rv-verify-request", "host alterado", ver_req(a_req, rq_call={**call, "host": "evil.example.com"}), neg=True)
    v.add("rv-verify-request", "content-type alterado", ver_req(a_req, ct="text/plain"), neg=True)
    v.add("rv-verify-request", "otro secreto compartido", ver_req(a_req, shared_hex=h(shared2)), neg=True)
    v.add("rv-verify-request", "kid de respuesta en un pedido", ver_req(a_req.replace("kid=gdn", "kid=rv")), neg=True)

    def sign_res(rq_call=call, rq_body=rbody, ct="application/json", rn=nonce, ts=TS):
        return {"shared_hex": s, "call": rq_call, "content_type": ct, "body_hex": h(rq_body), "request_nonce": rn, "ts": ts, "nonce_hex": h(N_RES)}

    r_ok = v.add("rv-sign-response", "respuesta ligada al nonce del pedido (kid rv)", sign_res())
    v.add("rv-sign-response", "respuesta con otro content-type firmado", sign_res(ct="application/json; charset=utf-8"))
    v.add("rv-sign-response", "respuesta sobre un target con query", sign_res({**call, "target": "/verify?tenant=acme"}))
    a_res = r_ok["authorization"]

    def ver_res(auth=a_res, echoed=nonce, rn=nonce, ct="application/json", rb=rbody, rq_call=call, now=1700000000, skew=300, shared_hex=s):
        return {
            "shared_hex": shared_hex,
            "call": rq_call,
            "request_nonce": rn,
            "response": {"authorization": auth, "request_nonce_header": echoed, "content_type": ct, "body_hex": h(rb)},
            "now": now,
            "skew": skew,
        }

    v.add("rv-verify-response", "respuesta válida", ver_res())
    v.add("rv-verify-response", "ts en el borde de la skew", ver_res(now=1700000300))
    v.add("rv-verify-response", "ts fuera de la skew (respuesta vieja)", ver_res(now=1700000301), neg=True)
    v.add("rv-verify-response", "cuerpo alterado", ver_res(rb=b'{"subject":"otro","claims":{}}'), neg=True)
    v.add("rv-verify-response", "respuesta de otro pedido: el nonce de eco no coincide", ver_res(rn=b64u(bytes(range(16, 32)))), neg=True)
    v.add("rv-verify-response", "eco de nonce alterado (firma y eco discrepan)", ver_res(echoed=b64u(bytes(range(16, 32)))), neg=True)
    v.add("rv-verify-response", "sin header de eco", ver_res(echoed=""), neg=True)
    v.add("rv-verify-response", "sin Authorization", ver_res(auth=""), neg=True)
    v.add("rv-verify-response", "firmada con la clave de ida (reflejo del pedido)", ver_res(auth=a_req), neg=True)
    v.add("rv-verify-response", "kid de pedido en la respuesta", ver_res(auth=a_res.replace("kid=rv", "kid=gdn")), neg=True)
    v.add("rv-verify-response", "respuesta sobre otro target", ver_res(rq_call={**call, "target": "/other"}), neg=True)
    v.add("rv-verify-response", "content-type alterado", ver_res(ct="text/plain"), neg=True)
    v.add("rv-verify-response", "otro secreto compartido", ver_res(shared_hex=h(shared2)), neg=True)
    return v.doc()


# ======================================================================= CREDENTIAL-VERIFY


def cv_vectors():
    v = VF("CREDENTIAL-VERIFY", "spec/CREDENTIAL-VERIFY.md", "cv")
    NONCE = bytes(range(16))
    TS = "1700000000"
    apikey = gak_generate(ROOT, 1, "gdn", "live", bytes(range(1, 13)), "acme", "c-001", 1)
    key = apikey["key"]
    hk = ref.ev_grs_hmac_key({"mode": "apikey", "secret": apikey["secret"]})["key_hex"]
    basic = __import__("base64").b64encode(b"svc-reports:gcs1_" + b"A" * 43).decode()

    def rq(method="POST", target="/v1/items?limit=10", body=b'{"a":1}', headers=None):
        return {
            "method": method,
            "target": target,
            "headers": headers or [["Host", "api.example.com"], ["Content-Type", "application/json"]],
            "body_hex": h(body),
        }

    def sign(scheme, kjson, kid, r=None, ts=TS):
        return ref.ev_grs_sign(
            {
                "scheme": scheme,
                "kid": kid,
                "ts": ts,
                "nonce_hex": h(NONCE),
                "signed_headers": ["host", "content-type"],
                "request": r or rq(),
                "key": kjson,
            }
        )

    s_h = sign("GRS1-HMAC-SHA256", {"key_hex": hk}, "gk-1")
    s_e = sign("GRS1-ES256", {"scalar_hex": f"{ES_D:064x}"}, "es-1")
    s_d = sign("GRS1-ED25519", {"seed_hex": h(ED_SEED)}, "ed-1")

    def g(sig, scheme="GRS1-HMAC-SHA256", kid="gk-1", **extra):
        return {"type": "grs1", "kid": kid, "scheme": scheme, "canonical": sig["canonical"], "signature": sig["signature"], **extra}

    G_H, G_E, G_D = g(s_h), g(s_e, "GRS1-ES256", "es-1"), g(s_d, "GRS1-ED25519", "ed-1")

    # ---- cv-request-check (pedido válido y un rechazo por código, en el orden de §3.1)
    v.add("cv-request-check", "api_key válida", {"request": {"type": "api_key", "credential": key}})
    v.add("cv-request-check", "api_key con client_ip IPv4", {"request": {"type": "api_key", "credential": key, "client_ip": "203.0.113.7"}})
    v.add("cv-request-check", "basic válida con client_ip IPv6", {"request": {"type": "basic", "credential": basic, "client_ip": "2001:db8::1"}})
    v.add("cv-request-check", "grs1 HMAC válida", {"request": G_H})
    v.add("cv-request-check", "grs1 ES256 válida", {"request": G_E})
    v.add("cv-request-check", "tipo ausente", {"request": {"credential": key}}, neg=True)
    v.add("cv-request-check", "tipo desconocido", {"request": {"type": "bearer", "credential": key}}, neg=True)
    v.add("cv-request-check", "campo desconocido", {"request": {"type": "api_key", "credential": key, "extra": "x"}}, neg=True)
    v.add("cv-request-check", "campo de otro tipo (kid en api_key)", {"request": {"type": "api_key", "credential": key, "kid": "k"}}, neg=True)
    v.add("cv-request-check", "falta credential", {"request": {"type": "basic"}}, neg=True)
    v.add("cv-request-check", "credential no es cadena", {"request": {"type": "api_key", "credential": 7}}, neg=True)
    v.add("cv-request-check", "credential vacía", {"request": {"type": "api_key", "credential": ""}}, neg=True)
    v.add("cv-request-check", "credential con carácter de control", {"request": {"type": "api_key", "credential": key + "\n"}}, neg=True)
    v.add("cv-request-check", "credential de 4097 caracteres", {"request": {"type": "api_key", "credential": "a" * 4097}}, neg=True)
    v.add("cv-request-check", "falta la firma en grs1", {"request": {k: x for k, x in G_H.items() if k != "signature"}}, neg=True)
    v.add("cv-request-check", "kid con carácter fuera del alfabeto", {"request": g(s_h, kid="gk 1")}, neg=True)
    v.add("cv-request-check", "esquema desconocido", {"request": g(s_h, scheme="GRS1-MD5")}, neg=True)
    v.add("cv-request-check", "firma con relleno '='", {"request": {**G_H, "signature": G_H["signature"] + "="}}, neg=True)
    v.add("cv-request-check", "canonical con firma alterada pero forma válida", {"request": {**G_H, "signature": "A" * 43}})
    v.add("cv-request-check", "canonical sin host firmado", {"request": {**G_H, "canonical": G_H["canonical"].replace("host:api.example.com\n", "")}}, neg=True)
    v.add("cv-request-check", "canonical vacío", {"request": {**G_H, "canonical": ""}}, neg=True)
    v.add("cv-request-check", "client_ip no es una IP", {"request": {"type": "api_key", "credential": key, "client_ip": "example.com"}}, neg=True)
    v.add("cv-request-check", "client_ip IPv4 fuera de rango", {"request": {"type": "api_key", "credential": key, "client_ip": "999.1.1.1"}}, neg=True)
    v.add("cv-request-check", "client_ip IPv6 con zona", {"request": {"type": "api_key", "credential": key, "client_ip": "fe80::1%eth0"}}, neg=True)
    v.add("cv-request-check", "client_ip con máscara", {"request": {"type": "api_key", "credential": key, "client_ip": "203.0.113.0/24"}}, neg=True)

    # ---- cv-canonical-parse
    c1 = s_h["canonical"]
    v.add("cv-canonical-parse", "POST con dos headers firmados", {"canonical": c1})
    c2 = sign("GRS1-HMAC-SHA256", {"key_hex": hk}, "gk-1", rq("get", "/v1/ñ?b=2&a=1", b""))["canonical"]
    v.add("cv-canonical-parse", "GET con query y ruta unicode", {"canonical": c2})
    c3 = ref.grs_canonical(rq(), ["host"], TS, b64u(NONCE))
    v.add("cv-canonical-parse", "un solo header firmado (host)", {"canonical": c3})
    c4 = ref.grs_canonical(rq(target="/v1/items"), ["host"], TS, b64u(NONCE))
    v.add("cv-canonical-parse", "query vacía", {"canonical": c4})
    v.add("cv-canonical-parse", "prefijo distinto de GRS1", {"canonical": c1.replace("GRS1", "GRS2", 1)}, neg=True)
    v.add("cv-canonical-parse", "método en minúscula", {"canonical": c1.replace("\nPOST\n", "\npost\n", 1)}, neg=True)
    v.add("cv-canonical-parse", "ruta sin '/' inicial", {"canonical": c1.replace("\n/v1/items\n", "\nv1/items\n", 1)}, neg=True)
    v.add("cv-canonical-parse", "faltan componentes", {"canonical": "GRS1\nPOST\n/\n\n" + TS}, neg=True)
    v.add("cv-canonical-parse", "sin ningún header firmado", {"canonical": "\n".join(["GRS1", "GET", "/", "", TS, b64u(NONCE), "0" * 64])}, neg=True)
    v.add("cv-canonical-parse", "ts con cero a la izquierda", {"canonical": c1.replace("\n" + TS + "\n", "\n0" + TS + "\n")}, neg=True)
    v.add("cv-canonical-parse", "nonce de longitud incorrecta", {"canonical": c1.replace(b64u(NONCE), "AAEC")}, neg=True)
    v.add("cv-canonical-parse", "hash del cuerpo en mayúsculas", {"canonical": c1[: c1.rindex("\n") + 1] + c1[c1.rindex("\n") + 1 :].upper()}, neg=True)
    v.add("cv-canonical-parse", "línea de header sin ':'", {"canonical": c1.replace("content-type:", "content-type;", 1)}, neg=True)

    # ---- cv-grs-verify
    keys = {
        "gk-1": {"alg": "hmac", "key_hex": hk},
        "es-1": {"alg": "es256", "x_hex": h(ES_X), "y_hex": h(ES_Y)},
        "ed-1": {"alg": "ed25519", "public_hex": h(ED_PUB)},
    }

    def vin(rj, now=1700000000, skew=300):
        return {"request": rj, "keys": keys, "now": now, "skew": skew}

    v.add("cv-grs-verify", "HMAC (clave derivada de una API key GAK-1) válida", vin(G_H))
    v.add("cv-grs-verify", "ES256 válida (se verifica la firma dada)", vin(G_E))
    v.add("cv-grs-verify", "Ed25519 válida", vin(G_D))
    v.add("cv-grs-verify", "ts en el borde de la skew", vin(G_H, now=1700000300))
    v.add("cv-grs-verify", "ts un segundo fuera de la skew", vin(G_H, now=1700000301), neg=True)
    v.add("cv-grs-verify", "skew del servidor de 60 s", vin(G_H, now=1700000100, skew=60), neg=True)
    alt = ("A" if G_H["signature"][0] != "A" else "B") + G_H["signature"][1:]
    v.add("cv-grs-verify", "firma HMAC alterada", vin({**G_H, "signature": alt}), neg=True)
    v.add("cv-grs-verify", "firma de largo incorrecto para el esquema", vin({**G_H, "signature": G_E["signature"]}), neg=True)
    v.add("cv-grs-verify", "canonical alterado (otra ruta)", vin({**G_H, "canonical": G_H["canonical"].replace("/v1/items", "/v1/admin")}), neg=True)
    v.add("cv-grs-verify", "canonical alterado (otro ts, misma firma)", vin({**G_H, "canonical": G_H["canonical"].replace(TS, "1700000001")}), neg=True)
    v.add("cv-grs-verify", "kid desconocido", vin({**G_H, "kid": "nope"}), neg=True)
    v.add("cv-grs-verify", "esquema asimétrico con kid de una clave HMAC", vin({**G_E, "kid": "gk-1"}), neg=True)
    v.add("cv-grs-verify", "esquema Ed25519 con el kid de una clave ES256", vin({**G_D, "kid": "es-1", "scheme": "GRS1-ED25519"}), neg=True)
    v.add("cv-grs-verify", "el tipo debe ser grs1", vin({"type": "api_key", "credential": key}), neg=True)
    v.add("cv-grs-verify", "pedido inválido: canonical sin host", vin({**G_H, "canonical": G_H["canonical"].replace("host:api.example.com\n", "")}), neg=True)
    v.add("cv-grs-verify", "el skew se evalúa antes que la firma", vin({**G_H, "signature": alt}, now=1700000301), neg=True)

    # ---- cv-cache-ttl
    def ttl(t, now=1700000000, cfg=60, exp=None):
        return {"type": t, "now": now, "configured_ttl": cfg, "exp": exp}

    v.add("cv-cache-ttl", "api_key sin vencimiento: el tope configurado", ttl("api_key"), expect={"cache_ttl": 60})
    v.add("cv-cache-ttl", "basic con configuración menor que el tope", ttl("basic", cfg=30), expect={"cache_ttl": 30})
    v.add("cv-cache-ttl", "configuración mayor que 60: se acota a 60", ttl("api_key", cfg=300), expect={"cache_ttl": 60})
    v.add("cv-cache-ttl", "exp a 10 s: se acota al vencimiento", ttl("api_key", exp=1700000010), expect={"cache_ttl": 10})
    v.add("cv-cache-ttl", "exp lejano: no alarga el tope", ttl("basic", exp=1700086400), expect={"cache_ttl": 60})
    v.add("cv-cache-ttl", "exp ya pasado: no se cachea", ttl("api_key", exp=1699999999), expect={"cache_ttl": 0})
    v.add("cv-cache-ttl", "exp igual a now: no se cachea", ttl("api_key", exp=1700000000), expect={"cache_ttl": 0})
    v.add("cv-cache-ttl", "grs1 nunca se cachea", ttl("grs1"), expect={"cache_ttl": 0})
    v.add("cv-cache-ttl", "configuración 0 desactiva la caché", ttl("basic", cfg=0), expect={"cache_ttl": 0})
    v.add("cv-cache-ttl", "tipo desconocido", ttl("bearer"), neg=True)

    # ---- cv-cache-key
    v.add("cv-cache-key", "clave de una api_key", {"type": "api_key", "credential": key})
    v.add("cv-cache-key", "clave de una basic", {"type": "basic", "credential": basic})
    v.add("cv-cache-key", "el tipo separa dominios (mismo material)", {"type": "basic", "credential": key})
    v.add("cv-cache-key", "credencial con unicode", {"type": "basic", "credential": "ñandú-日本"})
    v.add("cv-cache-key", "grs1 no es cacheable", {"type": "grs1", "credential": "x"}, neg=True)
    v.add("cv-cache-key", "tipo desconocido", {"type": "bearer", "credential": "x"}, neg=True)
    return v.doc()


BUILDERS = {
    "hkdf.json": hkdf_vectors,
    "gkd1.json": gkd_vectors,
    "gak1.json": gak_vectors,
    "grs1.json": grs_vectors,
    "gee1.json": gee_vectors,
    "gct1.json": gct_vectors,
    "gkb1.json": gkb_vectors,
    "sss1.json": sss_vectors,
    "otp.json": otp_vectors,
    "tokens.json": tokens_vectors,
    "audit-chain.json": audit_chain_vectors,
    "remote-verifier.json": rv_vectors,
    "credential-verify.json": cv_vectors,
}


def render():
    out = {}
    for name, fn in BUILDERS.items():
        out[name] = (json.dumps(fn(), indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    return out


def pq_files():
    """Vectores post-cuanticos (necesitan kyber-py y dilithium-py). None si no estan instaladas."""
    import pqref

    if not pqref.AVAILABLE:
        return None
    import pqgen

    return pqgen.render()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="falla si los vectores commiteados difieren")
    ap.add_argument(
        "--require-pq",
        action="store_true",
        help="falla si no estan instaladas las libs PQ (pip install -r spec/reference/requirements-pq.txt)",
    )
    args = ap.parse_args()
    files = render()
    pq = pq_files()
    if pq is None:
        msg = "AVISO: kyber-py/dilithium-py ausentes; los vectores de spec/vectors/pq NO se verifican"
        if args.require_pq:
            print(msg, file=sys.stderr)
            return 2
        print(msg, file=sys.stderr)
    if args.check:
        bad = []
        for name, data in files.items():
            p = VECTORS_DIR / name
            if not p.exists() or p.read_bytes() != data:
                bad.append(name)
        extra = sorted(p.name for p in VECTORS_DIR.glob("*.json") if p.name not in files)
        npq = 0
        if pq is not None:
            gen, nist_problems = pq
            for name, data in gen.items():
                p = VECTORS_DIR / "pq" / name
                if not p.exists() or p.read_bytes() != data:
                    bad.append("pq/" + name)
            bad += ["pq/" + x for x in nist_problems]
            npq = len(gen) + len(__import__("pqgen").NIST_FILES)
            known = set(__import__("pqgen").ALL_JSON)
            extra += sorted("pq/" + p.name for p in (VECTORS_DIR / "pq").glob("*.json") if p.name not in known)
        if bad or extra:
            print("DIFIEREN:", ", ".join(bad), "| SOBRAN:", ", ".join(extra), file=sys.stderr)
            return 1
        print(f"OK: {len(files)} archivos idénticos a los generados; {npq} archivos pq verificados")
        return 0
    VECTORS_DIR.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (VECTORS_DIR / name).write_bytes(data)
        doc = json.loads(data)
        n = len(doc["vectors"])
        neg = sum(1 for x in doc["vectors"] if "error" in x["expected"])
        print(f"{name:12s} {n:3d} vectores ({neg} negativos)")
    if pq is not None:
        gen, nist_problems = pq
        if nist_problems:
            print("NIST (spec/vectors/pq): problemas:", *nist_problems, sep="\n  ", file=sys.stderr)
            return 1
        (VECTORS_DIR / "pq").mkdir(parents=True, exist_ok=True)
        for name, data in gen.items():
            (VECTORS_DIR / "pq" / name).write_bytes(data)
            doc = json.loads(data)
            neg = sum(1 for x in doc["vectors"] if "error" in x["expected"])
            print(f"pq/{name:15s} {len(doc['vectors']):3d} vectores ({neg} negativos)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
