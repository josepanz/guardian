"""Vectores post-cuanticos: `spec/vectors/pq/`.

Tres tipos de archivo:
  - NIST (mlkem, mldsa65, slhdsa): datos oficiales de ACVP seleccionados con `acvp_select.py`. Aca
    solo se VERIFICAN contra la referencia independiente (kyber-py / dilithium-py); no se reescriben.
    SLH-DSA no tiene referencia en Python: se valida la estructura y queda como dato verbatim de NIST.
  - Generados (xwing, ghe1, jws, grs1-mldsa65): los produce este modulo con `pqref`.
  - `cross/`: fixtures que escriben los tests de Node y de Java (no los toca el generador).
"""

from __future__ import annotations

import json
from pathlib import Path

import pqref
import ref
from ref import b64u

from cryptography.hazmat.primitives.asymmetric import ec

PQ_DIR = Path(__file__).resolve().parent.parent / "vectors" / "pq"
NIST_FILES = ("mlkem.json", "mldsa65.json", "slhdsa.json")
GENERATED_FILES = ("xwing.json", "ghe1.json", "jws.json", "grs1-mldsa65.json")
ALL_JSON = NIST_FILES + GENERATED_FILES

ref.OPS.update(pqref.PQ_OPS)  # el VF de generate.py resuelve las operaciones en ref.OPS


def sh(label: str) -> bytes:
    return ref.sha256(label.encode())


def h(b: bytes) -> str:
    return b.hex()


class PVF:
    """Igual que generate.VF (se duplica para no crear una importacion circular)."""

    def __init__(self, algo: str, spec: str, prefix: str):
        self.algo, self.spec, self.prefix, self.items = algo, spec, prefix, []

    def add(self, op: str, desc: str, inputs: dict, neg: bool = False, expect=None):
        try:
            exp = ref.OPS[op](inputs)
            if neg:
                raise AssertionError(f"{self.prefix} '{desc}': se esperaba rechazo")
        except ref.GErr as e:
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
        return {"algorithm": self.algo, "spec": self.spec, "format": 1, "vectors": self.items}


def dump(doc) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


# ---------------------------------------------------------------- NIST: verificacion


def verify_nist() -> list[str]:
    """Contrasta cada vector de NIST con la referencia. Devuelve la lista de problemas."""
    problems = []
    for name in NIST_FILES:
        p = PQ_DIR / name
        if not p.exists():
            problems.append(f"{name}: falta")
            continue
        doc = json.loads(p.read_text(encoding="utf-8"))
        if doc.get("format") != 1 or not doc.get("vectors"):
            problems.append(f"{name}: estructura invalida")
            continue
        for v in doc["vectors"]:
            op = v["operation"]
            if op.startswith("slhdsa-"):
                if op == "slhdsa-keygen":
                    ok = len(v["inputs"]["seed_hex"]) == 96 and len(v["expected"]["pk_hex"]) == 64
                else:
                    ok = len(v["inputs"]["pk_hex"]) == 64
                if not ok:
                    problems.append(f"{name} {v['id']}: estructura SLH-DSA invalida")
                continue
            try:
                got = ref.OPS[op](v["inputs"])
            except ref.GErr as e:
                got = {"error": e.code}
            if got != v["expected"]:
                problems.append(f"{name} {v['id']} {op}: la referencia difiere de NIST")
    return problems


# ---------------------------------------------------------------- claves de prueba

ES_D = int.from_bytes(sh("guardian-test-es256"), "big") % (2**255) + 1
_pn = ec.derive_private_key(ES_D, ec.SECP256R1()).public_key().public_numbers()
ES_X, ES_Y = _pn.x.to_bytes(32, "big"), _pn.y.to_bytes(32, "big")
PQ_SEED = sh("guardian-test-mldsa65")
PQ_SEED2 = sh("guardian-test-mldsa65-other")
PQ_PUB = pqref.mldsa65_keypair(PQ_SEED)[0]
PQ_PUB2 = pqref.mldsa65_keypair(PQ_SEED2)[0]


# ---------------------------------------------------------------- X-Wing


def xwing_vectors():
    v = PVF("X-Wing", "draft-connolly-cfrg-xwing-kem-11", "xwing")
    draft = json.loads((Path(__file__).resolve().parent / "xwing_draft11.json").read_text())
    for n, d in enumerate(draft["vectors"], 1):
        v.add("xwing-keygen", f"draft-11 apendice C, vector {n}: clave publica", {"seed_hex": d["seed"]}, expect={"pk_hex": d["pk"]})
        v.add("xwing-encaps", f"draft-11 apendice C, vector {n}: encapsulacion con eseed fija", {"pk_hex": d["pk"], "eseed_hex": d["eseed"]}, expect={"ct_hex": d["ct"], "ss_hex": d["ss"]})
        v.add("xwing-decaps", f"draft-11 apendice C, vector {n}: decapsulacion", {"seed_hex": d["seed"], "ct_hex": d["ct"]}, expect={"ss_hex": d["ss"]})
    for label in ("a", "b"):
        seed = sh(f"guardian-xwing-seed-{label}")
        eseed = sh(f"guardian-xwing-eseed-{label}-1") + sh(f"guardian-xwing-eseed-{label}-2")
        pk = pqref.xwing_public_key(seed)
        v.add("xwing-keygen", f"semilla propia {label}", {"seed_hex": h(seed)})
        enc = v.add("xwing-encaps", f"semilla propia {label}", {"pk_hex": h(pk), "eseed_hex": h(eseed)})
        v.add("xwing-decaps", f"semilla propia {label}: round trip", {"seed_hex": h(seed), "ct_hex": enc["ct_hex"]}, expect={"ss_hex": enc["ss_hex"]})
        ct = bytearray(bytes.fromhex(enc["ct_hex"]))
        ct[10] ^= 0x01
        r = v.add("xwing-decaps", f"{label}: ct_M alterado, rechazo implicito (ss distinto, sin error)", {"seed_hex": h(seed), "ct_hex": h(bytes(ct))})
        assert r["ss_hex"] != enc["ss_hex"]
        ct = bytearray(bytes.fromhex(enc["ct_hex"]))
        ct[1100] ^= 0x01
        r = v.add("xwing-decaps", f"{label}: ct_X alterado, ss distinto", {"seed_hex": h(seed), "ct_hex": h(bytes(ct))})
        assert r["ss_hex"] != enc["ss_hex"]
    d0 = draft["vectors"][0]
    v.add("xwing-keygen", "semilla de 31 bytes", {"seed_hex": d0["seed"][:-2]}, neg=True)
    v.add("xwing-encaps", "clave publica de 1215 bytes", {"pk_hex": d0["pk"][:-2], "eseed_hex": d0["eseed"]}, neg=True)
    v.add("xwing-encaps", "eseed de 63 bytes", {"pk_hex": d0["pk"], "eseed_hex": d0["eseed"][:-2]}, neg=True)
    v.add("xwing-decaps", "ciphertext de 1119 bytes", {"seed_hex": d0["seed"], "ct_hex": d0["ct"][:-2]}, neg=True)
    v.add("xwing-decaps", "semilla de 33 bytes", {"seed_hex": d0["seed"] + "00", "ct_hex": d0["ct"]}, neg=True)
    return v.doc()


# ---------------------------------------------------------------- GHE-1


def ghe_vectors():
    v = PVF("GHE-1", "spec/GHE-1.md", "ghe1")
    IV = bytes(range(12))
    PT = "secreto de ejemplo para el integrador".encode()
    seeds = {"xwing": sh("guardian-ghe1-xwing-seed"), "mlkem1024": sh("guardian-ghe1-mlkem-seed-1") + sh("guardian-ghe1-mlkem-seed-2")}
    eseeds = {"xwing": sh("guardian-ghe1-xwing-e1") + sh("guardian-ghe1-xwing-e2"), "mlkem1024": sh("guardian-ghe1-mlkem-e")}
    other = {"xwing": sh("guardian-ghe1-xwing-other"), "mlkem1024": sh("guardian-ghe1-mlkem-o1") + sh("guardian-ghe1-mlkem-o2")}

    def seal_in(kem, ctx="gkb1:export", pt=PT, iv=IV, seed=None, eseed=None):
        return {"kem_id": kem, "seed_hex": h(seed or seeds[kem]), "context": ctx, "plaintext_hex": h(pt),
                "eseed_hex": h(eseed or eseeds[kem]), "iv_hex": h(iv)}

    def open_in(kem, env, ctx="gkb1:export", seed=None, allowed=None):
        i = {"seed_hex": h(seed or seeds[kem]), "context": ctx, "envelope": env}
        if allowed is not None:
            i["allowed_kem_ids"] = allowed
        return i

    envs = {}
    for kem in ("xwing", "mlkem1024"):
        e = v.add("ghe1-seal", f"{kem}: sobre de un secreto corto", seal_in(kem))
        envs[kem] = e["envelope"]
        v.add("ghe1-open", f"{kem}: round trip", open_in(kem, e["envelope"]), expect={"plaintext_hex": h(PT)})
        e2 = v.add("ghe1-seal", f"{kem}: plaintext vacio", seal_in(kem, pt=b""))
        v.add("ghe1-open", f"{kem}: round trip con plaintext vacio", open_in(kem, e2["envelope"]), expect={"plaintext_hex": ""})
        big = bytes((i * 7) % 256 for i in range(1500))
        e3 = v.add("ghe1-seal", f"{kem}: plaintext de 1500 bytes y contexto unicode", seal_in(kem, ctx="ctx/ñandú/日本/🦜", pt=big))
        v.add("ghe1-open", f"{kem}: round trip con contexto unicode", open_in(kem, e3["envelope"], ctx="ctx/ñandú/日本/🦜"), expect={"plaintext_hex": h(big)})
        v.add("ghe1-open", f"{kem}: allowed_kem_ids incluye el kem del sobre", open_in(kem, e["envelope"], allowed=[kem]), expect={"plaintext_hex": h(PT)})
        v.add("ghe1-open", f"{kem}: contexto distinto", open_in(kem, e["envelope"], ctx="gkb1:other"), neg=True)
        v.add("ghe1-open", f"{kem}: destinatario equivocado", open_in(kem, e["envelope"], seed=other[kem]), neg=True)
        parts = e["envelope"].split(".")
        ct = bytearray(__import__("base64").urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4)))
        ct[5] ^= 1
        v.add("ghe1-open", f"{kem}: kemCiphertext alterado (rechazo implicito y AEAD falla)", open_in(kem, ".".join(parts[:2] + [b64u(bytes(ct))] + parts[3:])), neg=True)
        body = bytearray(__import__("base64").urlsafe_b64decode(parts[4] + "=" * (-len(parts[4]) % 4)))
        body[0] ^= 1
        v.add("ghe1-open", f"{kem}: ciphertext alterado", open_in(kem, ".".join(parts[:4] + [b64u(bytes(body))])), neg=True)
        v.add("ghe1-open", f"{kem}: IV alterado", open_in(kem, ".".join(parts[:3] + [b64u(bytes([9]) + IV[1:])] + parts[4:])), neg=True)
        v.add("ghe1-open", f"{kem}: faltan partes", open_in(kem, ".".join(parts[:4])), neg=True)
        v.add("ghe1-open", f"{kem}: base64url con padding", open_in(kem, e["envelope"] + "="), neg=True)
        v.add("ghe1-open", f"{kem}: kemCiphertext truncado", open_in(kem, ".".join(parts[:2] + [parts[2][:-4]] + parts[3:])), neg=True)
        v.add("ghe1-open", f"{kem}: ciphertext menor que el tag", open_in(kem, ".".join(parts[:4] + [b64u(b'123')])), neg=True)
        v.add("ghe1-open", f"{kem}: contexto vacio", open_in(kem, e["envelope"], ctx=""), neg=True)
        v.add("ghe1-open", f"{kem}: semilla del destinatario de largo incorrecto", open_in(kem, e["envelope"], seed=seeds[kem][:-1]), neg=True)
    v.add("ghe1-open", "kem fuera de la lista permitida (perfil pq rechaza xwing)", open_in("xwing", envs["xwing"], allowed=["mlkem1024"]), neg=True)
    v.add("ghe1-open", "kem fuera de la lista permitida (perfil hybrid rechaza mlkem1024)", open_in("mlkem1024", envs["mlkem1024"], allowed=["xwing"]), neg=True)
    p = envs["xwing"].split(".")
    v.add("ghe1-open", "kemId desconocido", open_in("xwing", ".".join([p[0], "foo"] + p[2:])), neg=True)
    v.add("ghe1-open", "prefijo de formato distinto", open_in("xwing", ".".join(["ghe2"] + p[1:])), neg=True)
    v.add("ghe1-open", "kemId cambiado en el sobre (xwing -> mlkem1024)", open_in("xwing", ".".join([p[0], "mlkem1024"] + p[2:])), neg=True)
    v.add("ghe1-seal", "IV de 11 bytes", seal_in("xwing", iv=IV[:-1]), neg=True)
    v.add("ghe1-seal", "eseed de largo incorrecto", seal_in("xwing", eseed=eseeds["xwing"][:-1]), neg=True)
    v.add("ghe1-seal", "kem desconocido", seal_in("xwing") | {"kem_id": "foo"}, neg=True)
    v.add("ghe1-seal", "contexto con caracter de control", seal_in("xwing", ctx="a\nb"), neg=True)
    return v.doc()


# ---------------------------------------------------------------- JWS hibrido + AKP

PAYLOAD = json.dumps(
    {"iss": "https://auth.example.com", "sub": "user-1", "aud": "api", "iat": 1700000000, "exp": 1700000900},
    separators=(",", ":"),
).encode()
TYP = "at+jwt"
ES = {"kid": "es-1", "scalar": ES_D}
PQ = {"kid": "pq-1", "seed": PQ_SEED}
PQ_BAD = {"kid": "pq-1", "seed": PQ_SEED2}


def jws_vectors():
    v = PVF("PQ-PROFILES (JWS hibrido y AKP)", "spec/PQ-PROFILES.md", "pqjws")
    for kid, seed in (("pq-1", PQ_SEED), ("pq-2", PQ_SEED2)):
        v.add("akp-jwk", f"JWK AKP ML-DSA-65 {kid}", {"seed_hex": h(seed), "kid": kid})
    pub = pqref.akp_jwk(PQ_SEED, "pq-1", False)
    priv = pqref.akp_jwk(PQ_SEED, "pq-1", True)
    v.add("akp-import", "JWK publico", {"jwk": pub})
    v.add("akp-import", "JWK privado consistente con la clave publica", {"jwk": priv})
    v.add("akp-import", "kty distinto de AKP", {"jwk": {**pub, "kty": "EC"}}, neg=True)
    v.add("akp-import", "alg distinto de ML-DSA-65", {"jwk": {**pub, "alg": "ML-DSA-44"}}, neg=True)
    v.add("akp-import", "pub con largo incorrecto", {"jwk": {**pub, "pub": pub["pub"][:-4]}}, neg=True)
    v.add("akp-import", "pub con base64url invalido", {"jwk": {**pub, "pub": "AAA="}}, neg=True)
    v.add("akp-import", "priv que no corresponde a pub", {"jwk": {**priv, "priv": b64u(PQ_SEED2)}}, neg=True)
    v.add("akp-import", "priv de largo incorrecto", {"jwk": {**priv, "priv": b64u(PQ_SEED[:-1])}}, neg=True)

    keys = {
        "es-1": {"alg": "ES256", "x_hex": h(ES_X), "y_hex": h(ES_Y)},
        "pq-1": {"alg": "ML-DSA-65", "public_hex": h(PQ_PUB)},
    }

    def vin(token, policy, k=None):
        return {"token": token, "policy": policy, "keys": k or keys}

    tj = pqref.jws_sign_json(PAYLOAD, TYP, ES, PQ)
    tc = pqref.jws_sign_compact("ES256", PAYLOAD, TYP, ES)
    tp = pqref.jws_sign_compact("ML-DSA-65", PAYLOAD, TYP, PQ)
    ts = pqref.jws_sign_compact_pqs(PAYLOAD, TYP, ES, PQ)
    p64 = b64u(PAYLOAD)
    ok = lambda algs: {"valid": True, "algorithms": algs, "payload_b64u": p64}  # noqa: E731

    v.add("jws-verify", "JSON general ES256 + ML-DSA-65, politica hybrid: exige las dos", vin(tj, "hybrid"), expect=ok(["ES256", "ML-DSA-65"]))
    v.add("jws-verify", "mismo token, verificador classic: solo ES256", vin(tj, "classic"), expect=ok(["ES256"]))
    v.add("jws-verify", "mismo token, verificador pq: solo ML-DSA-65", vin(tj, "pq"), expect=ok(["ML-DSA-65"]))
    v.add("jws-verify", "compacto ES256, politica classic", vin(tc, "classic"), expect=ok(["ES256"]))
    v.add("jws-verify", "compacto ES256 sin pqs, politica hybrid: falta la firma PQ", vin(tc, "hybrid"), neg=True)
    v.add("jws-verify", "compacto ML-DSA-65, politica pq", vin(tp, "pq"), expect=ok(["ML-DSA-65"]))
    v.add("jws-verify", "compacto ML-DSA-65, politica classic: falta ES256", vin(tp, "classic"), neg=True)
    v.add("jws-verify", "compacto ML-DSA-65, politica hybrid: falta ES256", vin(tp, "hybrid"), neg=True)
    v.add("jws-verify", "compacto ES256 con pqs, politica hybrid", vin(ts, "hybrid"), expect=ok(["ES256", "ML-DSA-65"]))
    v.add("jws-verify", "compacto ES256 con pqs, verificador classic ignora pqs", vin(ts, "classic"), expect=ok(["ES256"]))
    v.add("jws-verify", "compacto ES256 con pqs, politica pq acepta por pqs", vin(ts, "pq"), expect=ok(["ML-DSA-65"]))
    v.add("jws-verify", "politica desconocida", vin(tj, "turbo"), neg=True)

    # alteraciones
    d = json.loads(tj)

    def flip(s, idx=5):
        raw = bytearray(ref.b64u_dec(s))
        raw[idx] ^= 1
        return b64u(bytes(raw))

    def with_sig(i, new):
        dd = json.loads(tj)
        dd["signatures"][i]["signature"] = new
        return json.dumps(dd, separators=(",", ":"))

    v.add("jws-verify", "firma ES256 alterada (hybrid)", vin(with_sig(0, flip(d["signatures"][0]["signature"])), "hybrid"), neg=True)
    v.add("jws-verify", "firma ES256 alterada (classic)", vin(with_sig(0, flip(d["signatures"][0]["signature"])), "classic"), neg=True)
    v.add("jws-verify", "firma ML-DSA-65 alterada (hybrid)", vin(with_sig(1, flip(d["signatures"][1]["signature"], 100)), "hybrid"), neg=True)
    v.add("jws-verify", "firma ML-DSA-65 alterada, verificador classic: la ignora por diseno", vin(with_sig(1, flip(d["signatures"][1]["signature"], 100)), "classic"), expect=ok(["ES256"]))
    v.add("jws-verify", "firma ML-DSA-65 de otra clave (hybrid)", vin(pqref.jws_sign_json(PAYLOAD, TYP, ES, PQ_BAD), "hybrid"), neg=True)
    dd = json.loads(tj)
    dd["payload"] = b64u(PAYLOAD + b" ")
    v.add("jws-verify", "payload alterado", vin(json.dumps(dd, separators=(",", ":")), "hybrid"), neg=True)
    dd = json.loads(tj)
    dd["signatures"] = dd["signatures"][:1]
    v.add("jws-verify", "JSON con solo la firma ES256, politica hybrid (stripping de la firma PQ)", vin(json.dumps(dd, separators=(",", ":")), "hybrid"), neg=True)
    v.add("jws-verify", "JSON con solo la firma ES256, politica classic", vin(json.dumps(dd, separators=(",", ":")), "classic"), expect=ok(["ES256"]))
    dd = json.loads(tj)
    dd["signatures"][0]["header"] = {"kid": "x"}
    v.add("jws-verify", "header no protegido presente", vin(json.dumps(dd, separators=(",", ":")), "hybrid"), neg=True)
    dd = json.loads(tj)
    dd["signatures"] = [dd["signatures"][0], dd["signatures"][0]]
    v.add("jws-verify", "dos firmas con el mismo alg", vin(json.dumps(dd, separators=(",", ":")), "classic"), neg=True)
    dd = json.loads(tj)
    dd["extra"] = 1
    v.add("jws-verify", "miembro desconocido en el JSON general", vin(json.dumps(dd, separators=(",", ":")), "hybrid"), neg=True)
    v.add("jws-verify", "JSON con miembro duplicado", vin(tj.replace('"payload"', '"payload":"x","payload"', 1), "hybrid"), neg=True)
    v.add("jws-verify", "kid desconocido", vin(tj, "hybrid", {"es-1": keys["es-1"]}), neg=True)
    v.add("jws-verify", "clave registrada con otro alg (el alg sale de la clave)", vin(tj, "hybrid", {**keys, "es-1": {"alg": "ML-DSA-65", "public_hex": h(PQ_PUB)}}), neg=True)

    def custom_compact(header: dict, key=ES, alg="ES256"):
        hb = b64u(json.dumps(header, separators=(",", ":")).encode())
        return f"{hb}.{p64}.{b64u(pqref._sign_alg(alg, key, f'{hb}.{p64}'.encode()))}"

    v.add("jws-verify", "alg none", vin(f"{b64u(json.dumps({'alg': 'none', 'kid': 'es-1', 'typ': TYP}, separators=(',', ':')).encode())}.{p64}.", "classic"), neg=True)
    v.add("jws-verify", "header con crit", vin(custom_compact({"alg": "ES256", "kid": "es-1", "typ": TYP, "crit": ["x"], "x": 1}), "classic"), neg=True)
    v.add("jws-verify", "header sin typ", vin(custom_compact({"alg": "ES256", "kid": "es-1"}), "classic"), neg=True)
    v.add("jws-verify", "compacto con dos partes", vin(tc.rsplit(".", 1)[0], "classic"), neg=True)
    v.add("jws-verify", "compacto con payload base64url invalido", vin(tc.replace(".", ".*", 1), "classic"), neg=True)
    # pqs
    h0 = pqref._hdr("ES256", "es-1", TYP)
    h0 = h0[:-1] + ',"pqk":"pq-1"}'

    def pqs_token(header_text: str, es=ES):
        hb = b64u(header_text.encode())
        return f"{hb}.{p64}.{b64u(pqref.es256_sign(es['scalar'], f'{hb}.{p64}'.encode()))}"

    bad_pqs = pqref.mldsa65_sign_det(PQ_SEED2, f"{b64u(h0.encode())}.{p64}".encode(), b"")
    v.add("jws-verify", "pqs firmado con otra clave ML-DSA (ES256 valido)", vin(pqs_token(h0[:-1] + ',"pqs":"' + b64u(bad_pqs) + '"}'), "hybrid"), neg=True)
    v.add("jws-verify", "pqs presente pero no es el ultimo miembro", vin(pqs_token(h0[:-1] + ',"pqs":"AAAA","z":1}'), "hybrid"), neg=True)
    v.add("jws-verify", "pqs sin pqk", vin(pqs_token(pqref._hdr("ES256", "es-1", TYP)[:-1] + ',"pqs":"AAAA"}'), "hybrid"), neg=True)
    v.add("jws-verify", "pqs retirado y ES256 re-firmado, politica hybrid", vin(pqs_token(h0), "hybrid"), neg=True)
    v.add("jws-verify", "header con pqs alterado tras firmar (ES256 deja de valer)", vin(ts.replace(ts.split(".")[0], flip(ts.split(".")[0], 40), 1), "classic"), neg=True)
    return v.doc()


# ---------------------------------------------------------------- GRS1-MLDSA65


def grs_vectors():
    v = PVF("GRS-1 / GRS1-MLDSA65", "spec/GRS-1.md", "grs1pq")
    NONCE = bytes(range(16))
    TS = "1700000000"
    SH = ["host", "content-type"]

    def req(method="GET", target="/v1/items?limit=10", body=b""):
        return {
            "method": method,
            "target": target,
            "headers": [["Host", "api.example.com"], ["Content-Type", "application/json"]],
            "body_hex": h(body),
        }

    def sign_in(rq, kid="pq-1", seed=PQ_SEED, ts=TS):
        return {"scheme": "GRS1-MLDSA65", "kid": kid, "ts": ts, "nonce_hex": h(NONCE), "signed_headers": SH, "request": rq, "key": {"seed_hex": h(seed)}}

    keys = {
        "pq-1": {"alg": "mldsa65", "public_hex": h(PQ_PUB)},
        "wh-1": {"alg": "hmac", "key_hex": "00" * 32},
    }

    def vin(rq, auth, now=1700000000, skew=300, k=None):
        return {"request": rq, "authorization": auth, "keys": k or keys, "now": now, "skew": skew}

    def signed(rq, **kw):
        return ref.ev_grs_sign(sign_in(rq, **kw))["authorization"]

    v.add("grs1-sign", "firma ML-DSA-65 determinista de un GET (contexto GRS1-MLDSA65)", sign_in(req()))
    v.add("grs1-sign", "firma ML-DSA-65 determinista de un POST con body", sign_in(req("POST", "/v1/items", b'{"a":1}')))
    v.add("grs1-sign", "firma con otra clave", sign_in(req(), kid="pq-2", seed=PQ_SEED2))
    a = signed(req())
    v.add("grs1-verify", "ML-DSA-65 valida", vin(req(), a))
    v.add("grs1-verify", "ts en el borde de la skew", vin(req(), a, now=1700000300))
    a2 = signed(req("POST", "/v1/items", b'{"a":1}'))
    v.add("grs1-verify", "POST con body valida", vin(req("POST", "/v1/items", b'{"a":1}'), a2))
    v.add("grs1-verify", "body alterado", vin(req("POST", "/v1/items", b'{"a":2}'), a2), neg=True)
    v.add("grs1-verify", "ruta alterada", vin(req(target="/v1/other?limit=10"), a), neg=True)
    v.add("grs1-verify", "ts fuera de la skew", vin(req(), a, now=1700000301), neg=True)
    head, sig = a.rsplit("sig=", 1)
    raw = bytearray(ref.b64u_dec(sig))
    raw[200] ^= 1
    v.add("grs1-verify", "firma alterada", vin(req(), head + "sig=" + b64u(bytes(raw))), neg=True)
    v.add("grs1-verify", "firma de 64 bytes para el esquema MLDSA65", vin(req(), head + "sig=" + b64u(bytes(64))), neg=True)
    v.add("grs1-verify", "firma truncada", vin(req(), head + "sig=" + b64u(bytes(raw[:-1]))), neg=True)
    # firma hecha con contexto vacio (el de JWS): el dominio GRS1 la rechaza
    canonical = ref.grs_canonical(req(), SH, TS, b64u(NONCE))
    wrong = pqref.mldsa65_sign_det(PQ_SEED, canonical.encode(), b"")
    v.add("grs1-verify", "firma valida pero con contexto vacio (separacion de dominios)", vin(req(), head + "sig=" + b64u(wrong)), neg=True)
    v.add("grs1-verify", "kid registrado con otro algoritmo", vin(req(), a.replace("kid=pq-1", "kid=wh-1")), neg=True)
    v.add("grs1-verify", "kid desconocido", vin(req(), a.replace("kid=pq-1", "kid=zz-1")), neg=True)
    v.add("grs1-verify", "firma de otra clave", vin(req(), signed(req(), seed=PQ_SEED2)), neg=True)
    return v.doc()


BUILDERS = {
    "xwing.json": xwing_vectors,
    "ghe1.json": ghe_vectors,
    "jws.json": jws_vectors,
    "grs1-mldsa65.json": grs_vectors,
}


def render():
    """Devuelve (archivos generados {nombre: bytes}, problemas de los archivos de NIST)."""
    return {name: dump(fn()) for name, fn in BUILDERS.items()}, verify_nist()
