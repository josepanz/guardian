#!/usr/bin/env python3
"""Selecciona un subconjunto de los KAT oficiales de NIST (ACVP) y escribe spec/vectors/pq/*.json.

Uso:
  python spec/reference/acvp_select.py --src <dir con las carpetas gen-val/json-files de ACVP-Server>

Solo hace falta correrlo para actualizar los vectores de NIST. `generate.py --check` NO descarga
nada: contrasta los archivos commiteados con la referencia (kyber-py / dilithium-py) y con su
propia estructura. La URL y el commit de origen estan en spec/vectors/pq/SOURCES.md.

Seleccion (determinista): ML-KEM-768 y ML-KEM-1024 (keyGen, encapsulation, decapsulation),
ML-DSA-65 (keyGen, sigGen determinista externa pura, sigVer externa pura) y SLH-DSA-SHA2-128s
(keyGen, sigVer externa pura). Los datos NO se modifican: solo se pasan a minuscula y se
renombran los campos.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "vectors" / "pq"

KEM_PARAMS = ("ML-KEM-768", "ML-KEM-1024")


def load(src: Path, name: str) -> dict:
    return json.loads((src / name / "internalProjection.json").read_text(encoding="utf-8"))


def lo(s: str) -> str:
    return s.lower()


class Coll:
    def __init__(self, algo: str, prefix: str, source: str):
        self.algo, self.prefix, self.source, self.items = algo, prefix, source, []

    def add(self, op: str, desc: str, inputs: dict, expected: dict, tc: str, acvp: str):
        self.items.append(
            {
                "id": f"{self.prefix}-{len(self.items) + 1:03d}",
                "operation": op,
                "description": desc,
                "source": {"acvp": acvp, "tcId": tc},
                "inputs": inputs,
                "expected": expected,
            }
        )

    def doc(self):
        return {
            "algorithm": self.algo,
            "spec": self.source,
            "format": 1,
            "vectors": self.items,
        }


def passed(t) -> bool:
    return t["testPassed"] is True or t["testPassed"] == "True"


def smallest(tests, key, n):
    return sorted(tests, key=lambda t: (key(t), int(t["tcId"])))[:n]


def mlkem(src: Path) -> Coll:
    c = Coll("ML-KEM", "mlkem", "FIPS 203 (NIST ACVP)")
    kg, ed = load(src, "ML-KEM-keyGen-FIPS203"), load(src, "ML-KEM-encapDecap-FIPS203")
    for p in KEM_PARAMS:
        g = next(g for g in kg["testGroups"] if g["parameterSet"] == p)
        for t in g["tests"][:10]:
            c.add("mlkem-keygen", f"{p}: keyGen (d || z)", {"param": p, "seed_hex": lo(t["d"] + t["z"])},
                  {"ek_hex": lo(t["ek"]), "dk_hex": lo(t["dk"])}, t["tcId"], "ML-KEM-keyGen-FIPS203")
    for p in KEM_PARAMS:
        g = next(g for g in ed["testGroups"] if g["parameterSet"] == p and g.get("function") == "encapsulation")
        for t in g["tests"][:10]:
            c.add("mlkem-encaps", f"{p}: encapsulation con m fijo", {"param": p, "ek_hex": lo(t["ek"]), "m_hex": lo(t["m"])},
                  {"c_hex": lo(t["c"]), "k_hex": lo(t["k"])}, t["tcId"], "ML-KEM-encapDecap-FIPS203")
    for p in KEM_PARAMS:
        g = next(g for g in ed["testGroups"] if g["parameterSet"] == p and g.get("function") == "decapsulation")
        for t in g["tests"][:10]:
            c.add("mlkem-decaps", f"{p}: decapsulation ({t['reason']})", {"param": p, "dk_hex": lo(t["dk"]), "c_hex": lo(t["c"])},
                  {"k_hex": lo(t["k"])}, t["tcId"], "ML-KEM-encapDecap-FIPS203")
    return c


def mldsa(src: Path) -> Coll:
    p = "ML-DSA-65"
    c = Coll("ML-DSA-65", "mldsa65", "FIPS 204 (NIST ACVP)")
    kg = next(g for g in load(src, "ML-DSA-keyGen-FIPS204")["testGroups"] if g["parameterSet"] == p)
    for t in kg["tests"][:10]:
        c.add("mldsa-keygen", f"{p}: keyGen desde la semilla xi", {"param": p, "seed_hex": lo(t["seed"])},
              {"pk_hex": lo(t["pk"]), "sk_hex": lo(t["sk"])}, t["tcId"], "ML-DSA-keyGen-FIPS204")
    sg = next(
        g for g in load(src, "ML-DSA-sigGen-FIPS204")["testGroups"]
        if g["parameterSet"] == p and g["deterministic"] and g["signatureInterface"] == "external" and g["preHash"] == "pure"
    )
    for t in smallest(sg["tests"], lambda t: len(t["message"]), 10):
        c.add("mldsa-sign-det", f"{p}: firma determinista (modo puro, con contexto)",
              {"param": p, "sk_hex": lo(t["sk"]), "message_hex": lo(t["message"]), "context_hex": lo(t["context"])},
              {"signature_hex": lo(t["signature"])}, t["tcId"], "ML-DSA-sigGen-FIPS204")
    vg = next(
        g for g in load(src, "ML-DSA-sigVer-FIPS204")["testGroups"]
        if g["parameterSet"] == p and g["signatureInterface"] == "external" and g["preHash"] == "pure"
    )
    ok = [t for t in vg["tests"] if passed(t)]
    bad = smallest([t for t in vg["tests"] if not passed(t)], lambda t: len(t["message"]), 12 - len(ok))
    for t in sorted(ok + bad, key=lambda t: int(t["tcId"])):
        c.add("mldsa-verify", f"{p}: verificacion ({t['reason']})",
              {"param": p, "pk_hex": lo(t["pk"]), "message_hex": lo(t["message"]), "context_hex": lo(t["context"]),
               "signature_hex": lo(t["signature"])},
              {"valid": passed(t)}, t["tcId"], "ML-DSA-sigVer-FIPS204")
    return c


def slhdsa(src: Path) -> Coll:
    p = "SLH-DSA-SHA2-128s"
    c = Coll("SLH-DSA-SHA2-128s", "slhdsa", "FIPS 205 (NIST ACVP)")
    kg = next(g for g in load(src, "SLH-DSA-keyGen-FIPS205")["testGroups"] if g["parameterSet"] == p)
    for t in kg["tests"][:10]:
        c.add("slhdsa-keygen", f"{p}: keyGen (skSeed || skPrf || pkSeed)",
              {"param": p, "seed_hex": lo(t["skSeed"] + t["skPrf"] + t["pkSeed"])},
              {"pk_hex": lo(t["pk"]), "sk_hex": lo(t["sk"])}, t["tcId"], "SLH-DSA-keyGen-FIPS205")
    vg = next(
        g for g in load(src, "SLH-DSA-sigVer-FIPS205")["testGroups"]
        if g["parameterSet"] == p and g["signatureInterface"] == "external" and g["preHash"] == "pure"
    )
    ok = [t for t in vg["tests"] if passed(t)][:5]
    bad = smallest([t for t in vg["tests"] if not passed(t)], lambda t: len(t["message"]), 10 - len(ok))
    for t in sorted(ok + bad, key=lambda t: int(t["tcId"])):
        c.add("slhdsa-verify", f"{p}: verificacion ({t['reason']})",
              {"param": p, "pk_hex": lo(t["pk"]), "message_hex": lo(t["message"]), "context_hex": lo(t["context"]),
               "signature_hex": lo(t["signature"])},
              {"valid": passed(t)}, t["tcId"], "SLH-DSA-sigVer-FIPS205")
    return c


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, type=Path)
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    for name, fn in (("mlkem.json", mlkem), ("mldsa65.json", mldsa), ("slhdsa.json", slhdsa)):
        doc = fn(args.src).doc()
        (OUT / name).write_bytes((json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
        print(f"{name}: {len(doc['vectors'])} vectores")
    return 0


if __name__ == "__main__":
    sys.exit(main())
