import { hkdfExpand, hkdfExtract } from "../src/hkdf.js";
import { gkdChild, gkdK, gkdPrk, gkdSk, versionPolicy, PURPOSES } from "../src/gkd.js";
import { arr, hex, num, rec, runVectors, str, toHexStr } from "./support/vectors.js";

const segs = (x: unknown): string[] => arr(x).map(str);

function child(key: Buffer, segments: string[]): Buffer {
  let k = key;
  for (const s of segments) k = gkdChild(k, s);
  return k;
}

runVectors("hkdf.json", {
  hkdf: (i) => {
    const prk = hkdfExtract(hex(i["salt_hex"]), hex(i["ikm_hex"]));
    return {
      prk_hex: toHexStr(prk),
      okm_hex: toHexStr(hkdfExpand(prk, hex(i["info_hex"]), num(i["length"]))),
    };
  },
  "hkdf-extract": (i) => ({
    prk_hex: toHexStr(hkdfExtract(hex(i["salt_hex"]), hex(i["ikm_hex"]))),
  }),
});

runVectors("gkd1.json", {
  "gkd1-prk": (i) => ({ prk_hex: toHexStr(gkdPrk(hex(i["root_hex"]))) }),
  "gkd1-derive": (i) => {
    const root = hex(i["root_hex"]);
    const k = gkdK(root, str(i["purpose"]), num(i["version"]));
    const key = child(k, segs(i["segments"]));
    // `gkdSk` debe coincidir con K + child manual
    const sk = gkdSk(root, str(i["purpose"]), num(i["version"]), segs(i["segments"]));
    if (!sk.equals(key)) throw new Error("gkdSk difiere de la derivación manual");
    return { k_hex: toHexStr(k), key_hex: toHexStr(key) };
  },
  "gkd1-all-purposes": (i) => {
    const root = hex(i["root_hex"]);
    return {
      keys_hex: Object.fromEntries(
        PURPOSES.map((p) => [p, toHexStr(gkdK(root, p, num(i["version"])))]),
      ),
    };
  },
  "gkd1-child": (i) => ({ key_hex: toHexStr(child(hex(i["key_hex"]), segs(i["segments"]))) }),
  "gkd1-version-policy": (i) => {
    versionPolicy(str(i["state"]), str(i["operation"]));
    return rec({ allowed: true });
  },
});
