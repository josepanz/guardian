import {
  checkUse,
  jwkThumbprint,
  kcv,
  unwrapRaw,
  wrapKeyWithIv,
  type RawGkbHeader,
} from "../src/gkb.js";
import {
  bool,
  hex,
  keyRingFor,
  num,
  optStr,
  rec,
  runVectors,
  str,
  toHexStr,
} from "./support/vectors.js";

function header(x: unknown): RawGkbHeader {
  const h = rec(x);
  return {
    alg: h["alg"],
    usage: h["usage"],
    mode: h["mode"],
    exportability: h["exportability"],
    version: h["version"],
    kid: h["kid"],
    notAfter: h["not_after"],
  };
}

runVectors("gkb1.json", {
  "gkb1-wrap": (i) => {
    const r = wrapKeyWithIv(
      keyRingFor(str(i["root_hex"]), i["versions"]),
      header(i["header"]),
      hex(i["key_hex"]),
      hex(i["iv_hex"]),
    );
    return { header_hex: r.headerHex, kbpk_hex: r.kbpkHex, block: r.block };
  },
  "gkb1-unwrap": (i) => {
    const r = unwrapRaw(keyRingFor(str(i["root_hex"]), i["versions"]), str(i["block"]));
    num(i["now"]);
    return {
      header: {
        alg: r.header.alg,
        usage: r.header.usage,
        mode: r.header.mode,
        exportability: r.header.exportability,
        version: r.header.version,
        kid: r.header.kid,
        not_after: r.header.notAfter,
      },
      key_hex: toHexStr(r.key),
    };
  },
  "gkb1-check-use": (i) => {
    checkUse(
      header(i["header"]),
      str(i["operation"]),
      num(i["now"]),
      i["destination_trusted"] === undefined ? false : bool(i["destination_trusted"]),
    );
    return { allowed: true };
  },
  "gkb1-kcv": (i) => ({ kcv: kcv(hex(i["key_hex"])) }),
  "gkb1-thumbprint": (i) => {
    optStr(undefined);
    return { ...jwkThumbprint(rec(i["jwk"])) };
  },
});
