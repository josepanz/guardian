import {
  combineShares,
  gfInv,
  gfMul,
  parseShare,
  splitWithRandomness,
  xorCombine,
  xorSplitWithRandomness,
} from "../src/sss.js";
import { arr, hex, num, optStr, rec, runVectors, str, toHexStr } from "./support/vectors.js";

runVectors("sss1.json", {
  "gf-mul": (i) => ({ product: gfMul(num(i["a"]), num(i["b"])) }),
  "gf-inv": (i) => ({ inverse: gfInv(num(i["a"])) }),
  "sss1-split": (i) => {
    const r = splitWithRandomness(
      hex(i["secret_hex"]),
      num(i["k"]),
      num(i["n"]),
      hex(i["set_id_hex"]),
      hex(i["coefficients_hex"]),
    );
    const emit =
      i["emit"] === undefined || i["emit"] === null ? undefined : arr(i["emit"]).map(num);
    return {
      checksum_hex: toHexStr(r.checksum),
      shares: r.shares.filter((s) => emit === undefined || emit.includes(s.index)),
    };
  },
  "sss1-combine": (i) => {
    const r = combineShares(arr(i["shares"]).map(str));
    return { secret_hex: toHexStr(r.secret), kcv: r.kcv };
  },
  "sss1-parse": (i) => {
    const p = parseShare(i["share"]);
    return {
      set_id_hex: toHexStr(p.setId),
      k: p.k,
      n: p.n,
      index: p.x,
      checksum_hex: toHexStr(p.checksum),
      y_hex: toHexStr(p.y),
    };
  },
  "xor-split": (i) => {
    const r = xorSplitWithRandomness(
      hex(i["root_hex"]),
      num(i["n"]),
      arr(i["random_components_hex"]).map(hex),
    );
    return { components: r.components, root_kcv: r.rootKcv };
  },
  "xor-combine": (i) => {
    const r = xorCombine(arr(i["components"]).map(str), optStr(i["expected_kcv"]));
    return { root_hex: toHexStr(r.root), root_kcv: r.kcv };
  },
});
rec({});
