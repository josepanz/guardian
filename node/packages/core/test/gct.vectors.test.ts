import { MemoryRedemptionStore, ipHash, issueFromRecord, verifyCaptchaToken } from "../src/gct.js";
import { KeyRing } from "../src/gkd.js";
import { arr, keyRingFor, num, optStr, rec, runVectors, settle, str } from "./support/vectors.js";

runVectors("gct1.json", {
  "gct1-ip-hash": (i) => {
    const version = num(i["version"]);
    const ring = KeyRing.fromRootHex(str(i["root_hex"]), { [String(version)]: "active" });
    return { ipH: ipHash(ring, version, str(i["ip"]), str(i["date"])) };
  },
  "gct1-issue": (i) => {
    const payload = rec(i["payload"]);
    const ring = KeyRing.fromRootHex(str(i["root_hex"]), { [String(num(payload["v"]))]: "active" });
    const r = issueFromRecord(ring, payload);
    return { payload_json: r.payloadJson, key_hex: r.keyHex, token: r.token };
  },
  "gct1-verify": (i) => ({
    payload: verifyCaptchaToken(keyRingFor(str(i["root_hex"]), i["versions"]), {
      token: str(i["token"]),
      expectedSite: str(i["expected_site"]),
      expectedHost: optStr(i["expected_host"]),
      ip: optStr(i["ip"]),
      now: num(i["now"]),
    }),
  }),
  "gct1-redeem-sequence": async (i) => {
    const store = new MemoryRedemptionStore(() => 0);
    const results: unknown[] = [];
    for (const cid of arr(i["cids"])) {
      results.push(
        await settle(async () => {
          if (!(await store.redeem(str(cid), 1_000_000)))
            throw Object.assign(new Error("x"), { code: "REPLAYED_CID" });
        }),
      );
    }
    return { results };
  },
});
