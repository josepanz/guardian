import { decrypt, encryptWithIv } from "../src/gee.js";
import { hex, keyRingFor, num, runVectors, str, toHexStr } from "./support/vectors.js";

runVectors("gee1.json", {
  "gee1-encrypt": (i) => {
    const r = encryptWithIv(
      keyRingFor(str(i["root_hex"]), i["versions"]),
      {
        version: num(i["version"]),
        context: str(i["context"]),
        recordId: str(i["record_id"]),
        plaintext: hex(i["plaintext_hex"]),
      },
      hex(i["iv_hex"]),
    );
    return { kek_hex: r.kek, aad_hex: r.aad, blob: r.blob };
  },
  "gee1-decrypt": (i) => ({
    plaintext_hex: toHexStr(
      decrypt(keyRingFor(str(i["root_hex"]), i["versions"]), {
        blob: str(i["blob"]),
        context: str(i["context"]),
        recordId: str(i["record_id"]),
      }),
    ),
  }),
});
