import {
  checkOtp,
  checkResendAllowed,
  codeFromU32Stream,
  hashRecoveryCodeWithSalt,
  hotp,
  normalizeRecoveryCode,
  otpHash,
  phcHashHex,
  recoveryCodeFromBytes,
  totp,
  validateTotp,
  type OtpHashAlgorithm,
} from "../src/otp.js";
import { KeyRing } from "../src/gkd.js";
import { arr, bool, hex, num, optNum, rec, runVectors, str } from "./support/vectors.js";

const alg = (x: unknown): OtpHashAlgorithm => str(x) as OtpHashAlgorithm;
const digits = (x: unknown): 6 | 8 => num(x) as 6 | 8;
const ringFor = (rootHex: string, version: number): KeyRing =>
  KeyRing.fromRootHex(rootHex, { [String(version)]: "active" });

runVectors("otp.json", {
  hotp: (i) => ({
    code: hotp(hex(i["secret_hex"]), num(i["counter"]), {
      digits: digits(i["digits"]),
      algorithm: alg(i["algorithm"]),
    }),
  }),
  totp: (i) =>
    totp(hex(i["secret_hex"]), num(i["time"]), {
      digits: digits(i["digits"]),
      algorithm: alg(i["algorithm"]),
      period: optNum(i["period"]) ?? 30,
    }),
  "totp-validate": (i) => ({
    valid: true,
    ...validateTotp(hex(i["secret_hex"]), {
      digits: digits(i["digits"]),
      algorithm: alg(i["algorithm"]),
      period: num(i["period"]),
      window: num(i["window"]),
      now: num(i["now"]),
      code: str(i["code"]),
      lastUsedStep: optNum(i["last_used_step"]),
    }),
  }),
  "otp-hash": (i) => ({
    hash: otpHash(
      ringFor(str(i["root_hex"]), num(i["version"])),
      num(i["version"]),
      str(i["challenge_id"]),
      str(i["code"]),
    ),
  }),
  "otp-generate-code": (i) => codeFromU32Stream(num(i["digits"]), arr(i["random_u32"]).map(num)),
  "otp-check": (i) => {
    const h = rec(i["hash_inputs"]);
    const s = rec(i["state"]);
    checkOtp({
      ring: ringFor(str(h["root_hex"]), num(h["version"])),
      version: num(h["version"]),
      challengeId: str(h["challenge_id"]),
      code: str(i["code"]),
      now: num(i["now"]),
      state: {
        hash: str(s["hash"]),
        expiresAt: num(s["expires_at"]),
        attempts: num(s["attempts"]),
        maxAttempts: num(s["max_attempts"]),
        consumed: bool(s["consumed"]),
      },
    });
    return { valid: true };
  },
  "otp-resend": (i) => {
    checkResendAllowed(num(i["last_sent_at"]), num(i["now"]), num(i["cooldown"]));
    return { allowed: true };
  },
  "recovery-generate": (i) => ({ code: recoveryCodeFromBytes(hex(i["random_hex"])) }),
  "recovery-normalize": (i) => ({ normalized: normalizeRecoveryCode(str(i["code"])) }),
  "recovery-hash": async (i) => {
    const phc = await hashRecoveryCodeWithSalt(str(i["code"]), hex(i["salt_hex"]));
    return { hash_hex: phcHashHex(phc), phc };
  },
});
