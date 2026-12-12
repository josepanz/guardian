// Adapter fino sobre @node-rs/argon2. Los `const enum` ambientes de la librería no se pueden usar
// con `verbatimModuleSyntax`; se fijan los valores numéricos (Argon2id = 2, versión 0x13 = 1).
import { hash, verify, type Options } from "@node-rs/argon2";

const ARGON2ID = 2;
const VERSION_0X13 = 1;

/** Parámetros OWASP: m = 19 MiB, t = 2, p = 1 (WORKPLAN §2.8; OTP §4). */
export const ARGON2_PARAMS = { memoryCost: 19456, timeCost: 2, parallelism: 1 } as const;

export function argon2idHash(password: Uint8Array, extra: Options = {}): Promise<string> {
  return hash(password, {
    ...ARGON2_PARAMS,
    ...extra,
    algorithm: ARGON2ID,
    version: VERSION_0X13,
  });
}

export function argon2idVerify(phc: string, password: Uint8Array): Promise<boolean> {
  return verify(phc, password);
}
