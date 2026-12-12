// Contraseñas (WORKPLAN §2.8): Argon2id con parámetros OWASP (m = 19 MiB, t = 2, p = 1),
// rehash transparente y comparación contra un hash señuelo ante usuario inexistente.
import { argon2idHash, argon2idVerify, ARGON2_PARAMS } from "./argon.js";
import { utf8 } from "./bytes.js";

export const PASSWORD_PARAMS = ARGON2_PARAMS;

const PHC_RE = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$/;

export function hashPassword(password: string): Promise<string> {
  return argon2idHash(utf8(password));
}

export async function verifyPassword(phc: string, password: string): Promise<boolean> {
  try {
    return await argon2idVerify(phc, utf8(password));
  } catch {
    return false;
  }
}

/** `true` si el hash no es Argon2id v19 con los parámetros vigentes (hay que rehashear al login). */
export function needsRehash(phc: string): boolean {
  const m = PHC_RE.exec(phc);
  if (!m) return true;
  return (
    Number(m[1]) !== PASSWORD_PARAMS.memoryCost ||
    Number(m[2]) !== PASSWORD_PARAMS.timeCost ||
    Number(m[3]) !== PASSWORD_PARAMS.parallelism
  );
}

/**
 * Verifica contra el hash del usuario o, si no existe, contra un señuelo: el tiempo de respuesta
 * no revela si la cuenta existe. Devuelve `false` siempre para el señuelo.
 */
export class PasswordVerifier {
  #decoy: Promise<string> | undefined;

  async verify(userPhc: string | undefined, password: string): Promise<boolean> {
    if (userPhc === undefined) {
      this.#decoy ??= hashPassword("guardian-decoy-password");
      await verifyPassword(await this.#decoy, password);
      return false;
    }
    return verifyPassword(userPhc, password);
  }
}
