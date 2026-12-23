// Contraseñas (WORKPLAN §2.8): Argon2id con parámetros OWASP (m = 19 MiB, t = 2, p = 1),
// rehash transparente y comparación contra un hash señuelo ante usuario inexistente.
import { argon2idHash, argon2idVerify, ARGON2_PARAMS } from "./argon.js";
import { createHash } from "node:crypto";
import { utf8 } from "./bytes.js";
import {
  LegacyVerifyBusyError,
  isAcceptedImportHash,
  legacyHashFormat,
  verifyLegacyPassword,
} from "./legacy-password.js";

export const PASSWORD_PARAMS = ARGON2_PARAMS;

const PHC_RE = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$/;

export function hashPassword(password: string): Promise<string> {
  return argon2idHash(utf8(password));
}

export async function verifyPassword(phc: string, password: string): Promise<boolean> {
  return (await verifyPasswordOutcome(phc, password)) === "valid";
}

/** Resultado de una verificación: `busy` = no hubo cupo (hash heredado y servidor saturado), no es una clave mala. */
export type VerifyOutcome = "valid" | "invalid" | "busy";

export async function verifyPasswordOutcome(phc: string, password: string): Promise<VerifyOutcome> {
  try {
    // Despacha por formato: argon2id (vigente) o heredado importable (bcrypt, PBKDF2, scrypt).
    const format = legacyHashFormat(phc);
    if (format === null) return "invalid";
    if (format !== "argon2id") {
      return (await verifyLegacyPassword(phc, password)) ? "valid" : "invalid";
    }
    // Un Argon2id con parámetros fuera de los topes (memoria, tiempo, paralelismo) no se verifica.
    if (!isAcceptedImportHash(phc)) return "invalid";
    return (await argon2idVerify(phc, utf8(password))) ? "valid" : "invalid";
  } catch (e) {
    return e instanceof LegacyVerifyBusyError ? "busy" : "invalid";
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
    return (await this.verifyOutcome(userPhc, password)) === "valid";
  }

  /** Como `verify`, pero distingue la saturación del limitador de hashes heredados (`busy`). */
  async verifyOutcome(userPhc: string | undefined, password: string): Promise<VerifyOutcome> {
    if (userPhc === undefined) {
      this.#decoy ??= hashPassword("guardian-decoy-password");
      await verifyPassword(await this.#decoy, password);
      return "invalid";
    }
    return verifyPasswordOutcome(userPhc, password);
  }
}

/**
 * Partes de la consulta k-anonymity de HIBP (Pwned Passwords): SHA-1 en mayúsculas del texto, el
 * prefijo de 5 hex va a la API y el sufijo se compara localmente. SHA-1 acá NO protege nada (es el
 * protocolo del servicio): jamás se usa para guardar ni verificar credenciales.
 */
export function breachLookupKey(password: string): {
  readonly prefix: string;
  readonly suffix: string;
} {
  const hex = createHash("sha1").update(utf8(password)).digest("hex").toUpperCase();
  return { prefix: hex.slice(0, 5), suffix: hex.slice(5) };
}
