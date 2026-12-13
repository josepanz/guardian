// Puerto de persistencia de las claves de firma. Patrón: repository + unit-of-work — la rotación
// corre dentro de `withRotationLock`, que garantiza exclusión entre pods (advisory lock de
// PostgreSQL) y atomicidad (retirar la vieja y crear la nueva en una sola transacción).
import type { KeyAlgorithm, KeyFamily, PublicSigningJwk } from "./key-material";

export interface SigningKeyRecord {
  readonly id: string;
  readonly kid: string;
  readonly alg: KeyAlgorithm;
  readonly state: "active" | "pending" | "retired";
  readonly publicJwk: PublicSigningJwk;
  readonly privateKeyBlock: string;
  readonly masterKeyVersion: number;
  readonly activatedAt: Date;
  readonly publishedAt: Date | null;
  readonly retiredAt: Date | null;
  readonly verifyUntil: Date | null;
}

export interface NewSigningKey {
  /** `active` solo para la primera clave; las siguientes entran como `pending`. */
  readonly state: "active" | "pending";
  readonly kid: string;
  readonly alg: KeyAlgorithm;
  readonly publicJwk: PublicSigningJwk;
  readonly privateKeyBlock: string;
  readonly masterKeyVersion: number;
  /** `pending`: activación programada; `active`: activación real. */
  readonly activatedAt: Date;
  readonly publishedAt: Date;
}

export interface SigningKeyStore {
  /** La clave activa (y la pendiente) de una familia: una por familia. */
  findActive(family: KeyFamily): Promise<SigningKeyRecord | null>;
  findPending(family: KeyFamily): Promise<SigningKeyRecord | null>;
  insert(key: NewSigningKey): Promise<SigningKeyRecord>;
  /** `pending` -> `active` con la activación real. */
  activate(id: string, activatedAt: Date): Promise<void>;
  retire(id: string, retiredAt: Date, verifyUntil: Date): Promise<void>;
  findByKid(kid: string): Promise<SigningKeyRecord | null>;
  /** Corta la publicación de una clave ya retirada (retiro anticipado de verificación). */
  endVerification(id: string, verifyUntil: Date): Promise<void>;
}

export type LockResult<T> =
  { readonly acquired: true; readonly value: T } | { readonly acquired: false };

export abstract class SigningKeyRepository implements SigningKeyStore {
  abstract findActive(family: KeyFamily): Promise<SigningKeyRecord | null>;
  abstract findPending(family: KeyFamily): Promise<SigningKeyRecord | null>;
  abstract insert(key: NewSigningKey): Promise<SigningKeyRecord>;
  abstract activate(id: string, activatedAt: Date): Promise<void>;
  abstract retire(id: string, retiredAt: Date, verifyUntil: Date): Promise<void>;
  abstract findByKid(kid: string): Promise<SigningKeyRecord | null>;
  abstract endVerification(id: string, verifyUntil: Date): Promise<void>;
  /** Las últimas claves (la consola las lista); nunca incluye material privado en la vista. */
  abstract listAll(limit: number): Promise<SigningKeyRecord[]>;
  /**
   * Claves a publicar en la JWKS: la activa, la pendiente (pre-publicación) y las retiradas con
   * `verifyUntil` en el futuro. Orden: activa, pendiente, retiradas.
   */
  abstract listPublishable(now: Date): Promise<SigningKeyRecord[]>;
  /** Ejecuta `fn` con el lock exclusivo de rotación; `acquired=false` si otro pod lo tiene. */
  abstract withRotationLock<T>(fn: (store: SigningKeyStore) => Promise<T>): Promise<LockResult<T>>;
}
