// Puerto de persistencia de las claves de firma. Patrón: repository + unit-of-work — la rotación
// corre dentro de `withRotationLock`, que garantiza exclusión entre pods (advisory lock de
// PostgreSQL) y atomicidad (retirar la vieja y crear la nueva en una sola transacción).
import type { SigningAlgorithm } from "../../core/config";
import type { PublicSigningJwk } from "./key-material";

export interface SigningKeyRecord {
  readonly id: string;
  readonly kid: string;
  readonly alg: SigningAlgorithm;
  readonly state: "active" | "retired";
  readonly publicJwk: PublicSigningJwk;
  readonly privateKeyBlock: string;
  readonly masterKeyVersion: number;
  readonly activatedAt: Date;
  readonly retiredAt: Date | null;
  readonly verifyUntil: Date | null;
}

export interface NewSigningKey {
  readonly kid: string;
  readonly alg: SigningAlgorithm;
  readonly publicJwk: PublicSigningJwk;
  readonly privateKeyBlock: string;
  readonly masterKeyVersion: number;
  readonly activatedAt: Date;
}

export interface SigningKeyStore {
  findActive(): Promise<SigningKeyRecord | null>;
  insertActive(key: NewSigningKey): Promise<SigningKeyRecord>;
  retire(id: string, retiredAt: Date, verifyUntil: Date): Promise<void>;
}

export type LockResult<T> =
  { readonly acquired: true; readonly value: T } | { readonly acquired: false };

export abstract class SigningKeyRepository implements SigningKeyStore {
  abstract findActive(): Promise<SigningKeyRecord | null>;
  abstract insertActive(key: NewSigningKey): Promise<SigningKeyRecord>;
  abstract retire(id: string, retiredAt: Date, verifyUntil: Date): Promise<void>;
  /** Claves a publicar en la JWKS: la activa y las retiradas con `verifyUntil` en el futuro. */
  abstract listPublishable(now: Date): Promise<SigningKeyRecord[]>;
  /** Ejecuta `fn` con el lock exclusivo de rotación; `acquired=false` si otro pod lo tiene. */
  abstract withRotationLock<T>(fn: (store: SigningKeyStore) => Promise<T>): Promise<LockResult<T>>;
}
