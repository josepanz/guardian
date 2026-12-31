// Tokens opacos de un solo propósito (interaction_id, código, request_uri de PAR, verificación de
// email, reset de contraseña, cookie SSO, `state` de federación y clave de bloqueo por IP).
// Patrón: servicio de hashing con clave — de cada valor solo se guarda
// HMAC(SK("session", v, ["kind:<tipo>"]), LP(valor)); un volcado de la base no entrega valores
// utilizables. El `kind` en el segmento separa dominios: un código no sirve como interaction_id.
// Se prueba con todas las versiones de master key no retiradas (rotación sin invalidar nada).
import { Injectable } from "@nestjs/common";
import { b64uEncode, hmacSha256, lp, randomToken, wipe } from "@josepanz/guardian-core";
import { KeyRingService } from "../../core/crypto/key-ring.service";

export type OpaqueKind =
  | "interaction"
  | "code"
  | "par"
  | "email-verification"
  | "password-reset"
  | "sso"
  | "federation-state"
  | "federation-binding"
  | "interaction-binding"
  | "native-fed-nonce"
  | "native-attest-challenge"
  | "app-attestation-challenge"
  | "login-ip"
  | "device-code"
  | "user-code";

export interface HashedToken {
  readonly hash: string;
  readonly version: number;
}

@Injectable()
export class OpaqueTokenService {
  constructor(private readonly keys: KeyRingService) {}

  generate(): string {
    return randomToken(32);
  }

  private hashWith(kind: OpaqueKind, token: string, version: number, op: "issue" | "validate") {
    const key = this.keys.ring.derive("session", version, [`kind:${kind}`], op);
    try {
      return b64uEncode(hmacSha256(key, lp(token)));
    } finally {
      wipe(key);
    }
  }

  /** Hash con la versión activa (para guardar). */
  hashForStorage(kind: OpaqueKind, token: string): HashedToken {
    const version = this.keys.ring.activeVersion();
    return { hash: this.hashWith(kind, token, version, "issue"), version };
  }

  /** Hashes posibles de un valor presentado: una por versión `active` o `verify-only`. */
  candidates(kind: OpaqueKind, token: string): HashedToken[] {
    return this.keys.ring
      .versions()
      .filter((v) => {
        const st = this.keys.ring.stateOf(v);
        return st === "active" || st === "verify-only";
      })
      .map((version) => ({ hash: this.hashWith(kind, token, version, "validate"), version }));
  }
}
