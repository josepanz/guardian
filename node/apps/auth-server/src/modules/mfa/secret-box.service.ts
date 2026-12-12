// Secretos de los factores (semilla TOTP, teléfono del factor SMS). Patrón: fachada sobre GEE-1 del
// core — contexto `mfa_factor.secret` y `recordId` = id del factor en el AAD (un blob no se puede
// mover a otro factor). Se descifra con cualquier versión vigente; un blob ilegible es `undefined`.
import { Injectable } from "@nestjs/common";
import { decrypt, encrypt } from "@josepanz/guardian-core";
import { KeyRingService } from "../../core/crypto/key-ring.service";

export const MFA_SECRET_CONTEXT = "mfa_factor.secret";

@Injectable()
export class SecretBoxService {
  constructor(private readonly keys: KeyRingService) {}

  seal(recordId: string, plaintext: Uint8Array): string {
    return encrypt(this.keys.ring, { context: MFA_SECRET_CONTEXT, recordId, plaintext });
  }

  /** El llamador debe limpiar (`wipe`) el buffer devuelto al terminar. */
  open(recordId: string, blob: string | null): Buffer | undefined {
    if (blob === null) return undefined;
    try {
      return decrypt(this.keys.ring, { blob, context: MFA_SECRET_CONTEXT, recordId });
    } catch {
      return undefined;
    }
  }
}
