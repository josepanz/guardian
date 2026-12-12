// Secretos de las fuentes de identidad (contraseña de bind LDAP, client secret del IdP, clave
// compartida del verificador remoto). Patrón: fachada sobre GEE-1 del core — contexto
// `identity_source.secret_ciphertext` y `recordId` = id de la fila en el AAD (un blob no se puede
// mover a otra fuente). Se cifra con la versión `active` y se descifra con cualquiera vigente.
// Nunca se devuelven por la API: solo se muestran una vez al generarlos.
import { Injectable } from "@nestjs/common";
import { decrypt, encrypt, wipe } from "@josepanz/guardian-core";
import type { IdentitySource } from "@prisma/client";
import { KeyRingService } from "../../core/crypto/key-ring.service";

export const SOURCE_SECRET_CONTEXT = "identity_source.secret_ciphertext";

@Injectable()
export class SourceSecretService {
  constructor(private readonly keys: KeyRingService) {}

  seal(recordId: string, secret: string): string {
    const plaintext = Buffer.from(secret, "utf8");
    try {
      return encrypt(this.keys.ring, {
        context: SOURCE_SECRET_CONTEXT,
        recordId,
        plaintext,
      });
    } finally {
      wipe(plaintext);
    }
  }

  /** `undefined` si la fuente no tiene secreto o el blob no descifra (fallo cerrado). */
  open(source: Pick<IdentitySource, "id" | "secretCiphertext">): string | undefined {
    if (source.secretCiphertext === null) return undefined;
    try {
      const plaintext = decrypt(this.keys.ring, {
        blob: source.secretCiphertext,
        context: SOURCE_SECRET_CONTEXT,
        recordId: source.id,
      });
      try {
        return plaintext.toString("utf8");
      } finally {
        wipe(plaintext);
      }
    } catch {
      return undefined;
    }
  }
}
