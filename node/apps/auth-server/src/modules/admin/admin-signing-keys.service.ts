// Administración de las claves de firma de tokens (recurso de PLATAFORMA: la JWKS es única para todos
// los tenants). Patrón: fachada de administración sobre `SigningKeysService`, que conserva la
// rotación en dos tiempos (pre-publicación en la JWKS y activación cuando se cumple el margen).
//  - listar: estados y fechas, nunca el bloque privado (GKB-1, exportability none);
//  - rotar: pre-publica la clave siguiente YA; no se activa hasta cumplir 2 x JWKS_CACHE_SECONDS;
//  - retirar: cancela una pendiente o corta antes de tiempo la publicación de una retirada (clave
//    comprometida); la activa no se retira (primero se rota).
// Cada operación queda en la auditoría de eventos del tenant del operador.
import { ConflictException, Injectable } from "@nestjs/common";
import type { AdminPrincipal } from "../../common/auth/principal";
import { AuditService } from "../audit/audit.service";
import { SigningKeysService, type SigningKeyView } from "../signing-keys/signing-keys.service";
import type { KeyFamily } from "../signing-keys/key-material";
import { auditAdmin, notFound } from "./admin-support";

@Injectable()
export class AdminSigningKeysService {
  constructor(
    private readonly keys: SigningKeysService,
    private readonly audit: AuditService,
  ) {}

  async list(): Promise<{ items: readonly SigningKeyView[] }> {
    return { items: await this.keys.listKeys() };
  }

  /** `family`: la clave clásica (default) o la ML-DSA-65 (perfiles `hybrid` y `pq`). */
  async rotate(admin: AdminPrincipal, family: KeyFamily = "classic"): Promise<SigningKeyView> {
    const result = await this.keys.requestRotation(`user:${admin.userPublicId}`, family);
    if (result.outcome !== "pre-published" || result.key === undefined) {
      throw new ConflictException(); // ya hay una pendiente, o el lock lo tiene otro pod
    }
    await auditAdmin(
      this.audit,
      admin,
      "signing-keys",
      family === "pq" ? "rotate-pq" : "rotate",
      result.key.kid,
    );
    return result.key;
  }

  async retire(admin: AdminPrincipal, kid: string): Promise<void> {
    const outcome = await this.keys.retireKey(kid.slice(0, 128));
    if (outcome === "unknown") return notFound();
    if (outcome !== "retired" && outcome !== "cancelled") throw new ConflictException();
    await auditAdmin(this.audit, admin, "signing-keys", "retire", kid.slice(0, 64));
  }
}
