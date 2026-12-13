// Secretos de los proveedores de notificación. Patrón: fachada sobre GKB-1 del core — el secreto
// (JSON chico) viaja en un bloque `raw` con `usage=decrypt`, `mode=both` y `exportability=none`,
// ligado por su header al proveedor (`kid = notification_provider:<publicId>`): un bloque no se
// puede mover a otra fila. Es de SOLO ESCRITURA: la API nunca devuelve el valor; solo el servidor
// lo abre, para armar el adaptador. Fallo cerrado: un bloque que no abre deja al proveedor fuera.
import { Injectable } from "@nestjs/common";
import { type GkbHeader, unwrapKey, wipe, wrapKey } from "@josepanz/guardian-core";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import type { ProviderSecret } from "./provider-config";

const ACTOR = "system:notification-providers";

export const providerKid = (publicId: string): string => `notification_provider:${publicId}`;

@Injectable()
export class ProviderSecretService {
  constructor(
    private readonly keys: KeyRingService,
    private readonly clock: ClockService,
  ) {}

  /** Envuelve el secreto con la versión `active` de la master key. */
  seal(publicId: string, secret: ProviderSecret): string {
    const ring = this.keys.ring;
    const header: GkbHeader = {
      alg: "raw",
      usage: "decrypt",
      mode: "both",
      exportability: "none",
      version: ring.activeVersion(),
      kid: providerKid(publicId),
      notAfter: "",
    };
    const material = Buffer.from(JSON.stringify(secret), "utf8");
    try {
      return wrapKey(ring, header, material);
    } finally {
      wipe(material);
    }
  }

  /** `undefined` si el bloque no abre, no es de este proveedor o no es un objeto de cadenas. */
  open(publicId: string, block: string): ProviderSecret | undefined {
    let wrapped;
    try {
      wrapped = unwrapKey(this.keys.ring, block);
    } catch {
      return undefined;
    }
    try {
      if (wrapped.header.kid !== providerKid(publicId)) return undefined;
      const now = this.clock.nowSeconds();
      return wrapped.withKey("decrypt", { now, actor: ACTOR }, (material) => {
        const parsed: unknown = JSON.parse(Buffer.from(material).toString("utf8"));
        if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed))
          return undefined;
        const out: Record<string, string> = {};
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof v !== "string") return undefined;
          out[k] = v;
        }
        return out;
      });
    } catch {
      return undefined;
    } finally {
      wrapped.destroy(ACTOR, this.clock.nowSeconds());
    }
  }
}
