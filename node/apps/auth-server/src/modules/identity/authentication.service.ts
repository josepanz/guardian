// Autenticación de usuarios de un tenant. Patrón: chain sobre el registro de `IdentitySource` —
// toma las fuentes habilitadas del tenant (por prioridad) que tienen implementación y prueba en
// orden. Sin fuentes utilizables falla cerrado. Si el usuario requiere MFA y el gancho de la
// oleada 8 todavía no existe, el login se rechaza (nunca se omite el segundo factor).
import { Inject, Injectable } from "@nestjs/common";
import type { User } from "@prisma/client";
import { PrismaService } from "../../core/prisma/prisma.service";
import { MfaGate, IDENTITY_SOURCES, type IdentitySource } from "./identity-source";

export type LoginOutcome =
  | { readonly ok: true; readonly user: User; readonly amr: readonly string[] }
  | { readonly ok: false };

@Injectable()
export class AuthenticationService {
  constructor(
    private readonly prisma: PrismaService,
    @Inject(IDENTITY_SOURCES) private readonly sources: readonly IdentitySource[],
    private readonly mfa: MfaGate,
  ) {}

  async login(tenantId: string, email: string, password: string): Promise<LoginOutcome> {
    const enabled = await this.prisma.identitySource.findMany({
      where: { tenantId, enabled: true },
      orderBy: { priority: "asc" },
    });
    for (const row of enabled) {
      const source = this.sources.find((s) => s.kind === row.kind);
      if (source === undefined) continue; // fuente sin implementación todavía (oleada 6)
      const result = await source.authenticate({ tenantId, email, password });
      if (!result.ok) continue;
      if (await this.mfa.isRequired(result.user, tenantId)) return { ok: false };
      return { ok: true, user: result.user, amr: result.amr };
    }
    return { ok: false };
  }
}
