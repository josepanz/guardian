// Autenticación de usuarios de un tenant. Patrón: chain sobre el registro de `IdentitySource` —
// toma las fuentes habilitadas del tenant (por prioridad) que tienen implementación y prueba en
// orden. Sin fuentes utilizables falla cerrado. Un primer factor correcto NO cierra el login: el
// resultado incluye qué pide la política MFA (`none`, `challenge` o `enroll`) y la interacción
// decide el siguiente paso (nunca se omite el segundo factor).
// Bloqueo por IP: si la IP está bloqueada ni se intenta (429 con Retry-After); un login fallido
// en todas las fuentes suma un fallo a la IP.
import { Inject, Injectable } from "@nestjs/common";
import type { User } from "@prisma/client";
import { PrismaService } from "../../core/prisma/prisma.service";
import type { ClientMfaPolicy } from "../mfa/mfa-policy";
import { LoginIpGuard } from "../users/login-ip-guard.service";
import {
  MfaGate,
  IDENTITY_SOURCES,
  type IdentitySource,
  type MfaRequirement,
} from "./identity-source";

export type LoginOutcome =
  | {
      readonly ok: true;
      readonly user: User;
      readonly amr: readonly string[];
      readonly mfa: MfaRequirement;
    }
  | { readonly ok: false; readonly retryAfterSeconds?: number };

export interface LoginContext {
  readonly ip?: string | undefined;
  /** Nivel de `acr` mínimo que pidió el cliente (`acr_values`); 0 si no pidió ninguno. */
  readonly minAcrLevel?: number;
  /** Política MFA del cliente OAuth de la interacción (`Client.mfa` ya parseado). */
  readonly clientMfa?: ClientMfaPolicy | undefined;
}

@Injectable()
export class AuthenticationService {
  constructor(
    private readonly prisma: PrismaService,
    @Inject(IDENTITY_SOURCES) private readonly sources: readonly IdentitySource[],
    private readonly mfa: MfaGate,
    private readonly ipGuard: LoginIpGuard,
  ) {}

  async login(
    tenantId: string,
    email: string,
    password: string,
    ctx: LoginContext = {},
  ): Promise<LoginOutcome> {
    const retryAfterSeconds = await this.ipGuard.retryAfterSeconds(ctx.ip);
    if (retryAfterSeconds > 0) return { ok: false, retryAfterSeconds };
    const enabled = await this.prisma.identitySource.findMany({
      where: { tenantId, enabled: true },
      orderBy: { priority: "asc" },
    });
    for (const row of enabled) {
      const source = this.sources.find((s) => s.kind === row.kind);
      if (source === undefined) continue; // fuente sin flujo de contraseña (oidc, trusted-issuer)
      const result = await source.authenticate({ tenantId, email, password }, row);
      if (!result.ok) continue;
      const mfa = await this.mfa.requirement(
        result.user,
        tenantId,
        ctx.minAcrLevel ?? 0,
        ctx.clientMfa,
      );
      return { ok: true, user: result.user, amr: result.amr, mfa };
    }
    await this.ipGuard.registerFailure(ctx.ip);
    return { ok: false };
  }
}
