// Sesión de navegador del auth-server (SSO). Patrón: servicio de ciclo de vida con cookie opaca —
// la cookie `__Host-gdn_sso` lleva 256 bits CSPRNG; en la base solo su HMAC con clave
// (OpaqueTokenService, kind `sso`). Con ella `/oauth2/authorize` resuelve `prompt=none` y
// `max_age` sin volver a pedir credenciales. Vida absoluta `SSO_TTL_SECONDS`; se revoca con el
// logout y con el reset de contraseña. `SSO_ENABLED=false` la apaga (warning al arrancar).
import { Inject, Injectable } from "@nestjs/common";
import type { SsoSession } from "@prisma/client";
import { serializeSsoCookie, SSO_COOKIE, clearSsoCookie } from "../../common/http/sso-cookie";
import { parseCookies } from "../../common/http/cookies";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { OpaqueTokenService } from "../oauth/opaque-token.service";

export interface IssuedSso {
  /** Valor completo de `Set-Cookie`. */
  readonly setCookie: string;
}

@Injectable()
export class SsoService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly opaque: OpaqueTokenService,
  ) {}

  get enabled(): boolean {
    return this.config.sso.enabled;
  }

  /** Crea la sesión de navegador y devuelve la cookie. `undefined` si el SSO está apagado. */
  async create(
    tenantId: string,
    userId: string,
    amr: readonly string[],
    authTime?: Date,
  ): Promise<IssuedSso | undefined> {
    if (!this.enabled) return undefined;
    const now = this.clock.nowDate();
    const token = this.opaque.generate();
    const { hash, version } = this.opaque.hashForStorage("sso", token);
    const ttl = this.config.sso.ttlSeconds;
    await this.prisma.ssoSession.create({
      data: {
        tenantId,
        userId,
        tokenHash: hash,
        masterKeyVersion: version,
        amr: [...amr],
        authTime: authTime ?? now,
        lastSeenAt: now,
        expiresAt: new Date(now.getTime() + ttl * 1000),
      },
    });
    return { setCookie: serializeSsoCookie(token, ttl) };
  }

  /** Sesión viva de la cookie para ese tenant; ausente, vencida, revocada o ajena es `null`. */
  async resolve(tenantId: string, cookieHeader: string | undefined): Promise<SsoSession | null> {
    if (!this.enabled) return null;
    const token = parseCookies(cookieHeader)[SSO_COOKIE];
    if (token === undefined || token === "") return null;
    const hashes = this.opaque.candidates("sso", token).map((c) => c.hash);
    const row = await this.prisma.ssoSession.findFirst({
      where: { tokenHash: { in: hashes }, tenantId, revokedAt: null },
    });
    return row === null || row.expiresAt.getTime() <= this.clock.nowDate().getTime() ? null : row;
  }

  /** Revoca todas las sesiones de navegador del usuario (logout, reset de contraseña). */
  async revokeAllForUser(userId: string): Promise<void> {
    await this.prisma.ssoSession.updateMany({
      where: { userId, revokedAt: null },
      data: { revokedAt: this.clock.nowDate() },
    });
  }

  clearCookie(): string {
    return clearSsoCookie();
  }
}
