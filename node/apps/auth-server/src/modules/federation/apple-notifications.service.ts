// Notificaciones server-to-server de «Sign in with Apple» (oleada 20d). Apple avisa por POST
// (`{"payload":"<JWS>"}`) cuando una persona revoca el consentimiento, borra su cuenta de Apple o
// cambia el relay de correo privado. Patrón: verificación fail-closed del JWS + acciones idempotentes.
//  - JWS firmado con la JWKS de Apple de la fuente (`verifyJwtWithJwks`, algoritmos asimétricos);
//  - `iss` = https://appleid.apple.com; `aud` ∈ client_id de la fuente, `audiences` o `nativeClientIds`;
//  - `iat` reciente (ventana de 24 h por los reintentos de Apple, sin futuro más allá del skew);
//  - `events` llega como TEXTO JSON (o como objeto): `type`, `sub`, `email`, `is_private_email`, `event_time`;
//  - idempotencia: `jti` (o el hash del JWS) en el almacén anti-replay; un reenvío responde 200 sin actuar;
//  - `consent-revoked` / `account-delete`: se DESVINCULA la identidad federada del `sub` y se revocan
//    TODAS las sesiones del usuario (`federation_revoked`; la sesión no guarda su fuente de origen, así que
//    se revoca por usuario: falla cerrado). El usuario local NO se borra ni se desactiva: su historial
//    y sus datos son del tenant; si vuelve a entrar con Apple rige de nuevo el JIT y el vínculo explícito;
//  - `email-enabled` / `email-disabled`: solo auditoría (no hay modelo de relay de correo);
//  - la respuesta no depende de si el `sub` existe: firma válida => 200; firma inválida => 400.
import { Inject, Injectable, Logger, NotFoundException, BadRequestException } from "@nestjs/common";
import type { IdentitySource } from "@prisma/client";
import { GuardianError, sha256B64u, verifyJwtWithJwks } from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { asConfig } from "../identity/source-config";
import { JtiService } from "../oauth/jti.service";
import { SessionService } from "../session/session.service";
import {
  APPLE_ISSUER,
  acceptedAudiences,
  nativeClientIdsOf,
  providerOf,
} from "./federation-provider";
import { FederationService } from "./federation.service";

const PAYLOAD_MAX = 8192;
/** Apple reintenta entregas fallidas durante horas: ventana generosa pero acotada. */
const MAX_AGE_SECONDS = 24 * 3600;
const TYPES = ["email-disabled", "email-enabled", "consent-revoked", "account-delete"] as const;
export type AppleNotificationType = (typeof TYPES)[number];

const isType = (v: unknown): v is AppleNotificationType =>
  typeof v === "string" && (TYPES as readonly string[]).includes(v);

export interface AppleNotificationResult {
  /** `replay` = ya procesada; `unknown` = tipo desconocido (se acepta sin actuar). */
  readonly status: "processed" | "replay" | "unknown";
  readonly type?: AppleNotificationType;
  readonly unlinked: boolean;
}

@Injectable()
export class AppleNotificationsService {
  private readonly logger = new Logger(AppleNotificationsService.name);

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly federation: FederationService,
    private readonly jti: JtiService,
    private readonly sessions: SessionService,
    private readonly audit: AuditService,
  ) {}

  /** 404 si la fuente no existe o no es Apple; 400 si el cuerpo o la firma no valen; si no, 200. */
  async handle(sourcePublicId: string, body: unknown): Promise<AppleNotificationResult> {
    const source = await this.prisma.identitySource.findFirst({
      where: {
        publicId: sourcePublicId.slice(0, 64),
        kind: "oidc_federation",
        enabled: true,
        deletedAt: null,
      },
    });
    if (source === null || providerOf(asConfig(source.config)) !== "apple") {
      throw new NotFoundException();
    }
    const jws =
      typeof body === "object" && body !== null && "payload" in body ? body.payload : undefined;
    if (typeof jws !== "string" || jws.length === 0 || jws.length > PAYLOAD_MAX) {
      throw new BadRequestException();
    }
    let claims: Readonly<Record<string, unknown>>;
    try {
      claims = await this.verify(source, jws);
    } catch (e) {
      this.logger.warn(
        `Notificación de Apple rechazada (${e instanceof GuardianError ? e.code : "ERROR"})`,
      );
      throw new BadRequestException();
    }
    const iat = claims.iat as number;
    const jti = typeof claims.jti === "string" && claims.jti !== "" ? claims.jti : undefined;
    const fresh = await this.jti.consume(
      `apple-notification:${source.id}`,
      jti === undefined ? sha256B64u(jws) : `jti:${jti.slice(0, 128)}`,
      new Date((iat + MAX_AGE_SECONDS + this.config.signing.clockSkewSeconds) * 1000),
    );
    if (!fresh) return { status: "replay", unlinked: false };

    const event = parseEvents(claims.events);
    if (event === undefined) {
      await this.record(source, "UNKNOWN", undefined);
      return { status: "unknown", unlinked: false };
    }
    let unlinked = false;
    let userPublicId: string | undefined;
    if (event.type === "consent-revoked" || event.type === "account-delete") {
      const out = await this.unlink(source, event.sub);
      unlinked = out !== undefined;
      userPublicId = out;
    }
    await this.record(source, event.type, userPublicId);
    return { status: "processed", type: event.type, unlinked };
  }

  /** Desvincula la identidad y revoca sesiones; devuelve el `publicId` del usuario o `undefined`. */
  private async unlink(source: IdentitySource, sub: string): Promise<string | undefined> {
    const user = await this.prisma.user.findFirst({
      where: {
        tenantId: source.tenantId,
        identitySourceId: source.id,
        externalId: sub,
        deletedAt: null,
      },
    });
    if (user === null) return undefined;
    // Condicional: si otra notificación ya lo desvinculó, no se hace nada dos veces.
    const done = await this.prisma.user.updateMany({
      where: { id: user.id, identitySourceId: source.id, externalId: sub },
      data: { identitySourceId: null, externalId: null },
    });
    if (done.count === 0) return undefined;
    await this.sessions.revokeAllForUser(user.id, "federation_revoked");
    return user.publicId;
  }

  private async record(
    source: IdentitySource,
    type: AppleNotificationType | "UNKNOWN",
    userPublicId: string | undefined,
  ): Promise<void> {
    const tenant = await this.prisma.tenant.findFirst({ where: { id: source.tenantId } });
    await this.audit.recordSafe({
      scope: tenant === null ? "scope:global" : `tenant:${tenant.publicId}`,
      tenantId: source.tenantId,
      actor: "anonymous",
      action: "federation.apple-notification",
      resource: `identity-source:${source.publicId}`,
      outcome: "success",
      reason: type.toUpperCase().replaceAll("-", "_"),
      code: "FEDERATION_APPLE_NOTIFICATION",
      detail: {
        source: source.publicId,
        reason: type.toUpperCase().replaceAll("-", "_"),
        ...(userPublicId === undefined ? {} : { user: userPublicId }),
        unlinked: userPublicId !== undefined,
      },
    });
  }

  private async verify(
    source: IdentitySource,
    jws: string,
  ): Promise<Readonly<Record<string, unknown>>> {
    const cfg = asConfig(source.config);
    const { payload } = verifyJwtWithJwks(jws, await this.federation.jwksFor(source, cfg), {
      algorithms: ["RS256", "ES256"],
    });
    const wanted = [...acceptedAudiences(cfg), ...nativeClientIdsOf(cfg)];
    const aud = payload.aud;
    const audiences = (Array.isArray(aud) ? aud : [aud]).filter(
      (a): a is string => typeof a === "string",
    );
    if (payload.iss !== APPLE_ISSUER) throw new GuardianError("APPLE_ISS");
    if (!audiences.some((a) => wanted.includes(a))) throw new GuardianError("APPLE_AUD");
    const now = this.clock.nowSeconds();
    const skew = Math.min(this.config.signing.clockSkewSeconds, 120);
    const { iat, exp } = payload;
    if (typeof iat !== "number" || iat > now + skew || now - iat > MAX_AGE_SECONDS) {
      throw new GuardianError("APPLE_IAT");
    }
    if (typeof exp === "number" && now >= exp + skew) throw new GuardianError("APPLE_EXP");
    return payload;
  }
}

/** `events` como texto JSON (lo normal) u objeto; `undefined` si no es un evento conocido con `sub`. */
export function parseEvents(
  raw: unknown,
): { readonly type: AppleNotificationType; readonly sub: string } | undefined {
  let value: unknown = raw;
  if (typeof raw === "string") {
    try {
      value = JSON.parse(raw);
    } catch {
      return undefined;
    }
  }
  if (typeof value !== "object" || value === null) return undefined;
  const { type, sub } = value as Record<string, unknown>;
  if (!isType(type) || typeof sub !== "string" || sub === "" || sub.length > 256) return undefined;
  return { type, sub };
}
