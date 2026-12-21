// Verificación de JWT de emisores externos registrados (`TrustedIssuer`) para `jwt-bearer` y
// token exchange. Patrón: adapter sobre `verifyJwtWithJwks` del core con política restrictiva:
// el emisor debe estar registrado en el tenant del cliente y autorizar a ESE cliente; la JWKS es
// la registrada (sin fetch remoto: sin SSRF); solo los algoritmos permitidos (nunca none ni
// simétricos); el emisor no puede resolver usuarios de otro tenant. Sin audiencias registradas
// el emisor no sirve (fallo cerrado).
import { Inject, Injectable } from "@nestjs/common";
import type { Client, IdentitySource, TrustedIssuer, User } from "@prisma/client";
import { GuardianError, verifyJwtWithJwks } from "@josepanz/guardian-core";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { asConfig, cfgString } from "../identity/source-config";
import { ExternalUserResolver } from "../jit/external-user-resolver.service";
import { IdentityMappingService } from "../jit/identity-mapping.service";
import { publicJwksFrom } from "../tokens/jwks";

export interface ExternalAssertion {
  readonly issuer: TrustedIssuer;
  readonly payload: Readonly<Record<string, unknown>>;
  readonly audiences: readonly string[];
}

const SUPPORTED = ["ES256", "EdDSA", "RS256"];

function peekIssuer(jwt: string): string | undefined {
  const part = jwt.split(".")[1];
  if (part === undefined) return undefined;
  try {
    const v: unknown = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    if (typeof v !== "object" || v === null || Array.isArray(v)) return undefined;
    const iss = (v as Record<string, unknown>).iss;
    return typeof iss === "string" ? iss : undefined;
  } catch {
    return undefined;
  }
}

/** Todos los claims exigidos deben estar presentes con uno de los valores aceptados. */
export function claimsSatisfied(
  required: unknown,
  payload: Readonly<Record<string, unknown>>,
): boolean {
  const rules = asConfig(required);
  return Object.entries(rules).every(([claim, accepted]) => {
    const wanted = Array.isArray(accepted) ? accepted : [accepted];
    const actual: unknown = payload[claim];
    const values = Array.isArray(actual) ? (actual as unknown[]) : [actual];
    return values.some((v) => wanted.includes(v));
  });
}

@Injectable()
export class TrustedIssuerService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly resolver: ExternalUserResolver,
    private readonly mapping: IdentityMappingService,
  ) {}

  /** Verifica firma y tiempo del JWT de un tercero; `aud` y `jti` los valida el grant. */
  async verify(jwt: string, client: Client): Promise<ExternalAssertion> {
    const bad = (reason: string): never => {
      throw new OAuthError("invalid_grant", { reason });
    };
    const iss = peekIssuer(jwt);
    if (iss === undefined) return bad("ASSERTION_NO_ISS");
    const issuer = await this.prisma.trustedIssuer.findFirst({
      where: { tenantId: client.tenantId, issuer: iss, status: "active", deletedAt: null },
    });
    if (issuer === null) return bad("ISSUER_NOT_TRUSTED");
    if (!issuer.allowedClientIds.includes(client.clientId)) return bad("ISSUER_CLIENT_NOT_ALLOWED");
    if (issuer.allowedAudiences.length === 0) return bad("ISSUER_WITHOUT_AUDIENCES");
    const algorithms = issuer.allowedAlgs.filter((a) => SUPPORTED.includes(a));
    let payload: Record<string, unknown>;
    try {
      payload = verifyJwtWithJwks(jwt, publicJwksFrom(issuer.jwks), { algorithms }).payload;
    } catch (e) {
      return bad(e instanceof GuardianError ? `ASSERTION_${e.code}` : "ASSERTION_INVALID");
    }
    if (!claimsSatisfied(issuer.requiredClaims, payload)) return bad("ASSERTION_CLAIMS");
    const now = this.clock.nowSeconds();
    const skew = this.config.signing.clockSkewSeconds;
    const { exp, nbf } = payload;
    if (typeof exp !== "number" || now >= exp + skew) return bad("ASSERTION_EXPIRED");
    if (typeof nbf === "number" && now < nbf - skew) return bad("ASSERTION_NOT_YET_VALID");
    const aud = payload.aud;
    const audiences = (Array.isArray(aud) ? aud : [aud]).filter(
      (a): a is string => typeof a === "string",
    );
    return { issuer, payload, audiences };
  }

  /** Fuente `trusted_issuer` viva y habilitada del emisor, si tiene una asociada. */
  private sourceOf(issuer: TrustedIssuer, tenantId: string): Promise<IdentitySource | null> {
    const sourceId = issuer.identitySourceId;
    return sourceId === null
      ? Promise.resolve(null)
      : this.prisma.identitySource.findFirst({
          where: { id: sourceId, tenantId, kind: "trusted_issuer", enabled: true, deletedAt: null },
        });
  }

  /**
   * Usuario activo del tenant por el claim de sujeto del emisor; aprovisiona por JIT si hay fuente.
   * En cada intercambio se resincronizan los roles y claims que mapean las reglas `map` de la fuente.
   */
  async resolveUser(assertion: ExternalAssertion, client: Client): Promise<User> {
    const subject = assertion.payload[assertion.issuer.subjectClaim];
    const existing =
      typeof subject === "string" && subject !== ""
        ? await this.prisma.user.findFirst({
            where: { tenantId: client.tenantId, externalId: subject, deletedAt: null },
          })
        : null;
    if (existing !== null) {
      if (existing.status !== "active")
        throw new OAuthError("invalid_grant", { reason: "SUBJECT_UNKNOWN" });
      const source = await this.sourceOf(assertion.issuer, client.tenantId);
      // Solo se sincroniza si el usuario pertenece a la fuente del emisor (sin fuente, nunca).
      if (source !== null) {
        if (existing.identitySourceId === source.id) {
          await this.mapping.sync(source, existing, assertion.payload);
        }
      }
      return existing;
    }
    const source =
      typeof subject === "string" && subject !== ""
        ? await this.sourceOf(assertion.issuer, client.tenantId)
        : null;
    if (source !== null && typeof subject === "string") {
      const mapping = asConfig(assertion.issuer.claimMapping);
      const pick = (key: string, fallback: string): unknown =>
        assertion.payload[cfgString(mapping, key) ?? fallback];
      const email = pick("email", "email");
      const name = pick("name", "name");
      const provisioned = await this.resolver.resolve(source, {
        subject,
        email: typeof email === "string" ? email : undefined,
        emailVerified: pick("emailVerified", "email_verified") === true,
        displayName: typeof name === "string" ? name : undefined,
        attributes: assertion.payload,
      });
      if (provisioned !== null) return provisioned;
    }
    throw new OAuthError("invalid_grant", { reason: "SUBJECT_UNKNOWN" });
  }
}
