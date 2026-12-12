// Verificación de JWT de emisores externos registrados (`TrustedIssuer`) para `jwt-bearer` y
// token exchange. Patrón: adapter sobre `verifyJwtWithJwks` del core con política restrictiva:
// el emisor debe estar registrado en el tenant del cliente y autorizar a ESE cliente; la JWKS es
// la registrada (sin fetch remoto: sin SSRF); solo los algoritmos permitidos (nunca none ni
// simétricos); el emisor no puede resolver usuarios de otro tenant. Sin audiencias registradas
// el emisor no sirve (fallo cerrado).
import { Inject, Injectable } from "@nestjs/common";
import type { Client, TrustedIssuer, User } from "@prisma/client";
import { GuardianError, verifyJwtWithJwks, type PublicJwk } from "@josepanz/guardian-core";
import { OAuthError } from "../../common/oauth/oauth-error";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { toPublicJwk } from "../clients/client-auth.service";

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

function jwksOf(row: TrustedIssuer): PublicJwk[] {
  const set = row.jwks;
  const keys =
    typeof set === "object" && set !== null && !Array.isArray(set) ? set.keys : undefined;
  if (!Array.isArray(keys)) return [];
  const out: PublicJwk[] = [];
  for (const k of keys) {
    const rec = typeof k === "object" && k !== null && !Array.isArray(k) ? k : undefined;
    const kid = rec?.kid;
    const alg = rec?.alg;
    if (rec === undefined || typeof kid !== "string" || typeof alg !== "string") continue;
    const jwk = toPublicJwk(rec, kid, alg);
    if (jwk !== undefined) out.push(jwk);
  }
  return out;
}

@Injectable()
export class TrustedIssuerService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
  ) {}

  /** Verifica firma y tiempo del JWT de un tercero; `aud` y `jti` los valida el grant. */
  async verify(jwt: string, client: Client): Promise<ExternalAssertion> {
    const bad = (reason: string): never => {
      throw new OAuthError("invalid_grant", { reason });
    };
    const iss = peekIssuer(jwt);
    if (iss === undefined) return bad("ASSERTION_NO_ISS");
    const issuer = await this.prisma.trustedIssuer.findFirst({
      where: { tenantId: client.tenantId, issuer: iss, status: "active" },
    });
    if (issuer === null) return bad("ISSUER_NOT_TRUSTED");
    if (!issuer.allowedClientIds.includes(client.clientId)) return bad("ISSUER_CLIENT_NOT_ALLOWED");
    if (issuer.allowedAudiences.length === 0) return bad("ISSUER_WITHOUT_AUDIENCES");
    const algorithms = issuer.allowedAlgs.filter((a) => SUPPORTED.includes(a));
    let payload: Record<string, unknown>;
    try {
      payload = verifyJwtWithJwks(jwt, jwksOf(issuer), { algorithms }).payload;
    } catch (e) {
      return bad(e instanceof GuardianError ? `ASSERTION_${e.code}` : "ASSERTION_INVALID");
    }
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

  /** Usuario activo del tenant identificado por el claim de sujeto del emisor. */
  async resolveUser(assertion: ExternalAssertion, client: Client): Promise<User> {
    const subject = assertion.payload[assertion.issuer.subjectClaim];
    const user =
      typeof subject === "string" && subject !== ""
        ? await this.prisma.user.findFirst({
            where: { tenantId: client.tenantId, externalId: subject, deletedAt: null },
          })
        : null;
    if (user?.status !== "active") {
      throw new OAuthError("invalid_grant", { reason: "SUBJECT_UNKNOWN" });
    }
    return user;
  }
}
