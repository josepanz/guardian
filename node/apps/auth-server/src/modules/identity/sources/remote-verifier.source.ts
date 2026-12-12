// Fuente `remote-verifier`: el integrador (que guardian no aloja) verifica las credenciales.
// Patrón: strategy + adapter HTTP con ida y vuelta firmadas con GRS-1 (HMAC-SHA256):
//   ida    : guardian POST JSON {tenant, email, password} firmado (kid `gdn`, headers firmados
//            host;content-type) con la clave de pedido;
//   vuelta : el integrador responde 200 con {subject, claims} firmado (kid `rv`) sobre el MISMO
//            método y target, con el header `x-gdn-request-nonce` = el nonce del pedido (liga la
//            respuesta a ESTE pedido: una respuesta vieja capturada no sirve) y los headers firmados
//            host;content-type;x-gdn-request-nonce.
// Las dos claves salen de HKDF del secreto compartido (GEE-1 en reposo) con info separada por
// dirección: la firma de una dirección no vale para la otra. Una respuesta sin firma válida, fuera
// de skew o sin el nonce correcto es un rechazo. Timeout, tope de tamaño, allowlist de hosts y
// circuit breaker (fallo cerrado) vienen del `OutboundService`. 4xx = credenciales rechazadas.
import { Inject, Injectable, Logger } from "@nestjs/common";
import type { IdentitySource as IdentitySourceRow } from "@prisma/client";
import {
  GuardianError,
  b64uDecode,
  ctEqual,
  hkdfExpand,
  lp,
  signRequest,
  verifyRequestSignature,
  wipe,
} from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../../core/config";
import { ClockService } from "../../../core/crypto/clock.service";
import { PrismaService } from "../../../core/prisma/prisma.service";
import { ExternalUserResolver } from "../../jit/external-user-resolver.service";
import {
  OutboundError,
  OutboundService,
  jsonObjectOf,
  type OutboundResponse,
} from "../../outbound/outbound.service";
import type { IdentitySource, PasswordCredentials, SourceAuthResult } from "../identity-source";
import { MAX_PASSWORD_LENGTH } from "../internal-identity.source";
import { SourceSecretService } from "../source-secret.service";
import { asConfig, cfgBool, cfgObject, cfgString } from "../source-config";

export const REQUEST_KID = "gdn";
export const RESPONSE_KID = "rv";
export const REQUEST_NONCE_HEADER = "x-gdn-request-nonce";

const FAIL: SourceAuthResult = { ok: false };

/** Clave de una dirección: HKDF-Expand(secreto, "rv1" ‖ LP(dirección)). */
export function directionKey(shared: Buffer, direction: "request" | "response"): Buffer {
  return hkdfExpand(shared, Buffer.concat([Buffer.from("rv1", "utf8"), lp(direction)]), 32);
}

@Injectable()
export class RemoteVerifierSource implements IdentitySource {
  readonly kind = "remote_verifier";
  private readonly logger = new Logger(RemoteVerifierSource.name);

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly outbound: OutboundService,
    private readonly secrets: SourceSecretService,
    private readonly resolver: ExternalUserResolver,
    private readonly clock: ClockService,
    private readonly prisma: PrismaService,
  ) {}

  async authenticate(c: PasswordCredentials, source: IdentitySourceRow): Promise<SourceAuthResult> {
    if (c.password === "" || c.password.length > MAX_PASSWORD_LENGTH) return FAIL;
    const cfg = asConfig(source.config);
    const rawUrl = cfgString(cfg, "url");
    const secret = this.secrets.open(source);
    if (rawUrl === undefined || secret === undefined) return FAIL;
    let shared: Buffer;
    try {
      shared = b64uDecode(secret);
    } catch {
      return FAIL;
    }
    try {
      const tenant = await this.prisma.tenant.findFirst({ where: { id: source.tenantId } });
      if (tenant === null) return FAIL;
      const response = await this.call(rawUrl, shared, c, tenant.slug);
      if (response === undefined) return FAIL;
      const profile = this.parse(response, cfg);
      if (profile === undefined) return FAIL;
      const user = await this.resolver.resolve(source, profile);
      return user === null ? FAIL : { ok: true, user, amr: ["pwd"] };
    } catch (e) {
      const code = e instanceof OutboundError || e instanceof GuardianError ? e.code : "ERROR";
      this.logger.warn(`Verificador remoto rechazado o no disponible (${code})`);
      return FAIL;
    } finally {
      wipe(shared);
    }
  }

  /** Pedido firmado; devuelve el cuerpo de la respuesta SOLO si la firma de vuelta es válida. */
  private async call(
    rawUrl: string,
    shared: Buffer,
    c: PasswordCredentials,
    tenant: string,
  ): Promise<Record<string, unknown> | undefined> {
    const url = new URL(rawUrl);
    const body = Buffer.from(
      JSON.stringify({ tenant, email: c.email.trim().toLowerCase(), password: c.password }),
      "utf8",
    );
    const requestKey = directionKey(shared, "request");
    const responseKey = directionKey(shared, "response");
    try {
      const target = `${url.pathname}${url.search}`;
      const headers: [string, string][] = [
        ["host", url.host],
        ["content-type", "application/json"],
      ];
      const signed = signRequest({
        kid: REQUEST_KID,
        key: { alg: "hmac", key: requestKey },
        request: { method: "POST", target, headers, body },
        signedHeaders: ["host", "content-type"],
        ts: this.clock.nowSeconds(),
      });
      const res: OutboundResponse = await this.outbound.request(rawUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: signed.authorization },
        body: body.toString("utf8"),
      });
      if (res.status !== 200) return undefined; // 4xx: credenciales rechazadas
      const authorization = res.headers.get("authorization");
      const echoed = res.headers.get(REQUEST_NONCE_HEADER);
      if (
        authorization === null ||
        echoed === null ||
        !ctEqual(Buffer.from(echoed), Buffer.from(signed.nonce))
      ) {
        return undefined;
      }
      verifyRequestSignature({
        request: {
          method: "POST",
          target,
          headers: [
            ["host", url.host],
            ["content-type", res.headers.get("content-type") ?? ""],
            [REQUEST_NONCE_HEADER, echoed],
          ],
          body: res.body,
        },
        authorization,
        keys: (kid) => (kid === RESPONSE_KID ? { alg: "hmac", key: responseKey } : undefined),
        now: this.clock.nowSeconds(),
      });
      return jsonObjectOf(res);
    } finally {
      wipe(requestKey);
      wipe(responseKey);
    }
  }

  private parse(body: Record<string, unknown>, cfg: Readonly<Record<string, unknown>>) {
    const subject = body.subject;
    if (typeof subject !== "string" || subject === "" || subject.length > 256) return undefined;
    const claims = cfgObject(body, "claims");
    const mapping = cfgObject(cfg, "claimMapping");
    const pick = (key: string, fallback: string): unknown =>
      claims[cfgString(mapping, key) ?? fallback];
    const email = pick("email", "email");
    const name = pick("name", "name");
    return {
      subject,
      email: typeof email === "string" ? email : undefined,
      emailVerified:
        cfgBool(cfg, "trustEmail") === true || pick("emailVerified", "email_verified") === true,
      displayName: typeof name === "string" ? name : undefined,
    };
  }
}
