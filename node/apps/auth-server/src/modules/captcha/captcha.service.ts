// Orquestador del captcha: issue -> solve -> redeem -> siteverify. Patrón: pipeline con estado firmado
// (sin base entre pasos) y dos tipos de sello de ámbito distinto:
//   issue   emite un DESAFÍO sellado (`gch1`) elegido por la escalera de riesgo;
//   solve   verifica la respuesta EN EL SERVIDOR (cada tipo) y, solo si es correcta, emite un TICKET
//           (`gtk1`); un desafío sin resolver no sirve como ticket (otra clave), así que ningún
//           nivel se canjea sin verificación. Cada desafío admite un único intento (`s:<cid>`);
//   redeem  canjea el ticket UNA vez (`t:<cid>`) por el token GCT-1 de un solo uso;
//   siteverify (y el guard) verifican el token y lo consumen una vez (`<cid>`, GCT-1 §3.1).
// Sin PII en logs: solo ids de sitio y nombres de tipo. La IP viaja solo como `ipH` (HMAC con fecha).
import { ForbiddenException, Inject, Injectable, Logger, NotFoundException } from "@nestjs/common";
import type { CaptchaSite } from "@prisma/client";
import {
  GuardianError,
  ipHashForIat,
  issueCaptchaToken,
  randomToken,
  sha256B64u,
  verifyCaptchaToken,
  type CaptchaPayload,
} from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { CaptchaKeysService, type OpenedSeal } from "./captcha-keys.service";
import { CaptchaMetricsService } from "./captcha-metrics.service";
import { CaptchaSiteService } from "./captcha-site.service";
import { CaptchaStoreService } from "./captcha-store.service";
import {
  DEFAULT_ACTION,
  isKindId,
  isRecord,
  type JsonRecord,
  type KindId,
  type SiteConfig,
} from "./captcha.types";
import { GatewayService } from "./gateway/gateway.service";
import { GATEWAY_FRONT_END } from "./gateway/gateway.types";
import { hostAllowed } from "./hosts";
import { ChallengeKindRegistry } from "./kinds/registry";
import { chooseStep, RiskService } from "./risk.service";
import { evaluateSignals } from "./signals";
import { readSiteConfig } from "./site-config";

const TICKET_TTL_SECONDS = 60;

export interface IssueRequest {
  readonly siteKey: string;
  readonly host: string;
  readonly action?: string | undefined;
  readonly locale?: string | undefined;
  readonly honeypot?: string | undefined;
}

export interface IssueResult {
  readonly challenge: string;
  readonly kind: KindId;
  readonly level: number;
  readonly expiresAt: number;
  readonly params: JsonRecord;
}

export type SolveResult =
  | { readonly success: true; readonly ticket: string }
  | { readonly success: false; readonly next?: IssueResult };

export interface SolveRequest {
  readonly siteKey: string;
  readonly challenge: string;
  readonly answer: unknown;
  readonly honeypot?: string | undefined;
}

export type VerifyOutcome =
  | { readonly ok: true; readonly payload: CaptchaPayload }
  | { readonly ok: false; readonly code: SiteverifyErrorCode };

export type SiteverifyErrorCode =
  | "missing-input-secret"
  | "invalid-input-secret"
  | "missing-input-response"
  | "invalid-input-response"
  | "timeout-or-duplicate"
  | "internal-error";

interface Envelope {
  readonly sid: string;
  readonly cid: string;
  readonly kind: string;
  readonly lvl: number;
  readonly act: string;
  readonly host: string;
  readonly ipH: string;
  readonly iat: number;
  readonly exp: number;
  readonly t0: number;
  readonly st: Readonly<Record<string, unknown>>;
}

function readEnvelope(p: Readonly<Record<string, unknown>>): Envelope | undefined {
  const { sid, cid, kind, lvl, act, host, ipH, iat, exp, t0, st } = p;
  if (
    typeof sid === "string" &&
    typeof cid === "string" &&
    cid !== "" &&
    typeof kind === "string" &&
    typeof lvl === "number" &&
    typeof act === "string" &&
    typeof host === "string" &&
    typeof ipH === "string" &&
    typeof iat === "number" &&
    typeof exp === "number" &&
    typeof t0 === "number"
  ) {
    return { sid, cid, kind, lvl, act, host, ipH, iat, exp, t0, st: isRecord(st) ? st : {} };
  }
  return undefined;
}

@Injectable()
export class CaptchaService {
  private readonly logger = new Logger(CaptchaService.name);

  constructor(
    @Inject(APP_CONFIG) private readonly appConfig: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly keyRing: KeyRingService,
    private readonly keys: CaptchaKeysService,
    private readonly sites: CaptchaSiteService,
    private readonly store: CaptchaStoreService,
    private readonly risk: RiskService,
    private readonly metrics: CaptchaMetricsService,
    private readonly registry: ChallengeKindRegistry,
    private readonly gateway: GatewayService,
  ) {}

  private async siteByKey(siteKey: string): Promise<CaptchaSite> {
    const site = await this.sites.findBySiteKey(siteKey.slice(0, 128));
    if (site === null) throw new NotFoundException();
    return site;
  }

  /** ipH ligado al día de `iat` si el sitio liga la IP y hay IP conocida; si no, cadena vacía. */
  private boundIpH(config: SiteConfig, ip: string | undefined, iat: number): string {
    if (!config.bindIp || ip === undefined) return "";
    const ring = this.keyRing.ring;
    return ipHashForIat(ring, ring.activeVersion(), ip, iat);
  }

  /** Comprueba la ligadura de IP de un sello con la versión con la que se emitió. */
  private ipMatches(opened: OpenedSeal, env: Envelope, ip: string | undefined): boolean {
    if (env.ipH === "") return true;
    if (ip === undefined) return false;
    const want = ipHashForIat(this.keyRing.ring, opened.version, ip, env.iat);
    return want === env.ipH;
  }

  private isAvailable(config: SiteConfig, kind: KindId): boolean {
    if (kind === "gateway") return config.gateway !== undefined;
    return this.registry.get(kind)?.isAvailable(config) ?? false;
  }

  // ---------------------------------------------------------------- issue

  async issue(req: IssueRequest, ip: string | undefined): Promise<IssueResult> {
    const site = await this.siteByKey(req.siteKey);
    if (!hostAllowed(req.host, site.allowedHosts)) throw new ForbiddenException();
    const config = readSiteConfig(site.config);
    const score = await this.risk.score(site.id, config, ip, req.honeypot);
    const step = chooseStep(config, score, (k) => this.isAvailable(config, k));
    const result = this.mint(site, config, step.kind, step.level, score, req, ip);
    await this.metrics.bump(site.id, "issued");
    return result;
  }

  private mint(
    site: CaptchaSite,
    config: SiteConfig,
    kind: KindId,
    level: number,
    score: number,
    req: Pick<IssueRequest, "host" | "action" | "locale">,
    ip: string | undefined,
  ): IssueResult {
    const nowMs = this.clock.nowDate().getTime();
    const iat = Math.floor(nowMs / 1000);
    const exp = iat + this.appConfig.captcha.challengeTtlSeconds;
    const cid = randomToken(16);
    const version = this.keys.activeVersion();
    const { params, state } = this.build(site, config, kind, cid, score, req.locale, version);
    const challenge = this.keys.seal(site.id, "challenge", {
      sid: site.id,
      cid,
      kind,
      lvl: level,
      act: req.action ?? DEFAULT_ACTION,
      host: req.host.toLowerCase(),
      ipH: this.boundIpH(config, ip, iat),
      iat,
      exp,
      t0: nowMs,
      st: state,
    });
    return { challenge, kind, level, expiresAt: exp, params };
  }

  private build(
    site: CaptchaSite,
    config: SiteConfig,
    kind: KindId,
    cid: string,
    score: number,
    locale: string | undefined,
    version: number,
  ): { params: JsonRecord; state: JsonRecord } {
    if (kind === "gateway") {
      const gw = config.gateway;
      if (gw === undefined) throw new Error("GATEWAY_NOT_CONFIGURED");
      return {
        params: {
          provider: gw.provider,
          siteKey: gw.siteKey,
          scriptUrl: GATEWAY_FRONT_END[gw.provider].scriptUrl,
        },
        state: {},
      };
    }
    const plugin = this.registry.get(kind);
    if (plugin === undefined) throw new Error("KIND_NOT_REGISTERED");
    return plugin.issue({
      cid,
      config,
      score,
      locale: locale ?? config.defaultLocale,
      services: this.keys.servicesFor(site.id, site.masterKeyVersion, version, true),
    });
  }

  // ---------------------------------------------------------------- solve

  async solve(req: SolveRequest, ip: string | undefined): Promise<SolveResult> {
    const site = await this.siteByKey(req.siteKey);
    const opened = this.keys.open(site.id, "challenge", req.challenge);
    const env = opened === undefined ? undefined : readEnvelope(opened.payload);
    const nowMs = this.clock.nowDate().getTime();
    if (opened === undefined || env === undefined || env.sid !== site.id) {
      return { success: false };
    }
    if (Math.floor(nowMs / 1000) >= env.exp || !hostAllowed(env.host, site.allowedHosts)) {
      return { success: false };
    }
    // Un único intento por desafío: reclamar antes de verificar cierra la carrera de reintentos.
    if (!(await this.store.claim(site.id, `s:${env.cid}`, env.exp))) return { success: false };
    const config = readSiteConfig(site.config);
    if (!this.ipMatches(opened, env, ip)) return this.reject(site, ip, env.kind, undefined);

    const kind = isKindId(env.kind) ? env.kind : undefined;
    if (kind === undefined) return this.reject(site, ip, env.kind, undefined);
    const elapsedMs = nowMs - env.t0;
    const minSolveMs = kind === "gateway" ? 0 : config.minSolveMs[kind];
    const signals = evaluateSignals({ honeypot: req.honeypot, elapsedMs, minSolveMs });
    if (!signals.ok) return this.reject(site, ip, kind, undefined);

    if (kind === "gateway") return this.solveGateway(site, config, env, req.answer, ip);
    const plugin = this.registry.get(kind);
    if (plugin === undefined) return this.reject(site, ip, kind, undefined);
    const outcome = plugin.verify({
      cid: env.cid,
      state: env.st,
      answer: req.answer,
      elapsedMs,
      config,
      services: this.keys.servicesFor(site.id, site.masterKeyVersion, opened.version, false),
    });
    if (!outcome.ok) return this.reject(site, ip, kind, undefined);
    return this.accept(site, env);
  }

  private async accept(site: CaptchaSite, env: Envelope): Promise<SolveResult> {
    const now = this.clock.nowSeconds();
    const ticket = this.keys.seal(site.id, "ticket", {
      sid: site.id,
      cid: env.cid,
      kind: env.kind,
      lvl: env.lvl,
      act: env.act,
      host: env.host,
      ipH: env.ipH,
      iat: now,
      exp: now + TICKET_TTL_SECONDS,
      t0: this.clock.nowDate().getTime(),
    });
    await this.metrics.bump(site.id, "solved");
    return { success: true, ticket };
  }

  private async reject(
    site: CaptchaSite,
    ip: string | undefined,
    kind: string,
    next: IssueResult | undefined,
  ): Promise<SolveResult> {
    try {
      await this.risk.recordFailure(site.id, ip, kind);
    } catch (e) {
      this.logger.warn(`No se pudo registrar el fallo: ${e instanceof Error ? e.name : "error"}`);
    }
    await this.metrics.bump(site.id, "failed");
    return next === undefined ? { success: false } : { success: false, next };
  }

  private async solveGateway(
    site: CaptchaSite,
    config: SiteConfig,
    env: Envelope,
    answer: unknown,
    ip: string | undefined,
  ): Promise<SolveResult> {
    const gw = config.gateway;
    const secret = this.sites.gatewaySecretOf(site);
    const token = isRecord(answer) && typeof answer.token === "string" ? answer.token : undefined;
    const claimsDown = isRecord(answer) && answer.unavailable === true;
    if (gw === undefined || secret === undefined) return this.reject(site, ip, env.kind, undefined);
    let verdict: "ok" | "rejected" | "unavailable" = "unavailable";
    if (token !== undefined && !claimsDown) {
      verdict = (
        await this.gateway.verify(gw.provider, {
          secret,
          response: token.slice(0, 4096),
          remoteIp: ip,
        })
      ).status;
    }
    if (verdict === "ok") return this.accept(site, env);
    if (verdict === "unavailable" && gw.failover) {
      // Failover: el proveedor no respondió y el sitio lo permite; se sigue con el motor local en su
      // escalón más alto (el desafío local se verifica igual, en el servidor).
      this.logger.warn(`Gateway sin respuesta (sitio ${site.publicId}): failover al motor local`);
      const local = this.localFallback(site, config, env, ip);
      return this.reject(site, ip, env.kind, local);
    }
    return this.reject(site, ip, env.kind, undefined);
  }

  private localFallback(
    site: CaptchaSite,
    config: SiteConfig,
    env: Envelope,
    ip: string | undefined,
  ): IssueResult {
    const ladder = config.ladder;
    let chosen: { kind: KindId; level: number } = { kind: "arithmetic", level: 0 };
    ladder.forEach((s, i) => {
      if (s.kind !== "gateway" && this.isAvailable(config, s.kind))
        chosen = { kind: s.kind, level: i };
    });
    return this.mint(
      site,
      config,
      chosen.kind,
      chosen.level,
      100,
      { host: env.host, action: env.act },
      ip,
    );
  }

  // ---------------------------------------------------------------- redeem

  async redeem(
    req: { readonly siteKey: string; readonly ticket: string },
    ip: string | undefined,
  ): Promise<{ token: string; expiresAt: number }> {
    const site = await this.siteByKey(req.siteKey);
    const opened = this.keys.open(site.id, "ticket", req.ticket);
    const env = opened === undefined ? undefined : readEnvelope(opened.payload);
    const now = this.clock.nowSeconds();
    if (
      opened === undefined ||
      env === undefined ||
      env.sid !== site.id ||
      now >= env.exp ||
      !this.ipMatches(opened, env, ip)
    ) {
      throw new ForbiddenException();
    }
    if (!(await this.store.claim(site.id, `t:${env.cid}`, env.exp))) throw new ForbiddenException();
    const config = readSiteConfig(site.config);
    const version = this.keys.activeVersion();
    const exp = now + Math.min(this.appConfig.captcha.tokenTtlSeconds, 600);
    const token = issueCaptchaToken(this.keyRing.ring, {
      v: version,
      sid: site.id,
      cid: env.cid,
      kind: env.kind,
      lvl: env.lvl,
      act: env.act,
      host: env.host,
      ipH: this.boundIpH(config, ip, now),
      iat: now,
      exp,
    });
    return { token, expiresAt: exp };
  }

  // ---------------------------------------------------------------- verificación del token

  /**
   * Verifica un token GCT-1 y lo consume (un solo uso). Orden: MAC y reglas del token, host vigente
   * del sitio, acción esperada y, al final, el canje atómico. Con `idempotencyKey`, un reintento de
   * la misma verificación ya exitosa devuelve el mismo resultado (semántica de siteverify).
   */
  async consumeToken(
    site: CaptchaSite,
    token: string,
    opts: {
      ip?: string | undefined;
      idempotencyKey?: string | undefined;
      action?: string | undefined;
    },
  ): Promise<VerifyOutcome> {
    const config = readSiteConfig(site.config);
    let payload: CaptchaPayload;
    try {
      payload = verifyCaptchaToken(this.keyRing.ring, {
        token,
        expectedSite: site.id,
        ip: config.bindIp ? opts.ip : undefined,
        now: this.clock.nowSeconds(),
      });
    } catch (e) {
      return { ok: false, code: errorCodeOf(e) };
    }
    if (!hostAllowed(payload.host, site.allowedHosts)) {
      return { ok: false, code: "invalid-input-response" };
    }
    if (opts.action !== undefined && payload.act !== opts.action) {
      return { ok: false, code: "invalid-input-response" };
    }
    const idem =
      opts.idempotencyKey === undefined
        ? undefined
        : `i:${payload.cid}:${sha256B64u(opts.idempotencyKey.slice(0, 256)).slice(0, 22)}`;
    try {
      if (await this.store.claim(site.id, payload.cid, payload.exp)) {
        if (idem !== undefined) await this.store.claim(site.id, idem, payload.exp);
        await this.metrics.bump(site.id, "redeemed");
        return { ok: true, payload };
      }
      if (idem !== undefined && (await this.store.exists(idem))) return { ok: true, payload };
      return { ok: false, code: "timeout-or-duplicate" };
    } catch {
      return { ok: false, code: "internal-error" };
    }
  }

  // ---------------------------------------------------------------- siteverify

  async siteverify(input: {
    readonly secret?: string | undefined;
    readonly response?: string | undefined;
    readonly remoteip?: string | undefined;
    readonly idempotencyKey?: string | undefined;
  }): Promise<Record<string, unknown>> {
    const fail = (code: SiteverifyErrorCode): Record<string, unknown> => ({
      success: false,
      "error-codes": [code],
    });
    if (input.secret === undefined || input.secret === "") return fail("missing-input-secret");
    if (input.response === undefined || input.response === "")
      return fail("missing-input-response");
    const site = await this.sites.authenticateSecret(input.secret);
    if (site === undefined) return fail("invalid-input-secret");
    const outcome = await this.consumeToken(site, input.response, {
      ip: input.remoteip,
      idempotencyKey: input.idempotencyKey,
    });
    if (!outcome.ok) return fail(outcome.code);
    const p = outcome.payload;
    return {
      success: true,
      challenge_ts: new Date(p.iat * 1000).toISOString(),
      hostname: p.host,
      "error-codes": [],
      action: p.act,
      cdata: "",
      metadata: { kind: p.kind, level: p.lvl },
    };
  }
}

function errorCodeOf(e: unknown): SiteverifyErrorCode {
  if (!(e instanceof GuardianError)) return "internal-error";
  if (e.code === "EXPIRED" || e.code === "REPLAYED_CID") return "timeout-or-duplicate";
  if (e.code === "STORE_UNAVAILABLE") return "internal-error";
  return "invalid-input-response";
}
