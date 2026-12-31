// Sitios de captcha: alta, rotación y búsqueda. Patrón: servicio de aplicación sobre Prisma, siempre
// acotado por tenant (lo ajeno y lo inexistente son 404, anti-BOLA).
//  - sitekey pública `gck_…` y secreta `gcs.<publicId>.<aleatorio>`; de la secreta solo se guarda
//    el HMAC con clave del sitio (GKD-1, propósito `captcha`). La secreta se muestra UNA vez.
//  - rotación con gracia: la anterior (sitekey o secreta) sigue valiendo hasta su `graceUntil`.
//  - la secreta del proveedor del modo gateway se guarda cifrada con GEE-1 (`captcha_site.gateway_secret`).
import { BadRequestException, ConflictException, Inject, Injectable } from "@nestjs/common";
import {
  PolicyViolationException,
  PreconditionFailedException,
} from "../../common/http/problem.exceptions";
import type { CaptchaSite, Prisma } from "@prisma/client";
import { decrypt, encrypt, wipe } from "@josepanz/guardian-core";
import { evaluateStepUp, stepUpError, type StepUpNeed } from "../../common/auth/step-up";
import type { AdminPrincipal } from "../../common/auth/principal";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import {
  currentAuditContext,
  REASON_MAX,
  runWithAuditContext,
} from "../../core/prisma/audit-context";
import { PrismaService } from "../../core/prisma/prisma.service";
import {
  decodeCursor,
  isUniqueViolation,
  type ListOptions,
  notFound,
  pageLimit,
  toPage,
  type Page,
} from "../admin/admin-support";
import { AuditService } from "../audit/audit.service";
import { ACR_MFA } from "../mfa/acr";
import {
  CaptchaEventsService,
  type EventFilters,
  type EventsPage,
  type EventsTop,
  type EventView,
  type TopField,
} from "./captcha-events.service";
import { CaptchaKeysService } from "./captcha-keys.service";
import {
  CaptchaMetricsService,
  type MetricBucketView,
  type MetricFilters,
  type MetricRange,
} from "./captcha-metrics.service";
import type { SiteConfig } from "./captcha.types";
import { hostAllowed } from "./hosts";
import {
  newSiteKey,
  newSiteSecret,
  normalizeAllowedHosts,
  SECRET_PREFIX,
  SITE_KEY_PREFIX,
} from "./site-provisioning";
import {
  answerRefs,
  loginUiGuardProblems,
  loginUiHostOf,
  readSiteConfig,
  storableConfig,
  validateSiteConfigInput,
} from "./site-config";

/**
 * Cargar o cambiar la secreta del proveedor gateway exige step-up por cualquier camino (POST, PATCH
 * o `PUT :siteId/gateway-secret`): MFA hecho hace 15 minutos o menos.
 */
export const GATEWAY_SECRET_STEP_UP: StepUpNeed = { acr: ACR_MFA, maxAge: 900 };

export const GATEWAY_SECRET_CONTEXT = "captcha_site.gateway_secret";
export { SECRET_PREFIX, SITE_KEY_PREFIX };
const SECRET_MAX = 200;

export interface SiteView {
  readonly id: string;
  readonly name: string;
  readonly siteKey: string;
  readonly allowedHosts: readonly string[];
  readonly status: string;
  readonly config: Record<string, unknown>;
  readonly hasGatewaySecret: boolean;
  /** La secreta anterior sigue válida hasta este instante (rotación con gracia). */
  readonly secretGraceUntil: string | null;
  readonly siteKeyGraceUntil: string | null;
  /**
   * Verificados / emitidos de las últimas 24 h (0..1, 4 decimales); `null` sin emisiones o cuando la
   * respuesta no lo calcula (alta, rotaciones).
   */
  readonly verifiedRate: number | null;
  /** Versión optimista (`aud_version`); es el valor del `ETag` y de `If-Match`. */
  readonly version: number;
  readonly createdAt: string;
  readonly deletedAt: string | null;
}

/** Filtros del listado de sitios (todos opcionales; se combinan). */
export interface SiteFilters {
  /** Texto contenido en el nombre o en alguno de los hostnames (sin distinguir mayúsculas). */
  readonly search?: string | undefined;
  readonly status?: string | undefined;
  /** Proveedor configurado: el del gateway o `local` si no tiene. */
  readonly provider?: string | undefined;
  /** Modo del widget (`widget.mode`). */
  readonly mode?: string | undefined;
  /** Hostname concreto que el sitio admite (considera los comodines). */
  readonly hostname?: string | undefined;
}

function matchesSite(site: CaptchaSite, f: SiteFilters): boolean {
  if (f.status !== undefined && site.status !== f.status) return false;
  if (f.hostname !== undefined && !hostAllowed(f.hostname.toLowerCase(), site.allowedHosts)) {
    return false;
  }
  if (f.search !== undefined) {
    const needle = f.search.toLowerCase();
    const hay = [site.name, ...site.allowedHosts];
    if (!hay.some((v) => v.toLowerCase().includes(needle))) return false;
  }
  if (f.provider === undefined && f.mode === undefined) return true;
  const config = readSiteConfig(site.config);
  if (f.provider !== undefined && (config.gateway?.provider ?? "local") !== f.provider)
    return false;
  return f.mode === undefined || config.widget.mode === f.mode;
}

export interface CreateSiteInput {
  readonly name: string;
  readonly allowedHosts: readonly string[];
  readonly config?: unknown;
  readonly gatewaySecret?: string | undefined;
}

export interface UpdateSiteInput {
  readonly name?: string | undefined;
  readonly allowedHosts?: readonly string[] | undefined;
  readonly config?: unknown;
  readonly status?: "active" | "suspended" | undefined;
  readonly gatewaySecret?: string | undefined;
}

export interface UpdateOptions {
  /** Versión esperada (`If-Match`): si no coincide, 412. Sin ella, la última escritura gana. */
  readonly ifMatch?: number | undefined;
  /** Motivo del cambio; va al contexto de auditoría de datos (`changed_reason`). */
  readonly reason?: string | undefined;
  /** Valida y devuelve el resultado sin escribir. */
  readonly dryRun?: boolean | undefined;
}

const MAX_WRITE_ATTEMPTS = 3;
export const MAX_GRACE_HOURS = 168;

/** Motivo de auditoría de una rotación: la gracia efectiva (`grace-hours:24`, `grace-minutes:90`...). */
const graceReason = (ms: number): string =>
  ms % 3_600_000 === 0
    ? `grace-hours:${String(ms / 3_600_000)}`
    : `grace-seconds:${String(Math.round(ms / 1000))}`;

function publicConfig(c: SiteConfig): Record<string, unknown> {
  return {
    ...c,
    riddles: c.riddles.map((r) => ({
      id: r.id,
      prompts: r.prompts,
      answers: r.answerMacs.length,
      answerRefs: answerRefs(r.answerMacs.length),
    })),
  };
}

@Injectable()
export class CaptchaSiteService {
  constructor(
    @Inject(APP_CONFIG) private readonly appConfig: AppConfig,
    private readonly prisma: PrismaService,
    private readonly keys: CaptchaKeysService,
    private readonly keyRing: KeyRingService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
    private readonly metrics: CaptchaMetricsService,
    private readonly events: CaptchaEventsService,
  ) {}

  view(site: CaptchaSite, verifiedRate: number | null = null): SiteView {
    return {
      verifiedRate,
      id: site.publicId,
      name: site.name,
      siteKey: site.siteKey,
      allowedHosts: site.allowedHosts,
      status: site.status,
      config: publicConfig(readSiteConfig(site.config)),
      hasGatewaySecret: site.gatewaySecret !== null,
      version: site.audVersion,
      secretGraceUntil: site.graceUntil?.toISOString() ?? null,
      siteKeyGraceUntil: site.siteKeyGraceUntil?.toISOString() ?? null,
      createdAt: site.createdAt.toISOString(),
      deletedAt: site.deletedAt?.toISOString() ?? null,
    };
  }

  /** Problemas del resguardo del login propio (ver `loginUiGuardProblems`). */
  private loginUiGuard(config: SiteConfig, allowedHosts: readonly string[]): string[] {
    return loginUiGuardProblems(
      config,
      allowedHosts,
      loginUiHostOf(this.appConfig.oauth.loginUiUrl),
    );
  }

  private hosts(raw: readonly string[]): string[] {
    const out = normalizeAllowedHosts(raw);
    if (out === undefined) throw new BadRequestException("allowedHosts inválido");
    return out;
  }

  private sealRiddle(site: CaptchaSite): (id: string, answer: string) => string {
    const services = this.keys.servicesFor(
      site.id,
      site.masterKeyVersion,
      site.masterKeyVersion,
      true,
    );
    return services.riddleMac;
  }

  private sealGatewaySecret(siteId: string, secret: string): string {
    return encrypt(this.keyRing.ring, {
      context: GATEWAY_SECRET_CONTEXT,
      recordId: siteId,
      plaintext: Buffer.from(secret, "utf8"),
    });
  }

  /** Secreta del proveedor del modo gateway, o `undefined` si no hay o es ilegible. */
  gatewaySecretOf(site: CaptchaSite): string | undefined {
    if (site.gatewaySecret === null) return undefined;
    try {
      const plain = decrypt(this.keyRing.ring, {
        blob: site.gatewaySecret,
        context: GATEWAY_SECRET_CONTEXT,
        recordId: site.id,
      });
      try {
        return plain.toString("utf8");
      } finally {
        wipe(plain);
      }
    } catch {
      return undefined;
    }
  }

  private newSecret(site: CaptchaSite): { plain: string; hash: string } {
    return newSiteSecret(this.keys, site);
  }

  async create(
    admin: AdminPrincipal,
    input: CreateSiteInput,
  ): Promise<{ site: SiteView; secret: string }> {
    if (input.gatewaySecret !== undefined) this.assertSecretStepUp(admin);
    const allowedHosts = this.hosts(input.allowedHosts);
    // Validación previa sin base (el HMAC real de las respuestas necesita el id del sitio).
    const pre = validateSiteConfigInput(input.config ?? {}, (_id, answer) => answer);
    if (!pre.ok) throw new BadRequestException({ problems: pre.problems });
    // Mismo formato que el PATCH (422 con razones): la consola muestra el código traducido.
    const guard = this.loginUiGuard(pre.config, allowedHosts);
    if (guard.length > 0) throw new PolicyViolationException("CAPTCHA_CONFIG_INVALID", guard);
    try {
      const { row, secret } = await this.prisma.$transaction(async (tx) => {
        const created = await tx.captchaSite.create({
          data: {
            tenantId: admin.tenantId,
            name: input.name,
            siteKey: newSiteKey(),
            secretHash: "",
            masterKeyVersion: this.keys.activeVersion(),
            allowedHosts,
            config: {},
          },
        });
        const parsed = validateSiteConfigInput(input.config ?? {}, this.sealRiddle(created));
        if (!parsed.ok) throw new BadRequestException({ problems: parsed.problems });
        const secretPair = this.newSecret(created);
        const updated = await tx.captchaSite.update({
          where: { id: created.id },
          data: {
            secretHash: secretPair.hash,
            config: storableConfig(parsed.config) as Prisma.InputJsonObject,
            ...(input.gatewaySecret === undefined
              ? {}
              : { gatewaySecret: this.sealGatewaySecret(created.id, input.gatewaySecret) }),
          },
        });
        return { row: updated, secret: secretPair.plain };
      });
      await this.record(admin, "create", row.publicId);
      return { site: this.view(row), secret };
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async list(tenantId: string, opts: ListOptions, filters: SiteFilters = {}) {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const filtered = Object.values(filters).some((v) => v !== undefined);
    // Con filtros se filtra en memoria (la config es JSON y los sitios por tenant son pocos).
    const found = await this.prisma.captchaSite.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { AND: [{ id: { gt: after } }] }),
      },
      orderBy: { id: "asc" },
      ...(filtered ? {} : { take: limit + 1 }),
    });
    const rows = filtered
      ? found.filter((r) => matchesSite(r, filters)).slice(0, limit + 1)
      : found;
    const rates = await this.metrics.verifiedRates(rows.slice(0, limit).map((r) => r.id));
    const page: Page<SiteView> = toPage(rows, limit, (r) => this.view(r, rates.get(r.id) ?? null));
    return page;
  }

  async find(tenantId: string, publicId: string, includeDeleted = false): Promise<CaptchaSite> {
    const row = await this.prisma.captchaSite.findFirst({
      where: {
        publicId: publicId.slice(0, 64),
        tenantId,
        ...(includeDeleted ? {} : { deletedAt: null }),
      },
    });
    return row ?? notFound();
  }

  async get(tenantId: string, publicId: string): Promise<SiteView> {
    const site = await this.find(tenantId, publicId);
    const rates = await this.metrics.verifiedRates([site.id]);
    return this.view(site, rates.get(site.id) ?? null);
  }

  /**
   * Actualización parcial. La escritura es atómica sobre la versión leída (`aud_version` en el
   * WHERE; el trigger de auditoría la incrementa): con `ifMatch` una carrera da 412; sin él se
   * relee y reintenta (la última escritura gana, sin pisar a medias).
   */
  async update(
    admin: AdminPrincipal,
    publicId: string,
    input: UpdateSiteInput,
    opts: UpdateOptions = {},
  ): Promise<SiteView> {
    if (input.gatewaySecret !== undefined) this.assertSecretStepUp(admin);
    try {
      for (let attempt = 0; attempt < MAX_WRITE_ATTEMPTS; attempt++) {
        const site = await this.find(admin.tenantId, publicId);
        if (opts.ifMatch !== undefined && opts.ifMatch !== site.audVersion) {
          throw new PreconditionFailedException("VERSION_CONFLICT");
        }
        let config: SiteConfig | undefined;
        if (input.config !== undefined) {
          const parsed = validateSiteConfigInput(
            input.config,
            this.sealRiddle(site),
            readSiteConfig(site.config),
          );
          if (!parsed.ok)
            throw new PolicyViolationException("CAPTCHA_CONFIG_INVALID", parsed.problems);
          config = parsed.config;
        }
        const data = {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...(input.allowedHosts === undefined
            ? {}
            : { allowedHosts: this.hosts(input.allowedHosts) }),
          ...(input.status === undefined ? {} : { status: input.status }),
          ...(config === undefined
            ? {}
            : { config: storableConfig(config) as Prisma.InputJsonObject }),
          ...(input.gatewaySecret === undefined
            ? {}
            : { gatewaySecret: this.sealGatewaySecret(site.id, input.gatewaySecret) }),
        };
        // Resguardo del login propio sobre el resultado. Solo si el cambio toca config, hostnames o
        // reactiva el sitio: renombrar o suspender un sitio ya mal guardado tiene que poder hacerse.
        if (
          input.config !== undefined ||
          input.allowedHosts !== undefined ||
          input.status === "active"
        ) {
          const guard = this.loginUiGuard(
            config ?? readSiteConfig(site.config),
            data.allowedHosts ?? site.allowedHosts,
          );
          if (guard.length > 0) throw new PolicyViolationException("CAPTCHA_CONFIG_INVALID", guard);
        }
        if (opts.dryRun === true) {
          return this.view({
            ...site,
            ...(input.name === undefined ? {} : { name: input.name }),
            ...(data.allowedHosts === undefined ? {} : { allowedHosts: data.allowedHosts }),
            ...(input.status === undefined ? {} : { status: input.status }),
            ...(config === undefined
              ? {}
              : { config: storableConfig(config) as Prisma.JsonObject }),
            ...(input.gatewaySecret === undefined ? {} : { gatewaySecret: "pending" }),
          });
        }
        const before = readSiteConfig(site.config).onSuspended;
        if (await this.writeIfUnchanged(admin, site, data, opts.reason)) {
          const row = await this.find(admin.tenantId, publicId);
          await this.record(admin, "update", row.publicId);
          const after = readSiteConfig(row.config).onSuspended;
          if (before !== after) {
            // Cambiar lo que pasa con el sitio suspendido es una decisión de seguridad: queda aparte.
            await this.record(
              admin,
              "on-suspended",
              row.publicId,
              after === "bypass" ? "bypass-enabled" : "bypass-disabled",
            );
          }
          return this.view(row);
        }
        if (opts.ifMatch !== undefined) throw new PreconditionFailedException("VERSION_CONFLICT");
      }
      throw new ConflictException();
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  /**
   * Reemplaza (o carga) la secreta del proveedor del modo gateway: se guarda sellada y nunca se
   * devuelve. Misma concurrencia que `update` (`ifMatch` da 412; sin él se relee y reintenta).
   */
  async replaceGatewaySecret(
    admin: AdminPrincipal,
    publicId: string,
    secret: string,
    opts: Pick<UpdateOptions, "ifMatch" | "reason"> = {},
  ): Promise<SiteView> {
    for (let attempt = 0; attempt < MAX_WRITE_ATTEMPTS; attempt++) {
      const site = await this.find(admin.tenantId, publicId);
      if (opts.ifMatch !== undefined && opts.ifMatch !== site.audVersion) {
        throw new PreconditionFailedException("VERSION_CONFLICT");
      }
      const data = { gatewaySecret: this.sealGatewaySecret(site.id, secret) };
      if (await this.writeIfUnchanged(admin, site, data, opts.reason)) {
        const row = await this.find(admin.tenantId, publicId);
        await this.record(admin, "gateway-secret", row.publicId, "replaced");
        return this.view(row);
      }
      if (opts.ifMatch !== undefined) throw new PreconditionFailedException("VERSION_CONFLICT");
    }
    throw new ConflictException();
  }

  /** 401 `insufficient_user_authentication` si el token no trae MFA reciente. */
  private assertSecretStepUp(admin: AdminPrincipal): void {
    const verdict = evaluateStepUp(
      { acr: admin.acr, authTime: admin.authTime },
      GATEWAY_SECRET_STEP_UP,
      this.clock.nowSeconds(),
    );
    if (!verdict.ok) throw stepUpError(GATEWAY_SECRET_STEP_UP, verdict.acrOk);
  }

  /**
   * Escribe solo si el sitio sigue en la versión leída; `false` si otro escribió antes. El motivo,
   * si vino, viaja al contexto de auditoría de datos (`changed_reason`).
   */
  private async writeIfUnchanged(
    admin: AdminPrincipal,
    site: CaptchaSite,
    data: Prisma.CaptchaSiteUpdateManyMutationInput,
    rawReason: string | undefined,
  ): Promise<boolean> {
    const write = (): Promise<{ count: number }> =>
      this.prisma.captchaSite.updateMany({
        where: { id: site.id, audVersion: site.audVersion },
        data,
      });
    const base = currentAuditContext() ?? { actor: `user:${admin.userPublicId}` };
    const reason = rawReason?.slice(0, REASON_MAX);
    const done = await (reason === undefined || reason.trim() === ""
      ? write()
      : runWithAuditContext({ ...base, reason }, write));
    return done.count === 1;
  }

  /**
   * Gracia de una rotación en ms: `graceHours` (0 a 168) si el administrador la eligió; si no, la
   * global (`CAPTCHA_*_GRACE_SECONDS`). Valores fuera de rango o no enteros: 400.
   */
  private graceMs(graceHours: number | undefined, defaultSeconds: number): number {
    if (graceHours === undefined) return defaultSeconds * 1000;
    if (!Number.isInteger(graceHours) || graceHours < 0 || graceHours > MAX_GRACE_HOURS) {
      throw new BadRequestException("graceHours inválido");
    }
    return graceHours * 3_600_000;
  }

  /** Rota la secreta: la anterior sigue válida durante la gracia. Devuelve la nueva UNA vez. */
  async rotateSecret(
    admin: AdminPrincipal,
    publicId: string,
    graceHours?: number,
  ): Promise<{ site: SiteView; secret: string }> {
    const site = await this.find(admin.tenantId, publicId);
    const next = this.newSecret(site);
    const graceMs = this.graceMs(graceHours, this.appConfig.captcha.secretGraceSeconds);
    const row = await this.prisma.captchaSite.update({
      where: { id: site.id },
      data: {
        secretHash: next.hash,
        previousSecretHash: site.secretHash,
        graceUntil: new Date(this.clock.nowDate().getTime() + graceMs),
      },
    });
    await this.record(admin, "rotate-secret", row.publicId, graceReason(graceMs));
    return { site: this.view(row), secret: next.plain };
  }

  async rotateSiteKey(
    admin: AdminPrincipal,
    publicId: string,
    graceHours?: number,
  ): Promise<SiteView> {
    const site = await this.find(admin.tenantId, publicId);
    const graceMs = this.graceMs(graceHours, this.appConfig.captcha.siteKeyGraceSeconds);
    const row = await this.prisma.captchaSite.update({
      where: { id: site.id },
      data: {
        siteKey: newSiteKey(),
        previousSiteKey: site.siteKey,
        siteKeyGraceUntil: new Date(this.clock.nowDate().getTime() + graceMs),
      },
    });
    await this.record(admin, "rotate-sitekey", row.publicId, graceReason(graceMs));
    return this.view(row);
  }

  async remove(admin: AdminPrincipal, publicId: string): Promise<void> {
    const site = await this.find(admin.tenantId, publicId);
    await this.prisma.captchaSite.update({
      where: { id: site.id },
      data: { status: "revoked", deletedAt: this.clock.nowDate() },
    });
    await this.record(admin, "delete", site.publicId);
  }

  /** Restaura un sitio borrado: vuelve `suspended` (se reactiva a propósito). 409 si no estaba borrado. */
  async restore(admin: AdminPrincipal, publicId: string): Promise<SiteView> {
    const site = await this.find(admin.tenantId, publicId, true);
    if (site.deletedAt === null) throw new ConflictException();
    const restored = await this.prisma.captchaSite.update({
      where: { id: site.id },
      data: { status: "suspended", deletedAt: null },
    });
    await this.record(admin, "restore", restored.publicId);
    return this.view(restored);
  }

  async metricsOf(
    tenantId: string,
    publicId: string,
    window: number | MetricRange,
    filters: MetricFilters = {},
  ): Promise<readonly MetricBucketView[]> {
    const site = await this.find(tenantId, publicId);
    return this.metrics.recent(
      site.id,
      typeof window === "number" ? Math.min(Math.max(window, 1), 24 * 30) : window,
      filters,
    );
  }

  /** Valores con más eventos del sitio (por `ipH`, IP o User-Agent). */
  async eventsTopOf(
    tenantId: string,
    publicId: string,
    by: TopField,
    filters: EventFilters,
    limit: number,
  ): Promise<EventsTop> {
    const site = await this.find(tenantId, publicId);
    return this.events.top(site.id, by, filters, limit);
  }

  /** Eventos del sitio por lotes para exportar. Auditado: salen datos personales. */
  async exportEvents(
    admin: AdminPrincipal,
    publicId: string,
    format: string,
    filters: EventFilters,
  ): Promise<AsyncGenerator<readonly EventView[]>> {
    const site = await this.find(admin.tenantId, publicId);
    await this.record(admin, "export-events", site.publicId, `format:${format}`);
    return this.events.each(site.id, filters);
  }

  /**
   * Borra la IP y el User-Agent en claro ya guardados de los eventos del sitio (se conserva el
   * resto del evento y su `ipH`). Auditado. Devuelve cuántos eventos se limpiaron.
   */
  async clearClientData(admin: AdminPrincipal, publicId: string): Promise<number> {
    const site = await this.find(admin.tenantId, publicId);
    const cleared = await this.events.clearClientData(site.id);
    await this.record(admin, "clear-client-data", site.publicId, `events:${String(cleared)}`);
    return cleared;
  }

  /** Eventos del sitio (siempre acotado al tenant del administrador). */
  async eventsOf(tenantId: string, publicId: string, filters: EventFilters): Promise<EventsPage> {
    const site = await this.find(tenantId, publicId);
    return this.events.list(site.id, filters);
  }

  // ------------------------------------------------------------ búsquedas públicas

  /** Sitio activo por sitekey: la vigente o la anterior dentro de su gracia. */
  findBySiteKey(siteKey: string): Promise<CaptchaSite | null> {
    const now = this.clock.nowDate();
    return this.prisma.captchaSite.findFirst({
      where: {
        status: "active",
        OR: [{ siteKey }, { previousSiteKey: siteKey, siteKeyGraceUntil: { gt: now } }],
      },
    });
  }

  /**
   * Como `findBySiteKey` pero también devuelve los sitios suspendidos (el motor decide: con
   * `onSuspended: reject` responde 404 y deja un evento; con `bypass` sigue el flujo).
   */
  findBySiteKeyAnyStatus(siteKey: string): Promise<CaptchaSite | null> {
    const now = this.clock.nowDate();
    return this.prisma.captchaSite.findFirst({
      where: {
        status: { in: ["active", "suspended"] },
        deletedAt: null,
        OR: [{ siteKey }, { previousSiteKey: siteKey, siteKeyGraceUntil: { gt: now } }],
      },
    });
  }

  /** Autentica una secreta (`siteverify`): vigente, o anterior dentro de su gracia. */
  async authenticateSecret(secret: string): Promise<CaptchaSite | undefined> {
    if (secret.length === 0 || secret.length > SECRET_MAX) return undefined;
    const [prefix, publicId, random, ...rest] = secret.split(".");
    if (
      prefix !== SECRET_PREFIX ||
      publicId === undefined ||
      random === undefined ||
      rest.length > 0
    ) {
      return undefined;
    }
    const site = await this.prisma.captchaSite.findFirst({
      where: { publicId: publicId.slice(0, 64), status: { in: ["active", "suspended"] } },
    });
    if (site === null) return undefined;
    // Suspendido: solo autentica si su política es dejar pasar (los tokens de bypass se verifican).
    if (site.status === "suspended" && readSiteConfig(site.config).onSuspended !== "bypass") {
      return undefined;
    }
    const version = site.masterKeyVersion;
    if (this.keys.secretMatches(site.id, version, secret, site.secretHash)) return site;
    const inGrace =
      site.graceUntil !== null && site.graceUntil.getTime() > this.clock.nowDate().getTime();
    if (
      inGrace &&
      site.previousSecretHash !== null &&
      this.keys.secretMatches(site.id, version, secret, site.previousSecretHash)
    ) {
      return site;
    }
    return undefined;
  }

  private record(
    admin: AdminPrincipal,
    action: string,
    publicId: string,
    reason?: string,
  ): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: `admin.captcha-sites.${action}`,
      resource: `captcha-site:${publicId}`,
      outcome: "success",
      ...(reason === undefined ? {} : { reason }),
    });
  }
}
