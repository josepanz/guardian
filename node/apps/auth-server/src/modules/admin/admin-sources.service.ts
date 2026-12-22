// Administración de fuentes de identidad y de sus rulesets JIT. Patrón: servicio de aplicación con
// validación por tipo de fuente (strategy de validadores):
//  - la `config` es no secreta (el secreto va aparte, cifrado con GEE-1, y NUNCA se devuelve);
//  - toda URL de salida (IdP, JWKS, LDAP, verificador) debe estar en la allowlist de salida
//    (anti-SSRF, regla API7) y ser https en producción;
//  - `remote_verifier` genera la clave compartida si no se aporta y la muestra UNA vez;
//  - proveedores `google` y `apple` (oleada 19c): preset que completa issuer, endpoints y scopes;
//    Apple guarda la clave `.p8` como secreto de la fuente y se valida al guardar (EC P-256);
//    `linkByVerifiedEmail` (default false) habilita vincular cuentas locales por email verificado;
//  - reglas: operadores equals | suffix | glob | regex; las regex se compilan con RE2 al guardarlas
//    (una regex inválida o no compatible con RE2 se rechaza).
import { ConflictException, Inject, Injectable } from "@nestjs/common";
import type {
  IdentitySource,
  IdentitySourceKind,
  IdentitySourceRule,
  Prisma,
} from "@prisma/client";
import { randomToken, randomUuid } from "@josepanz/guardian-core";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { ClockService } from "../../core/crypto/clock.service";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { asConfig, cfgString, type ConfigObject } from "../identity/source-config";
import { SourceSecretService } from "../identity/source-secret.service";
import { parseApplePrivateKey } from "../federation/apple-client-secret";
import {
  FEDERATION_PRESETS,
  applyPreset,
  providerConfigProblems,
  providerOf,
  type FederationPreset,
  type FederationProvider,
} from "../federation/federation-provider";
import { isValidRegex, MAX_PATTERN_LENGTH } from "../jit/rule-matcher";
import { OutboundService } from "../outbound/outbound.service";
import {
  decodeCursor,
  enabledPatch,
  isUniqueViolation,
  type ListOptions,
  notFound,
  pageLimit,
  toggleStatus,
  toPage,
  type Page,
} from "./admin-support";

export interface SourceView {
  readonly id: string;
  readonly kind: string;
  readonly name: string;
  readonly enabled: boolean;
  /** `active` | `disabled` | `deleted` (borrado lógico). */
  readonly status: string;
  readonly deletedAt: string | null;
  readonly priority: number;
  readonly config: ConfigObject;
  readonly hasSecret: boolean;
  /** Política MFA del login federado (solo significativa en `oidc_federation`). */
  readonly federatedMfaPolicy: "trust_idp_amr" | "require_local_mfa";
  readonly createdAt: string;
}

export interface RuleView {
  readonly id: string;
  readonly effect: string;
  readonly field: string;
  readonly operator: string;
  readonly pattern: string;
  readonly priority: number;
  readonly enabled: boolean;
  readonly status: string;
  readonly deletedAt: string | null;
}

export interface CreateSourceInput {
  readonly kind: IdentitySourceKind;
  /** Plantilla de proveedor (`google` | `apple`): completa issuer, endpoints y scopes. */
  readonly preset?: FederationProvider | undefined;
  readonly name: string;
  readonly enabled?: boolean | undefined;
  readonly priority?: number | undefined;
  readonly config?: Record<string, unknown> | undefined;
  readonly secret?: string | undefined;
  readonly federatedMfaPolicy?: "trust_idp_amr" | "require_local_mfa" | undefined;
}

export interface UpdateSourceInput {
  readonly name?: string | undefined;
  readonly enabled?: boolean | undefined;
  readonly status?: "active" | "disabled" | undefined;
  readonly priority?: number | undefined;
  readonly config?: Record<string, unknown> | undefined;
  readonly secret?: string | undefined;
  readonly rotateSecret?: boolean | undefined;
  readonly federatedMfaPolicy?: "trust_idp_amr" | "require_local_mfa" | undefined;
}

export interface CreateRuleInput {
  readonly effect: "allow" | "deny";
  readonly field: "email" | "domain";
  readonly operator: "equals" | "suffix" | "glob" | "regex";
  readonly pattern: string;
  readonly priority?: number | undefined;
  readonly enabled?: boolean | undefined;
}

export type UpdateRuleInput = Partial<CreateRuleInput> & {
  readonly status?: "active" | "disabled" | undefined;
};

/** Copia profunda a JSON puro (descarta lo no serializable) para guardarla en una columna Json. */
function toJson(config: ConfigObject): Prisma.InputJsonObject {
  // JSON.parse devuelve `any`: el resultado es JSON puro por construcción.
  return JSON.parse(JSON.stringify(config)) as Prisma.InputJsonObject;
}

const MAX_CONFIG_BYTES = 8192;
const SECRET_LIKE = /secret|password|passwd|credential|private|api_?key/i;

const sourceView = (s: IdentitySource): SourceView => ({
  id: s.publicId,
  kind: s.kind,
  name: s.name,
  enabled: s.enabled,
  status: toggleStatus(s.enabled, s.deletedAt),
  deletedAt: s.deletedAt?.toISOString() ?? null,
  priority: s.priority,
  config: asConfig(s.config),
  hasSecret: s.secretCiphertext !== null,
  federatedMfaPolicy: s.federatedMfaPolicy,
  createdAt: s.createdAt.toISOString(),
});

const ruleView = (r: IdentitySourceRule): RuleView => ({
  id: r.publicId,
  effect: r.effect,
  field: r.field,
  operator: r.operator,
  pattern: r.pattern,
  priority: r.priority,
  enabled: r.enabled,
  status: toggleStatus(r.enabled, r.deletedAt),
  deletedAt: r.deletedAt?.toISOString() ?? null,
});

@Injectable()
export class AdminSourcesService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly clock: ClockService,
    private readonly audit: AuditService,
    private readonly secrets: SourceSecretService,
    private readonly outbound: OutboundService,
  ) {}

  private record(caller: AdminPrincipal, action: string, resource: string): Promise<void> {
    return this.audit.recordSafe({
      scope: `tenant:${caller.tenantPublicId}`,
      tenantId: caller.tenantId,
      actor: `user:${caller.userPublicId}`,
      action: `admin.identity-sources.${action}`,
      resource,
      outcome: "success",
    });
  }

  private async find(tenantId: string, publicId: string): Promise<IdentitySource> {
    const row = await this.prisma.identitySource.findFirst({
      where: { tenantId, publicId: publicId.slice(0, 64), deletedAt: null },
    });
    return row ?? notFound();
  }

  // ------------------------------------------------------------------ validación de config

  /** Campos inválidos de la config según el tipo de fuente (nombres, nunca valores). */
  private configProblems(
    kind: IdentitySourceKind,
    config: ConfigObject,
    hasSecret: boolean,
  ): string[] {
    const problems: string[] = [];
    if (JSON.stringify(config).length > MAX_CONFIG_BYTES) problems.push("config.size");
    for (const key of Object.keys(config))
      if (SECRET_LIKE.test(key)) problems.push(`config.${key}`);
    const url = (key: string, schemes: readonly string[]): void => {
      const raw = cfgString(config, key);
      if (raw === undefined) {
        problems.push(`config.${key}`);
        return;
      }
      try {
        const parsed = new URL(raw);
        if (!schemes.includes(parsed.protocol)) problems.push(`config.${key}`);
        else if (
          this.config.isProduction &&
          (parsed.protocol === "http:" || parsed.protocol === "ldap:")
        ) {
          if (!(parsed.protocol === "ldap:" && config.startTls === true))
            problems.push(`config.${key}`);
        }
        if (key !== "authorizationEndpoint") {
          this.outbound.assertHostAllowed(parsed.host);
          this.outbound.assertDestinationShape(parsed);
        }
      } catch {
        problems.push(`config.${key}`);
      }
    };
    switch (kind) {
      case "ldap":
        url("url", ["ldap:", "ldaps:"]);
        if (cfgString(config, "baseDn") === undefined) problems.push("config.baseDn");
        if (cfgString(config, "bindDn") !== undefined && !hasSecret) problems.push("secret");
        break;
      case "oidc_federation":
        url("authorizationEndpoint", ["https:", "http:"]);
        url("tokenEndpoint", ["https:", "http:"]);
        if (cfgString(config, "issuer") === undefined) problems.push("config.issuer");
        if (cfgString(config, "clientId") === undefined) problems.push("config.clientId");
        if (cfgString(config, "jwksUri") !== undefined) url("jwksUri", ["https:", "http:"]);
        else if (config.jwks === undefined) problems.push("config.jwks");
        problems.push(...providerConfigProblems(config, hasSecret));
        break;
      case "remote_verifier":
        url("url", ["https:", "http:"]);
        break;
      case "internal":
      case "trusted_issuer":
        break;
    }
    return problems;
  }

  /** La clave `.p8` de Apple debe ser una EC P-256 legible (se valida al guardarla, nunca se devuelve). */
  private assertSecretUsable(config: ConfigObject, secret: string | undefined): void {
    if (providerOf(config) === "apple" && secret !== undefined) {
      if (parseApplePrivateKey(secret) === undefined) {
        throw new PolicyViolationException("SOURCE_CONFIG", ["secret"]);
      }
    }
  }

  /** Plantillas de proveedor para la API y la pantalla (datos públicos, sin secretos). */
  presets(): readonly FederationPreset[] {
    return Object.values(FEDERATION_PRESETS);
  }

  private assertValidConfig(
    kind: IdentitySourceKind,
    config: ConfigObject,
    hasSecret: boolean,
  ): void {
    const problems = this.configProblems(kind, config, hasSecret);
    if (problems.length > 0) throw new PolicyViolationException("SOURCE_CONFIG", problems);
  }

  // ------------------------------------------------------------------ fuentes

  async list(tenantId: string, opts: ListOptions): Promise<Page<SourceView>> {
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.identitySource.findMany({
      where: {
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, sourceView);
  }

  async get(tenantId: string, publicId: string): Promise<SourceView> {
    return sourceView(await this.find(tenantId, publicId));
  }

  /** Devuelve la fuente y, solo si se generó una clave compartida, el secreto (una única vez). */
  async create(
    caller: AdminPrincipal,
    input: CreateSourceInput,
  ): Promise<{ source: SourceView; secret?: string }> {
    if (input.preset !== undefined && input.kind !== "oidc_federation") {
      throw new PolicyViolationException("SOURCE_CONFIG", ["kind"]);
    }
    const config =
      input.preset === undefined
        ? asConfig(input.config)
        : applyPreset(input.preset, asConfig(input.config));
    let secret = input.secret;
    let generated: string | undefined;
    if (secret === undefined && input.kind === "remote_verifier") {
      generated = randomToken(32);
      secret = generated;
    }
    this.assertValidConfig(input.kind, config, secret !== undefined);
    this.assertSecretUsable(config, secret);
    const id = randomUuid();
    try {
      const row = await this.prisma.identitySource.create({
        data: {
          id,
          tenantId: caller.tenantId,
          kind: input.kind,
          name: input.name,
          enabled: input.enabled ?? true,
          priority: input.priority ?? 100,
          config: toJson(config),
          ...(input.federatedMfaPolicy === undefined
            ? {}
            : { federatedMfaPolicy: input.federatedMfaPolicy }),
          secretCiphertext: secret === undefined ? null : this.secrets.seal(id, secret),
        },
      });
      await this.record(caller, "create", `identity-source:${row.publicId}`);
      if (config.linkByVerifiedEmail === true) {
        await this.record(caller, "link-by-email.enable", `identity-source:${row.publicId}`);
      }
      return { source: sourceView(row), ...(generated === undefined ? {} : { secret: generated }) };
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async update(
    caller: AdminPrincipal,
    publicId: string,
    input: UpdateSourceInput,
  ): Promise<{ source: SourceView; secret?: string }> {
    const row = await this.find(caller.tenantId, publicId);
    const config = input.config === undefined ? asConfig(row.config) : asConfig(input.config);
    let secret = input.secret;
    let generated: string | undefined;
    if (input.rotateSecret === true && row.kind === "remote_verifier") {
      generated = randomToken(32);
      secret = generated;
    }
    this.assertValidConfig(row.kind, config, secret !== undefined || row.secretCiphertext !== null);
    this.assertSecretUsable(config, secret);
    const wasLinking = asConfig(row.config).linkByVerifiedEmail === true;
    // Pasar a Apple sin entregar la clave .p8: el secreto guardado era de otra cosa.
    if (
      providerOf(config) === "apple" &&
      providerOf(asConfig(row.config)) !== "apple" &&
      secret === undefined
    ) {
      throw new PolicyViolationException("SOURCE_CONFIG", ["secret"]);
    }
    try {
      const updated = await this.prisma.identitySource.update({
        where: { id: row.id },
        data: {
          ...(input.name === undefined ? {} : { name: input.name }),
          ...enabledPatch(input),
          ...(input.priority === undefined ? {} : { priority: input.priority }),
          ...(input.config === undefined ? {} : { config: toJson(config) }),
          ...(input.federatedMfaPolicy === undefined
            ? {}
            : { federatedMfaPolicy: input.federatedMfaPolicy }),
          ...(secret === undefined ? {} : { secretCiphertext: this.secrets.seal(row.id, secret) }),
        },
      });
      await this.record(caller, "update", `identity-source:${updated.publicId}`);
      if (config.linkByVerifiedEmail === true && !wasLinking) {
        await this.record(caller, "link-by-email.enable", `identity-source:${updated.publicId}`);
      }
      return {
        source: sourceView(updated),
        ...(generated === undefined ? {} : { secret: generated }),
      };
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConflictException();
      throw e;
    }
  }

  async remove(caller: AdminPrincipal, publicId: string): Promise<void> {
    const row = await this.find(caller.tenantId, publicId);
    // Borrado lógico: la fuente y sus reglas quedan inhabilitadas y con `deletedAt`.
    const now = this.clock.nowDate();
    await this.prisma.$transaction(async (tx) => {
      await tx.identitySourceRule.updateMany({
        where: { identitySourceId: row.id, deletedAt: null },
        data: { enabled: false, deletedAt: now },
      });
      await tx.identitySource.update({
        where: { id: row.id },
        data: { enabled: false, deletedAt: now },
      });
    });
    await this.record(caller, "delete", `identity-source:${row.publicId}`);
  }

  // ------------------------------------------------------------------ rulesets JIT

  private assertValidRule(rule: Pick<CreateRuleInput, "operator" | "pattern">): void {
    const { operator, pattern } = rule;
    const bad =
      pattern.trim() === "" ||
      pattern.length > MAX_PATTERN_LENGTH ||
      (operator === "regex" && !isValidRegex(pattern));
    if (bad) throw new PolicyViolationException("RULE_PATTERN", ["pattern"]);
  }

  async listRules(
    tenantId: string,
    sourcePublicId: string,
    opts: ListOptions,
  ): Promise<Page<RuleView>> {
    const source = await this.find(tenantId, sourcePublicId);
    const limit = pageLimit(opts.limit);
    const after = decodeCursor(opts.cursor);
    const rows = await this.prisma.identitySourceRule.findMany({
      where: {
        identitySourceId: source.id,
        tenantId,
        ...(opts.includeDeleted === true ? {} : { deletedAt: null }),
        ...(after === undefined ? {} : { id: { gt: after } }),
      },
      orderBy: { id: "asc" },
      take: limit + 1,
    });
    return toPage(rows, limit, ruleView);
  }

  async createRule(
    caller: AdminPrincipal,
    sourcePublicId: string,
    input: CreateRuleInput,
  ): Promise<RuleView> {
    const source = await this.find(caller.tenantId, sourcePublicId);
    this.assertValidRule(input);
    const row = await this.prisma.identitySourceRule.create({
      data: {
        tenantId: caller.tenantId,
        identitySourceId: source.id,
        effect: input.effect,
        field: input.field,
        operator: input.operator,
        pattern: input.pattern,
        priority: input.priority ?? 100,
        enabled: input.enabled ?? true,
      },
    });
    await this.record(caller, "rules.create", `identity-source:${source.publicId}`);
    return ruleView(row);
  }

  private async findRule(tenantId: string, source: IdentitySource, rulePublicId: string) {
    const row = await this.prisma.identitySourceRule.findFirst({
      where: {
        publicId: rulePublicId.slice(0, 64),
        identitySourceId: source.id,
        tenantId,
        deletedAt: null,
      },
    });
    return row ?? notFound();
  }

  async updateRule(
    caller: AdminPrincipal,
    sourcePublicId: string,
    rulePublicId: string,
    input: UpdateRuleInput,
  ): Promise<RuleView> {
    const source = await this.find(caller.tenantId, sourcePublicId);
    const rule = await this.findRule(caller.tenantId, source, rulePublicId);
    this.assertValidRule({
      operator: input.operator ?? rule.operator,
      pattern: input.pattern ?? rule.pattern,
    });
    const row = await this.prisma.identitySourceRule.update({
      where: { id: rule.id },
      data: {
        ...(input.effect === undefined ? {} : { effect: input.effect }),
        ...(input.field === undefined ? {} : { field: input.field }),
        ...(input.operator === undefined ? {} : { operator: input.operator }),
        ...(input.pattern === undefined ? {} : { pattern: input.pattern }),
        ...(input.priority === undefined ? {} : { priority: input.priority }),
        ...enabledPatch(input),
      },
    });
    await this.record(caller, "rules.update", `identity-source:${source.publicId}`);
    return ruleView(row);
  }

  async deleteRule(
    caller: AdminPrincipal,
    sourcePublicId: string,
    rulePublicId: string,
  ): Promise<void> {
    const source = await this.find(caller.tenantId, sourcePublicId);
    const rule = await this.findRule(caller.tenantId, source, rulePublicId);
    await this.prisma.identitySourceRule.update({
      where: { id: rule.id },
      data: { enabled: false, deletedAt: this.clock.nowDate() },
    });
    await this.record(caller, "rules.delete", `identity-source:${source.publicId}`);
  }
}
