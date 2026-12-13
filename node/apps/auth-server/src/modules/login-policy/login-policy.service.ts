// Política de login efectiva. Patrón: configuración en capas — base de datos sobre variables de
// entorno, con caché corta e invalidación en el cambio. Dos alcances: por tenant (`Tenant.settings
// .loginPolicy`: intentos y backoff de la cuenta) y de plataforma (`platform_setting` clave
// `login.ip-policy`: backoff por IP). Todo valor pasa por los mismos rangos del `env.schema`;
// lo guardado que no valide se ignora y rige el entorno (fallo cerrado hacia lo configurado).
import { Inject, Injectable } from "@nestjs/common";
import type { Prisma } from "@prisma/client";
import type { AdminPrincipal } from "../../common/auth/principal";
import { PolicyViolationException } from "../../common/http/problem.exceptions";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { PrismaService } from "../../core/prisma/prisma.service";
import { AuditService } from "../audit/audit.service";
import { ConfigCacheService } from "../platform-settings/config-cache.service";
import { PlatformSettingsService } from "../platform-settings/platform-settings.service";
import { settingsSection, updateTenantSettings } from "../tenants/tenant-settings";
import {
  IP_POLICY_KEYS,
  type IpLoginPolicy,
  type IpPolicyKey,
  TENANT_POLICY_KEYS,
  type TenantLoginPolicy,
  type TenantPolicyKey,
  mergePolicy,
  parseStoredPolicy,
  validatePolicy,
} from "./login-policy";

export const IP_POLICY_SETTING_KEY = "login.ip-policy";

export interface PolicyView<K extends string> {
  /** Lo guardado en base (solo los campos definidos). */
  readonly configured: Readonly<Partial<Record<K, number>>>;
  /** Lo que rige hoy: base y, si falta el campo, entorno. */
  readonly effective: Readonly<Record<K, number>>;
  /** Valores de entorno (el piso cuando no hay nada en base). */
  readonly defaults: Readonly<Record<K, number>>;
}

@Injectable()
export class LoginPolicyService {
  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly prisma: PrismaService,
    private readonly cache: ConfigCacheService,
    private readonly platform: PlatformSettingsService,
    private readonly audit: AuditService,
  ) {}

  private envTenant(): TenantLoginPolicy {
    const l = this.config.login;
    return {
      maxFailedAttempts: l.maxFailedAttempts,
      lockoutSeconds: l.lockoutSeconds,
      lockoutMaxSeconds: l.lockoutMaxSeconds,
    };
  }

  private envIp(): IpLoginPolicy {
    const l = this.config.login;
    return {
      ipMaxFailedAttempts: l.ipMaxFailedAttempts,
      ipLockoutSeconds: l.ipLockoutSeconds,
      ipLockoutMaxSeconds: l.ipLockoutMaxSeconds,
    };
  }

  private static tenantKey(tenantId: string): string {
    return `login-policy:tenant:${tenantId}`;
  }

  private async storedTenant(tenantId: string) {
    const key = LoginPolicyService.tenantKey(tenantId);
    const cached = await this.cache.get(key);
    if (cached.hit) return parseStoredPolicy(TENANT_POLICY_KEYS, cached.value);
    const row = await this.prisma.tenant.findFirst({ where: { id: tenantId } });
    const stored = parseStoredPolicy(
      TENANT_POLICY_KEYS,
      settingsSection(row?.settings, "loginPolicy"),
    );
    await this.cache.set(key, stored);
    return stored;
  }

  private async storedIp() {
    return parseStoredPolicy(IP_POLICY_KEYS, await this.platform.get(IP_POLICY_SETTING_KEY));
  }

  // ------------------------------------------------------------ lectura (camino de login)

  async effectiveForTenant(tenantId: string): Promise<TenantLoginPolicy> {
    return mergePolicy(TENANT_POLICY_KEYS, await this.storedTenant(tenantId), this.envTenant());
  }

  /** Política por IP vigente más la ventana (esta solo sale del entorno). */
  async effectiveIp(): Promise<IpLoginPolicy & { readonly ipWindowSeconds: number }> {
    return {
      ...mergePolicy(IP_POLICY_KEYS, await this.storedIp(), this.envIp()),
      ipWindowSeconds: this.config.login.ipWindowSeconds,
    };
  }

  // ------------------------------------------------------------ API de administración

  async viewTenant(tenantId: string): Promise<PolicyView<TenantPolicyKey>> {
    const configured = await this.storedTenant(tenantId);
    return {
      configured,
      effective: mergePolicy(TENANT_POLICY_KEYS, configured, this.envTenant()),
      defaults: this.envTenant(),
    };
  }

  async viewPlatform(): Promise<PolicyView<IpPolicyKey>> {
    const configured = await this.storedIp();
    return {
      configured,
      effective: mergePolicy(IP_POLICY_KEYS, configured, this.envIp()),
      defaults: this.envIp(),
    };
  }

  /** Reemplaza la política del tenant. Un campo ausente vuelve al valor de entorno. */
  async putTenant(
    admin: AdminPrincipal,
    input: Readonly<Record<string, unknown>>,
  ): Promise<PolicyView<TenantPolicyKey>> {
    const reasons = validatePolicy(TENANT_POLICY_KEYS, input, this.envTenant(), [
      "lockoutSeconds",
      "lockoutMaxSeconds",
    ]);
    if (reasons.length > 0) throw new PolicyViolationException("LOGIN_POLICY_INVALID", reasons);
    const doc = parseStoredPolicy(TENANT_POLICY_KEYS, input);
    await updateTenantSettings(this.prisma, admin.tenantId, (current) => ({
      ...(current as Prisma.InputJsonObject),
      loginPolicy: { ...doc },
    }));
    await this.cache.invalidate(LoginPolicyService.tenantKey(admin.tenantId));
    await this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: "admin.login-policy.update",
      resource: `tenant:${admin.tenantPublicId}`,
      outcome: "success",
    });
    return this.viewTenant(admin.tenantId);
  }

  async putPlatform(
    admin: AdminPrincipal,
    input: Readonly<Record<string, unknown>>,
  ): Promise<PolicyView<IpPolicyKey>> {
    const reasons = validatePolicy(IP_POLICY_KEYS, input, this.envIp(), [
      "ipLockoutSeconds",
      "ipLockoutMaxSeconds",
    ]);
    if (reasons.length > 0) throw new PolicyViolationException("LOGIN_POLICY_INVALID", reasons);
    await this.platform.put(IP_POLICY_SETTING_KEY, { ...parseStoredPolicy(IP_POLICY_KEYS, input) });
    await this.audit.recordSafe({
      scope: `tenant:${admin.tenantPublicId}`,
      tenantId: admin.tenantId,
      actor: `user:${admin.userPublicId}`,
      action: "admin.platform.login-policy.update",
      resource: "platform:login-policy",
      outcome: "success",
    });
    return this.viewPlatform();
  }
}
