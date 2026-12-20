// Precedencia base -> entorno, caché con TTL e invalidación en el cambio, y que el login use la
// política guardada (sobre el FakePrisma; el trigger y Redis reales los cubre la integración).
import { hashPassword } from "@josepanz/guardian-core";
import type { AdminPrincipal } from "../../common/auth/principal";
import { FakePrisma } from "../../../test/support/fake-prisma";
import { FakeClock } from "../../../test/support/harness";
import { makeLoginPolicy } from "../../../test/support/policy";
import { testConfig } from "../../../test/support/test-env";
import { CONFIG_CACHE_TTL_SECONDS } from "../platform-settings/config-cache.service";
import { InternalIdentitySource } from "../identity/internal-identity.source";
import { WebhookEventsService } from "../webhooks/webhook-events.service";

const config = testConfig({
  LOGIN_MAX_FAILED_ATTEMPTS: "5",
  LOGIN_LOCKOUT_SECONDS: "30",
  LOGIN_LOCKOUT_MAX_SECONDS: "3600",
  LOGIN_IP_MAX_FAILED_ATTEMPTS: "20",
});

async function setup() {
  const prisma = new FakePrisma();
  const clock = new FakeClock();
  const tenant = await prisma.tenant.create({ data: { slug: "demo", name: "Demo" } });
  const parts = makeLoginPolicy(prisma, config, clock);
  const admin = {
    tenantId: String(tenant.id),
    tenantPublicId: String(tenant.publicId),
    userPublicId: "u1",
  } as AdminPrincipal;
  return { prisma, clock, tenant, admin, ...parts };
}

describe("LoginPolicyService", () => {
  it("sin nada en base rige el entorno", async () => {
    const s = await setup();
    expect(await s.policy.effectiveForTenant(String(s.tenant.id))).toEqual({
      maxFailedAttempts: 5,
      lockoutSeconds: 30,
      lockoutMaxSeconds: 3600,
    });
    expect((await s.policy.effectiveIp()).ipMaxFailedAttempts).toBe(20);
  });

  it("la base manda sobre el entorno, campo a campo, y el PUT invalida la caché", async () => {
    const s = await setup();
    const id = String(s.tenant.id);
    expect((await s.policy.effectiveForTenant(id)).maxFailedAttempts).toBe(5); // llena la caché
    await s.policy.putTenant(s.admin, { maxFailedAttempts: 8, lockoutSeconds: 10 });
    expect(await s.policy.effectiveForTenant(id)).toEqual({
      maxFailedAttempts: 8,
      lockoutSeconds: 10,
      lockoutMaxSeconds: 3600, // sin valor en base: entorno
    });
    const view = await s.policy.viewTenant(id);
    expect(view.configured).toEqual({ maxFailedAttempts: 8, lockoutSeconds: 10 });
    expect(view.defaults.maxFailedAttempts).toBe(5);
    // PUT vacío: vuelve todo al entorno
    await s.policy.putTenant(s.admin, {});
    expect((await s.policy.effectiveForTenant(id)).maxFailedAttempts).toBe(5);
  });

  it("un cambio hecho por otra vía (otra réplica) se ve al vencer el TTL; el PUT lo ve al instante", async () => {
    const s = await setup();
    const id = String(s.tenant.id);
    await s.policy.effectiveForTenant(id);
    // Escritura directa en base, sin invalidar: simula otra réplica sin Redis compartido.
    s.tenant.settings = { loginPolicy: { maxFailedAttempts: 12 } };
    expect((await s.policy.effectiveForTenant(id)).maxFailedAttempts).toBe(5); // aún cacheado
    s.clock.advanceSeconds(CONFIG_CACHE_TTL_SECONDS + 1);
    expect((await s.policy.effectiveForTenant(id)).maxFailedAttempts).toBe(12);
  });

  it("rechaza con 422 y razones cerradas lo fuera de rango o con tope menor que la base", async () => {
    const s = await setup();
    await expect(s.policy.putTenant(s.admin, { maxFailedAttempts: 2 })).rejects.toMatchObject({
      code: "LOGIN_POLICY_INVALID",
      reasons: ["OUT_OF_RANGE:maxFailedAttempts"],
    });
    await expect(
      s.policy.putTenant(s.admin, { lockoutSeconds: 600, lockoutMaxSeconds: 60 }),
    ).rejects.toMatchObject({ reasons: ["MAX_BELOW_BASE:lockoutMaxSeconds"] });
    await expect(s.policy.putPlatform(s.admin, { ipMaxFailedAttempts: 2 })).rejects.toMatchObject({
      status: 422,
    });
    expect(s.tenant.settings).toBeNull(); // nada se guardó
  });

  it("la política de plataforma (IP) se guarda en platform_setting y se invalida en el cambio", async () => {
    const s = await setup();
    expect((await s.policy.effectiveIp()).ipLockoutSeconds).toBe(60);
    await s.policy.putPlatform(s.admin, { ipLockoutSeconds: 120, ipLockoutMaxSeconds: 600 });
    const ip = await s.policy.effectiveIp();
    expect(ip).toMatchObject({ ipLockoutSeconds: 120, ipLockoutMaxSeconds: 600 });
    expect(ip.ipWindowSeconds).toBe(config.login.ipWindowSeconds); // la ventana solo sale del entorno
    expect(s.prisma.platformSetting.rows).toHaveLength(1);
  });

  it("los cambios de política no pisan otras secciones de settings", async () => {
    const s = await setup();
    s.tenant.settings = { mfa: { mode: "required" }, auth: { passkeyLogin: true } };
    await s.policy.putTenant(s.admin, { maxFailedAttempts: 7 });
    expect(s.tenant.settings).toEqual({
      mfa: { mode: "required" },
      auth: { passkeyLogin: true },
      loginPolicy: { maxFailedAttempts: 7 },
    });
  });

  it("el login usa la política del tenant: con 3 intentos se bloquea al 3.º fallo", async () => {
    const s = await setup();
    const user = await s.prisma.user.create({
      data: { tenantId: s.tenant.id, email: "ana@example.com" },
    });
    await s.prisma.userCredential.create({
      data: { userId: user.id, passwordHash: await hashPassword("una contraseña larga y única") },
    });
    const source = new InternalIdentitySource(
      config,
      s.prisma.asPrisma(),
      s.clock,
      s.policy,
      new WebhookEventsService(s.prisma.asPrisma(), s.clock),
    );
    await s.policy.putTenant(s.admin, { maxFailedAttempts: 3, lockoutSeconds: 10 });
    const fail = () =>
      source.authenticate({
        tenantId: String(s.tenant.id),
        email: "ana@example.com",
        password: "mala-clave-123",
      });
    await fail();
    await fail();
    expect(user.lockedUntil ?? null).toBeNull();
    await fail();
    expect(user.lockedUntil).toBeInstanceOf(Date); // con el entorno (5) aún no estaría bloqueada
  });
});
