// Fuentes de proveedores: base y entorno. En producción un canal sin ninguna fuente impide el
// arranque (fallo cerrado, igual que antes); con proveedores en base el arranque sigue; y si la
// base los desactiva después, no se envía por `console` (se devuelve `false`).
import { Logger } from "@nestjs/common";
import { KeyRingService } from "../../core/crypto/key-ring.service";
import { RedisService } from "../../core/redis/redis.service";
import { FakePrisma } from "../../../test/support/fake-prisma";
import { FakeClock } from "../../../test/support/harness";
import { testConfig } from "../../../test/support/test-env";
import { ConfigCacheService } from "../platform-settings/config-cache.service";
import { ConsoleNotificationAdapter } from "./console-notification.adapter";
import { DbProviderChains } from "./db-provider-chains.service";
import { NotificationService } from "./notification.service";
import { NotificationConfigError } from "./provider-registry";
import { ProviderSecretService } from "./provider-secret.service";

const PROD = {
  NODE_ENV: "production",
  ISSUER_URL: "https://auth.example.com",
  LOGIN_UI_URL: "https://login.example.com",
  MASTER_KEY_PROVIDER: "env",
  MASTER_KEY_ALLOW_ENV_IN_PRODUCTION: "true",
};

async function setup(env: Record<string, string>) {
  const config = testConfig(env);
  const prisma = new FakePrisma();
  const clock = new FakeClock();
  const keys = new KeyRingService(config);
  await keys.onModuleInit();
  const secrets = new ProviderSecretService(keys, clock);
  const cache = new ConfigCacheService(new RedisService(config), clock);
  const db = new DbProviderChains(config, prisma.asPrisma(), cache, secrets);
  const svc = new NotificationService(
    config,
    prisma.asPrisma(),
    new ConsoleNotificationAdapter(),
    db,
  );
  const addSmtp = async (publicId: string): Promise<void> => {
    await prisma.notificationProvider.create({
      data: {
        publicId,
        channel: "email",
        type: "smtp",
        name: "correo",
        settings: { host: "smtp.example.com", from: "a@example.com" },
        secretBlock: null,
      },
    });
  };
  const addSms = async (publicId: string): Promise<void> => {
    await prisma.notificationProvider.create({
      data: {
        publicId,
        channel: "sms",
        type: "aws-sns",
        name: "sms",
        settings: { region: "us-east-1" },
        secretBlock: null,
      },
    });
  };
  return { svc, db, prisma, addSmtp, addSms };
}

describe("NotificationService: proveedores de base y de entorno", () => {
  it("en producción sin proveedores de entorno ni de base el arranque falla (fallo cerrado)", async () => {
    const s = await setup(PROD);
    await expect(s.svc.onApplicationBootstrap()).rejects.toThrow(NotificationConfigError);
    s.svc.onModuleDestroy();
    s.db.onModuleDestroy();
  });

  it("en producción los proveedores de la base cubren la falta de los de entorno", async () => {
    const s = await setup(PROD);
    await s.addSms("p1");
    await s.addSmtp("p2");
    await expect(s.svc.onApplicationBootstrap()).resolves.toBeUndefined();
    s.svc.onModuleDestroy();
    s.db.onModuleDestroy();
  });

  it("si la base desactiva todo tras el arranque, no se cae a console: no se entrega", async () => {
    const s = await setup(PROD);
    await s.addSms("p1");
    await s.addSmtp("p2");
    await s.svc.onApplicationBootstrap();
    for (const row of s.prisma.notificationProvider.rows) row.status = "disabled";
    await s.svc.invalidateProviders("email");
    const delivered = await s.svc.deliver({
      channel: "email",
      to: "ana@example.com",
      template: "password-changed",
      tenantSlug: "demo",
      vars: {},
    });
    expect(delivered).toBe(false);
    s.svc.onModuleDestroy();
    s.db.onModuleDestroy();
  });

  it("un proveedor con el bloque de secreto corrupto se omite (fallo cerrado) y no tumba la cadena", async () => {
    const s = await setup({ NODE_ENV: "test" });
    await s.prisma.notificationProvider.create({
      data: {
        publicId: "p1",
        channel: "sms",
        type: "twilio",
        name: "roto",
        settings: { accountSid: "AC1", from: "+15550100" },
        secretBlock: "gkb1.basura.basura.basura",
      },
    });
    const status = (await s.svc.providerStatus()).find((c) => c.channel === "sms");
    expect(status).toMatchObject({ source: "environment" });
    expect(status?.providers.map((p) => p.name)).toEqual(["console"]);
    s.svc.onModuleDestroy();
    s.db.onModuleDestroy();
  });

  describe("NOTIFY_SMS_PROVIDERS=none (canal apagado a propósito)", () => {
    const SMTP_ENV = {
      NOTIFY_EMAIL_PROVIDERS: "smtp",
      SMTP_HOST: "127.0.0.1",
      NOTIFY_EMAIL_FROM: "guardian@example.com",
    };

    it("en producción arranca sin proveedor de sms (solo el email es obligatorio)", async () => {
      const s = await setup({ ...PROD, ...SMTP_ENV, NOTIFY_SMS_PROVIDERS: "none" });
      await expect(s.svc.onApplicationBootstrap()).resolves.toBeUndefined();
      expect(s.svc.isChannelEnabled("sms")).toBe(false);
      expect(s.svc.isChannelEnabled("email")).toBe(true);
      s.svc.onModuleDestroy();
      s.db.onModuleDestroy();
    });

    it("el email sigue siendo obligatorio en producción", async () => {
      const s = await setup({ ...PROD, NOTIFY_SMS_PROVIDERS: "none" });
      await expect(s.svc.onApplicationBootstrap()).rejects.toThrow(NotificationConfigError);
      s.svc.onModuleDestroy();
      s.db.onModuleDestroy();
    });

    it("none gana sobre la base: avisa, no entrega por sms ni siquiera con filas activas", async () => {
      const s = await setup({ ...PROD, ...SMTP_ENV, NOTIFY_SMS_PROVIDERS: "none" });
      await s.addSms("p1");
      const warn = vi.spyOn(Logger.prototype, "warn").mockImplementation(() => undefined);
      await s.svc.onApplicationBootstrap();
      expect(warn).toHaveBeenCalledWith(expect.stringContaining("se IGNORAN"));
      warn.mockRestore();
      const delivered = await s.svc.deliver({
        channel: "sms",
        to: "+595981000000",
        template: "otp",
        tenantSlug: "demo",
        vars: { code: "123456" },
      });
      expect(delivered).toBe(false);
      const status = (await s.svc.providerStatus()).find((c) => c.channel === "sms");
      expect(status?.providers).toEqual([]);
      s.svc.onModuleDestroy();
      s.db.onModuleDestroy();
    });

    it("en desarrollo tampoco cae a console para sms", async () => {
      const s = await setup({ NOTIFY_SMS_PROVIDERS: "none" });
      const status = (await s.svc.providerStatus()).find((c) => c.channel === "sms");
      expect(status?.providers).toEqual([]);
      s.svc.onModuleDestroy();
      s.db.onModuleDestroy();
    });
  });
});
