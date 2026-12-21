import { hashPassword } from "@josepanz/guardian-core";
import { FakePrisma } from "../../../test/support/fake-prisma";
import { FakeClock } from "../../../test/support/harness";
import { makeLoginPolicy } from "../../../test/support/policy";
import { testConfig } from "../../../test/support/test-env";
import { InternalIdentitySource } from "./internal-identity.source";
import { WebhookEventsService } from "../webhooks/webhook-events.service";

describe("InternalIdentitySource", () => {
  const PASSWORD = "una contraseña larga y única";
  async function setup() {
    const prisma = new FakePrisma();
    const clock = new FakeClock();
    const config = testConfig({
      LOGIN_MAX_FAILED_ATTEMPTS: "3",
      LOGIN_LOCKOUT_SECONDS: "10",
      LOGIN_LOCKOUT_MAX_SECONDS: "40",
    });
    const tenant = await prisma.tenant.create({ data: { slug: "demo", name: "Demo" } });
    const user = await prisma.user.create({
      data: { tenantId: tenant.id, email: "ana@example.com" },
    });
    await prisma.userCredential.create({
      data: { userId: user.id, passwordHash: await hashPassword(PASSWORD) },
    });
    const source = new InternalIdentitySource(
      config,
      prisma.asPrisma(),
      clock,
      makeLoginPolicy(prisma, config, clock).policy,
      new WebhookEventsService(prisma.asPrisma(), clock),
    );
    return { prisma, clock, source, tenantId: String(tenant.id), user };
  }

  it("autentica con email en cualquier capitalización y resetea los fallos", async () => {
    const s = await setup();
    const res = await s.source.authenticate({
      tenantId: s.tenantId,
      email: " ANA@example.com ",
      password: PASSWORD,
    });
    expect(res.ok).toBe(true);
    expect(s.user.failedLoginCount).toBe(0);
  });

  it("usuario inexistente, clave mala o demasiado larga devuelven el mismo resultado", async () => {
    const s = await setup();
    for (const [email, password] of [
      ["nadie@example.com", PASSWORD],
      ["ana@example.com", "x".repeat(20)],
      ["ana@example.com", "x".repeat(5000)],
    ] as const) {
      expect(await s.source.authenticate({ tenantId: s.tenantId, email, password })).toEqual({
        ok: false,
      });
    }
  });

  it("backoff exponencial con tope tras los fallos configurados", async () => {
    const s = await setup();
    const fail = () =>
      s.source.authenticate({
        tenantId: s.tenantId,
        email: "ana@example.com",
        password: "mala-clave-123",
      });
    const lockedFor = () =>
      s.user.lockedUntil instanceof Date
        ? (s.user.lockedUntil.getTime() - s.clock.nowDate().getTime()) / 1000
        : 0;
    await fail();
    await fail();
    expect(lockedFor()).toBe(0);
    await fail(); // 3er fallo: 10 s
    expect(lockedFor()).toBe(10);
    s.clock.advanceSeconds(11);
    await fail(); // 4to: 20 s
    expect(lockedFor()).toBe(20);
    s.clock.advanceSeconds(21);
    await fail(); // 5to: 40 s (tope)
    s.clock.advanceSeconds(41);
    await fail(); // 6to: seguiría en 40 s por el tope
    expect(lockedFor()).toBe(40);
    // bloqueada: ni la clave correcta entra
    expect(
      await s.source.authenticate({
        tenantId: s.tenantId,
        email: "ana@example.com",
        password: PASSWORD,
      }),
    ).toEqual({ ok: false });
  });

  it("al bloquearse emite user.locked una vez por transición (outbox)", async () => {
    const s = await setup();
    await s.prisma.webhookEndpoint.create({
      data: {
        tenantId: s.tenantId,
        endpointId: "wh_lock",
        name: "Bloqueos",
        url: "https://hooks.example.com/in",
        events: ["user.locked"],
      },
    });
    const fail = () =>
      s.source.authenticate({
        tenantId: s.tenantId,
        email: "ana@example.com",
        password: "mala-clave-123",
      });
    await fail();
    await fail();
    expect(s.prisma.webhookEvent.rows).toHaveLength(0);
    await fail(); // 3.er fallo: bloqueo
    expect(s.prisma.webhookEvent.rows).toHaveLength(1);
    expect(s.prisma.webhookEvent.rows[0]).toMatchObject({ type: "user.locked" });
    expect(s.prisma.webhookEvent.rows[0]?.payload).toMatchObject({
      id: s.user.publicId,
      lockedUntil: new Date(s.clock.nowDate().getTime() + 10_000).toISOString(),
    });
    await fail(); // bloqueada: no cuenta como intento ni emite
    expect(s.prisma.webhookEvent.rows).toHaveLength(1);
  });

  it("una cuenta deshabilitada no entra aunque la clave sea correcta", async () => {
    const s = await setup();
    s.user.status = "disabled";
    expect(
      await s.source.authenticate({
        tenantId: s.tenantId,
        email: "ana@example.com",
        password: PASSWORD,
      }),
    ).toEqual({ ok: false });
  });
});
