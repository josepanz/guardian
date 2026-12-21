// Rehash transparente: si los parámetros de Argon2id cambiaron (`needsRehash`), el login correcto
// reemplaza el hash sin que la persona note nada; con el hash vigente no se reescribe.
import * as core from "@josepanz/guardian-core";
import type * as CoreModule from "@josepanz/guardian-core";
import { FakePrisma } from "../../../test/support/fake-prisma";
import { FakeClock } from "../../../test/support/harness";
import { makeLoginPolicy } from "../../../test/support/policy";
import { testConfig } from "../../../test/support/test-env";
import { InternalIdentitySource } from "./internal-identity.source";
import { WebhookEventsService } from "../webhooks/webhook-events.service";

vi.mock("@josepanz/guardian-core", async () => {
  const actual = await vi.importActual<typeof CoreModule>("@josepanz/guardian-core");
  return { ...actual, needsRehash: vi.fn(() => false) };
});

describe("InternalIdentitySource: rehash y vencimiento", () => {
  const PASSWORD = "una contraseña larga y única";
  async function setup(env: Record<string, string> = {}) {
    const prisma = new FakePrisma();
    const clock = new FakeClock();
    const tenant = await prisma.tenant.create({ data: { slug: "demo", name: "Demo" } });
    const user = await prisma.user.create({
      data: { tenantId: tenant.id, email: "ana@example.com" },
    });
    const original = await core.hashPassword(PASSWORD);
    await prisma.userCredential.create({ data: { userId: user.id, passwordHash: original } });
    const config = testConfig(env);
    const source = new InternalIdentitySource(
      config,
      prisma.asPrisma(),
      clock,
      makeLoginPolicy(prisma, config, clock).policy,
      new WebhookEventsService(prisma.asPrisma(), clock),
    );
    const credential = prisma.userCredential.rows[0];
    return { prisma, clock, source, tenantId: String(tenant.id), original, credential };
  }
  const login = (s: Awaited<ReturnType<typeof setup>>) =>
    s.source.authenticate({ tenantId: s.tenantId, email: "ana@example.com", password: PASSWORD });

  it("con parámetros vigentes no reescribe el hash", async () => {
    const s = await setup();
    vi.mocked(core.needsRehash).mockReturnValue(false);
    expect((await login(s)).ok).toBe(true);
    expect(s.credential?.passwordHash).toBe(s.original);
  });

  it("con parámetros viejos reemplaza el hash por uno nuevo que sigue verificando", async () => {
    const s = await setup();
    vi.mocked(core.needsRehash).mockReturnValue(true);
    s.clock.advanceSeconds(60);
    expect((await login(s)).ok).toBe(true);
    const updated = String(s.credential?.passwordHash);
    expect(updated).not.toBe(s.original);
    expect(await core.verifyPassword(updated, PASSWORD)).toBe(true);
    expect(s.credential?.passwordChangedAt).not.toEqual(s.clock.nowDate()); // no renueva la edad
  });

  it("mustChange bloquea el login sin sumar fallos de cuenta", async () => {
    const s = await setup();
    if (s.credential !== undefined) s.credential.mustChange = true;
    expect(await login(s)).toEqual({ ok: false });
    expect(s.prisma.user.rows[0]?.failedLoginCount).toBe(0);
  });
});
