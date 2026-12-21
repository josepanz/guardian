// Evento `session.revoked` (20a): todo camino de revocación pasa por SessionService y deja el evento
// en el outbox con ids públicos y motivo cerrado; una sesión ya revocada no vuelve a emitirlo.
import { FakePrisma } from "../../../test/support/fake-prisma";
import { FakeClock } from "../../../test/support/harness";
import { WebhookEventsService } from "../webhooks/webhook-events.service";
import { SessionService } from "./session.service";

async function setup(subscribed = true) {
  const prisma = new FakePrisma();
  const clock = new FakeClock();
  const tenant = await prisma.tenant.create({ data: { slug: "demo", name: "Demo" } });
  const tenantId = String(tenant.id);
  if (subscribed) {
    await prisma.webhookEndpoint.create({
      data: { tenantId, events: ["session.revoked"], status: "active", deletedAt: null },
    });
  }
  const user = await prisma.user.create({ data: { tenantId, email: "ana@example.com" } });
  const client = await prisma.client.create({ data: { tenantId, clientId: "app-1" } });
  const svc = new SessionService(
    prisma.asPrisma(),
    clock,
    new WebhookEventsService(prisma.asPrisma(), clock),
  );
  const mk = (clientId: string | null = String(client.id)) =>
    prisma.session.create({
      data: {
        tenantId,
        userId: user.id,
        clientId,
        expiresAt: new Date(clock.nowDate().getTime() + 3_600_000),
      },
    });
  const events = () =>
    prisma.webhookEvent.rows.filter((e) => e.type === "session.revoked") as {
      subject: string;
      payload: Record<string, unknown>;
    }[];
  return { prisma, clock, svc, mk, events, user, tenantId };
}

describe("SessionService: session.revoked", () => {
  it("revoke emite un evento con ids públicos, clientId del protocolo y motivo", async () => {
    const s = await setup();
    const row = await s.mk();
    await s.svc.revoke(String(row.id), "logout");
    expect(s.events()).toHaveLength(1);
    const [e] = s.events();
    expect(e?.subject).toBe(s.user.publicId);
    expect(e?.payload).toEqual({
      sessionId: row.publicId,
      userId: s.user.publicId,
      clientId: "app-1",
      reason: "logout",
      at: s.clock.nowDate().toISOString(),
    });
    expect(JSON.stringify(e?.payload)).not.toContain(String(row.id));
  });

  it("una sesión sin cliente no lleva clientId", async () => {
    const s = await setup();
    const row = await s.mk(null);
    await s.svc.revoke(String(row.id), "user");
    expect(s.events()[0]?.payload).not.toHaveProperty("clientId");
  });

  it("revocar de nuevo una sesión ya revocada no emite otro evento", async () => {
    const s = await setup();
    const row = await s.mk();
    await s.svc.revoke(String(row.id), "user");
    await s.svc.revoke(String(row.id), "admin");
    expect(s.events()).toHaveLength(1);
  });

  it("revokeOthersForUser emite una por sesión revocada y deja la actual", async () => {
    const s = await setup();
    const keep = await s.mk();
    await s.mk();
    await s.mk();
    expect(await s.svc.revokeOthersForUser(String(s.user.id), String(keep.publicId), "user")).toBe(
      2,
    );
    expect(s.events()).toHaveLength(2);
    expect(s.events().every((e) => e.payload.sessionId !== keep.publicId)).toBe(true);
    expect(s.events().every((e) => e.payload.reason === "user")).toBe(true);
  });

  it("revokeAllForUser emite una por cada sesión viva con el motivo recibido", async () => {
    const s = await setup();
    await s.mk();
    await s.mk();
    expect(await s.svc.revokeAllForUser(String(s.user.id), "password_changed")).toBe(2);
    expect(s.events().map((e) => e.payload.reason)).toEqual([
      "password_changed",
      "password_changed",
    ]);
  });

  it("sin endpoints suscriptos no escribe nada en el outbox", async () => {
    const s = await setup(false);
    const row = await s.mk();
    await s.svc.revoke(String(row.id), "user");
    expect(s.events()).toHaveLength(0);
  });
});
