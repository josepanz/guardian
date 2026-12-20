import { FakePrisma } from "../../../test/support/fake-prisma";
import { FakeClock } from "../../../test/support/harness";
import { WebhookEventsService } from "./webhook-events.service";

describe("WebhookEventsService", () => {
  async function setup() {
    const prisma = new FakePrisma();
    const clock = new FakeClock();
    const tenant = await prisma.tenant.create({ data: { slug: "demo", name: "Demo" } });
    const events = new WebhookEventsService(prisma.asPrisma(), clock);
    return { prisma, events, tenantId: String(tenant.id) };
  }
  const endpoint = (tenantId: string, over: Record<string, unknown> = {}) => ({
    tenantId,
    endpointId: `wh_${String(Math.random())}`,
    name: "x",
    url: "https://hooks.example.com/in",
    events: ["user.created"],
    ...over,
  });

  it("emit escribe el evento y una entrega por endpoint activo suscripto", async () => {
    const s = await setup();
    await s.prisma.webhookEndpoint.create({ data: endpoint(s.tenantId) });
    await s.prisma.webhookEndpoint.create({ data: endpoint(s.tenantId, { events: ["user.*"] }) });
    await s.prisma.webhookEndpoint.create({ data: endpoint(s.tenantId, { status: "paused" }) });
    await s.prisma.webhookEndpoint.create({
      data: endpoint(s.tenantId, { events: ["user.deleted"] }),
    });
    const id = await s.events.emit(s.prisma.asPrisma(), {
      tenantId: s.tenantId,
      type: "user.created",
      subject: "abc",
      data: { id: "abc" },
    });
    expect(id).toBe(s.prisma.webhookEvent.rows[0]?.id);
    expect(s.prisma.webhookDelivery.rows).toHaveLength(2);
    expect(s.prisma.webhookDelivery.rows.every((d) => d.eventType === "user.created")).toBe(true);
  });

  it("un tipo fuera del catálogo es un error de programación", async () => {
    const s = await setup();
    await expect(
      s.events.emit(s.prisma.asPrisma(), { tenantId: s.tenantId, type: "x.y", data: {} }),
    ).rejects.toThrow("WEBHOOK_EVENT_UNKNOWN");
  });

  it("emitSafe nunca lanza: un fallo del outbox no rompe la operación de negocio", async () => {
    const s = await setup();
    await s.prisma.webhookEndpoint.create({ data: endpoint(s.tenantId) });
    vi.spyOn(s.prisma.webhookEvent, "create").mockRejectedValue(new Error("db caída"));
    await expect(
      s.events.emitSafe({ tenantId: s.tenantId, type: "user.created", data: { id: "a" } }),
    ).resolves.toBeUndefined();
    expect(s.prisma.webhookDelivery.rows).toHaveLength(0);
  });
});
