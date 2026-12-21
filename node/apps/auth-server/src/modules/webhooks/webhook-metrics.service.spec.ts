// Métricas del despachador (20f): etiquetas de cardinalidad acotada, instrumentos y gauges del outbox.
import { FakeClock } from "../../../test/support/harness";
import type { AppConfig } from "../../core/config";
import type { PrismaService } from "../../core/prisma/prisma.service";
import type { Meter } from "../../core/telemetry/meter";
import { reasonLabel, statusClass, WebhookMetricsService } from "./webhook-metrics.service";

interface Point {
  readonly name: string;
  readonly value: number;
  readonly attrs: Record<string, unknown> | undefined;
}

/** `Meter` mínimo que anota lo que se registra (sin SDK de OTel). */
function fakeMeter() {
  const points: Point[] = [];
  const gauges: string[] = [];
  let batch:
    ((r: { observe: (g: { name: string }, v: number) => void }) => Promise<void>) | undefined;
  const instrument = (name: string) => ({
    name,
    add: (value: number, attrs?: Record<string, unknown>) => points.push({ name, value, attrs }),
    record: (value: number, attrs?: Record<string, unknown>) => points.push({ name, value, attrs }),
  });
  const meter = {
    createCounter: instrument,
    createHistogram: instrument,
    createObservableGauge: (name: string) => {
      gauges.push(name);
      return { name };
    },
    addBatchObservableCallback: (cb: typeof batch) => {
      batch = cb;
    },
  } as unknown as Meter;
  const observed: Record<string, number> = {};
  return {
    meter,
    points,
    gauges,
    collect: async () => {
      await batch?.({ observe: (g, v) => (observed[g.name] = v) });
      return observed;
    },
    registered: () => batch !== undefined,
  };
}

function setup(opts: { dispatch?: boolean; pending?: number; oldest?: Date | null } = {}) {
  const fm = fakeMeter();
  const clock = new FakeClock();
  const prisma = {
    webhookDelivery: {
      count: vi.fn().mockResolvedValue(opts.pending ?? 0),
      findFirst: vi
        .fn()
        .mockResolvedValue(
          opts.oldest === undefined || opts.oldest === null ? null : { nextAttemptAt: opts.oldest },
        ),
    },
  };
  const svc = new WebhookMetricsService(
    { webhooks: { dispatchEnabled: opts.dispatch ?? true } } as unknown as AppConfig,
    prisma as unknown as PrismaService,
    clock,
    fm.meter,
  );
  return { svc, fm, prisma, clock };
}

describe("etiquetas acotadas", () => {
  it("reasonLabel: conocidos en minúscula, HTTP por clase, el resto `other`", () => {
    expect(reasonLabel(null)).toBe("none");
    expect(reasonLabel("RETRIES_EXHAUSTED")).toBe("retries_exhausted");
    expect(reasonLabel("TIMEOUT")).toBe("timeout");
    expect(reasonLabel("HTTP_503")).toBe("http_5xx");
    expect(reasonLabel("HTTP_410")).toBe("http_4xx");
    expect(reasonLabel("https://hooks.example.com/secreto")).toBe("other");
  });
  it("statusClass", () => {
    expect([0, 204, 302, 404, 429, 500].map(statusClass)).toEqual([
      "error",
      "success",
      "success",
      "http_4xx",
      "http_4xx",
      "http_5xx",
    ]);
  });
});

describe("WebhookMetricsService", () => {
  it("cuenta entregas por resultado y motivo, sin endpoint ni URL", () => {
    const { svc, fm } = setup();
    svc.delivery("delivered");
    svc.delivery("retried", "HTTP_503");
    svc.delivery("failed", "RETRIES_EXHAUSTED");
    expect(fm.points).toEqual([
      {
        name: "guardian.webhook.deliveries",
        value: 1,
        attrs: { outcome: "delivered", reason: "none" },
      },
      {
        name: "guardian.webhook.deliveries",
        value: 1,
        attrs: { outcome: "retried", reason: "http_5xx" },
      },
      {
        name: "guardian.webhook.deliveries",
        value: 1,
        attrs: { outcome: "failed", reason: "retries_exhausted" },
      },
    ]);
  });

  it("cada intento suma al contador y a la latencia con la misma clase", () => {
    const { svc, fm } = setup();
    svc.attempt(200, 42);
    svc.attempt(0, 3000);
    expect(fm.points).toEqual([
      { name: "guardian.webhook.attempts", value: 1, attrs: { result: "success" } },
      { name: "guardian.webhook.attempt.duration", value: 42, attrs: { result: "success" } },
      { name: "guardian.webhook.attempts", value: 1, attrs: { result: "error" } },
      { name: "guardian.webhook.attempt.duration", value: 3000, attrs: { result: "error" } },
    ]);
  });

  it("una métrica que falla nunca lanza", () => {
    const { svc, fm } = setup();
    fm.points.push = () => {
      throw new Error("exportador roto");
    };
    expect(() => {
      svc.delivery("failed", "TIMEOUT");
      svc.attempt(500, 1);
    }).not.toThrow();
  });

  it("los gauges del outbox solo se registran en réplicas que despachan", () => {
    const off = setup({ dispatch: false });
    off.svc.onModuleInit();
    expect(off.fm.registered()).toBe(false);
    const on = setup({ dispatch: true });
    on.svc.onModuleInit();
    expect(on.fm.registered()).toBe(true);
    expect(on.fm.gauges).toEqual([
      "guardian.webhook.pending",
      "guardian.webhook.oldest_pending_age",
    ]);
  });

  it("pendientes y atraso de la vencida más vieja", async () => {
    const { svc, fm, clock } = setup({ pending: 5 });
    const past = new Date(clock.nowDate().getTime() - 90_500);
    const withOldest = setup({ pending: 5, oldest: past, dispatch: true });
    withOldest.svc.onModuleInit();
    expect(await withOldest.fm.collect()).toEqual({
      "guardian.webhook.pending": 5,
      "guardian.webhook.oldest_pending_age": 90,
    });
    // sin vencidas: atraso 0
    svc.onModuleInit();
    expect(await fm.collect()).toEqual({
      "guardian.webhook.pending": 5,
      "guardian.webhook.oldest_pending_age": 0,
    });
  });

  it("si la base falla, la recolección no lanza ni observa", async () => {
    const { svc, fm, prisma } = setup();
    prisma.webhookDelivery.count.mockRejectedValue(new Error("db"));
    svc.onModuleInit();
    await expect(fm.collect()).resolves.toEqual({});
  });
});
