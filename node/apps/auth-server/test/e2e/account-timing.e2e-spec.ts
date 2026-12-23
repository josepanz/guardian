// Anti-enumeración por TIEMPO (PT-17): el trabajo que solo existe para una cuenta real (alta, token,
// correo, auditoría) corre fuera de la respuesta. Con un proveedor de correo lento (SMTP real: cientos de
// ms), pedir la recuperación o registrarse con un email existente cuesta lo mismo que con uno inexistente.
// Aquí el ejecutor es el REAL (`realDetachedTasks`); los demás e2e usan el inline.
import request from "supertest";
import { DetachedTasks } from "../../src/common/detached-tasks";
import { ConsoleNotificationAdapter } from "../../src/modules/notifications/console-notification.adapter";
import { createTestApp, type TestApp } from "../support/app";
import { EMAIL, LOGIN_UI_ORIGIN, seedWorld } from "../support/oauth-fixtures";

const SLOW_MS = 300;

describe("la respuesta no depende de que la cuenta exista (e2e, sin base)", () => {
  let t: TestApp;
  let outbox: readonly { template: string; to: string }[];

  beforeAll(async () => {
    t = await createTestApp({ THROTTLE_LIMIT: "5000", FORM_THROTTLE_LIMIT: "500" }, [], {
      realDetachedTasks: true,
    });
    await seedWorld(t);
    const tenantRow = t.prisma.tenant.rows[0];
    if (tenantRow === undefined) throw new Error("sin tenant");
    tenantRow.settings = { registration: { enabled: true } };
    const adapter = t.app.get(ConsoleNotificationAdapter);
    outbox = adapter.outbox;
    // Correo lento: lo que antes se pagaba solo para cuentas reales.
    const send = adapter.send.bind(adapter);
    vi.spyOn(adapter, "send").mockImplementation(async (n) => {
      await new Promise((r) => setTimeout(r, SLOW_MS));
      return send(n);
    });
  });
  afterAll(async () => {
    await t.app.get(DetachedTasks).drain();
    await t.app.close();
  });

  const post = (path: string, body: Record<string, unknown>): request.Test =>
    request(t.app.getHttpServer()).post(path).set("Origin", LOGIN_UI_ORIGIN).send(body);
  const timed = async (
    fn: () => request.Test,
  ): Promise<{ ms: number; status: number; text: string }> => {
    const start = process.hrtime.bigint();
    const res = await fn();
    return {
      ms: Number(process.hrtime.bigint() - start) / 1e6,
      status: res.status,
      text: res.text,
    };
  };

  it("recuperación: cuenta existente e inexistente responden igual y rápido; el correo sale después", async () => {
    const known = await timed(() =>
      post("/v1/tenants/demo/password-reset/request", { email: EMAIL }),
    );
    const ghost = await timed(() =>
      post("/v1/tenants/demo/password-reset/request", { email: "nadie@example.com" }),
    );
    expect([known.status, known.text]).toEqual([ghost.status, ghost.text]);
    expect(known.ms).toBeLessThan(SLOW_MS / 2); // no esperó al correo lento
    expect(ghost.ms).toBeLessThan(SLOW_MS / 2);
    expect(await t.app.get(DetachedTasks).drain(10_000)).toBe(0);
    expect(outbox.filter((m) => m.template === "password-reset")).toHaveLength(1); // solo la real
  });

  it("registro: email existente y nuevo responden igual y rápido; el aviso o la alta ocurren después", async () => {
    const password = "una frase larga y distinta 2026";
    const known = await timed(() => post("/v1/tenants/demo/register", { email: EMAIL, password }));
    const fresh = await timed(() =>
      post("/v1/tenants/demo/register", { email: "nuevo@example.com", password }),
    );
    expect([known.status, known.text]).toEqual([fresh.status, fresh.text]);
    expect(known.status).toBe(202);
    expect(known.ms).toBeLessThan(SLOW_MS / 2);
    expect(fresh.ms).toBeLessThan(SLOW_MS / 2);
    await t.app.get(DetachedTasks).drain(10_000);
    expect(outbox.some((m) => m.template === "account-exists")).toBe(true);
    expect(outbox.some((m) => m.template === "email-verification")).toBe(true);
    expect(t.prisma.user.rows.some((u) => u.email === "nuevo@example.com")).toBe(true);
  });
});
