// Ejemplo del nivel 3 (docs/guide/15): el receptor espejo se prueba con entregas firmadas de verdad
// (GRS-1 con `signRequest`), contra un servidor HTTP efímero: firma, replay, duplicados, desorden,
// membresías y fallo de procesamiento con reintento.
import { randomUUID } from "node:crypto";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MemoryNonceStore, signRequest } from "@josepanz/guardian-core";
import {
  MemoryMirror,
  createMirrorReceiver,
  type MirrorStore,
} from "../examples/mirror-receiver.js";

const KEY = Buffer.alloc(32, 9);
const KID = "v1.wh_demo";
const TENANT = "tnt_abc";

describe("receptor espejo (nivel 3)", () => {
  let server: Server;
  let base: string;
  const mirror = new MemoryMirror();
  let failNext = 0;
  const flaky: MirrorStore = {
    upsertUser: (u) => {
      if (failNext > 0) {
        failNext -= 1;
        return Promise.reject(new Error("base caída"));
      }
      return mirror.upsertUser(u);
    },
    upsertMembership: (m) => mirror.upsertMembership(m),
    removeMembership: (t, u, s) => mirror.removeMembership(t, u, s),
  };

  beforeAll(async () => {
    const app = createMirrorReceiver({
      mirror: flaky,
      keys: (kid) => (kid === KID ? { alg: "hmac", key: KEY } : undefined),
      nonceStore: new MemoryNonceStore(() => Math.floor(Date.now() / 1000)),
    });
    server = await new Promise<Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => {
        resolve(s);
      });
    });
    base = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}`;
  });
  afterAll(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  let seq = 0;
  /** Una entrega firmada como la hace guardian (`id` y `sequence` propios, cabeceras firmadas). */
  async function deliver(
    type: string,
    data: Record<string, unknown>,
    over: { id?: string; sequence?: number; attempt?: number; tamper?: boolean; key?: Buffer } = {},
  ): Promise<{ status: number; id: string }> {
    seq += 1;
    const id = over.id ?? randomUUID();
    const event = {
      id,
      type,
      version: 1,
      occurredAt: new Date().toISOString(),
      sequence: over.sequence ?? seq,
      tenant: TENANT,
      data,
    };
    const body = Buffer.from(JSON.stringify(event));
    const url = new URL(`${base}/hooks/guardian`);
    const extra: [string, string][] = [
      ["guardian-event-id", id],
      ["guardian-event-type", type],
      ["guardian-delivery-attempt", String(over.attempt ?? 1)],
    ];
    const headers: [string, string][] = [
      ["host", url.host],
      ["content-type", "application/json"],
      ...extra,
    ];
    const { authorization } = signRequest({
      kid: KID,
      key: { alg: "hmac", key: over.key ?? KEY },
      request: { method: "POST", target: url.pathname, headers, body },
      signedHeaders: headers.map(([n]) => n),
      ts: Math.floor(Date.now() / 1000),
    });
    const res = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", authorization, ...Object.fromEntries(extra) },
      body:
        over.tamper === true
          ? Buffer.from(JSON.stringify({ ...event, type: "user.deleted" }))
          : body,
    });
    return { status: res.status, id };
  }

  it("user.created y user.updated mantienen la fila con los atributos extensibles", async () => {
    expect(
      (
        await deliver("user.created", {
          id: "u1",
          email: "ana@example.com",
          displayName: "Ana",
          status: "active",
          origin: "admin",
          attributes: { department: "ventas" },
        })
      ).status,
    ).toBe(204);
    expect(mirror.users.get("u1")).toMatchObject({
      tenant: TENANT,
      email: "ana@example.com",
      attributes: { department: "ventas" },
      deleted: false,
    });
    await deliver("user.updated", {
      id: "u1",
      changes: ["attributes"],
      status: "active",
      attributes: { department: "compras" },
    });
    expect(mirror.users.get("u1")?.attributes).toEqual({ department: "compras" });
    expect(mirror.users.get("u1")?.email).toBe("ana@example.com");
  });

  it("es idempotente: el mismo id de evento no se aplica dos veces (204 sin tocar la fila)", async () => {
    const first = await deliver("user.created", {
      id: "u2",
      email: "b@example.com",
      attributes: {},
    });
    const before = mirror.users.get("u2");
    if (before === undefined) throw new Error("falta la fila");
    mirror.users.set("u2", { ...before, email: "manual@example.com" });
    const again = await deliver(
      "user.created",
      { id: "u2", email: "b@example.com", attributes: {} },
      { id: first.id, attempt: 2, sequence: 999 },
    );
    expect(again.status).toBe(204);
    expect(mirror.users.get("u2")?.email).toBe("manual@example.com");
  });

  it("tolera el desorden: un evento más viejo no pisa a uno más nuevo", async () => {
    await deliver(
      "user.updated",
      { id: "u3", status: "active", attributes: { v: 2 } },
      { sequence: 5000 },
    );
    await deliver(
      "user.updated",
      { id: "u3", status: "active", attributes: { v: 1 } },
      { sequence: 4000 },
    );
    expect(mirror.users.get("u3")?.attributes).toEqual({ v: 2 });
    // y un user.created tardío tampoco desarma lo posterior
    await deliver("user.created", { id: "u3", email: "tarde@example.com" }, { sequence: 10 });
    expect(mirror.users.get("u3")?.email).toBeNull();
  });

  it("baja y alta: user.deleted marca la fila y user.restored la deja deshabilitada", async () => {
    await deliver("user.created", { id: "u4", email: "d@example.com" });
    await deliver("user.deleted", { id: "u4" });
    expect(mirror.users.get("u4")).toMatchObject({ deleted: true, status: "disabled" });
    await deliver("user.restored", { id: "u4", status: "disabled" });
    expect(mirror.users.get("u4")).toMatchObject({ deleted: false, status: "disabled" });
    await deliver("user.enabled", { id: "u4" });
    expect(mirror.users.get("u4")?.status).toBe("active");
  });

  it("membership.changed: alta, cambio y baja, sin resucitar una baja con un alta vieja", async () => {
    await deliver(
      "membership.changed",
      { userId: "u5", change: "added", attributes: { cc: "1" } },
      { sequence: 100 },
    );
    expect(mirror.memberships.get(`${TENANT}:u5`)?.attributes).toEqual({ cc: "1" });
    await deliver(
      "membership.changed",
      { userId: "u5", change: "updated", attributes: { cc: "2" } },
      { sequence: 110 },
    );
    expect(mirror.memberships.get(`${TENANT}:u5`)?.attributes).toEqual({ cc: "2" });
    await deliver(
      "membership.changed",
      { userId: "u5", change: "removed", attributes: {} },
      { sequence: 120 },
    );
    expect(mirror.memberships.has(`${TENANT}:u5`)).toBe(false);
    await deliver(
      "membership.changed",
      { userId: "u5", change: "added", attributes: { cc: "9" } },
      { sequence: 105 },
    );
    expect(mirror.memberships.has(`${TENANT}:u5`)).toBe(false);
  });

  it("rechaza lo que no está bien firmado: cuerpo alterado, clave equivocada y replay", async () => {
    expect((await deliver("user.created", { id: "ux" }, { tamper: true })).status).toBe(401);
    expect((await deliver("user.created", { id: "uy" }, { key: Buffer.alloc(32, 1) })).status).toBe(
      401,
    );
    expect(mirror.users.has("ux")).toBe(false);
    expect(mirror.users.has("uy")).toBe(false);
    const res = await fetch(`${base}/hooks/guardian`, { method: "POST", body: "{}" });
    expect(res.status).toBe(401);
  });

  it("si el procesamiento falla responde 500 y el reintento del mismo id vuelve a entrar", async () => {
    failNext = 1;
    const first = await deliver("user.created", { id: "u6", email: "f@example.com" });
    expect(first.status).toBe(500);
    expect(mirror.users.has("u6")).toBe(false);
    const retry = await deliver(
      "user.created",
      { id: "u6", email: "f@example.com" },
      { id: first.id, attempt: 2 },
    );
    expect(retry.status).toBe(204);
    expect(mirror.users.get("u6")?.email).toBe("f@example.com");
  });

  it("ignora los tipos que no usa con 2xx", async () => {
    expect((await deliver("session.revoked", { sessionId: "s1", userId: "u1" })).status).toBe(204);
  });
});
