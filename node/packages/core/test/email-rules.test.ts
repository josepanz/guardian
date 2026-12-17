import { describe, expect, it, vi } from "vitest";
import {
  EmailNotAllowedError,
  EmailRulesClient,
  type EmailRulesClientOptions,
  type EmailRulesLogEvent,
} from "../src/email-rules.js";

const reply = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const allow = (version = 1, extra: Record<string, unknown> = {}): Response =>
  reply({ decision: "allow", reason: "rule", ruleId: "r1", version, ...extra });
const deny = (version = 1): Response => reply({ decision: "deny", reason: "default", version });

function setup(
  responses: (() => Response | Promise<Response>)[],
  over: Partial<EmailRulesClientOptions> = {},
) {
  let t = 1_000_000;
  const calls: { path: string; body: unknown }[] = [];
  const queue = [...responses];
  const logs: EmailRulesLogEvent[] = [];
  const request = vi.fn((path: string, init: { body: string }) => {
    calls.push({ path, body: JSON.parse(init.body) as unknown });
    const next = queue.length > 1 ? queue.shift() : queue[0];
    if (next === undefined) return Promise.reject(new Error("sin respuesta"));
    try {
      return Promise.resolve(next());
    } catch (e) {
      return Promise.reject(e instanceof Error ? e : new Error("x"));
    }
  });
  const client = new EmailRulesClient({
    request,
    now: () => t,
    log: (e) => logs.push(e),
    ...over,
  });
  return { client, request, calls, logs, advance: (s: number) => (t += s * 1000) };
}

describe("EmailRulesClient", () => {
  it("modo off: permite sin llamar al servicio", async () => {
    const { client, request } = setup([() => deny()], { mode: "off" });
    expect(await client.evaluate("alta", "a@example.com")).toMatchObject({
      allowed: true,
      source: "off",
      reason: "off",
    });
    expect(request).not.toHaveBeenCalled();
  });

  it("enforce: manda ruleset y email, y respeta la decisión", async () => {
    const { client, calls } = setup([() => allow(), () => deny()]);
    const a = await client.evaluate("alta", "ana@example.com");
    expect(a).toMatchObject({
      decision: "allow",
      allowed: true,
      source: "remote",
      ruleId: "r1",
      version: 1,
    });
    expect(calls[0]).toEqual({
      path: "/v1/email-rules/evaluate",
      body: { ruleset: "alta", email: "ana@example.com" },
    });
    const d = await client.evaluate("alta", "otro@example.org");
    expect(d).toMatchObject({ decision: "deny", allowed: false });
  });

  it("assertAllowed lanza un 422 genérico sin filtrar regla ni motivo", async () => {
    const { client } = setup([
      () => reply({ decision: "deny", reason: "rule", ruleId: "secreta", version: 1 }),
    ]);
    const err = await client.assertAllowed("alta", "x@example.com").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(EmailNotAllowedError);
    const e = err as EmailNotAllowedError;
    expect(e.status).toBe(422);
    expect(e.code).toBe("EMAIL_NOT_ALLOWED");
    expect(JSON.stringify(e) + e.message).not.toMatch(/secreta|rule/);
  });

  it("caché: allow 300 s y deny 60 s (TTL distintos)", async () => {
    const { client, request, advance } = setup([
      () => allow(),
      () => deny(),
      () => allow(),
      () => deny(),
    ]);
    await client.evaluate("alta", "a@example.com");
    await client.evaluate("alta", "b@example.com");
    expect(request).toHaveBeenCalledTimes(2);
    advance(59);
    expect((await client.evaluate("alta", "a@example.com")).source).toBe("cache");
    expect((await client.evaluate("alta", "b@example.com")).source).toBe("cache");
    expect(request).toHaveBeenCalledTimes(2);
    advance(2); // 61 s: el deny venció, el allow sigue
    expect((await client.evaluate("alta", "a@example.com")).source).toBe("cache");
    expect((await client.evaluate("alta", "b@example.com")).source).toBe("remote");
    advance(250); // 311 s: venció el allow
    expect((await client.evaluate("alta", "a@example.com")).source).toBe("remote");
  });

  it("el cacheTtl del servidor acota al TTL configurado", async () => {
    const { client, request, advance } = setup([() => allow(1, { cacheTtl: 10 }), () => allow()]);
    await client.evaluate("alta", "a@example.com");
    advance(11);
    await client.evaluate("alta", "a@example.com");
    expect(request).toHaveBeenCalledTimes(2);
  });

  it("single-flight: consultas simultáneas comparten una llamada", async () => {
    let release: (r: Response) => void = () => undefined;
    const gate = new Promise<Response>((r) => {
      release = r;
    });
    const { client, request } = setup([() => gate]);
    const all = Promise.all(
      Array.from({ length: 5 }, () => client.evaluate("alta", "a@example.com")),
    );
    release(allow());
    const results = await all;
    expect(request).toHaveBeenCalledTimes(1);
    expect(results.every((r) => r.allowed)).toBe(true);
  });

  it("emails distintos o rulesets distintos no comparten caché", async () => {
    const { client, request } = setup([() => allow()]);
    await client.evaluate("alta", "a@example.com");
    await client.evaluate("alta", "b@example.com");
    await client.evaluate("otro", "a@example.com");
    expect(request).toHaveBeenCalledTimes(3);
  });

  it("stale-if-error: sirve la entrada vencida si el servicio falla", async () => {
    const { client, advance, logs } = setup([() => allow(), () => reply({}, 503)]);
    await client.evaluate("alta", "a@example.com");
    advance(400); // vencida (300 s) pero dentro del stale (3600 s)
    const r = await client.evaluate("alta", "a@example.com");
    expect(r).toMatchObject({ source: "stale", decision: "allow", allowed: true });
    expect(logs.map((l) => l.event)).toContain("stale");
    advance(4000); // fuera del stale
    expect((await client.evaluate("alta", "a@example.com")).source).toBe("fail-mode");
  });

  it("failMode closed (default): sin servicio ni caché, bloquea", async () => {
    const { client } = setup([() => reply({}, 500)]);
    expect(await client.evaluate("alta", "a@example.com")).toMatchObject({
      allowed: false,
      decision: "deny",
      reason: "unavailable",
      source: "fail-mode",
    });
    await expect(client.assertAllowed("alta", "a@example.com")).rejects.toBeInstanceOf(
      EmailNotAllowedError,
    );
  });

  it("failMode open: sin servicio ni caché, permite", async () => {
    const { client } = setup([() => reply({}, 500)], { failMode: "open" });
    expect(await client.evaluate("alta", "a@example.com")).toMatchObject({
      allowed: true,
      source: "fail-mode",
    });
  });

  it("timeout: un servicio lento cuenta como falla", async () => {
    const { client } = setup([() => new Promise<Response>(() => undefined)], { timeoutMs: 20 });
    const r = await client.evaluate("alta", "a@example.com");
    expect(r).toMatchObject({ allowed: false, source: "fail-mode" });
  });

  it("respuestas inválidas o de error no se cachean y aplican el fail mode", async () => {
    const { client, request } = setup([
      () => reply({ decision: "quizás" }),
      () => reply({}, 404),
      () => allow(),
    ]);
    expect((await client.evaluate("alta", "a@example.com")).allowed).toBe(false);
    expect((await client.evaluate("alta", "a@example.com")).allowed).toBe(false);
    expect((await client.evaluate("alta", "a@example.com")).allowed).toBe(true);
    expect(request).toHaveBeenCalledTimes(3);
  });

  it("shadow: evalúa y registra, pero nunca bloquea (tampoco por fallas); el email no va al log", async () => {
    const { client, logs } = setup([() => deny(), () => reply({}, 500)], { mode: "shadow" });
    const d = await client.evaluate("alta", "secreto@example.com");
    expect(d).toMatchObject({ decision: "deny", allowed: true, source: "remote" });
    await expect(client.assertAllowed("alta", "otro@example.com")).resolves.toMatchObject({
      allowed: true,
    });
    expect(logs.find((l) => l.event === "shadow")).toMatchObject({
      ruleset: "alta",
      decision: "deny",
      reason: "default",
    });
    expect(JSON.stringify(logs)).not.toMatch(/example\.com/);
  });

  it("una versión nueva del ruleset invalida lo cacheado con la anterior", async () => {
    const { client, request } = setup([() => allow(1), () => allow(2), () => deny(2)]);
    await client.evaluate("alta", "a@example.com"); // v1 cacheado
    await client.evaluate("alta", "b@example.com"); // v2: descarta lo de v1
    expect(request).toHaveBeenCalledTimes(2);
    expect((await client.evaluate("alta", "a@example.com")).source).toBe("remote");
  });

  it("LRU: respeta maxEntries", async () => {
    const { client, request } = setup([() => allow()], { maxEntries: 2 });
    await client.evaluate("alta", "a@example.com");
    await client.evaluate("alta", "b@example.com");
    await client.evaluate("alta", "c@example.com"); // expulsa a
    expect(request).toHaveBeenCalledTimes(3);
    await client.evaluate("alta", "a@example.com");
    expect(request).toHaveBeenCalledTimes(4);
  });

  it("rechaza un código de ruleset inválido y parámetros inválidos", async () => {
    const { client } = setup([() => allow()]);
    await expect(client.evaluate("Mal Code", "a@example.com")).rejects.toMatchObject({
      code: "INVALID_PARAMS",
    });
    expect(() => new EmailRulesClient({ request: vi.fn(), timeoutMs: 0 })).toThrow(
      "INVALID_PARAMS",
    );
  });

  it("expone matchedBy y canonicalEmail (opcionales) y acepta alias-not-allowed", async () => {
    const { client } = setup([
      () =>
        reply({
          decision: "deny",
          reason: "alias-not-allowed",
          matchedBy: "alias-policy",
          canonicalEmail: "ana@example.com",
          normalizedEmail: "ana+x@example.com",
          version: 3,
        }),
    ]);
    const r = await client.evaluate("alta", "ana+x@example.com");
    expect(r).toMatchObject({
      decision: "deny",
      reason: "alias-not-allowed",
      matchedBy: "alias-policy",
      canonicalEmail: "ana@example.com",
      allowed: false,
      source: "remote",
    });
    await expect(client.assertAllowed("alta", "ana+x@example.com")).rejects.toBeInstanceOf(
      EmailNotAllowedError,
    );
  });

  it("compatibilidad: un servidor anterior (sin matchedBy ni canonicalEmail) sigue funcionando", async () => {
    const { client } = setup([() => allow()]);
    const r = await client.evaluate("alta", "a@example.com");
    expect(r.matchedBy).toBeUndefined();
    expect(r.canonicalEmail).toBeUndefined();
    expect(r.allowed).toBe(true);
  });

  it("el log de shadow lleva matchedBy pero nunca el email ni su forma canónica", async () => {
    const { client, logs } = setup(
      [
        () =>
          reply({
            decision: "deny",
            reason: "alias-not-allowed",
            matchedBy: "alias-policy",
            canonicalEmail: "ana@example.com",
            version: 1,
          }),
      ],
      { mode: "shadow" },
    );
    await client.evaluate("alta", "ana+x@example.com");
    expect(logs[0]).toMatchObject({ event: "shadow", matchedBy: "alias-policy" });
    expect(JSON.stringify(logs)).not.toContain("ana");
  });
});
