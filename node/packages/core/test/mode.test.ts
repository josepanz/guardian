// Modo off | shadow | enforce y lista de clientes permitidos: núcleo compartido por los adapters.
import { describe, expect, it } from "vitest";
import {
  AuthenticationError,
  GuardianPipeline,
  bearerExtractor,
  checkAccess,
  checkCaptcha,
  defaultGuardianLog,
  defineCredential,
  leaf,
  parseAllowedClients,
  parseGuardianMode,
  principalFromClaims,
  routeLabel,
  type GuardianLogEvent,
  type GuardianRequest,
} from "../src/index.js";

const claims: Record<string, Record<string, unknown>> = {
  svc: { sub: "svc-a", client_id: "svc-a", scope: "orders:read" },
  usr: { sub: "u1", permissions: ["orders:read"] },
};
const pipeline = new GuardianPipeline({
  credentials: [
    defineCredential({
      extractor: bearerExtractor,
      verifier: {
        verify: (t) => {
          const c = claims[t.slice(-3)];
          return c === undefined ? Promise.reject(new Error("bad")) : Promise.resolve(c);
        },
      },
      resolver: { resolve: (c, t) => ({ ...principalFromClaims(t, c), kid: "k1" }) },
    }),
  ],
});
const req = (suffix?: string): GuardianRequest => ({
  method: "GET",
  target: "/x",
  headers: suffix === undefined ? {} : { authorization: `Bearer ${"t".repeat(30)}${suffix}` },
});
const policy = leaf({ authenticated: true });
const base = { pipeline, policy, route: "GET /x" } as const;

describe("parseGuardianMode / parseAllowedClients", () => {
  it("default enforce, normaliza y rechaza lo inválido", () => {
    expect(parseGuardianMode(undefined)).toBe("enforce");
    expect(parseGuardianMode("")).toBe("enforce");
    expect(parseGuardianMode(" Shadow ")).toBe("shadow");
    expect(parseGuardianMode("off")).toBe("off");
    expect(() => parseGuardianMode("monitor")).toThrow("GUARDIAN_MODE_INVALID");
    expect(() => parseGuardianMode(1)).toThrow("GUARDIAN_MODE_INVALID");
  });
  it("lista vacía = nadie; entradas inválidas lanzan", () => {
    expect(parseAllowedClients([])).toEqual([]);
    expect(parseAllowedClients([" a "])).toEqual(["a"]);
    expect(() => parseAllowedClients(["a", ""])).toThrow("GUARDIAN_ALLOWED_CLIENTS_INVALID");
    expect(() => parseAllowedClients([1])).toThrow("GUARDIAN_ALLOWED_CLIENTS_INVALID");
    expect(() => parseAllowedClients("a")).toThrow("GUARDIAN_ALLOWED_CLIENTS_INVALID");
  });
  it("routeLabel quita query y fragmento", () => {
    expect(routeLabel("get", "/a/b?token=secreto#x")).toBe("GET /a/b");
    expect(routeLabel("post", "/a/1", "/a/:id")).toBe("POST /a/:id");
  });
});

describe("checkAccess", () => {
  it("enforce: rechaza sin credencial y devuelve el principal si pasa", async () => {
    await expect(checkAccess({ ...base, request: req(), mode: "enforce" })).rejects.toBeInstanceOf(
      AuthenticationError,
    );
    const p = await checkAccess({ ...base, request: req("svc"), mode: "enforce" });
    expect(p?.clientId).toBe("svc-a");
  });

  it("off: no verifica ni expone principal", async () => {
    const events: GuardianLogEvent[] = [];
    const p = await checkAccess({
      ...base,
      request: req("svc"),
      mode: "off",
      log: (e) => events.push(e),
    });
    expect(p).toBeUndefined();
    expect(events).toEqual([]);
  });

  it("shadow: falla -> no lanza, sin principal, log sin secretos", async () => {
    const events: GuardianLogEvent[] = [];
    const request = req("zzz");
    const p = await checkAccess({ ...base, request, mode: "shadow", log: (e) => events.push(e) });
    expect(p).toBeUndefined();
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ check: "access", result: "deny", status: 401 });
    expect(JSON.stringify(events)).not.toContain("tttt");
  });

  it("shadow: pasa -> expone el principal y registra allow con clientId y kid", async () => {
    const events: GuardianLogEvent[] = [];
    const p = await checkAccess({
      ...base,
      request: req("svc"),
      mode: "shadow",
      log: (e) => events.push(e),
    });
    expect(p?.subject).toBe("svc-a");
    expect(events[0]).toMatchObject({ result: "allow", clientId: "svc-a", kid: "k1" });
  });

  it("allowlist enforce: 403 si no está; lista vacía = nadie; usuario = 403", async () => {
    const ok = await checkAccess({
      ...base,
      request: req("svc"),
      mode: "enforce",
      allowedClients: ["svc-a"],
    });
    expect(ok?.clientId).toBe("svc-a");
    for (const allowedClients of [["otro"], []]) {
      await expect(
        checkAccess({ ...base, request: req("svc"), mode: "enforce", allowedClients }),
      ).rejects.toMatchObject({ status: 403, code: "CLIENT_NOT_ALLOWED" });
    }
    await expect(
      checkAccess({ ...base, request: req("usr"), mode: "enforce", allowedClients: ["u1"] }),
    ).rejects.toMatchObject({ status: 403 });
  });

  it("allowlist shadow: registra y deja pasar con principal", async () => {
    const events: GuardianLogEvent[] = [];
    const p = await checkAccess({
      ...base,
      request: req("svc"),
      mode: "shadow",
      allowedClients: [],
      log: (e) => events.push(e),
    });
    expect(p?.clientId).toBe("svc-a");
    expect(events[0]).toMatchObject({
      check: "allowed-clients",
      result: "deny",
      reason: "CLIENT_NOT_ALLOWED",
      clientId: "svc-a",
    });
  });

  it("shadow: un error inesperado tampoco bloquea", async () => {
    const boom = new GuardianPipeline({
      credentials: [
        defineCredential({
          extractor: bearerExtractor,
          verifier: { verify: () => Promise.reject(new TypeError("x")) },
          resolver: { resolve: (c: never, t) => principalFromClaims(t, c) },
        }),
      ],
    });
    const events: GuardianLogEvent[] = [];
    const p = await checkAccess({
      ...base,
      pipeline: boom,
      request: req("svc"),
      mode: "shadow",
      log: (e) => events.push(e),
    });
    expect(p).toBeUndefined();
    expect(events[0]?.reason).toBe("INVALID_CREDENTIAL");
  });

  it("log por defecto: una línea JSON en stderr", async () => {
    const original = process.stderr.write.bind(process.stderr);
    const lines: string[] = [];
    process.stderr.write = (s: string): boolean => {
      lines.push(s);
      return true;
    };
    try {
      await checkAccess({ ...base, request: req(), mode: "shadow" });
      defaultGuardianLog({ event: "shadow", check: "access", result: "allow", route: "GET /x" });
    } finally {
      process.stderr.write = original;
    }
    expect(lines).toHaveLength(2);
    expect(JSON.parse(lines[0] ?? "{}")).toMatchObject({ source: "guardian", result: "deny" });
  });
});

describe("checkCaptcha", () => {
  const fail = (): Promise<never> => Promise.reject(new AuthenticationError("CAPTCHA_FAILED"));
  const pass = (): Promise<string> => Promise.resolve("ok");
  it("enforce propaga; off no llama; shadow registra y deja pasar", async () => {
    await expect(checkCaptcha({ mode: "enforce", route: "POST /r", verify: fail })).rejects.toThrow(
      "CAPTCHA_FAILED",
    );
    let called = false;
    await checkCaptcha({
      mode: "off",
      route: "POST /r",
      verify: () => {
        called = true;
        return pass();
      },
    });
    expect(called).toBe(false);
    const events: GuardianLogEvent[] = [];
    const log = (e: GuardianLogEvent): void => {
      events.push(e);
    };
    await checkCaptcha({ mode: "shadow", route: "POST /r", verify: fail, log });
    await checkCaptcha({ mode: "shadow", route: "POST /r", verify: pass, log });
    await checkCaptcha({ mode: "enforce", route: "POST /r", verify: pass, log });
    expect(events.map((e) => e.result)).toEqual(["deny", "allow"]);
    expect(events[0]).toMatchObject({ check: "captcha", reason: "CAPTCHA_FAILED", status: 401 });
  });
});
