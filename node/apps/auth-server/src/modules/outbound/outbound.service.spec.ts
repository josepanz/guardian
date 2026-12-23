import http from "node:http";
import type { AddressInfo } from "node:net";
import type { AppConfig } from "../../core/config";
import type { ClockService } from "../../core/crypto/clock.service";
import { OutboundError, OutboundService, effectivePort } from "./outbound.service";

function make(
  allowedHosts: string[],
  nowMs = { v: 0 },
  allowPrivateCidrs: string[] = [],
): OutboundService {
  const config = {
    isProduction: false,
    outbound: {
      allowedHosts,
      allowPrivateCidrs,
      breakerFailures: 2,
      breakerCooldownSeconds: 30,
      timeoutMs: 1000,
      maxResponseBytes: 1000,
    },
  } as unknown as AppConfig;
  const clock = { nowDate: () => new Date(nowMs.v) } as unknown as ClockService;
  return new OutboundService(config, clock);
}

const allowed = (svc: OutboundService, url: string): boolean => {
  try {
    svc.assertUrlAllowed(new URL(url));
    return true;
  } catch (e) {
    if (e instanceof OutboundError && e.code === "HOST_NOT_ALLOWED") return false;
    throw e;
  }
};

describe("OutboundService: puertos de la allowlist", () => {
  it("una entrada con puerto permite solo ese puerto", () => {
    const svc = make(["hook.example.com:8443"]);
    expect(allowed(svc, "https://hook.example.com:8443/x")).toBe(true);
    expect(allowed(svc, "https://hook.example.com:22/x")).toBe(false);
    expect(allowed(svc, "https://hook.example.com/x")).toBe(false); // 443 no está listado
    expect(allowed(svc, "https://HOOK.example.com:8443/x")).toBe(true);
  });

  it("una entrada sin puerto permite solo los puertos por defecto del esquema", () => {
    const svc = make(["hook.example.com"]);
    expect(allowed(svc, "https://hook.example.com/x")).toBe(true);
    expect(allowed(svc, "https://hook.example.com:443/x")).toBe(true);
    expect(allowed(svc, "http://hook.example.com/x")).toBe(true);
    expect(allowed(svc, "https://hook.example.com:22/x")).toBe(false);
    expect(allowed(svc, "https://hook.example.com:8443/x")).toBe(false);
    expect(allowed(svc, "http://hook.example.com:443/x")).toBe(false); // 443 no es el de http
    expect(allowed(svc, "ldap://hook.example.com/")).toBe(true);
    expect(allowed(svc, "ldap://hook.example.com:636/")).toBe(false);
    expect(allowed(svc, "ldaps://hook.example.com/")).toBe(true);
  });

  it("las dos formas del mismo host se suman y los demás hosts no entran", () => {
    const svc = make(["hook.example.com", "hook.example.com:8443"]);
    expect(allowed(svc, "https://hook.example.com/x")).toBe(true);
    expect(allowed(svc, "https://hook.example.com:8443/x")).toBe(true);
    expect(allowed(svc, "https://hook.example.com:9/x")).toBe(false);
    expect(allowed(svc, "https://otro.example.com/x")).toBe(false);
  });

  it("effectivePort resuelve el puerto por defecto de cada esquema", () => {
    expect(effectivePort(new URL("https://a.example.com/"))).toBe(443);
    expect(effectivePort(new URL("http://a.example.com/"))).toBe(80);
    expect(effectivePort(new URL("ldaps://a.example.com/"))).toBe(636);
    expect(effectivePort(new URL("https://a.example.com:8443/"))).toBe(8443);
  });
});

describe("OutboundService: circuit breaker por tenant, propósito y destino", () => {
  const boom = (): Promise<never> => Promise.reject(new Error("x"));
  const fail = async (svc: OutboundService, scope: Parameters<OutboundService["guarded"]>[0]) => {
    for (let i = 0; i < 2; i += 1) {
      await expect(svc.guarded(scope, "idp.example.com:443", boom)).rejects.toThrow("x");
    }
  };

  it("los fallos de un tenant no abren el circuito de otro hacia el mismo destino", async () => {
    const svc = make([]);
    await fail(svc, { tenant: "t1", purpose: "idp-token" });
    await expect(
      svc.guarded({ tenant: "t1", purpose: "idp-token" }, "idp.example.com:443", () =>
        Promise.resolve(1),
      ),
    ).rejects.toMatchObject({ code: "CIRCUIT_OPEN" });
    await expect(
      svc.guarded({ tenant: "t2", purpose: "idp-token" }, "idp.example.com:443", () =>
        Promise.resolve(1),
      ),
    ).resolves.toBe(1);
  });

  it("los fallos de una función (webhook) no cortan otra (IdP) del mismo tenant y destino", async () => {
    const svc = make([]);
    await fail(svc, { tenant: "t1", purpose: "webhook" });
    await expect(
      svc.guarded({ tenant: "t1", purpose: "idp-token" }, "idp.example.com:443", () =>
        Promise.resolve(1),
      ),
    ).resolves.toBe(1);
    await expect(
      svc.guarded({ tenant: "t1", purpose: "webhook" }, "otro.example.com:443", () =>
        Promise.resolve(1),
      ),
    ).resolves.toBe(1);
  });

  it("sin tenant la llamada es de plataforma y no comparte circuito con un tenant", async () => {
    const svc = make([]);
    await fail(svc, { purpose: "hibp" });
    await expect(
      svc.guarded({ purpose: "hibp" }, "idp.example.com:443", () => Promise.resolve(1)),
    ).rejects.toMatchObject({ code: "CIRCUIT_OPEN" });
    await expect(
      svc.guarded({ tenant: "t1", purpose: "hibp" }, "idp.example.com:443", () =>
        Promise.resolve(1),
      ),
    ).resolves.toBe(1);
  });
});

describe("OutboundService: estado HTTP del destino que respondió", () => {
  let server: http.Server;
  let port = 0;
  const statuses = new Map<string, number>([
    ["/ok", 204],
    ["/boom", 500],
    ["/down", 503],
    ["/moved", 302],
  ]);

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      res.statusCode = statuses.get(req.url ?? "") ?? 404;
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(async () => {
    await new Promise<void>((resolve) =>
      server.close(() => {
        resolve();
      }),
    );
  });

  const svc = (): OutboundService => make([`127.0.0.1:${String(port)}`], { v: 0 }, ["127.0.0.0/8"]);
  const call = (path: string): Promise<unknown> =>
    svc().request(`http://127.0.0.1:${String(port)}${path}`, { purpose: "webhook" });

  it("un 5xx o una redirección lanzan NETWORK con el estado HTTP real", async () => {
    await expect(call("/boom")).rejects.toMatchObject({ code: "NETWORK", httpStatus: 500 });
    await expect(call("/down")).rejects.toMatchObject({ code: "NETWORK", httpStatus: 503 });
    await expect(call("/moved")).rejects.toMatchObject({ code: "NETWORK", httpStatus: 302 });
  });

  it("un 2xx responde y un error de red real no trae estado HTTP", async () => {
    await expect(call("/ok")).resolves.toMatchObject({ status: 204 });
    const closed = http.createServer();
    await new Promise<void>((resolve) => closed.listen(0, "127.0.0.1", resolve));
    const closedPort = (closed.address() as AddressInfo).port;
    await new Promise<void>((resolve) =>
      closed.close(() => {
        resolve();
      }),
    );
    const err = await make([`127.0.0.1:${String(closedPort)}`], { v: 0 }, ["127.0.0.0/8"])
      .request(`http://127.0.0.1:${String(closedPort)}/x`, { purpose: "webhook" })
      .catch((e: unknown) => e);
    expect(err).toMatchObject({ code: "NETWORK" });
    expect((err as { httpStatus?: number }).httpStatus).toBeUndefined();
  });
});
