// Lado iframe de `providerRender: "host"`: a quién se le pide, de quién se acepta la respuesta y qué
// se informa al servidor cuando la página no puede dibujar al proveedor.
import { afterEach, describe, expect, it, vi } from "vitest";
import { FrameApp, PROVIDER_ACK_TIMEOUT_MS, resolveHostOrigin } from "./frame-app";

const PARENT = "https://app.example.com";

const gateway = {
  challenge: "c1",
  kind: "gateway",
  level: 3,
  expiresAt: 9e9,
  params: {
    provider: "turnstile",
    siteKey: "sk",
    scriptUrl: "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit",
    action: "guardian-captcha",
    cdata: "cid",
    providerRender: "host",
    appearance: "always",
  },
};

interface Sent {
  type?: string;
  id?: string;
  code?: string;
}

function setup(referrer = `${PARENT}/`, rejections = 0) {
  let rejected = 0;
  Object.defineProperty(document, "referrer", { value: referrer, configurable: true });
  const bodies: Record<string, unknown>[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string, init: RequestInit) => {
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      bodies.push({ path: url.split("/").pop(), ...body });
      const out = url.endsWith("/issue")
        ? gateway
        : url.endsWith("/solve")
          ? rejected++ < rejections
            ? { success: false }
            : { success: true, ticket: "tk" }
          : { token: "gct1.x.y", expiresAt: 9e9 };
      return Promise.resolve(
        new Response(JSON.stringify(out), { headers: { "content-type": "application/json" } }),
      );
    }),
  );
  const post = vi.fn<(msg: Sent, origin: string) => void>();
  const parent = { postMessage: post } as unknown as Window;
  const root = document.createElement("div");
  const app = new FrameApp(
    root,
    { sitekey: "k", parentOrigin: PARENT, action: "login", locale: "es", cdata: "pedido-42" },
    parent,
    "https://captcha.example.com",
  );
  const fromHost = (data: unknown, origin = PARENT, source: unknown = parent): void => {
    window.dispatchEvent(
      new MessageEvent("message", { data, origin, source: source as MessageEventSource }),
    );
  };
  const requests = (): Sent[] =>
    post.mock.calls.map((c) => c[0]).filter((m) => m.type === "guardian-captcha:provider-render");
  const solve = (): Record<string, unknown> | undefined => bodies.find((b) => b.path === "solve");
  return { app, root, post, fromHost, requests, solve, bodies };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("origen del host", () => {
  it("solo vale el que informa el navegador y coincide con el validado por el servidor", () => {
    expect(resolveHostOrigin(PARENT, { referrer: `${PARENT}/x` })).toBe(PARENT);
    expect(resolveHostOrigin(PARENT, { referrer: "", ancestorOrigins: [PARENT] })).toBe(PARENT);
    expect(resolveHostOrigin(PARENT, { referrer: "" })).toBeUndefined();
    expect(resolveHostOrigin(PARENT, { referrer: "https://evil.example.com/" })).toBeUndefined();
    expect(
      resolveHostOrigin(PARENT, {
        referrer: `${PARENT}/`,
        ancestorOrigins: ["https://evil.example.com"],
      }),
    ).toBeUndefined();
  });
});

describe("FrameApp con providerRender host", () => {
  it("pide el render al host y solo acepta su respuesta", async () => {
    const h = setup();
    h.app.start();
    await vi.waitFor(() => {
      expect(h.requests()).toHaveLength(1);
    });
    const [request] = h.requests();
    expect(request).toMatchObject({
      provider: "turnstile",
      siteKey: "sk",
      cdata: "cid",
      appearance: "always",
    });
    expect(h.post.mock.calls.every((c) => c[1] === PARENT)).toBe(true);
    expect(h.bodies[0]).toMatchObject({ path: "issue", cdata: "pedido-42" });

    const reply = { type: "guardian-captcha:provider-token", id: request?.id };
    h.fromHost({ ...reply, token: "malo" }, "https://evil.example.com");
    h.fromHost({ ...reply, token: "malo" }, PARENT, window);
    h.fromHost({ ...reply, id: "otro", token: "malo" });
    expect(h.solve()).toBeUndefined();
    h.fromHost({ ...reply, token: "tok-proveedor" });
    await vi.waitFor(() => {
      expect(h.solve()?.answer).toEqual({ token: "tok-proveedor" });
    });
  });

  it("el error del host viaja al servidor con el motivo del proveedor", async () => {
    const h = setup();
    h.app.start();
    await vi.waitFor(() => {
      expect(h.requests()).toHaveLength(1);
    });
    h.fromHost({
      type: "guardian-captcha:provider-error",
      id: h.requests()[0]?.id,
      code: "provider-load-failed",
    });
    await vi.waitFor(() => {
      expect(h.solve()?.answer).toEqual({
        unavailable: true,
        providerFailed: "turnstile-load-failed",
      });
    });
  });

  it("si el servidor rechaza el fallo sin desafío de respaldo, pide uno nuevo", async () => {
    const h = setup(`${PARENT}/`, 1);
    h.app.start();
    await vi.waitFor(() => {
      expect(h.requests()).toHaveLength(1);
    });
    h.fromHost({
      type: "guardian-captcha:provider-error",
      id: h.requests()[0]?.id,
      code: "provider-error",
    });
    await vi.waitFor(() => {
      expect(h.requests()).toHaveLength(2);
    });
    expect(h.bodies.filter((b) => b.path === "issue")).toHaveLength(2);
  });

  it("si no se puede resolver el host: error y solve con host-unavailable, sin pedir render", async () => {
    const h = setup("");
    await h.app.run();
    expect(h.requests()).toHaveLength(0);
    expect(h.post).toHaveBeenCalledWith(
      { ns: "guardian-captcha", type: "error", code: "provider-host-unavailable" },
      PARENT,
    );
    expect(h.solve()?.answer).toEqual({ unavailable: true, providerFailed: "host-unavailable" });
  });

  it("un host que no confirma (widget anterior) no deja el iframe esperando", async () => {
    vi.useFakeTimers();
    const h = setup();
    const running = h.app.run();
    await vi.advanceTimersByTimeAsync(PROVIDER_ACK_TIMEOUT_MS);
    await running;
    expect(h.solve()?.answer).toEqual({ unavailable: true, providerFailed: "host-unavailable" });
  });

  it("reset mientras espera: descarta el pedido y arranca otro", async () => {
    const h = setup();
    h.app.start();
    await vi.waitFor(() => {
      expect(h.requests()).toHaveLength(1);
    });
    h.fromHost({ ns: "guardian-captcha", type: "reset" });
    await vi.waitFor(() => {
      expect(h.requests()).toHaveLength(2);
    });
    expect(h.requests()[1]?.id).not.toBe(h.requests()[0]?.id);
    expect(h.solve()).toBeUndefined();
  });
});

describe("FrameApp: tema", () => {
  it("el mensaje theme repinta sin recargar y viaja en los pedidos siguientes", async () => {
    const h = setup();
    h.app.start();
    await vi.waitFor(() => {
      expect(h.requests()).toHaveLength(1);
    });
    expect(h.requests()[0]).not.toHaveProperty("theme");
    h.fromHost({ ns: "guardian-captcha", type: "theme", theme: "dark" });
    expect(h.root.firstElementChild?.nextElementSibling).toHaveProperty(
      "style.color",
      "rgb(243, 244, 246)",
    );
    h.fromHost({
      type: "guardian-captcha:provider-error",
      id: h.requests()[0]?.id,
      code: "provider-error",
    });
    await vi.waitFor(() => {
      expect(h.solve()).toBeDefined();
    });
  });
});
