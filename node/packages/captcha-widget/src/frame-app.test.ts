import { webcrypto } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { parseRetryAfter } from "./api";
import { FrameApp } from "./frame-app";

const PARENT = "https://app.example.com";

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

describe("FrameApp", () => {
  beforeEach(() => {
    vi.stubGlobal("crypto", webcrypto);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("resuelve un pow, canjea el ticket y entrega el token solo al origen del sitio", async () => {
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string, init: RequestInit) => {
        calls.push(url);
        const body = JSON.parse(init.body as string) as Record<string, unknown>;
        if (url.endsWith("/issue")) {
          expect(body.host).toBe("app.example.com");
          return Promise.resolve(
            jsonResponse({
              challenge: "c1",
              kind: "pow",
              level: 0,
              expiresAt: 9e9,
              params: { seed: "s", bits: 6 },
            }),
          );
        }
        if (url.endsWith("/solve")) {
          expect((body.answer as { nonce: string }).nonce).toMatch(/^[0-9]+$/);
          return Promise.resolve(jsonResponse({ success: true, ticket: "tk" }));
        }
        return Promise.resolve(jsonResponse({ token: "gct1.x.y", expiresAt: 9e9 }));
      }),
    );
    const post = vi.fn();
    const parent = { postMessage: post } as unknown as Window;
    const root = document.createElement("div");
    const app = new FrameApp(
      root,
      { sitekey: "k", parentOrigin: PARENT, action: "login", locale: "es" },
      parent,
      "https://captcha.example.com",
    );
    await app.run();
    expect(calls.map((c) => c.split("/").pop())).toEqual(["issue", "solve", "redeem"]);
    expect(post).toHaveBeenCalledWith(
      { ns: "guardian-captcha", type: "token", token: "gct1.x.y", expiresAt: 9e9 },
      PARENT,
    );
  });

  it("incluye el campo señuelo (vacío) y avisa error si el servidor rechaza", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() => Promise.resolve(new Response("{}", { status: 404 }))),
    );
    const post = vi.fn();
    const parent = { postMessage: post } as unknown as Window;
    const root = document.createElement("div");
    const app = new FrameApp(
      root,
      { sitekey: "k", parentOrigin: PARENT, action: "login", locale: "en" },
      parent,
      "https://captcha.example.com",
    );
    expect(root.querySelector<HTMLInputElement>("input[name=website]")?.tabIndex).toBe(-1);
    await app.run();
    expect(post).toHaveBeenCalledWith(
      { ns: "guardian-captcha", type: "error", code: "failed" },
      PARENT,
    );
  });

  it("429 con Retry-After: avisa con el tiempo, informa rate-limited y reintenta solo al vencer", async () => {
    vi.useFakeTimers();
    try {
      let issues = 0;
      vi.stubGlobal(
        "fetch",
        vi.fn((url: string) => {
          if (url.endsWith("/issue")) {
            issues += 1;
            if (issues === 1) {
              return Promise.resolve(
                new Response("{}", { status: 429, headers: { "retry-after": "30" } }),
              );
            }
            return Promise.resolve(
              jsonResponse({
                challenge: "c1",
                kind: "bypass",
                level: 0,
                expiresAt: 9e9,
                params: {},
              }),
            );
          }
          if (url.endsWith("/solve"))
            return Promise.resolve(jsonResponse({ success: true, ticket: "t" }));
          return Promise.resolve(jsonResponse({ token: "gct1.x.y", expiresAt: 9e9 }));
        }),
      );
      const post = vi.fn();
      const root = document.createElement("div");
      const app = new FrameApp(
        root,
        { sitekey: "k", parentOrigin: PARENT, action: "login", locale: "es" },
        { postMessage: post } as unknown as Window,
        "https://captcha.example.com",
      );
      await app.run();
      expect(post).toHaveBeenCalledWith(
        { ns: "guardian-captcha", type: "error", code: "rate-limited" },
        PARENT,
      );
      expect(root.textContent).toContain("30 s");
      await vi.advanceTimersByTimeAsync(30_000);
      expect(issues).toBe(2);
      expect(post).toHaveBeenCalledWith(
        { ns: "guardian-captcha", type: "token", token: "gct1.x.y", expiresAt: 9e9 },
        PARENT,
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("Retry-After ausente o absurdo se acota (un minuto / una hora)", () => {
    expect(parseRetryAfter(null)).toBe(60);
    expect(parseRetryAfter("abc")).toBe(60);
    expect(parseRetryAfter("0")).toBe(1);
    expect(parseRetryAfter("999999")).toBe(3600);
    expect(parseRetryAfter("45")).toBe(45);
  });

  it("gateway-client-failover-denied: el servidor devuelve el gateway de nuevo y el widget lo sigue mostrando", async () => {
    const solved: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string, init: RequestInit) => {
        const body = JSON.parse(init.body as string) as Record<string, unknown>;
        if (url.endsWith("/issue")) {
          return Promise.resolve(
            jsonResponse({
              challenge: "c1",
              kind: "gateway",
              level: 0,
              expiresAt: 9e9,
              params: {},
            }),
          );
        }
        solved.push(String(body.challenge));
        return Promise.resolve(
          jsonResponse({
            success: false,
            next: { challenge: "c2", kind: "gateway", level: 0, expiresAt: 9e9, params: {} },
          }),
        );
      }),
    );
    const post = vi.fn();
    const root = document.createElement("div");
    const app = new FrameApp(
      root,
      { sitekey: "k", parentOrigin: PARENT, action: "login", locale: "en" },
      { postMessage: post } as unknown as Window,
      "https://captcha.example.com",
    );
    await app.run();
    // 1.º gateway (c1) -> rechazo -> el siguiente es otro gateway (c2), nunca un desafío local
    expect(solved.slice(0, 2)).toEqual(["c1", "c2"]);
  });
});
