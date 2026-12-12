import { webcrypto } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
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
});
