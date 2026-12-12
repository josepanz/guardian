import type { Request, Response } from "express";
import { createCorsMiddleware } from "./cors.middleware";

interface Captured {
  headers: Record<string, string>;
  status?: number;
  ended: boolean;
  nexted: boolean;
}

function run(
  allowed: string[],
  req: { method?: string; path?: string; headers?: Record<string, string> },
): Captured {
  const out: Captured = { headers: {}, ended: false, nexted: false };
  const res = {
    setHeader: (k: string, v: string) => (out.headers[k] = v),
    status: (s: number) => {
      out.status = s;
      return res;
    },
    end: () => {
      out.ended = true;
    },
  } as unknown as Response;
  createCorsMiddleware(allowed)(
    { method: "GET", path: "/x", headers: {}, ...req } as unknown as Request,
    res,
    () => {
      out.nexted = true;
    },
  );
  return out;
}

const ALLOWED = ["https://app.example.com"];

describe("createCorsMiddleware", () => {
  it("permite un origen de la allowlist con credenciales y Vary", () => {
    const r = run(ALLOWED, { headers: { origin: "https://app.example.com" } });
    expect(r.headers["Access-Control-Allow-Origin"]).toBe("https://app.example.com");
    expect(r.headers["Access-Control-Allow-Credentials"]).toBe("true");
    expect(r.headers["Vary"]).toBe("Origin");
    expect(r.nexted).toBe(true);
  });

  it("NO refleja un origen fuera de la allowlist ni usa comodín con credenciales", () => {
    for (const origin of ["https://evil.example.org", "null", "https://app.example.com:8443"]) {
      const r = run(ALLOWED, { headers: { origin } });
      expect(r.headers["Access-Control-Allow-Origin"]).toBeUndefined();
      expect(r.headers["Access-Control-Allow-Credentials"]).toBeUndefined();
      expect(r.headers["Vary"]).toBe("Origin");
    }
  });

  it("con allowlist vacía rechaza todo origen cruzado", () => {
    const r = run([], { headers: { origin: "https://app.example.com" } });
    expect(r.headers["Access-Control-Allow-Origin"]).toBeUndefined();
  });

  it("el preflight de un origen permitido responde 204 con métodos y headers", () => {
    const r = run(ALLOWED, {
      method: "OPTIONS",
      headers: { origin: "https://app.example.com", "access-control-request-method": "POST" },
    });
    expect(r.status).toBe(204);
    expect(r.headers["Access-Control-Allow-Methods"]).toContain("POST");
    expect(r.nexted).toBe(false);
  });

  it("el preflight de un origen no permitido responde 403 sin headers de permiso", () => {
    const r = run(ALLOWED, {
      method: "OPTIONS",
      headers: { origin: "https://evil.example.org", "access-control-request-method": "POST" },
    });
    expect(r.status).toBe(403);
    expect(r.headers["Access-Control-Allow-Methods"]).toBeUndefined();
  });

  it("/.well-known es público: `*` sin credenciales", () => {
    const r = run([], {
      path: "/.well-known/jwks.json",
      headers: { origin: "https://x.example.org" },
    });
    expect(r.headers["Access-Control-Allow-Origin"]).toBe("*");
    expect(r.headers["Access-Control-Allow-Credentials"]).toBeUndefined();
    expect(r.nexted).toBe(true);
  });
});
