// `TRUSTED_PROXIES` con la palabra `cloudflare`: detrás de Render (proxy 10.x) con Cloudflare delante,
// `X-Forwarded-For` llega como "cliente, edge de Cloudflare". Confiando en los dos saltos, la IP real es
// la del cliente y no la del edge (que rompía `bindIp` del captcha con `ip_mismatch`).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createTestApp, type TestApp } from "../support/app";

type TrustFn = (addr: string, hop: number) => boolean;

describe("TRUSTED_PROXIES con cloudflare (e2e)", () => {
  let t: TestApp;
  let trust: TrustFn;

  beforeAll(async () => {
    t = await createTestApp({ TRUSTED_PROXIES: "10.0.0.0/8,cloudflare" });
    const express = t.app.getHttpAdapter().getInstance();
    trust = express.get("trust proxy fn") as TrustFn;
  });

  afterAll(async () => {
    await t.app.close();
  });

  it("confía en el proxy de la plataforma y en los edges de Cloudflare, no en el cliente", () => {
    expect(trust("10.12.0.5", 0)).toBe(true);
    expect(trust("104.16.1.2", 1)).toBe(true);
    expect(trust("172.71.10.20", 1)).toBe(true);
    expect(trust("2606:4700:10::1", 1)).toBe(true);
    expect(trust("131.100.20.30", 2)).toBe(false);
    expect(trust("2800:a4::1", 2)).toBe(false);
  });
});
