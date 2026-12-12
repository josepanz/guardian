import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { breachLookupKey } from "@josepanz/guardian-core";
import { FakeClock } from "../../../test/support/harness";
import { testConfig } from "../../../test/support/test-env";
import { OutboundService } from "../outbound/outbound.service";
import { PasswordPolicyService } from "./password-policy.service";

function policy(env: Record<string, string> = {}) {
  // Timeout de salida holgado: bajo la suite completa el primer fetch al servidor local puede
  // tardar más que los 5 s por defecto (era la causa del fallo intermitente).
  const config = testConfig({ OUTBOUND_TIMEOUT_MS: "30000", ...env });
  return new PasswordPolicyService(config, new OutboundService(config, new FakeClock()));
}

describe("PasswordPolicyService (NIST 800-63B)", () => {
  it("largo en puntos de código: 12 a 128, sin reglas de composición", async () => {
    const p = policy();
    expect(await p.check("a".repeat(11) + "b")).toEqual({ ok: false, reasons: ["trivial"] });
    expect(await p.check("corta")).toEqual({ ok: false, reasons: ["too_short"] });
    expect(await p.check("x".repeat(129))).toEqual({ ok: false, reasons: ["too_long"] });
    // 12 emojis = 12 puntos de código (24 unidades UTF-16): válido
    expect(await p.check("😀😁😂🤣😃😄😅😆😉😊😋😎")).toEqual({ ok: true });
    expect(await p.check("solo minusculas pero larga")).toEqual({ ok: true });
  });

  it("rechaza triviales, derivadas del identificador y de la lista local", async () => {
    const p = policy();
    expect(await p.check("abababababab")).toMatchObject({ ok: false, reasons: ["trivial"] });
    expect(await p.check("xx-ana.perez-xx!", ["ana.perez"])).toEqual({
      ok: false,
      reasons: ["contains_identifier"],
    });
    expect(await p.check("Password1234")).toEqual({ ok: false, reasons: ["breached"] });
  });

  describe("HIBP (k-anonymity)", () => {
    let server: Server;
    let url: string;
    let requested: string[] = [];
    let mode: "hit" | "miss" | "down" = "miss";
    const pwned = "una clave que aparece filtrada";

    beforeAll(async () => {
      const { suffix } = breachLookupKey(pwned);
      server = createServer((req, res) => {
        requested.push(req.url ?? "");
        // La aserción sobre la URL se hace en el test: un `expect` que falla dentro del handler
        // sería una excepción no capturada del servidor, no un fallo del test.
        if (mode === "down") {
          res.writeHead(503).end();
          return;
        }
        const body =
          mode === "hit"
            ? `0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n${suffix}:42\r\n`
            : "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n";
        res.writeHead(200, { "Content-Type": "text/plain" }).end(body);
      });
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      url = `http://127.0.0.1:${String((server.address() as AddressInfo).port)}/range`;
    });
    afterAll(() => {
      server.close();
    });

    it("solo envía el prefijo de 5 hex y rechaza si el sufijo aparece con conteo > 0", async () => {
      const p = policy({ HIBP_ENABLED: "true", HIBP_API_URL: url });
      mode = "hit";
      requested = [];
      expect(await p.check(pwned)).toEqual({ ok: false, reasons: ["breached"] });
      expect(requested).toHaveLength(1);
      expect(requested[0]).toMatch(/^\/range\/[0-9A-F]{5}$/);
      expect(requested[0]).toBe(`/range/${breachLookupKey(pwned).prefix}`);
      expect(requested.join()).not.toContain(pwned);
      mode = "miss";
      expect(await p.check(pwned)).toEqual({ ok: true });
    });

    it("sin HIBP o con HIBP caído queda la lista local (no bloquea el alta)", async () => {
      mode = "down";
      const p = policy({ HIBP_ENABLED: "true", HIBP_API_URL: url });
      expect(await p.check(pwned)).toEqual({ ok: true });
      expect(await p.check("letmein123456")).toEqual({ ok: false, reasons: ["breached"] });
      requested = [];
      const off = policy({ HIBP_API_URL: url });
      expect(await off.check(pwned)).toEqual({ ok: true });
      expect(requested).toHaveLength(0);
    });
  });
});
