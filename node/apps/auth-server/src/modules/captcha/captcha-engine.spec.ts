// Unitarios del motor: hostnames y frame-ancestors, validación de la config por sitio, escalera de
// riesgo, señales, sellos firmados (un desafío sin resolver no es un ticket) y adapters del gateway
// con el proveedor simulado.
import { OutboundError, type OutboundResponse } from "../outbound/outbound.service";
import { buildHarness } from "../../../test/support/harness";
import { CaptchaKeysService } from "./captcha-keys.service";
import { escapeHtml, frameCsp, frameHtml } from "./captcha-assets.service";
import type { SiteConfig } from "./captcha.types";
import { HcaptchaAdapter, RecaptchaAdapter, TurnstileAdapter } from "./gateway/gateway.adapters";
import {
  frameAncestors,
  hostAllowed,
  hostMatches,
  hostOfOrigin,
  normalizeHostPattern,
} from "./hosts";
import { chooseStep } from "./risk.service";
import { evaluateSignals, signalScore } from "./signals";
import { DEFAULT_CONFIG, readSiteConfig, validateSiteConfigInput } from "./site-config";

describe("hostnames permitidos y frame-ancestors", () => {
  it("normaliza y rechaza patrones peligrosos", () => {
    expect(normalizeHostPattern(" App.Example.COM ")).toBe("app.example.com");
    expect(normalizeHostPattern("*.example.com")).toBe("*.example.com");
    for (const bad of [
      "*",
      "*.com",
      "*.localhost",
      "a b",
      "http://x.com",
      "ex*.com",
      "",
      "a..b",
      "-a.com",
    ]) {
      expect(normalizeHostPattern(bad)).toBeUndefined();
    }
  });

  it("el comodín cubre subdominios de cualquier profundidad pero no el apex ni dominios parecidos", () => {
    expect(hostMatches("a.example.com", "*.example.com")).toBe(true);
    expect(hostMatches("a.b.example.com", "*.example.com")).toBe(true);
    expect(hostMatches("example.com", "*.example.com")).toBe(false);
    expect(hostMatches("evilexample.com", "*.example.com")).toBe(false);
    expect(hostMatches("example.com.evil.org", "*.example.com")).toBe(false);
    expect(hostMatches("EXAMPLE.com", "example.com")).toBe(true);
    expect(hostAllowed("x.example.org", ["a.example.com", "*.example.org"])).toBe(true);
    expect(hostAllowed("x.example.org", [])).toBe(false);
  });

  it("hostOfOrigin exige https (http solo en localhost) y un origen exacto", () => {
    expect(hostOfOrigin("https://app.example.com")).toBe("app.example.com");
    expect(hostOfOrigin("http://app.example.com")).toBeUndefined();
    expect(hostOfOrigin("http://localhost:5173")).toBe("localhost");
    expect(hostOfOrigin("https://app.example.com/x")).toBeUndefined();
    expect(hostOfOrigin("javascript:alert(1)")).toBeUndefined();
  });

  it("frame-ancestors sale de los hostnames del sitio, nunca es `*`, y sin hosts es 'none'", () => {
    expect(frameAncestors(["app.example.com", "*.example.org"])).toBe(
      "https://app.example.com https://*.example.org",
    );
    expect(frameAncestors([])).toBe("'none'");
    expect(frameAncestors(["localhost"])).toContain("http://localhost:*");
    const csp = frameCsp(["app.example.com"], DEFAULT_CONFIG);
    expect(csp).toContain("frame-ancestors https://app.example.com");
    expect(csp).toContain("default-src 'none'");
    expect(csp).not.toContain("'unsafe-inline'");
  });

  it("el CSP del frame abre solo los dominios del proveedor cuando la escalera usa gateway", () => {
    const config: SiteConfig = {
      ...DEFAULT_CONFIG,
      ladder: [{ minScore: 0, kind: "gateway" }],
      gateway: { provider: "turnstile", siteKey: "k", failover: true },
    };
    expect(frameCsp(["a.example.com"], config)).toContain("https://challenges.cloudflare.com");
    expect(frameCsp(["a.example.com"], DEFAULT_CONFIG)).not.toContain("cloudflare");
  });

  it("el HTML del frame escapa todo valor del request", () => {
    expect(escapeHtml(`"><script>x</script>&'`)).toBe(
      "&quot;&gt;&lt;script&gt;x&lt;/script&gt;&amp;&#39;",
    );
    const html = frameHtml({
      siteKey: `k"><img src=x onerror=1>`,
      parentOrigin: "https://a.example.com",
      action: "login",
      locale: "es",
    });
    expect(html).not.toContain("<img");
    expect(html).toContain("data-gdn-frame");
  });

  it("el HTML del frame lleva los tokens de tema escapados y solo si vienen", () => {
    const base = {
      siteKey: "k",
      parentOrigin: "https://a.example.com",
      action: "login",
      locale: "es",
    };
    expect(frameHtml(base)).not.toContain("data-primary");
    const html = frameHtml({
      ...base,
      theme: { theme: "dark", primary: "112233", radius: "12" },
    });
    expect(html).toContain(`data-theme="dark" data-primary="112233" data-radius="12"`);
    const hostile = frameHtml({ ...base, theme: { primary: `"><script>` } });
    expect(hostile).not.toContain("<script>x");
    expect(hostile).toContain("&quot;&gt;&lt;script&gt;");
  });
});

describe("configuración por sitio", () => {
  const seal = (id: string, a: string): string => `mac(${id}:${a})`;

  it("lo guardado inválido cae al default seguro (nunca a 'sin captcha')", () => {
    const c = readSiteConfig({
      ladder: "x",
      powBits: { min: 99 },
      bindIp: "si",
      gateway: { provider: "otro" },
    });
    expect(c.ladder).toEqual(DEFAULT_CONFIG.ladder);
    expect(c.bindIp).toBe(true);
    expect(c.gateway).toBeUndefined();
    expect(readSiteConfig(null)).toMatchObject({ enforcedActions: [] });
  });

  it("valida la escalera: el primer umbral en 0, sin repetidos, gateway solo con su sección", () => {
    const bad = (cfg: unknown): boolean => !validateSiteConfigInput(cfg, seal).ok;
    expect(bad({ ladder: [{ minScore: 10, kind: "pow" }] })).toBe(true);
    expect(
      bad({
        ladder: [
          { minScore: 0, kind: "pow" },
          { minScore: 0, kind: "slider" },
        ],
      }),
    ).toBe(true);
    expect(bad({ ladder: [{ minScore: 0, kind: "nope" }] })).toBe(true);
    expect(bad({ ladder: [{ minScore: 0, kind: "gateway" }] })).toBe(true);
    expect(bad({ powBits: { min: 20, max: 10 } })).toBe(true);
    expect(bad({ enforcedActions: ["Login!"] })).toBe(true);
    expect(bad({})).toBe(false);
  });

  it("ordena la escalera y guarda las respuestas del banco solo como MAC", () => {
    const r = validateSiteConfigInput(
      {
        ladder: [
          { minScore: 50, kind: "slider" },
          { minScore: 0, kind: "pow" },
        ],
        riddles: [{ id: "q1", prompts: { es: "¿?" }, answers: ["Sí", "SI", "si"] }],
      },
      seal,
    );
    if (!r.ok) throw new Error("debería ser válida");
    expect(r.config.ladder.map((s) => s.kind)).toEqual(["pow", "slider"]);
    expect(r.config.riddles[0]?.answerMacs).toEqual(["mac(q1:si)"]); // normalizadas y deduplicadas
  });

  it("una actualización parcial conserva lo no enviado", () => {
    const base = readSiteConfig({ bindIp: false, enforcedActions: ["login"] });
    const r = validateSiteConfigInput({ slider: { tolerancePx: 3, trackWidth: 200 } }, seal, base);
    if (!r.ok) throw new Error("debería ser válida");
    expect(r.config.bindIp).toBe(false);
    expect(r.config.enforcedActions).toEqual(["login"]);
    expect(r.config.slider.tolerancePx).toBe(3);
  });
});

describe("escalera de riesgo y señales", () => {
  const all = (): boolean => true;

  it("cada umbral escala al siguiente tipo", () => {
    expect(chooseStep(DEFAULT_CONFIG, 0, all)).toEqual({ kind: "pow", level: 0 });
    expect(chooseStep(DEFAULT_CONFIG, 34, all).kind).toBe("pow");
    expect(chooseStep(DEFAULT_CONFIG, 35, all)).toEqual({ kind: "arithmetic", level: 1 });
    expect(chooseStep(DEFAULT_CONFIG, 100, all)).toEqual({ kind: "slider", level: 2 });
  });

  it("el último escalón puede ser el gateway y, si no está disponible, baja al anterior", () => {
    const config: SiteConfig = {
      ...DEFAULT_CONFIG,
      ladder: [
        { minScore: 0, kind: "pow" },
        { minScore: 60, kind: "gateway" },
      ],
      gateway: { provider: "hcaptcha", siteKey: "k", failover: false },
    };
    expect(chooseStep(config, 80, all).kind).toBe("gateway");
    expect(chooseStep(config, 80, (k) => k !== "gateway").kind).toBe("pow");
    expect(
      chooseStep({ ...DEFAULT_CONFIG, ladder: [{ minScore: 0, kind: "riddle" }] }, 0, () => false)
        .kind,
    ).toBe("arithmetic");
  });

  it("honeypot y timing", () => {
    expect(evaluateSignals({ honeypot: undefined, elapsedMs: 5000, minSolveMs: 700 })).toEqual({
      ok: true,
    });
    expect(evaluateSignals({ honeypot: "", elapsedMs: 5000, minSolveMs: 700 })).toEqual({
      ok: true,
    });
    expect(evaluateSignals({ honeypot: "x", elapsedMs: 5000, minSolveMs: 700 })).toEqual({
      ok: false,
      reason: "honeypot",
    });
    expect(evaluateSignals({ honeypot: "", elapsedMs: 699, minSolveMs: 700 })).toEqual({
      ok: false,
      reason: "too_fast",
    });
    expect(signalScore("bot")).toBe(100);
    expect(signalScore("")).toBe(0);
  });
});

describe("sellos firmados (sin resolver no hay canje)", () => {
  let keys: CaptchaKeysService;
  beforeAll(async () => {
    const h = await buildHarness();
    keys = new CaptchaKeysService(h.keys);
  });

  const payload = { sid: "s1", cid: "c1", kind: "pow", lvl: 0 };

  it("abre lo que selló y rechaza otro sitio, otro ámbito y cualquier alteración", () => {
    const challenge = keys.seal("s1", "challenge", payload);
    expect(keys.open("s1", "challenge", challenge)?.payload).toMatchObject(payload);
    expect(keys.open("s2", "challenge", challenge)).toBeUndefined(); // otro sitio
    expect(keys.open("s1", "ticket", challenge)).toBeUndefined(); // un desafío NO es un ticket
    expect(keys.open("s1", "ticket", challenge.replace(/^gch1/, "gtk1"))).toBeUndefined();
    const [p, body, tag] = challenge.split(".") as [string, string, string];
    const flipped = `${p}.${body.slice(0, -2)}AA.${tag}`;
    expect(keys.open("s1", "challenge", flipped)).toBeUndefined();
    expect(keys.open("s1", "challenge", `${p}.${body}.${tag.slice(0, -2)}AA`)).toBeUndefined();
    for (const junk of ["", "a.b", "gch1.x.y", "gch1.!!.!!", `${p}.${body}`]) {
      expect(keys.open("s1", "challenge", junk)).toBeUndefined();
    }
  });

  it("la secreta se compara en tiempo constante y solo por su HMAC", () => {
    const hash = keys.secretHash("s1", 1, "gcs.pub.secreta");
    expect(hash).not.toContain("secreta");
    expect(keys.secretMatches("s1", 1, "gcs.pub.secreta", hash)).toBe(true);
    expect(keys.secretMatches("s1", 1, "gcs.pub.otra", hash)).toBe(false);
    expect(keys.secretMatches("s2", 1, "gcs.pub.secreta", hash)).toBe(false);
  });
});

describe("adapters del gateway (proveedor simulado)", () => {
  const reply = (status: number, body: string): OutboundResponse => ({
    status,
    headers: new Headers(),
    body: Buffer.from(body),
  });
  const adapters = [
    ["turnstile", TurnstileAdapter, "challenges.cloudflare.com"],
    ["hcaptcha", HcaptchaAdapter, "hcaptcha.com"],
    ["recaptcha", RecaptchaAdapter, "google.com/recaptcha"],
  ] as const;

  describe.each(adapters)("%s", (provider, Adapter, host) => {
    const make = (impl: () => Promise<OutboundResponse>) => {
      const request = vi.fn(impl);
      return { adapter: new Adapter({ request } as never), request };
    };

    it("acepta, rechaza y distingue 'no responde'", async () => {
      const ok = make(() => Promise.resolve(reply(200, '{"success":true}')));
      expect(ok.adapter.provider).toBe(provider);
      expect(
        await ok.adapter.verify({ secret: "s", response: "r", remoteIp: "203.0.113.1" }),
      ).toEqual({ status: "ok" });
      const [url, init] = ok.request.mock.calls[0] as unknown as [
        string,
        { body: string; method: string },
      ];
      expect(url).toContain(host);
      expect(init.method).toBe("POST");
      expect(init.body).toContain("remoteip=203.0.113.1");

      const no = make(() => Promise.resolve(reply(200, '{"success":false,"error-codes":["x"]}')));
      expect(await no.adapter.verify({ secret: "s", response: "r" })).toEqual({
        status: "rejected",
      });

      for (const down of [
        make(() => Promise.reject(new OutboundError("TIMEOUT"))),
        make(() => Promise.reject(new OutboundError("CIRCUIT_OPEN"))),
        make(() => Promise.resolve(reply(503, ""))),
        make(() => Promise.resolve(reply(429, "{}"))),
        make(() => Promise.resolve(reply(200, "<html>"))),
      ]) {
        expect(await down.adapter.verify({ secret: "s", response: "r" })).toEqual({
          status: "unavailable",
        });
      }
    });

    it("un error que no es de red no se traga", async () => {
      const boom = make(() => Promise.reject(new Error("bug")));
      await expect(boom.adapter.verify({ secret: "s", response: "r" })).rejects.toThrow("bug");
    });
  });

  it("recaptcha v3: score bajo se rechaza", async () => {
    const low = new RecaptchaAdapter({
      request: () => Promise.resolve(reply(200, '{"success":true,"score":0.2}')),
    } as never);
    expect(await low.verify({ secret: "s", response: "r" })).toEqual({ status: "rejected" });
    const high = new RecaptchaAdapter({
      request: () => Promise.resolve(reply(200, '{"success":true,"score":0.9}')),
    } as never);
    expect(await high.verify({ secret: "s", response: "r" })).toEqual({ status: "ok" });
  });
});
