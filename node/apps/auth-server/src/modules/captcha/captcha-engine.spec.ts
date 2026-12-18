// Unitarios del motor: hostnames y frame-ancestors, validación de la config por sitio, escalera de
// riesgo, señales, sellos firmados (un desafío sin resolver no es un ticket) y adapters del gateway
// con el proveedor simulado.
import { OutboundError, type OutboundResponse } from "../outbound/outbound.service";
import { buildHarness } from "../../../test/support/harness";
import { CaptchaKeysService } from "./captcha-keys.service";
import { escapeHtml, frameCsp, frameHtml } from "./captcha-assets.service";
import type { SiteConfig } from "./captcha.types";
import type { GatewayExpectation, GatewayVerifyInput } from "./gateway/gateway.types";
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
      gateway: {
        provider: "turnstile",
        siteKey: "k",
        failover: true,
        minScore: 0.5,
        clientFailoverExtraBits: 2,
      },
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
    expect(chooseStep(DEFAULT_CONFIG, 0, all)).toMatchObject({ kind: "pow", level: 0 });
    expect(chooseStep(DEFAULT_CONFIG, 34, all).kind).toBe("pow");
    expect(chooseStep(DEFAULT_CONFIG, 35, all)).toMatchObject({ kind: "arithmetic", level: 1 });
    expect(chooseStep(DEFAULT_CONFIG, 100, all)).toMatchObject({ kind: "slider", level: 2 });
  });

  it("el último escalón puede ser el gateway y, si no está disponible, se endurece el más alto disponible (nunca uno más barato si hay otro)", () => {
    const config: SiteConfig = {
      ...DEFAULT_CONFIG,
      ladder: [
        { minScore: 0, kind: "pow" },
        { minScore: 60, kind: "gateway" },
      ],
      gateway: {
        provider: "hcaptcha",
        siteKey: "k",
        failover: false,
        minScore: 0.5,
        clientFailoverExtraBits: 2,
      },
    };
    expect(chooseStep(config, 80, all).kind).toBe("gateway");
    expect(chooseStep(config, 80, (k) => k !== "gateway")).toMatchObject({
      kind: "pow",
      hardened: true,
    });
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
  const expect_: GatewayExpectation = {
    host: "app.example.com",
    allowedHosts: ["app.example.com", "*.example.org"],
    frameHost: "auth.example.com",
    action: "guardian-captcha",
    cdata: "cid-123",
    minScore: 0.5,
  };
  const input = (over: Partial<GatewayVerifyInput> = {}): GatewayVerifyInput => ({
    secret: "s",
    response: "r",
    expect: expect_,
    ...over,
  });
  const ok = (extra: Record<string, unknown> = {}): string =>
    JSON.stringify({ success: true, hostname: "app.example.com", ...extra });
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
    const verdict = (body: string, over: Partial<GatewayVerifyInput> = {}) =>
      make(() => Promise.resolve(reply(200, body))).adapter.verify(input(over));

    it("acepta, rechaza y distingue 'no responde'", async () => {
      const good = make(() => Promise.resolve(reply(200, ok())));
      expect(good.adapter.provider).toBe(provider);
      expect(await good.adapter.verify(input({ remoteIp: "203.0.113.1" }))).toEqual({
        status: "ok",
      });
      const [url, init] = good.request.mock.calls[0] as unknown as [
        string,
        { body: string; method: string },
      ];
      expect(url).toContain(host);
      expect(init.method).toBe("POST");
      expect(init.body).toContain("remoteip=203.0.113.1");

      const no = make(() => Promise.resolve(reply(200, '{"success":false,"error-codes":["x"]}')));
      expect(await no.adapter.verify(input())).toEqual({ status: "rejected" });

      for (const down of [
        make(() => Promise.reject(new OutboundError("TIMEOUT"))),
        make(() => Promise.reject(new OutboundError("CIRCUIT_OPEN"))),
        make(() => Promise.resolve(reply(503, ""))),
        make(() => Promise.resolve(reply(429, "{}"))),
        make(() => Promise.resolve(reply(200, "<html>"))),
      ]) {
        expect(await down.adapter.verify(input())).toEqual({ status: "unavailable" });
      }
    });

    it("un error que no es de red no se traga", async () => {
      const boom = make(() => Promise.reject(new Error("bug")));
      await expect(boom.adapter.verify(input())).rejects.toThrow("bug");
    });

    it("hostname: debe ser el host firmado y estar permitido (o el del servidor de captcha)", async () => {
      expect(await verdict(ok({ hostname: "APP.example.com" }))).toEqual({ status: "ok" });
      // el widget corre en el iframe de guardian: el proveedor informa ese host
      expect(await verdict(ok({ hostname: "auth.example.com" }))).toEqual({ status: "ok" });
      const mismatch = { status: "rejected", code: "gateway-hostname-mismatch" };
      // permitido por comodín pero distinto del firmado
      expect(await verdict(ok({ hostname: "otro.example.org" }))).toEqual(mismatch);
      expect(await verdict(ok({ hostname: "evil.example.net" }))).toEqual(mismatch);
      expect(await verdict(ok({ hostname: "" }))).toEqual(mismatch);
      expect(await verdict(JSON.stringify({ success: true }))).toEqual(mismatch);
      // el comodín cuenta como permitido cuando coincide con el host firmado
      const wildcard = { ...expect_, host: "x.example.org" };
      expect(await verdict(ok({ hostname: "x.example.org" }), { expect: wildcard })).toEqual({
        status: "ok",
      });
      // host firmado que ya no está permitido: no vale ni coincidiendo
      const revoked = { ...expect_, allowedHosts: ["otro.example.com"] };
      expect(await verdict(ok(), { expect: revoked })).toEqual(mismatch);
    });

    it("action y cdata: solo si el proveedor los devuelve (no vacíos)", async () => {
      expect(await verdict(ok({ action: "guardian-captcha", cdata: "cid-123" }))).toEqual({
        status: "ok",
      });
      expect(await verdict(ok({ action: "", cdata: "" }))).toEqual({ status: "ok" });
      expect(await verdict(ok({ action: "login" }))).toEqual({
        status: "rejected",
        code: "gateway-action-mismatch",
      });
      expect(await verdict(ok({ cdata: "otro" }))).toEqual({
        status: "rejected",
        code: "gateway-cdata-mismatch",
      });
    });
  });

  it("recaptcha v3: score bajo el umbral configurable se rechaza con su código", async () => {
    const make = (body: string) =>
      new RecaptchaAdapter({ request: () => Promise.resolve(reply(200, body)) } as never);
    const low = make(ok({ score: 0.2 }));
    expect(await low.verify(input())).toEqual({ status: "rejected", code: "gateway-low-score" });
    expect(await make(ok({ score: 0.9 })).verify(input())).toEqual({ status: "ok" });
    // umbral propio del sitio
    expect(
      await make(ok({ score: 0.7 })).verify(input({ expect: { ...expect_, minScore: 0.8 } })),
    ).toEqual({ status: "rejected", code: "gateway-low-score" });
    expect(
      await make(ok({ score: 0.3 })).verify(input({ expect: { ...expect_, minScore: 0.1 } })),
    ).toEqual({ status: "ok" });
    // v2 no trae score: no se exige
    expect(await make(ok()).verify(input())).toEqual({ status: "ok" });
  });

  it("el score solo aplica a recaptcha", async () => {
    const t = new TurnstileAdapter({
      request: () => Promise.resolve(reply(200, ok({ score: 0.01 }))),
    } as never);
    expect(await t.verify(input())).toEqual({ status: "ok" });
  });
});
