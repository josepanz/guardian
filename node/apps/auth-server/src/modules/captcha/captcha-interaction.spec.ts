// Unitarios de 15b: buckets de UA, señales de interacción y su puntaje, secciones nuevas de la
// config por sitio, buffer de eventos (volcado por tiempo/tamaño, tope, pérdida acotada) y paginado.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FakePrisma } from "../../../test/support/fake-prisma";
import {
  BUFFER_CAP,
  CaptchaEventsService,
  FLUSH_BATCH,
  FLUSH_INTERVAL_MS,
  type CaptchaEventInput,
} from "./captcha-events.service";
import { boundedDims } from "./captcha-metrics.service";
import {
  clickRequired,
  interactionScore,
  readSignals,
  type InteractionSignals,
} from "./interaction";
import { DEFAULT_CONFIG, readSiteConfig, validateSiteConfigInput } from "./site-config";
import { suspiciousClient, uaBuckets } from "./ua";

describe("buckets de User-Agent", () => {
  it.each([
    [
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36",
      "chrome",
      "windows",
    ],
    [
      "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/130.0 Safari/537.36 Edg/130.0",
      "edge",
      "windows",
    ],
    ["Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0", "firefox", "linux"],
    [
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/17.0 Safari/605.1.15",
      "safari",
      "macos",
    ],
    [
      "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile Safari/604.1",
      "safari",
      "ios",
    ],
    [
      "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/130.0 Mobile Safari/537.36",
      "chrome",
      "android",
    ],
    ["curl/8.0", "other", "other"],
    ["", "other", "other"],
  ])("%s", (ua, browser, os) => {
    expect(uaBuckets(ua)).toEqual({ browser, os });
  });

  it("entrada acotada y sin UA", () => {
    expect(uaBuckets(undefined)).toEqual({ browser: "other", os: "other" });
    expect(uaBuckets("x".repeat(100_000) + " Firefox/1").browser).toBe("other"); // se recorta
  });

  it("cliente sospechoso: UA vacío, headless o sin Accept-Language", () => {
    expect(suspiciousClient("Mozilla/5.0 Chrome/130", "es")).toBe(false);
    expect(suspiciousClient("", "es")).toBe(true);
    expect(suspiciousClient(undefined, "es")).toBe(true);
    expect(suspiciousClient("Mozilla/5.0 HeadlessChrome/130", "es")).toBe(true);
    expect(suspiciousClient("Mozilla/5.0 Chrome/130", undefined)).toBe(true);
  });
});

describe("clickMode y señales de interacción", () => {
  it("clickRequired: never/always/risk (umbral o sospechoso)", () => {
    expect(clickRequired("never", 35, 100, true)).toBe(false);
    expect(clickRequired("always", 35, 0, false)).toBe(true);
    expect(clickRequired("risk", 35, 34, false)).toBe(false);
    expect(clickRequired("risk", 35, 35, false)).toBe(true);
    expect(clickRequired("risk", 35, 0, true)).toBe(true);
  });

  it("readSignals descarta lo fuera de rango o de otro tipo", () => {
    expect(readSignals(undefined)).toEqual({ interacted: false, webdriver: false });
    expect(
      readSignals({
        interacted: true,
        clickDelayMs: 500,
        pointerMoves: 12,
        webdriver: true,
        solveMs: 900,
      }),
    ).toEqual({
      interacted: true,
      clickDelayMs: 500,
      pointerMoves: 12,
      webdriver: true,
      solveMs: 900,
    });
    expect(
      readSignals({ interacted: "true", clickDelayMs: -1, pointerMoves: 1e9, solveMs: 1.5 }),
    ).toEqual({ interacted: false, webdriver: false });
  });

  const base: InteractionSignals = { interacted: true, webdriver: false };
  const w = DEFAULT_CONFIG.scoring;

  it("suma los pesos de las señales presentes (y solo con click exigido las de click)", () => {
    const click = { interaction: "click", minSolveMs: 700 } as const;
    expect(interactionScore(base, click, w)).toEqual({ score: 0, reasons: [] });
    expect(interactionScore({ ...base, webdriver: true }, click, w).score).toBe(w.webdriver);
    expect(interactionScore({ ...base, interacted: false }, click, w).reasons).toEqual([
      "clickSkipped",
    ]);
    const fast = interactionScore(
      { ...base, clickDelayMs: 10, pointerMoves: 0, solveMs: 100 },
      click,
      w,
    );
    expect(fast.reasons).toEqual(["clickTooFast", "noPointerMoves", "solveTooFast"]);
    expect(fast.score).toBe(w.clickTooFast + w.noPointerMoves + w.solveTooFast);
    // sin click exigido no cuentan las de click; pow (min 0) no cuenta solveTooFast
    const auto = { interaction: "auto", minSolveMs: 0 } as const;
    expect(
      interactionScore({ ...base, interacted: false, clickDelayMs: 1, solveMs: 1 }, auto, w).score,
    ).toBe(0);
  });

  it("un peso en 0 apaga la señal y el puntaje se acota a 100", () => {
    const ctx = { interaction: "click", minSolveMs: 700 } as const;
    const off = { ...w, webdriver: 0 };
    expect(interactionScore({ ...base, webdriver: true }, ctx, off).score).toBe(0);
    const heavy = { ...w, webdriver: 90, clickSkipped: 90 };
    expect(interactionScore({ interacted: false, webdriver: true }, ctx, heavy).score).toBe(100);
  });
});

describe("config por sitio: secciones 15b", () => {
  const seal = (_id: string, a: string): string => a;

  it("defaults seguros: casilla apagada, widget managed, onSuspended reject", () => {
    const c = readSiteConfig({});
    expect(c.interaction).toEqual({ clickMode: "never", riskThreshold: 35 });
    expect(c.widget.mode).toBe("managed");
    expect(c.onSuspended).toBe("reject");
    expect(c.scoring.webdriver).toBe(40);
    // lo inválido guardado vuelve al default (nunca a bypass)
    const bad = readSiteConfig({ onSuspended: "yes", interaction: { clickMode: "x" } });
    expect(bad.onSuspended).toBe("reject");
    expect(bad.interaction.clickMode).toBe("never");
  });

  it("valida y acepta las secciones nuevas; las parciales conservan lo no enviado", () => {
    const r = validateSiteConfigInput(
      {
        interaction: { clickMode: "risk", riskThreshold: 50 },
        scoring: { webdriver: 70 },
        widget: { mode: "invisible" },
        onSuspended: "bypass",
      },
      seal,
    );
    if (!r.ok) throw new Error(r.problems.join(","));
    expect(r.config.interaction).toEqual({ clickMode: "risk", riskThreshold: 50 });
    expect(r.config.scoring).toMatchObject({ webdriver: 70, perFailure: 20, clickSkipped: 30 });
    expect(r.config.widget.mode).toBe("invisible");
    expect(r.config.onSuspended).toBe("bypass");
    const next = validateSiteConfigInput({ interaction: { riskThreshold: 10 } }, seal, r.config);
    if (!next.ok) throw new Error("válida");
    expect(next.config.interaction).toEqual({ clickMode: "risk", riskThreshold: 10 });
    expect(next.config.onSuspended).toBe("bypass");
  });

  it.each([
    [{ interaction: { clickMode: "sometimes" } }, "interaction.clickMode"],
    [{ interaction: { riskThreshold: 101 } }, "interaction.riskThreshold"],
    [{ interaction: "x" }, "interaction.invalid"],
    [{ scoring: { webdriver: -1 } }, "scoring.webdriver"],
    [{ scoring: { perFailure: 0 } }, "scoring.perFailure"],
    [{ scoring: { inventada: 1 } }, "scoring.inventada"],
    [{ widget: { mode: "popup" } }, "widget.mode"],
    [{ onSuspended: "allow" }, "onSuspended.invalid"],
  ])("rechaza %j con %s", (cfg, problem) => {
    const r = validateSiteConfigInput(cfg, seal);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.problems).toContain(problem);
  });
});

describe("dimensiones de métricas acotadas", () => {
  const site = { allowedHosts: ["app.example.org", "*.example.net"] };
  const cfg = { enforcedActions: ["login"] };
  it("acción desconocida cae en other; hostname es el patrón permitido", () => {
    expect(
      boundedDims(site, cfg, {
        browser: "chrome",
        os: "linux",
        action: "login",
        host: "x.example.net",
      }),
    ).toEqual({
      browser: "chrome",
      os: "linux",
      action: "login",
      hostname: "*.example.net",
      provider: "other",
      level: "other",
    });
    expect(
      boundedDims(site, cfg, { browser: "chrome", os: "linux", action: "zzz", host: "otro.org" }),
    ).toMatchObject({ action: "other", hostname: "other" });
    expect(
      boundedDims(site, cfg, { browser: "a", os: "b", action: "default", host: "app.example.org" }),
    ).toMatchObject({ action: "default", hostname: "app.example.org" });
  });
});

describe("buffer de eventos", () => {
  let prisma: FakePrisma;
  let svc: CaptchaEventsService;
  const ev = (over: Partial<CaptchaEventInput> = {}): CaptchaEventInput => ({
    siteId: "00000000-0000-4000-8000-000000000001",
    outcome: "issued",
    action: "default",
    hostname: "app.example.org",
    ipH: "h1",
    browser: "chrome",
    os: "linux",
    ...over,
  });

  beforeEach(() => {
    vi.useFakeTimers();
    prisma = new FakePrisma();
    svc = new CaptchaEventsService(prisma as never);
  });
  afterEach(async () => {
    await svc.onModuleDestroy();
    vi.useRealTimers();
  });

  it("record no escribe en el acto: vuelca a los 2 s", async () => {
    svc.record(ev());
    expect(prisma.captchaEvent.rows).toHaveLength(0);
    expect(svc.pending).toBe(1);
    await vi.advanceTimersByTimeAsync(FLUSH_INTERVAL_MS + 10);
    expect(prisma.captchaEvent.rows).toHaveLength(1);
    expect(svc.pending).toBe(0);
  });

  it("vuelca al llegar a 200 sin esperar al timer", async () => {
    for (let i = 0; i < FLUSH_BATCH; i++) svc.record(ev());
    await svc.flush();
    expect(prisma.captchaEvent.rows).toHaveLength(FLUSH_BATCH);
  });

  it("con el buffer lleno descarta lo nuevo (tope) y no lanza", () => {
    // la base tarda: nada se vuelca mientras se llena
    const slow = vi
      .spyOn(prisma.captchaEvent, "createMany")
      .mockImplementation(() => new Promise(() => undefined));
    for (let i = 0; i < BUFFER_CAP + 50; i++) svc.record(ev());
    expect(svc.pending).toBeLessThanOrEqual(BUFFER_CAP);
    slow.mockRestore();
  });

  it("si la base falla, ese lote se pierde (documentado) y el servicio sigue", async () => {
    vi.spyOn(prisma.captchaEvent, "createMany").mockRejectedValueOnce(new Error("down"));
    svc.record(ev());
    await svc.flush();
    expect(prisma.captchaEvent.rows).toHaveLength(0);
    svc.record(ev());
    await svc.flush();
    expect(prisma.captchaEvent.rows).toHaveLength(1);
  });

  it("onModuleDestroy vuelca lo pendiente", async () => {
    svc.record(ev());
    await svc.onModuleDestroy();
    expect(prisma.captchaEvent.rows).toHaveLength(1);
  });

  it("list: orden descendente, tope de página 100 y filtros por outcome", async () => {
    for (let i = 0; i < 5; i++) {
      svc.record(
        ev({ outcome: i % 2 === 0 ? "issued" : "failed" }),
        new Date(Date.UTC(2026, 0, 1, 0, 0, i)),
      );
    }
    await svc.flush();
    const siteId = "00000000-0000-4000-8000-000000000001";
    const all = await svc.list(siteId, { limit: 1000 });
    expect(all.items.map((e) => e.ts)).toEqual([...all.items.map((e) => e.ts)].sort().reverse());
    const failed = await svc.list(siteId, { outcomes: ["failed"] });
    expect(failed.items).toHaveLength(2);
    const page = await svc.list(siteId, { limit: 2 });
    expect(page.nextCursor).not.toBeNull();
    const next = await svc.list(siteId, { limit: 2, cursor: page.nextCursor ?? "" });
    expect(next.items[0]?.id).not.toBe(page.items[1]?.id);
  });
});

describe("página del iframe: modo, ejecución y tamaño", () => {
  it("escribe data-mode/execution/size escapados y solo si vienen", async () => {
    const { frameHtml } = await import("./captcha-assets.service");
    const base = {
      siteKey: "k",
      parentOrigin: "https://a.example.com",
      action: "login",
      locale: "es",
    };
    expect(frameHtml(base)).not.toContain("data-mode");
    const html = frameHtml({
      ...base,
      widget: { mode: "invisible", execution: "execute", size: "compact" },
    });
    expect(html).toContain(`data-mode="invisible" data-execution="execute" data-size="compact"`);
    expect(frameHtml({ ...base, widget: { mode: `"><x` } })).not.toContain("<x");
  });

  it("escribe idioma del sitio, mínimo visible y pie escapados en data-*", async () => {
    const { frameHtml } = await import("./captcha-assets.service");
    const base = {
      siteKey: "k",
      parentOrigin: "https://a.example.com",
      action: "login",
      locale: "es",
    };
    expect(frameHtml(base)).not.toContain("data-footer");
    const html = frameHtml({
      ...base,
      defaultLocale: "pt",
      minVerifyingMs: 800,
      footer: { text: `A "B" & C`, linkText: "P'x", linkUrl: "https://example.com/?a=1&b=2" },
    });
    expect(html).toContain(`data-default-locale="pt" data-min-verifying-ms="800"`);
    expect(html).toContain(`data-footer-text="A &quot;B&quot; &amp; C"`);
    expect(html).toContain(`data-footer-link-text="P&#39;x"`);
    expect(html).toContain(`data-footer-link-url="https://example.com/?a=1&amp;b=2"`);
    expect(frameHtml({ ...base, footer: null })).not.toContain("data-footer");
  });
});
