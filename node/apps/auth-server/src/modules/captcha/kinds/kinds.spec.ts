// Unitarios por tipo de desafío (`ChallengeKind`): cada uno verifica en el servidor, rechaza lo
// incorrecto y no deja canjear sin verificación. Claves reales del KeyRing de pruebas.
import { verifyPow } from "@josepanz/guardian-core";
import { buildHarness } from "../../../../test/support/harness";
import { CaptchaKeysService } from "../captcha-keys.service";
import type { ChallengeKind, JsonRecord, KindServices, SiteConfig } from "../captcha.types";
import { DEFAULT_CONFIG, normalizeAnswer, validateSiteConfigInput } from "../site-config";
import { arithmeticKind, parseIntegerAnswer } from "./arithmetic.kind";
import { adaptiveBits, powKind } from "./pow.kind";
import { riddleKind } from "./riddle.kind";
import { sliderKind } from "./slider.kind";

let services: KindServices;
let keys: CaptchaKeysService;
const SITE = "site-uuid-1";

beforeAll(async () => {
  const h = await buildHarness();
  keys = new CaptchaKeysService(h.keys);
  services = keys.servicesFor(SITE, 1, 1, true);
});

const ctx = (config: SiteConfig = DEFAULT_CONFIG, score = 0) => ({
  cid: "cid-1",
  config,
  score,
  locale: "es",
  services,
});

const verify = (
  kind: ChallengeKind,
  state: JsonRecord,
  answer: unknown,
  elapsedMs = 10_000,
  config: SiteConfig = DEFAULT_CONFIG,
) => kind.verify({ cid: "cid-1", state, answer, elapsedMs, config, services });

const solveArithmetic = (p: JsonRecord): number => {
  const a = p.a as number;
  const b = p.b as number;
  return p.op === "+" ? a + b : p.op === "-" ? a - b : a * b;
};

describe("pow", () => {
  it("la dificultad se adapta al puntaje de riesgo", () => {
    expect(adaptiveBits(12, 20, 0)).toBe(12);
    expect(adaptiveBits(12, 20, 100)).toBe(20);
    expect(adaptiveBits(12, 20, 50)).toBe(16);
    expect(adaptiveBits(12, 20, 500)).toBe(20);
    const low = powKind.issue(ctx(DEFAULT_CONFIG, 0)).params.bits as number;
    const high = powKind.issue(ctx(DEFAULT_CONFIG, 100)).params.bits as number;
    expect(high).toBeGreaterThan(low);
  });

  it("acepta un nonce válido y rechaza uno inválido, sin respuesta en claro en el estado", () => {
    const issued = powKind.issue(ctx());
    const { seed, bits } = issued.state as { seed: string; bits: number };
    expect(JSON.stringify(issued.state)).not.toContain("nonce");
    let nonce = 0;
    while (!verifyPow(seed, String(nonce), bits)) nonce++;
    expect(verify(powKind, issued.state, { nonce: String(nonce) })).toEqual({ ok: true });
    expect(verify(powKind, issued.state, { nonce: "abc" })).toMatchObject({ ok: false });
    expect(verify(powKind, issued.state, "no-objeto")).toEqual({ ok: false, reason: "invalid" });
    expect(verify(powKind, {}, { nonce: "1" })).toEqual({ ok: false, reason: "invalid" });
  });
});

describe("arithmetic", () => {
  it("verifica en el servidor con un HMAC: el resultado nunca viaja", () => {
    const issued = arithmeticKind.issue(ctx());
    const result = solveArithmetic(issued.params);
    expect(JSON.stringify(issued)).not.toContain(`"result"`);
    expect(verify(arithmeticKind, issued.state, result)).toEqual({ ok: true });
    expect(verify(arithmeticKind, issued.state, String(result))).toEqual({ ok: true });
    expect(verify(arithmeticKind, issued.state, result + 1)).toEqual({
      ok: false,
      reason: "wrong",
    });
    expect(verify(arithmeticKind, issued.state, "abc")).toEqual({ ok: false, reason: "invalid" });
    expect(verify(arithmeticKind, {}, result)).toEqual({ ok: false, reason: "invalid" });
  });

  it("la respuesta está ligada al desafío (cid): la de otro desafío no vale", () => {
    const a = arithmeticKind.issue(ctx());
    const other = arithmeticKind.verify({
      cid: "otro-cid",
      state: a.state,
      answer: solveArithmetic(a.params),
      elapsedMs: 10_000,
      config: DEFAULT_CONFIG,
      services,
    });
    expect(other).toEqual({ ok: false, reason: "wrong" });
  });

  it("nunca produce restas negativas y normaliza enteros", () => {
    for (let i = 0; i < 100; i++) {
      expect(
        solveArithmetic(arithmeticKind.issue(ctx(DEFAULT_CONFIG, 90)).params),
      ).toBeGreaterThanOrEqual(0);
    }
    expect(parseIntegerAnswer(" 12 ")).toBe("12");
    expect(parseIntegerAnswer("-3")).toBe("-3");
    expect(parseIntegerAnswer("1e3")).toBeUndefined();
    expect(parseIntegerAnswer("")).toBeUndefined();
  });
});

describe("riddle", () => {
  const seal = (_id: string, answer: string): string => services.riddleMac(_id, answer);
  const bank = (): SiteConfig => {
    const r = validateSiteConfigInput(
      {
        riddles: [
          {
            id: "capital",
            prompts: {
              es: "¿Capital de Francia?",
              en: "Capital of France?",
              pt: "Qual é a capital da França?",
            },
            answers: ["París", "paris"],
          },
        ],
      },
      seal,
    );
    if (!r.ok) throw new Error("config inválida");
    return r.config;
  };

  it("sin banco no está disponible; con banco sí", () => {
    expect(riddleKind.isAvailable(DEFAULT_CONFIG)).toBe(false);
    expect(riddleKind.isAvailable(bank())).toBe(true);
  });

  it("i18n: usa el idioma pedido y cae al por defecto", () => {
    const config = bank();
    expect(riddleKind.issue({ ...ctx(config), locale: "en" }).params.prompt).toBe(
      "Capital of France?",
    );
    expect(riddleKind.issue({ ...ctx(config), locale: "pt-BR" }).params.prompt).toBe(
      "Qual é a capital da França?",
    );
    expect(riddleKind.issue({ ...ctx(config), locale: "fr" }).params.prompt).toBe(
      "¿Capital de Francia?",
    );
  });

  it("normaliza (minúsculas, sin acentos, espacios) y compara contra el HMAC, nunca contra texto", () => {
    const config = bank();
    expect(JSON.stringify(config)).not.toMatch(/par[ií]s/i);
    const state = riddleKind.issue(ctx(config)).state;
    for (const ok of ["París", "  PARIS ", "paris", "pAríS"]) {
      expect(verify(riddleKind, state, ok, 10_000, config)).toEqual({ ok: true });
    }
    expect(verify(riddleKind, state, "londres", 10_000, config)).toEqual({
      ok: false,
      reason: "wrong",
    });
    expect(verify(riddleKind, state, "   ", 10_000, config)).toEqual({
      ok: false,
      reason: "invalid",
    });
    expect(verify(riddleKind, state, 42, 10_000, config)).toEqual({ ok: false, reason: "invalid" });
    expect(verify(riddleKind, { riddleId: "otra" }, "paris", 10_000, config)).toEqual({
      ok: false,
      reason: "invalid",
    });
  });

  it("normalizeAnswer", () => {
    expect(normalizeAnswer("  Ñandú   Verde ")).toBe("nandu verde");
  });

  it("el HMAC depende de la clave del sitio: el de otro sitio no valida", () => {
    const config = bank();
    const state = riddleKind.issue(ctx(config)).state;
    const foreign = keys.servicesFor("otro-sitio", 1, 1, false);
    const res = riddleKind.verify({
      cid: "c",
      state,
      answer: "paris",
      elapsedMs: 10_000,
      config,
      services: foreign,
    });
    expect(res).toEqual({ ok: false, reason: "wrong" });
  });
});

describe("slider", () => {
  it("valida el offset en el servidor con tolerancia", () => {
    const issued = sliderKind.issue(ctx());
    const target = issued.params.target as number;
    const tol = DEFAULT_CONFIG.slider.tolerancePx;
    expect(verify(sliderKind, issued.state, { offset: target })).toEqual({ ok: true });
    expect(verify(sliderKind, issued.state, { offset: target + tol })).toEqual({ ok: true });
    expect(verify(sliderKind, issued.state, { offset: target + tol + 1 })).toEqual({
      ok: false,
      reason: "wrong",
    });
    expect(verify(sliderKind, issued.state, { offset: -1 })).toEqual({
      ok: false,
      reason: "invalid",
    });
    expect(verify(sliderKind, issued.state, { offset: 9999 })).toEqual({
      ok: false,
      reason: "invalid",
    });
    expect(verify(sliderKind, issued.state, { offset: "x" })).toEqual({
      ok: false,
      reason: "invalid",
    });
    expect(verify(sliderKind, issued.state, null)).toEqual({ ok: false, reason: "invalid" });
  });

  it("exige un tiempo mínimo de arrastre medido por el servidor", () => {
    const issued = sliderKind.issue(ctx());
    const target = issued.params.target as number;
    const min = DEFAULT_CONFIG.minSolveMs.slider;
    expect(verify(sliderKind, issued.state, { offset: target }, min - 1)).toEqual({
      ok: false,
      reason: "too_fast",
    });
    expect(verify(sliderKind, issued.state, { offset: target }, min)).toEqual({ ok: true });
  });

  it("el objetivo queda dentro del recorrido, lejos de los bordes", () => {
    for (let i = 0; i < 50; i++) {
      const t = sliderKind.issue(ctx()).params.target as number;
      expect(t).toBeGreaterThanOrEqual(Math.floor(DEFAULT_CONFIG.slider.trackWidth * 0.2));
      expect(t).toBeLessThan(DEFAULT_CONFIG.slider.trackWidth);
    }
  });
});
