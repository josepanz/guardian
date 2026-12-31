import { describe, expect, it } from "vitest";
import type { RiddleEntry } from "./captcha.types";
import {
  answerRefs,
  DEFAULT_CONFIG,
  loginUiGuardProblems,
  loginUiHostOf,
  readSiteConfig,
  validateRiddles,
  validateSiteConfigInput,
} from "./site-config";

const seal = (id: string, answer: string): string => `mac(${id}:${answer})`;
const base: RiddleEntry[] = [
  { id: "q1", prompts: { es: "viejo" }, answerMacs: ["m1", "m2", "m3"] },
  { id: "q2", prompts: { es: "otro" }, answerMacs: ["n1"] },
];
const run = (raw: unknown): { out: readonly RiddleEntry[]; problems: string[] } => {
  const problems: string[] = [];
  return { out: validateRiddles(raw, seal, problems, base), problems };
};

describe("validateRiddles", () => {
  it("sin answers ni keepAnswers conserva todas las respuestas y reemplaza los prompts", () => {
    const { out, problems } = run([{ id: "q1", prompts: { es: "nuevo", en: "new" } }]);
    expect(problems).toEqual([]);
    expect(out).toEqual([
      { id: "q1", prompts: { es: "nuevo", en: "new" }, answerMacs: ["m1", "m2", "m3"] },
    ]);
  });

  it("answers reemplaza todas (normalizadas y selladas)", () => {
    const { out, problems } = run([
      { id: "q1", prompts: { es: "x" }, answers: ["  Árbol ", "arbol"] },
    ]);
    expect(problems).toEqual([]);
    expect(out[0]?.answerMacs).toEqual(["mac(q1:arbol)"]);
  });

  it("una pregunta nueva sin answers es un problema", () => {
    const { problems } = run([{ id: "nueva", prompts: { es: "x" } }]);
    expect(problems).toHaveLength(1);
  });

  it("answers vacías explícitas es un problema (también con valores en blanco)", () => {
    expect(run([{ id: "q1", prompts: { es: "x" }, answers: [] }]).problems).toHaveLength(1);
    expect(run([{ id: "q1", prompts: { es: "x" }, answers: ["  "] }]).problems).toHaveLength(1);
  });

  it("las preguntas no enviadas se eliminan", () => {
    const { out } = run([{ id: "q2", prompts: { es: "x" } }]);
    expect(out.map((r) => r.id)).toEqual(["q2"]);
  });

  it("keepAnswers conserva por referencia y suma las nuevas, sin duplicar", () => {
    const { out, problems } = run([
      { id: "q1", prompts: { es: "x" }, keepAnswers: ["r1", "r3"], answers: ["nueva", "Nueva"] },
    ]);
    expect(problems).toEqual([]);
    expect(out[0]?.answerMacs).toEqual(["m1", "m3", "mac(q1:nueva)"]);
  });

  it("keepAnswers solo (quitar una respuesta)", () => {
    const { out } = run([{ id: "q1", prompts: { es: "x" }, keepAnswers: ["r1", "r3"] }]);
    expect(out[0]?.answerMacs).toEqual(["m1", "m3"]);
  });

  it("referencia inexistente, keepAnswers en pregunta nueva o total 0 son problemas", () => {
    expect(run([{ id: "q1", prompts: { es: "x" }, keepAnswers: ["r9"] }]).problems).toHaveLength(1);
    expect(run([{ id: "q1", prompts: { es: "x" }, keepAnswers: ["m1"] }]).problems).toHaveLength(1);
    expect(run([{ id: "n", prompts: { es: "x" }, keepAnswers: ["r1"] }]).problems).toHaveLength(1);
    expect(run([{ id: "q1", prompts: { es: "x" }, keepAnswers: [] }]).problems).toHaveLength(1);
  });

  it("máximo 10 respuestas en total", () => {
    const answers = Array.from({ length: 8 }, (_, i) => `a${String(i)}`);
    const { problems } = run([
      { id: "q1", prompts: { es: "x" }, keepAnswers: ["r1", "r2", "r3"], answers },
    ]);
    expect(problems).toHaveLength(1);
  });

  it("answerRefs es posicional", () => {
    expect(answerRefs(3)).toEqual(["r1", "r2", "r3"]);
  });
});

describe("loginUiGuardProblems (resguardo del login propio)", () => {
  const cfg = (enforcedActions: string[], providerRender: "frame" | "host" = "frame") => ({
    enforcedActions,
    widget: { ...DEFAULT_CONFIG.widget, providerRender },
  });

  it("sin acciones propias (login, register, reset) no hay nada que resguardar", () => {
    expect(
      loginUiGuardProblems(cfg([], "host"), ["shop.example.com"], "login.example.com"),
    ).toEqual([]);
    expect(
      loginUiGuardProblems(
        cfg(["contact", "email"], "host"),
        ["shop.example.com"],
        "login.example.com",
      ),
    ).toEqual([]);
    expect(
      loginUiGuardProblems(cfg(["contact", "register"]), ["shop.example.com"], "login.example.com"),
    ).toEqual(["enforcedActions.loginUiHostNotAllowed"]);
  });

  it("exige el host de la login-ui en los hostnames (exacto o comodín) y providerRender distinto de host", () => {
    expect(
      loginUiGuardProblems(cfg(["login"]), ["login.example.com"], "login.example.com"),
    ).toEqual([]);
    expect(loginUiGuardProblems(cfg(["login"]), ["*.example.com"], "login.example.com")).toEqual(
      [],
    );
    expect(
      loginUiGuardProblems(
        cfg(["login", "reset"], "host"),
        ["shop.example.com"],
        "login.example.com",
      ),
    ).toEqual(["enforcedActions.loginUiHostNotAllowed", "enforcedActions.providerRenderHost"]);
    expect(
      loginUiGuardProblems(cfg(["login"], "host"), ["login.example.com"], "login.example.com"),
    ).toEqual(["enforcedActions.providerRenderHost"]);
    // el comodín no cubre el apex
    expect(loginUiGuardProblems(cfg(["login"]), ["*.example.com"], "example.com")).toEqual([
      "enforcedActions.loginUiHostNotAllowed",
    ]);
  });

  it("loginUiHostOf toma el hostname en minúsculas, sin puerto ni path", () => {
    expect(loginUiHostOf("https://Login.Example.com/ui")).toBe("login.example.com");
    expect(loginUiHostOf("http://localhost:5174")).toBe("localhost");
  });
});

describe("widget: minVerifyingMs y pie", () => {
  const validate = (widget: unknown) => validateSiteConfigInput({ widget }, seal);
  const problemsOf = (widget: unknown): readonly string[] => {
    const r = validate(widget);
    return r.ok ? [] : r.problems;
  };

  it("defaults: 800 ms y sin pie", () => {
    expect(DEFAULT_CONFIG.widget).toMatchObject({ minVerifyingMs: 800, footer: null });
    expect(readSiteConfig({}).widget).toMatchObject({ minVerifyingMs: 800, footer: null });
  });

  it("acepta minVerifyingMs entero 0..3000 y conserva el resto del widget", () => {
    const r = validate({ minVerifyingMs: 0 });
    expect(r.ok && r.config.widget).toEqual({ ...DEFAULT_CONFIG.widget, minVerifyingMs: 0 });
    const top = validate({ minVerifyingMs: 3000 });
    expect(top.ok && top.config.widget.minVerifyingMs).toBe(3000);
    for (const bad of [-1, 3001, 1.5, "800", null]) {
      expect(problemsOf({ minVerifyingMs: bad })).toEqual(["widget.minVerifyingMs"]);
    }
  });

  it("pie válido: texto solo, o texto con enlace https completo; null lo quita", () => {
    const solo = validate({ footer: { text: "  Protegido por Example  " } });
    expect(solo.ok && solo.config.widget.footer).toEqual({ text: "Protegido por Example" });
    const full = {
      text: "Protegido por Example",
      linkText: "Privacidad",
      linkUrl: "https://example.com/privacidad",
    };
    const withLink = validate({ footer: full });
    expect(withLink.ok && withLink.config.widget.footer).toEqual(full);
    const base = withLink.ok ? withLink.config : DEFAULT_CONFIG;
    // PATCH parcial: otra clave del widget conserva el pie; `footer: null` lo quita
    const keep = validateSiteConfigInput({ widget: { minVerifyingMs: 100 } }, seal, base);
    expect(keep.ok && keep.config.widget.footer).toEqual(full);
    const off = validateSiteConfigInput({ widget: { footer: null } }, seal, base);
    expect(off.ok && off.config.widget.footer).toBeNull();
  });

  it("rechaza pies inválidos con códigos estables (nada de HTML ni enlaces que no sean https)", () => {
    expect(problemsOf({ footer: "texto" })).toEqual(["widget.footer"]);
    expect(problemsOf({ footer: { text: "" } })).toEqual(["widget.footer.text"]);
    expect(problemsOf({ footer: { text: "x".repeat(61) } })).toEqual(["widget.footer.text"]);
    expect(problemsOf({ footer: { text: "<b>hola</b>" } })).toEqual(["widget.footer.text"]);
    expect(problemsOf({ footer: { text: "a\nb" } })).toEqual(["widget.footer.text"]);
    expect(problemsOf({ footer: { text: "T", html: "<b>" } })).toEqual(["widget.footer"]);
    const link = (linkUrl: unknown, linkText: unknown = "Privacidad") =>
      problemsOf({ footer: { text: "T", linkText, linkUrl } });
    expect(link("http://example.com")).toEqual(["widget.footer.linkUrl"]);
    expect(link("javascript:alert(1)")).toEqual(["widget.footer.linkUrl"]);
    expect(link("https://u:p@example.com")).toEqual(["widget.footer.linkUrl"]);
    expect(link(`https://example.com/${"a".repeat(300)}`)).toEqual(["widget.footer.linkUrl"]);
    expect(link("https://example.com", "x".repeat(31))).toEqual(["widget.footer.linkText"]);
    expect(problemsOf({ footer: { text: "T", linkText: "L" } })).toEqual(["widget.footer.link"]);
    expect(problemsOf({ footer: { text: "T", linkUrl: "https://example.com" } })).toEqual([
      "widget.footer.link",
    ]);
  });

  it("readSiteConfig (JSON de la base): valores fuera de forma caen al default seguro", () => {
    const w = readSiteConfig({
      widget: { minVerifyingMs: 99999, footer: { text: "<script>", linkUrl: "javascript:x" } },
    }).widget;
    expect(w.minVerifyingMs).toBe(800);
    expect(w.footer).toBeNull();
    const ok = readSiteConfig({
      widget: { minVerifyingMs: 250, footer: { text: "Hola" } },
    }).widget;
    expect(ok).toMatchObject({ minVerifyingMs: 250, footer: { text: "Hola" } });
  });
});
