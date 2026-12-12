import { evaluateRules, globMatch, isValidRegex, type JitRule } from "./rule-matcher";

const rule = (over: Partial<JitRule>): JitRule => ({
  effect: "allow",
  field: "email",
  operator: "equals",
  pattern: "",
  priority: 100,
  enabled: true,
  ...over,
});

describe("evaluateRules", () => {
  it("equals, suffix y glob sobre email y dominio, sin distinguir mayúsculas", () => {
    const allow = (over: Partial<JitRule>) =>
      evaluateRules([rule(over)], " Ana@Example.COM ").effect;
    expect(allow({ pattern: "ana@example.com" })).toBe("allow");
    expect(allow({ field: "domain", pattern: "example.com" })).toBe("allow");
    expect(allow({ operator: "suffix", pattern: "@example.com" })).toBe("allow");
    expect(allow({ operator: "glob", pattern: "a*@*.com" })).toBe("allow");
    expect(allow({ operator: "glob", pattern: "?na@example.com" })).toBe("allow");
    expect(allow({ field: "domain", operator: "suffix", pattern: ".org" })).toBe("deny");
  });

  it("regex con RE2: coincidencia completa y sin catástrofe de retroceso", () => {
    const allowRegex = (pattern: string, email: string) =>
      evaluateRules([rule({ operator: "regex", pattern })], email).effect;
    expect(allowRegex("[a-z]+@example\\.com", "ana@example.com")).toBe("allow");
    expect(allowRegex("[a-z]+@example\\.com", "ana@example.com.evil.org")).toBe("deny");
    // patrón clásico de ReDoS: con RE2 responde al instante
    const evil = `${"a".repeat(5000)}!@example.com`;
    const started = Date.now();
    expect(allowRegex("(a+)+@example\\.com", evil)).toBe("deny");
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it("primera coincidencia por prioridad; deny gana a igual prioridad; por defecto deny", () => {
    const rules = [
      rule({ effect: "allow", field: "domain", pattern: "example.com", priority: 10 }),
      rule({ effect: "deny", pattern: "root@example.com", priority: 10 }),
      rule({ effect: "allow", pattern: "root@example.com", priority: 5, enabled: false }),
    ];
    expect(evaluateRules(rules, "ana@example.com")).toEqual({ effect: "allow", matched: true });
    expect(evaluateRules(rules, "root@example.com")).toEqual({ effect: "deny", matched: true });
    expect(evaluateRules(rules, "otra@example.org")).toEqual({ effect: "deny", matched: false });
    expect(evaluateRules([], "x@example.org", "allow")).toEqual({
      effect: "allow",
      matched: false,
    });
  });

  it("falla cerrado con una regex inválida: allow no habilita y deny bloquea", () => {
    expect(isValidRegex("(?=lookahead)")).toBe(false);
    expect(isValidRegex("(a)\\1")).toBe(false);
    expect(isValidRegex("a".repeat(300))).toBe(false);
    const bad = rule({ operator: "regex", pattern: "(?=x)" });
    expect(evaluateRules([bad], "x@example.com").effect).toBe("deny");
    expect(
      evaluateRules(
        [{ ...bad, effect: "deny" }, rule({ pattern: "x@example.com" })],
        "x@example.com",
      ).effect,
    ).toBe("deny");
  });

  it("glob no se degrada con comodines anidados", () => {
    expect(globMatch("*a*a*a*a*b", "a".repeat(3000))).toBe(false);
  });
});
