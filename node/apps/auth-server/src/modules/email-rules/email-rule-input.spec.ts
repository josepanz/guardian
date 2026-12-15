import { checkRule, ruleKey } from "./email-rule-input";

const ok = (input: Parameters<typeof checkRule>[0]) => {
  const r = checkRule(input);
  if (!r.ok) throw new Error(r.problems.join(","));
  return r.rule;
};
const problems = (input: Parameters<typeof checkRule>[0]) => {
  const r = checkRule(input);
  return r.ok ? [] : r.problems;
};
const base = { target: "domain", operator: "equals", pattern: "Example.COM.", effect: "allow" };

describe("checkRule", () => {
  it("normaliza el dominio y aplica defaults", () => {
    expect(ok(base)).toMatchObject({
      pattern: "example.com",
      priority: 100,
      active: true,
      caseSensitive: false,
      matchSubdomains: false,
      description: null,
    });
  });

  it("IDN a punycode en equals de dominio y de email", () => {
    expect(ok({ ...base, pattern: "bücher.example" }).pattern).toBe("xn--bcher-kva.example");
    expect(ok({ ...base, target: "email", pattern: "Ana@Bücher.example" }).pattern).toBe(
      "Ana@xn--bcher-kva.example",
    );
  });

  it("matchSubdomains solo con domain + equals/not_equals", () => {
    expect(ok({ ...base, matchSubdomains: true }).matchSubdomains).toBe(true);
    expect(problems({ ...base, operator: "suffix", matchSubdomains: true })).toContain(
      "matchSubdomains",
    );
    expect(
      problems({ ...base, target: "email", pattern: "a@example.com", matchSubdomains: true }),
    ).toContain("matchSubdomains");
  });

  it("regex: RE2 válido o problema `pattern`", () => {
    expect(ok({ ...base, operator: "regex", pattern: "[a-z]+\\.example\\.com" }).operator).toBe(
      "regex",
    );
    expect(problems({ ...base, operator: "regex", pattern: "(a+)\\1" })).toEqual(["pattern"]);
    expect(problems({ ...base, operator: "regex", pattern: "(" })).toEqual(["pattern"]);
  });

  it("límites: patrón <= 256, prioridad 0..100000, descripción <= 500, vigencia coherente", () => {
    expect(problems({ ...base, operator: "glob", pattern: "a".repeat(257) })).toContain("pattern");
    expect(problems({ ...base, priority: -1 })).toContain("priority");
    expect(problems({ ...base, priority: 100_001 })).toContain("priority");
    expect(ok({ ...base, priority: 100_000 }).priority).toBe(100_000);
    expect(problems({ ...base, description: "x".repeat(501) })).toContain("description");
    expect(
      problems({ ...base, validFrom: new Date("2026-02-01"), validUntil: new Date("2026-01-01") }),
    ).toContain("validity");
  });

  it("enums cerrados y valores nunca reflejados", () => {
    expect(problems({ ...base, target: "x", operator: "y", effect: "z" })).toEqual([
      "target",
      "operator",
      "effect",
    ]);
  });

  it("ruleKey ignora mayúsculas del patrón", () => {
    expect(ruleKey({ target: "email", operator: "glob", pattern: "A*" })).toBe(
      ruleKey({ target: "email", operator: "glob", pattern: "a*" }),
    );
  });
});
