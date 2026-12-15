import {
  analyzeIneffective,
  evaluateEmail,
  type EmailRuleData,
  type EmailRulesetMode,
} from "./email-rule-evaluator";

const NOW = new Date("2026-06-01T00:00:00Z");
let n = 0;
const rule = (over: Partial<EmailRuleData> = {}): EmailRuleData => {
  n += 1;
  return {
    id: `r${String(n)}`,
    sortKey: String(n).padStart(6, "0"),
    target: "domain",
    operator: "equals",
    pattern: "example.com",
    caseSensitive: false,
    matchSubdomains: false,
    effect: "allow",
    priority: 100,
    validFrom: null,
    validUntil: null,
    active: true,
    ...over,
  };
};
const ev = (
  rules: EmailRuleData[],
  email: string,
  mode: EmailRulesetMode = "allowlist",
  extra: { suspended?: boolean; trace?: boolean; now?: Date } = {},
) => evaluateEmail(rules, email, { mode, version: 7, now: extra.now ?? NOW, ...extra });

describe("evaluateEmail", () => {
  it("allowlist: sin coincidencia niega por default; con coincidencia permite", () => {
    const rules = [rule({ id: "A" })];
    expect(ev(rules, "x@example.com")).toEqual({
      decision: "allow",
      reason: "rule",
      ruleId: "A",
      version: 7,
    });
    expect(ev(rules, "x@example.org")).toEqual({
      decision: "deny",
      reason: "default",
      version: 7,
    });
  });

  it("denylist: sin coincidencia permite por default", () => {
    const rules = [rule({ id: "D", effect: "deny", pattern: "spam.example" })];
    expect(ev(rules, "x@spam.example", "denylist").decision).toBe("deny");
    expect(ev(rules, "x@ok.example", "denylist")).toMatchObject({
      decision: "allow",
      reason: "default",
    });
  });

  it("dirección malformada: deny malformed (aun en denylist)", () => {
    expect(ev([], "no-es-un-email", "denylist")).toEqual({
      decision: "deny",
      reason: "malformed",
      version: 7,
    });
  });

  it("ruleset suspendido: allow ruleset-suspended, antes que cualquier otra cosa", () => {
    const rules = [rule({ effect: "deny", pattern: "example.com" })];
    expect(ev(rules, "x@example.com", "allowlist", { suspended: true })).toMatchObject({
      decision: "allow",
      reason: "ruleset-suspended",
    });
    expect(ev(rules, "malo", "allowlist", { suspended: true }).reason).toBe("ruleset-suspended");
  });

  it("orden: prioridad asc; a igual prioridad deny antes que allow; luego id", () => {
    const allow = rule({ id: "allow", priority: 10 });
    const deny = rule({ id: "deny", priority: 10, effect: "deny" });
    expect(ev([allow, deny], "x@example.com").ruleId).toBe("deny");
    const early = rule({ id: "early", priority: 5 });
    expect(ev([deny, early], "x@example.com").ruleId).toBe("early");
    const a = rule({ id: "a" });
    const b = rule({ id: "b" });
    expect(ev([b, a], "x@example.com").ruleId).toBe("a");
  });

  it("vigencia [desde, hasta): el límite superior es exclusivo", () => {
    const r = rule({
      id: "V",
      validFrom: new Date("2026-05-01T00:00:00Z"),
      validUntil: new Date("2026-07-01T00:00:00Z"),
    });
    expect(
      ev([r], "x@example.com", "allowlist", { now: new Date("2026-05-01T00:00:00Z") }).reason,
    ).toBe("rule");
    expect(
      ev([r], "x@example.com", "allowlist", { now: new Date("2026-04-30T23:59:59Z") }).reason,
    ).toBe("default");
    expect(
      ev([r], "x@example.com", "allowlist", { now: new Date("2026-07-01T00:00:00Z") }).reason,
    ).toBe("default");
  });

  it("las reglas inactivas no cuentan", () => {
    expect(ev([rule({ active: false })], "x@example.com").reason).toBe("default");
  });

  it("matchSubdomains en equals y not_equals", () => {
    const sub = rule({ matchSubdomains: true });
    expect(ev([sub], "x@mail.example.com").reason).toBe("rule");
    expect(ev([sub], "x@badexample.com").reason).toBe("default");
    expect(ev([rule()], "x@mail.example.com").reason).toBe("default");
    const not = rule({ operator: "not_equals", matchSubdomains: true, effect: "deny" });
    expect(ev([not], "x@mail.example.com", "denylist").decision).toBe("allow");
    expect(ev([not], "x@other.org", "denylist").decision).toBe("deny");
  });

  it("caseSensitive distingue mayúsculas en la parte local; por default no", () => {
    const insens = rule({ target: "email", pattern: "Ana@example.com" });
    expect(ev([insens], "ANA@example.com").reason).toBe("rule");
    const sens = rule({ target: "email", pattern: "Ana@example.com", caseSensitive: true });
    expect(ev([sens], "ANA@example.com").reason).toBe("default");
    expect(ev([sens], "Ana@EXAMPLE.com").reason).toBe("rule");
  });

  it("suffix, glob y regex (RE2, valor completo)", () => {
    expect(
      ev([rule({ operator: "suffix", pattern: ".example.com" })], "a@mx.example.com").reason,
    ).toBe("rule");
    expect(
      ev(
        [rule({ target: "email", operator: "glob", pattern: "*@*.example.com" })],
        "a@mx.example.com",
      ).reason,
    ).toBe("rule");
    const re = rule({ target: "email", operator: "regex", pattern: "[a-z]+@example\\.com" });
    expect(ev([re], "ana@example.com").reason).toBe("rule");
    expect(ev([re], "ana1@example.com").reason).toBe("default");
    expect(ev([re], "xana@example.com.evil.org").reason).toBe("default");
  });

  it("regex insensible a mayúsculas salvo caseSensitive", () => {
    const re = rule({ target: "email", operator: "regex", pattern: "ana@example\\.com" });
    expect(ev([re], "ANA@example.com").reason).toBe("rule");
    expect(ev([{ ...re, caseSensitive: true }], "ANA@example.com").reason).toBe("default");
  });

  it("IDN: la regla de dominio punycode coincide con el dominio escrito en unicode", () => {
    const r = rule({ pattern: "xn--bcher-kva.example" });
    expect(ev([r], "a@bücher.example").reason).toBe("rule");
  });

  it("regex inválida falla cerrado: una allow no habilita; una deny bloquea", () => {
    const badAllow = rule({ id: "bad", operator: "regex", pattern: "(?=x)" });
    expect(ev([badAllow], "a@example.com").reason).toBe("default");
    const badDeny = rule({ id: "badDeny", operator: "regex", pattern: "(?=x)", effect: "deny" });
    expect(ev([badDeny], "a@example.com", "denylist")).toMatchObject({
      decision: "deny",
      reason: "rule",
      ruleId: "badDeny",
    });
  });

  it("not_equals como allow: todos menos uno", () => {
    const r = rule({ operator: "not_equals", pattern: "blocked.example" });
    expect(ev([r], "a@ok.example").decision).toBe("allow");
    expect(ev([r], "a@blocked.example").decision).toBe("deny");
  });

  it("con trace lista cada regla y marca las posteriores a la decisión", () => {
    const first = rule({ id: "t1", priority: 1, pattern: "other.org" });
    const hit = rule({ id: "t2", priority: 2 });
    const after = rule({ id: "t3", priority: 3, effect: "deny" });
    const off = rule({ id: "t4", priority: 4, active: false });
    const out = ev([after, off, hit, first], "a@example.com", "allowlist", { trace: true });
    expect(out.trace?.map((t) => [t.ruleId, t.status])).toEqual([
      ["t1", "no_match"],
      ["t2", "matched"],
      ["t3", "not_reached"],
      ["t4", "inactive"],
    ]);
  });
});

describe("analyzeIneffective", () => {
  it("allowlist: una deny sin allow posterior no cambia nada (default-effect)", () => {
    const deny = rule({ id: "d", effect: "deny", priority: 1, pattern: "x.example" });
    const allow = rule({ id: "a", priority: 2 });
    expect(analyzeIneffective("allowlist", [deny, allow]).map((i) => i.ruleId)).toEqual([]);
    expect(analyzeIneffective("allowlist", [deny]).map((i) => i.ruleId)).toEqual(["d"]);
  });

  it("denylist: una allow sin deny posterior no hace falta", () => {
    const allow = rule({ id: "a", priority: 1 });
    const deny = rule({ id: "d", effect: "deny", priority: 2, pattern: "spam.example" });
    expect(analyzeIneffective("denylist", [allow, deny])).toEqual([]);
    const denyFirst = { ...deny, priority: 1 };
    const allowLast = { ...allow, priority: 2 };
    expect(analyzeIneffective("denylist", [denyFirst, allowLast]).map((i) => i.ruleId)).toEqual([
      "a",
    ]);
  });

  it("una regla cubierta por un suffix anterior queda sombreada", () => {
    const wide = rule({ id: "w", operator: "suffix", pattern: "example.com", priority: 1 });
    const narrow = rule({ id: "n", pattern: "mail.example.com", priority: 2 });
    expect(analyzeIneffective("allowlist", [wide, narrow])).toEqual([
      { ruleId: "n", reason: "shadowed", shadowedBy: "w" },
    ]);
  });

  it("equals con subdominios cubre a un equals de un subdominio; una regla con vigencia no sombrea", () => {
    const wide = rule({ id: "w", matchSubdomains: true, priority: 1 });
    const narrow = rule({ id: "n", pattern: "mail.example.com", priority: 2 });
    expect(analyzeIneffective("allowlist", [wide, narrow]).map((i) => i.ruleId)).toEqual(["n"]);
    const timed = { ...wide, validUntil: new Date("2030-01-01T00:00:00Z") };
    expect(analyzeIneffective("allowlist", [timed, narrow])).toEqual([]);
  });

  it("ignora las reglas inactivas", () => {
    expect(analyzeIneffective("allowlist", [rule({ effect: "deny", active: false })])).toEqual([]);
  });
});
