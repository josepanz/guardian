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
  extra: {
    suspended?: boolean;
    trace?: boolean;
    now?: Date;
    aliasPolicy?: "deny" | "allow";
  } = {},
) => evaluateEmail(rules, email, { mode, version: 7, now: extra.now ?? NOW, ...extra });

describe("evaluateEmail", () => {
  it("allowlist: sin coincidencia niega por default; con coincidencia permite", () => {
    const rules = [rule({ id: "A" })];
    expect(ev(rules, "x@example.com")).toEqual({
      decision: "allow",
      reason: "rule",
      matchedBy: "rule",
      ruleId: "A",
      version: 7,
      normalizedEmail: "x@example.com",
      canonicalEmail: "x@example.com",
    });
    expect(ev(rules, "x@example.org")).toEqual({
      decision: "deny",
      reason: "default",
      matchedBy: "default",
      version: 7,
      normalizedEmail: "x@example.org",
      canonicalEmail: "x@example.org",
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
      matchedBy: "malformed",
      version: 7,
      normalizedEmail: null,
      canonicalEmail: null,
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

describe("política de alias y forma canónica (oleada 16a)", () => {
  it("aliasPolicy deny: rechaza el `+etiqueta` ANTES de evaluar reglas (matchedBy alias-policy)", () => {
    const rules = [rule({ id: "A", target: "email", operator: "glob", pattern: "*@example.com" })];
    const r = ev(rules, "ana+x@example.com", "allowlist", { aliasPolicy: "deny" });
    expect(r).toMatchObject({
      decision: "deny",
      reason: "alias-not-allowed",
      matchedBy: "alias-policy",
      normalizedEmail: "ana+x@example.com",
      canonicalEmail: "ana@example.com",
    });
    expect(r.ruleId).toBeUndefined();
    // aunque una regla allow la habría permitido, y también en denylist
    expect(ev([], "ana+x@example.com", "denylist", { aliasPolicy: "deny" }).reason).toBe(
      "alias-not-allowed",
    );
    // sin alias, pasa a las reglas
    expect(ev(rules, "ana@example.com", "allowlist", { aliasPolicy: "deny" }).matchedBy).toBe(
      "rule",
    );
  });

  it("aliasPolicy allow (default): el alias se evalúa normalmente", () => {
    const rules = [rule({ id: "A", target: "email", operator: "glob", pattern: "*@example.com" })];
    expect(ev(rules, "ana+x@example.com").decision).toBe("allow");
    expect(ev(rules, "ana+x@example.com", "allowlist", { aliasPolicy: "allow" }).decision).toBe(
      "allow",
    );
  });

  it("la forma canónica no toca los puntos y conserva la local si quedaría vacía", () => {
    expect(ev([], "a.b+t@example.com").canonicalEmail).toBe("a.b@example.com");
    expect(ev([], "+t@example.com").canonicalEmail).toBe("+t@example.com");
    expect(ev([], "ana@EXAMPLE.com").canonicalEmail).toBe("ana@example.com");
  });

  it("equals sobre email: coincide el original o el canónico", () => {
    const rules = [
      rule({ id: "E", target: "email", operator: "equals", pattern: "ana@example.com" }),
    ];
    expect(ev(rules, "ana@example.com").ruleId).toBe("E");
    expect(ev(rules, "ana+promo@example.com").ruleId).toBe("E"); // canónico
    const exact = [
      rule({ id: "X", target: "email", operator: "equals", pattern: "ana+promo@example.com" }),
    ];
    expect(ev(exact, "ana+promo@example.com").ruleId).toBe("X"); // original
    expect(ev(exact, "ana+otra@example.com").reason).toBe("default");
  });

  it("not_equals exige que NINGUNO (original ni canónico) coincida", () => {
    const rules = [
      rule({
        id: "N",
        target: "email",
        operator: "not_equals",
        pattern: "ana@example.com",
        effect: "allow",
      }),
    ];
    expect(ev(rules, "bob@example.com").ruleId).toBe("N");
    expect(ev(rules, "ana@example.com").reason).toBe("default");
    expect(ev(rules, "ana+x@example.com").reason).toBe("default"); // el canónico coincide
  });

  it("deny equals sobre el canónico bloquea los alias del mismo buzón", () => {
    const rules = [
      rule({
        id: "D",
        target: "email",
        operator: "equals",
        pattern: "spam@example.com",
        effect: "deny",
        priority: 1,
      }),
      rule({ id: "A", target: "domain", operator: "equals", pattern: "example.com" }),
    ];
    expect(ev(rules, "spam+1@example.com").ruleId).toBe("D");
    expect(ev(rules, "otro+1@example.com").ruleId).toBe("A");
  });

  it("el ruleset suspendido sigue ganando sobre la política de alias", () => {
    expect(
      ev([], "ana+x@example.com", "allowlist", { suspended: true, aliasPolicy: "deny" }),
    ).toMatchObject({ decision: "allow", matchedBy: "ruleset-suspended" });
  });

  it("la traza incluye el motivo de la regla", () => {
    const rules = [rule({ id: "R", reason: "convenio vigente" }), rule({ id: "S" })];
    const r = ev(rules, "a@example.com", "allowlist", { trace: true });
    expect(r.trace?.[0]).toMatchObject({
      ruleId: "R",
      status: "matched",
      reason: "convenio vigente",
    });
    expect(r.trace?.[1]?.reason).toBeUndefined();
  });
});
