import { RESERVED_CLAIMS } from "../../common/reserved-claims";
import {
  emittableClaims,
  evaluateMapRules,
  isMappableClaim,
  mapRuleProblems,
  normalizeAttributes,
  type MapRule,
} from "./map-rules";
import { valueMatches } from "./rule-matcher";

const rule = (over: Partial<MapRule> = {}): MapRule => ({
  attribute: "groups",
  operator: "equals",
  pattern: "admins",
  action: "assign_role",
  target: "role-1",
  claimValue: null,
  priority: 100,
  enabled: true,
  ...over,
});
const attrs = (o: Record<string, unknown>) => normalizeAttributes(o);
const ALLOWED = ["dept", "tier"];

describe("claims reservados", () => {
  it("incluye los diez del plan y los propios del token", () => {
    for (const c of [
      "sub",
      "iss",
      "aud",
      "exp",
      "iat",
      "nbf",
      "jti",
      "scope",
      "cnf",
      "tenant",
      "tid",
      "client_id",
      "sid",
      "act",
      "acr",
      "amr",
    ]) {
      expect(RESERVED_CLAIMS.has(c)).toBe(true);
    }
  });

  it("ningún reservado es mapeable, ni siquiera estando en la allowlist ni con otra capitalización", () => {
    for (const c of RESERVED_CLAIMS) {
      expect(isMappableClaim(c, [c])).toBe(false);
      expect(isMappableClaim(c.toUpperCase(), [c.toUpperCase()])).toBe(false);
    }
    expect(isMappableClaim("dept", ALLOWED)).toBe(true);
    expect(isMappableClaim("otro", ALLOWED)).toBe(false);
    expect(isMappableClaim("con espacio", ["con espacio"])).toBe(false);
  });
});

describe("valueMatches", () => {
  it("equals, suffix y glob no distinguen mayúsculas; regex es RE2 de valor completo", () => {
    expect(valueMatches("equals", "Admins", "admins")).toBe(true);
    expect(valueMatches("suffix", "-OPS", "db-ops")).toBe(true);
    expect(valueMatches("glob", "cn=*,dc=x", "CN=Ana,DC=X")).toBe(true);
    expect(valueMatches("regex", "db-[a-z]+", "db-ops")).toBe(true);
    expect(valueMatches("regex", "db-[a-z]+", "xdb-ops")).toBe(false);
    expect(valueMatches("regex", "(?i)ADMINS", "admins")).toBe(true);
  });

  it("regex no compatible con RE2 (lookahead, backreference) no coincide: devuelve undefined", () => {
    expect(valueMatches("regex", "(?=x)x", "x")).toBeUndefined();
    expect(valueMatches("regex", "(a)\\1", "aa")).toBeUndefined();
  });

  it("no revienta con patrones o valores gigantes", () => {
    expect(valueMatches("glob", "*".repeat(300), "x")).toBe(false);
    expect(valueMatches("equals", "x", "y".repeat(5000))).toBe(false);
  });
});

describe("normalizeAttributes", () => {
  it("solo cadenas, números y booleanos (o listas); minúsculas; descarta lo demás y respeta topes", () => {
    const out = attrs({
      Groups: ["a", "b", { x: 1 }],
      n: 3,
      ok: true,
      obj: { a: 1 },
      nulo: null,
      vacio: "",
      "mal nombre": "x",
      largo: "y".repeat(600),
    });
    expect(out.get("groups")).toEqual(["a", "b"]);
    expect(out.get("n")).toEqual(["3"]);
    expect(out.get("ok")).toEqual(["true"]);
    expect([...out.keys()].sort()).toEqual(["groups", "n", "ok"]);
    expect(normalizeAttributes("no")).toEqual(new Map());
    expect(normalizeAttributes([1])).toEqual(new Map());
    const huge = Object.fromEntries(Array.from({ length: 100 }, (_, i) => [`a${String(i)}`, "v"]));
    expect(normalizeAttributes(huge).size).toBe(64);
    expect(
      normalizeAttributes({ g: Array.from({ length: 100 }, () => "v") }).get("g"),
    ).toHaveLength(64);
  });
});

describe("evaluateMapRules", () => {
  it("cualquier valor del atributo puede coincidir y se aplica la unión de reglas", () => {
    const out = evaluateMapRules(
      [
        rule(),
        rule({
          pattern: "-ops",
          operator: "suffix",
          action: "add_claim",
          target: "dept",
          claimValue: "ops",
        }),
        rule({
          attribute: "tier",
          pattern: "gold",
          action: "add_claim",
          target: "tier",
          claimValue: "oro",
        }),
      ],
      attrs({ groups: ["x", "admins", "db-ops"], tier: "GOLD" }),
      ALLOWED,
    );
    expect(out.roleIds).toEqual(["role-1"]);
    expect(out.claims).toEqual({ dept: "ops", tier: "oro" });
  });

  it("varios valores del mismo claim quedan como lista, sin duplicados", () => {
    const out = evaluateMapRules(
      [
        rule({ pattern: "a", action: "add_claim", target: "dept", claimValue: "x" }),
        rule({ pattern: "b", action: "add_claim", target: "dept", claimValue: "y" }),
        rule({ pattern: "b", action: "add_claim", target: "dept", claimValue: "y", priority: 5 }),
      ],
      attrs({ groups: ["a", "b"] }),
      ALLOWED,
    );
    expect(out.claims).toEqual({ dept: ["y", "x"] });
  });

  it("fallo cerrado: sin atributo, regla inhabilitada, regex inválida, claim reservado o fuera de allowlist no aplican nada", () => {
    const rules = [
      rule({ enabled: false }),
      rule({ operator: "regex", pattern: "(?=a)a" }),
      rule({ action: "add_claim", target: "sub", claimValue: "x" }),
      rule({ action: "add_claim", target: "scope", claimValue: "admin" }),
      rule({ action: "add_claim", target: "noPermitido", claimValue: "x" }),
      rule({ attribute: "otro" }),
    ];
    expect(evaluateMapRules(rules, attrs({ groups: "admins" }), ALLOWED)).toEqual({
      roleIds: [],
      claims: {},
      attributes: {},
    });
    expect(evaluateMapRules([rule()], attrs({}), ALLOWED).roleIds).toEqual([]);
  });

  it("el nombre del atributo no distingue mayúsculas (LDAP)", () => {
    expect(
      evaluateMapRules([rule({ attribute: "memberOf" })], attrs({ MEMBEROF: "admins" }), [])
        .roleIds,
    ).toEqual(["role-1"]);
  });
});

describe("mapRuleProblems", () => {
  const ok = {
    attribute: "groups",
    operator: "equals" as const,
    pattern: "x",
    action: "assign_role" as const,
    target: "role-1",
    claimValue: null,
  };

  it("regla válida de cada acción", () => {
    expect(mapRuleProblems(ok, ALLOWED)).toEqual([]);
    expect(
      mapRuleProblems({ ...ok, action: "add_claim", target: "dept", claimValue: "ops" }, ALLOWED),
    ).toEqual([]);
  });

  it("razones cerradas: atributo, patrón, regex RE2, reservados, allowlist y valor", () => {
    expect(mapRuleProblems({ ...ok, attribute: "mal nombre" }, ALLOWED)).toContain("attribute");
    expect(mapRuleProblems({ ...ok, pattern: "  " }, ALLOWED)).toContain("pattern");
    expect(mapRuleProblems({ ...ok, pattern: "x".repeat(300) }, ALLOWED)).toContain("pattern");
    expect(mapRuleProblems({ ...ok, operator: "regex", pattern: "(?=x)" }, ALLOWED)).toContain(
      "pattern",
    );
    const claim = { ...ok, action: "add_claim" as const, claimValue: "v" };
    expect(mapRuleProblems({ ...claim, target: "sub" }, ALLOWED)).toContain("target.reserved");
    expect(mapRuleProblems({ ...claim, target: "Tenant" }, ALLOWED)).toContain("target.reserved");
    expect(mapRuleProblems({ ...claim, target: "libre" }, ALLOWED)).toContain("target.notAllowed");
    expect(mapRuleProblems({ ...claim, target: "dept", claimValue: null }, ALLOWED)).toContain(
      "claimValue",
    );
    expect(mapRuleProblems({ ...claim, target: "dept", claimValue: "a\nb" }, ALLOWED)).toContain(
      "claimValue",
    );
    expect(mapRuleProblems({ ...ok, claimValue: "x" }, ALLOWED)).toContain("claimValue");
  });
});

describe("emittableClaims (revalida al emitir)", () => {
  it("solo lo que sigue en la allowlist actual y no es reservado", () => {
    expect(
      emittableClaims(
        { dept: "ops", tier: ["a", "b"], sub: "x", scope: "admin", viejo: "y" },
        ALLOWED,
      ),
    ).toEqual({ dept: "ops", tier: ["a", "b"] });
    expect(emittableClaims({ dept: "ops" }, [])).toEqual({});
    expect(emittableClaims(null, ALLOWED)).toEqual({});
    expect(emittableClaims([1], ALLOWED)).toEqual({});
    expect(emittableClaims({ dept: 5, tier: [1, "ok"] }, ALLOWED)).toEqual({ tier: ["ok"] });
  });
});
