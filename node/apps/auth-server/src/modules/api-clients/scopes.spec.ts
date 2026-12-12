import { ipAllowed, ipProblems, scopeCovers, scopeProblems, scopesWithin } from "./scopes";

describe("scopes y allowlist de IP", () => {
  it("el comodín dominio:* cubre su dominio y nada más", () => {
    expect(scopeCovers(["portal:*"], "portal:read")).toBe(true);
    expect(scopeCovers(["portal:*"], "otro:read")).toBe(false);
    expect(scopeCovers(["portal:read"], "portal:write")).toBe(false);
    expect(scopeCovers(["*"], "portal:read")).toBe(false); // no existe el comodín total
    expect(scopeCovers([], "portal:read")).toBe(false);
  });

  it("scopesWithin: un comodín interno exige el mismo comodín en el techo", () => {
    expect(scopesWithin(["portal:read", "portal:write"], ["portal:*"])).toBe(true);
    expect(scopesWithin(["portal:*"], ["portal:*"])).toBe(true);
    expect(scopesWithin(["portal:*"], ["portal:read"])).toBe(false);
    expect(scopesWithin(["x:read"], ["portal:*"])).toBe(false);
  });

  it("valida formato, duplicados y el tope de 50", () => {
    expect(scopeProblems(["a:read", "b:*"])).toEqual([]);
    expect(scopeProblems(["A:read"])).toContain("BAD_SCOPE");
    expect(scopeProblems(["a:read", "a:read"])).toContain("DUPLICATE_SCOPE");
    expect(scopeProblems(Array.from({ length: 51 }, (_, i) => `a:s${String(i)}`))).toContain(
      "TOO_MANY_SCOPES",
    );
  });

  it("allowedIps: CIDR IPv4 e IPv6, IP suelta y tope de 50; sin lista no restringe", () => {
    expect(ipProblems(["10.0.0.0/8", "2001:db8::/32", "192.0.2.1"])).toEqual([]);
    expect(ipProblems(["10.0.0.0/33"])).toContain("BAD_CIDR");
    expect(ipProblems(["nada"])).toContain("BAD_CIDR");
    expect(ipProblems(Array.from({ length: 51 }, (_, i) => `10.0.${String(i)}.0/24`))).toContain(
      "TOO_MANY_IPS",
    );
    expect(ipAllowed("10.1.2.3", [])).toBe(true);
    expect(ipAllowed("10.1.2.3", ["10.0.0.0/8"])).toBe(true);
    expect(ipAllowed("::ffff:10.1.2.3", ["10.0.0.0/8"])).toBe(true);
    expect(ipAllowed("11.1.2.3", ["10.0.0.0/8"])).toBe(false);
    expect(ipAllowed(undefined, ["10.0.0.0/8"])).toBe(false);
  });
});
