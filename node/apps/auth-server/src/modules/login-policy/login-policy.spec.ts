import { LOGIN_LIMITS } from "../../core/config/login-limits";
import { mergePolicy, parseStoredPolicy, TENANT_POLICY_KEYS, validatePolicy } from "./login-policy";

const ENV = { maxFailedAttempts: 5, lockoutSeconds: 30, lockoutMaxSeconds: 3600 } as const;
const PAIR = ["lockoutSeconds", "lockoutMaxSeconds"] as const;

describe("política de login: validación y precedencia", () => {
  it("acepta los extremos exactos de los rangos del env.schema", () => {
    for (const key of TENANT_POLICY_KEYS) {
      const { min, max } = LOGIN_LIMITS[key];
      expect(validatePolicy(TENANT_POLICY_KEYS, { [key]: min }, ENV, PAIR)).toEqual([]);
      expect(validatePolicy(TENANT_POLICY_KEYS, { [key]: max }, ENV, PAIR)).toEqual([]);
    }
  });

  it("rechaza fuera de rango, no enteros, no números y campos desconocidos", () => {
    expect(validatePolicy(TENANT_POLICY_KEYS, { maxFailedAttempts: 2 }, ENV, PAIR)).toEqual([
      "OUT_OF_RANGE:maxFailedAttempts",
    ]);
    expect(validatePolicy(TENANT_POLICY_KEYS, { lockoutSeconds: 3601 }, ENV, PAIR)).toEqual([
      "OUT_OF_RANGE:lockoutSeconds",
    ]);
    expect(validatePolicy(TENANT_POLICY_KEYS, { maxFailedAttempts: 5.5 }, ENV, PAIR)).toHaveLength(
      1,
    );
    expect(validatePolicy(TENANT_POLICY_KEYS, { maxFailedAttempts: "5" }, ENV, PAIR)).toHaveLength(
      1,
    );
    expect(validatePolicy(TENANT_POLICY_KEYS, { otra: 1 }, ENV, PAIR)).toEqual([
      "UNKNOWN_FIELD:otra",
    ]);
  });

  it("el tope debe ser >= la base sobre los valores EFECTIVOS (completa con el entorno)", () => {
    expect(
      validatePolicy(TENANT_POLICY_KEYS, { lockoutSeconds: 600, lockoutMaxSeconds: 60 }, ENV, PAIR),
    ).toEqual(["MAX_BELOW_BASE:lockoutMaxSeconds"]);
    // solo la base: el tope efectivo es el de entorno (3600)
    expect(validatePolicy(TENANT_POLICY_KEYS, { lockoutSeconds: 3600 }, ENV, PAIR)).toEqual([]);
    // solo el tope bajo: la base efectiva es la de entorno (30)
    expect(validatePolicy(TENANT_POLICY_KEYS, { lockoutMaxSeconds: 30 }, ENV, PAIR)).toEqual([]);
  });

  it("lo guardado se lee de forma defensiva: lo inválido se ignora y rige el entorno", () => {
    const stored = parseStoredPolicy(TENANT_POLICY_KEYS, {
      maxFailedAttempts: 9,
      lockoutSeconds: 1, // fuera de rango
      lockoutMaxSeconds: "x",
      basura: true,
    });
    expect(stored).toEqual({ maxFailedAttempts: 9 });
    expect(mergePolicy(TENANT_POLICY_KEYS, stored, ENV)).toEqual({
      maxFailedAttempts: 9,
      lockoutSeconds: 30,
      lockoutMaxSeconds: 3600,
    });
    expect(parseStoredPolicy(TENANT_POLICY_KEYS, null)).toEqual({});
    expect(parseStoredPolicy(TENANT_POLICY_KEYS, [1])).toEqual({});
  });
});
