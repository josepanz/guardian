import { PolicyEvaluator, type PolicyContext } from "./policy-evaluator";

const ctx: PolicyContext = {
  tenantPublicId: "tenant-a",
  subjectPublicId: "user-1",
  ownerPublicId: "user-1",
  ip: "10.1.2.3",
};
const policy = new PolicyEvaluator();

describe("PolicyEvaluator (ABAC)", () => {
  it("sin condiciones el permiso es incondicional", () => {
    expect(policy.allows(null, ctx)).toBe(true);
    expect(policy.allows(undefined, ctx)).toBe(true);
    expect(policy.allows({}, ctx)).toBe(true);
  });

  it("tenantId, ownerId (self o id explícito) e ipRange; todas deben cumplirse", () => {
    expect(policy.allows({ tenantId: "tenant-a" }, ctx)).toBe(true);
    expect(policy.allows({ tenantId: "tenant-b" }, ctx)).toBe(false);
    expect(policy.allows({ ownerId: "self" }, ctx)).toBe(true);
    expect(policy.allows({ ownerId: "self" }, { ...ctx, ownerPublicId: "user-2" })).toBe(false);
    expect(policy.allows({ ownerId: "user-9" }, { ...ctx, ownerPublicId: "user-9" })).toBe(true);
    expect(policy.allows({ ipRange: "10.0.0.0/8" }, ctx)).toBe(true);
    expect(policy.allows({ ipRange: ["192.168.0.0/16", "10.1.0.0/16"] }, ctx)).toBe(true);
    expect(policy.allows({ ipRange: ["192.168.0.0/16"] }, ctx)).toBe(false);
    expect(
      policy.allows({ tenantId: "tenant-a", ownerId: "self", ipRange: "10.0.0.0/8" }, ctx),
    ).toBe(true);
    expect(policy.allows({ tenantId: "tenant-a", ipRange: "192.168.0.0/16" }, ctx)).toBe(false);
  });

  it("falla cerrado: condición desconocida, tipos inválidos o dato ausente en el contexto", () => {
    expect(policy.allows({ hora: "9-18" }, ctx)).toBe(false);
    expect(policy.allows("tenantId", ctx)).toBe(false);
    expect(policy.allows([], ctx)).toBe(false);
    expect(policy.allows({ tenantId: 5 }, ctx)).toBe(false);
    expect(policy.allows({ ipRange: 5 }, ctx)).toBe(false);
    expect(policy.allows({ ipRange: ["10.0.0.0/8", 5] }, ctx)).toBe(false);
    expect(policy.allows({ ipRange: "10.0.0.0/8" }, { ...ctx, ip: undefined })).toBe(false);
    expect(policy.allows({ ownerId: "self" }, { ...ctx, ownerPublicId: undefined })).toBe(false);
  });
});
