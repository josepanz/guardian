import {
  allPermissionsGranted,
  isValidPermissionKey,
  permissionMatches,
} from "./permission-matcher";

describe("permissionMatches", () => {
  it("igualdad exacta y comodín recurso:* solo del mismo recurso", () => {
    expect(permissionMatches("users:read", "users:read")).toBe(true);
    expect(permissionMatches("users:*", "users:read")).toBe(true);
    expect(permissionMatches("users:*", "users:*")).toBe(true);
    expect(permissionMatches("users:*", "roles:read")).toBe(false);
    expect(permissionMatches("users:read", "users:update")).toBe(false);
    expect(permissionMatches("users:read", "users:*")).toBe(false);
  });

  it("no hay comodín total ni formatos inválidos que coincidan", () => {
    for (const bad of ["*", "*:*", "users", "users:", ":read", "Users:read", "users:re ad"]) {
      expect(isValidPermissionKey(bad)).toBe(false);
      expect(permissionMatches(bad, "users:read")).toBe(false);
      expect(permissionMatches(bad, bad)).toBe(false);
    }
    expect(permissionMatches("users:*", "users:read:extra")).toBe(false);
  });

  it("allPermissionsGranted exige todos los requeridos", () => {
    expect(allPermissionsGranted(["users:*", "roles:read"], ["users:read", "roles:read"])).toBe(
      true,
    );
    expect(allPermissionsGranted(["users:*"], ["users:read", "roles:read"])).toBe(false);
    expect(allPermissionsGranted([], ["users:read"])).toBe(false);
  });
});
