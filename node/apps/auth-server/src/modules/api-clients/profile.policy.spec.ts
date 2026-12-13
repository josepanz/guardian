import type { ClientProfile } from "@prisma/client";
import {
  effectiveModes,
  resolveSettings,
  settingsViolations,
  type ApiClientSettings,
} from "./profile.policy";

const NOW = new Date("2026-01-01T12:00:00Z");
const DAY = 86_400_000;

const profile = (over: Partial<ClientProfile> = {}): ClientProfile => ({
  id: "p1",
  publicId: "pp1",
  tenantId: "t1",
  name: "integrator",
  description: null,
  allowedAuthModes: ["api_key", "signed"],
  allowedTokenAuthMethods: [],
  defaultScopes: [],
  requireIp: false,
  rateLimitPerMinute: 120,
  burst: 20,
  requireExpiry: true,
  maxExpiryDays: 365,
  enabled: true,
  createdAt: NOW,
  updatedAt: NOW,
  deletedAt: null,
  createdBy: null,
  lastChangedAt: null,
  lastChangedBy: null,
  changedReason: null,
  audVersion: 1,
  checksum: null,
  changeSignature: null,
  ...over,
});

const settings = (over: Partial<ApiClientSettings> = {}): ApiClientSettings => ({
  allowedAuthModes: ["api_key"],
  scopes: ["reports:read"],
  allowedIps: [],
  rateLimitPerMinute: 60,
  burst: 10,
  expiresAt: new Date(NOW.getTime() + 30 * DAY),
  tokenAuthMethod: undefined,
  ...over,
});

describe("ClientProfile: se puede endurecer, nunca relajar", () => {
  it("un cliente dentro del perfil no tiene violaciones", () => {
    expect(settingsViolations(profile(), settings(), NOW)).toEqual([]);
  });

  it.each([
    ["modo fuera del perfil", { allowedAuthModes: ["basic"] as const }, "MODE_NOT_IN_PROFILE"],
    ["rate por encima", { rateLimitPerMinute: 121 }, "RATE_EXCEEDS_PROFILE"],
    ["burst por encima", { burst: 21 }, "BURST_EXCEEDS_PROFILE"],
    ["sin vencimiento", { expiresAt: null }, "EXPIRY_REQUIRED"],
    [
      "vencimiento más allá del máximo",
      { expiresAt: new Date(NOW.getTime() + 366 * DAY) },
      "EXPIRY_EXCEEDS_PROFILE",
    ],
  ])("rechaza %s", (_name, over, code) => {
    expect(settingsViolations(profile(), settings(over), NOW)).toContain(code);
  });

  it("el perfil que exige IP exige una allowlist no vacía", () => {
    const p = profile({ requireIp: true, requireExpiry: false });
    expect(settingsViolations(p, settings({ expiresAt: null }), NOW)).toContain("IP_REQUIRED");
    expect(
      settingsViolations(p, settings({ expiresAt: null, allowedIps: ["10.0.0.0/8"] }), NOW),
    ).toEqual([]);
  });

  it("los scopes por defecto del perfil son el techo (con comodín)", () => {
    const p = profile({ defaultScopes: ["portal:*"], requireExpiry: false });
    const s = (scopes: string[]) => settings({ scopes, expiresAt: null });
    expect(settingsViolations(p, s(["portal:read"]), NOW)).toEqual([]);
    expect(settingsViolations(p, s(["otro:read"]), NOW)).toContain("SCOPE_EXCEEDS_PROFILE");
  });

  it("el método del token endpoint debe estar entre los permitidos por el perfil", () => {
    const p = profile({
      allowedAuthModes: ["client_credentials"],
      allowedTokenAuthMethods: ["private_key_jwt"],
      requireExpiry: false,
    });
    const s = (m: string) =>
      settings({ allowedAuthModes: ["client_credentials"], tokenAuthMethod: m, expiresAt: null });
    expect(settingsViolations(p, s("private_key_jwt"), NOW)).toEqual([]);
    expect(settingsViolations(p, s("client_secret_basic"), NOW)).toContain(
      "TOKEN_AUTH_METHOD_NOT_IN_PROFILE",
    );
  });

  it("un perfil deshabilitado no admite clientes nuevos", () => {
    expect(settingsViolations(profile({ enabled: false }), settings(), NOW)).toContain(
      "PROFILE_DISABLED",
    );
  });

  it("valida lo propio aun sin perfil: modos, vencimiento pasado y rate inválido", () => {
    expect(settingsViolations(null, settings({ allowedAuthModes: [] }), NOW)).toContain(
      "NO_AUTH_MODES",
    );
    expect(
      settingsViolations(null, settings({ expiresAt: new Date(NOW.getTime() - 1) }), NOW),
    ).toContain("EXPIRY_IN_PAST");
    expect(settingsViolations(null, settings({ rateLimitPerMinute: 0 }), NOW)).toContain(
      "RATE_INVALID",
    );
  });

  it("hereda lo no indicado y completa el vencimiento del integrador", () => {
    const s = resolveSettings(profile(), { scopes: ["reports:read"] }, NOW);
    expect(s).toMatchObject({
      allowedAuthModes: ["api_key", "signed"],
      rateLimitPerMinute: 120,
      burst: 20,
    });
    expect(s.expiresAt?.getTime()).toBe(NOW.getTime() + 365 * DAY);
    expect(resolveSettings(null, {}, NOW)).toMatchObject({
      rateLimitPerMinute: 60,
      burst: 10,
      expiresAt: null,
    });
  });

  it("en runtime los modos efectivos se acotan al techo actual del perfil", () => {
    expect(effectiveModes(["basic", "api_key"], profile())).toEqual(["api_key"]);
    expect(effectiveModes(["basic"], null)).toEqual(["basic"]);
    expect(effectiveModes(["basic"], profile({ allowedAuthModes: [] }))).toEqual(["basic"]);
  });
});
