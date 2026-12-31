import { AUDIT_TEXTS_PT } from "./audit-codes.pt";
import {
  AUDIT_CODES,
  AUDIT_LOCALES,
  AUDIT_CODE_LIST,
  deriveDetail,
  describeAuditEvent,
  isAuditCode,
  resolveAuditCode,
  resolveLocale,
  validateDetail,
  type AuditCode,
  type ClassifiableEvent,
} from "./audit-codes";

const ev = (
  action: string,
  outcome: ClassifiableEvent["outcome"] = "success",
  extra: Partial<ClassifiableEvent> = {},
): ClassifiableEvent => ({ action, outcome, ...extra });

describe("catálogo cerrado de eventos (AUDIT_CODES)", () => {
  it("cada código tiene nombre y descripción en es y en, y un esquema de detalle", () => {
    for (const code of AUDIT_CODE_LIST) {
      const spec = AUDIT_CODES[code];
      expect(spec.name.es.length).toBeGreaterThan(0);
      expect(spec.name.en.length).toBeGreaterThan(0);
      expect(spec.description.es.length).toBeGreaterThan(0);
      expect(spec.description.en.length).toBeGreaterThan(0);
      expect(code).toMatch(/^[A-Z][A-Z0-9_]{0,63}$/); // formato que exige la cadena (ac2)
      // toda variable de la plantilla existe en el esquema del detalle
      for (const text of [spec.description.es, spec.description.en]) {
        for (const m of text.matchAll(/\{\{(\w+)\}\}/g)) {
          expect(Object.keys(spec.detail), `${code}: {{${String(m[1])}}}`).toContain(m[1]);
        }
      }
    }
    expect(new Set(AUDIT_CODE_LIST).size).toBe(AUDIT_CODE_LIST.length);
    expect(isAuditCode("LOGIN_FAILED")).toBe(true);
    expect(isAuditCode("INVENTADO")).toBe(false);
    expect(isAuditCode(undefined)).toBe(false);
  });

  it("cubre los grupos pedidos: login, MFA, tokens, revocaciones, credenciales, claves, maker-checker y configuración", () => {
    for (const code of [
      "LOGIN_SUCCEEDED",
      "LOGIN_FAILED",
      "LOGIN_BLOCKED",
      "MFA_VERIFIED",
      "MFA_VERIFY_FAILED",
      "TOKEN_ISSUED",
      "REFRESH_REUSE_DETECTED",
      "CREDENTIALS_VERIFIED",
      "MASTER_KEY_ROTATED",
      "KEY_ROTATED",
      "MAKER_CHECKER_APPROVED",
      "CONFIG_UPDATED",
    ] as const) {
      expect(AUDIT_CODES).toHaveProperty(code);
    }
  });

  it("clasifica las acciones que el servidor ya emite", () => {
    const table: readonly [ClassifiableEvent, AuditCode][] = [
      [ev("login"), "LOGIN_SUCCEEDED"],
      [ev("login", "failure", { reason: "LOGIN_FAILED" }), "LOGIN_FAILED"],
      [ev("login", "failure", { reason: "IP_LOCKED" }), "LOGIN_BLOCKED"],
      [ev("login.passkey", "failure"), "LOGIN_PASSKEY_FAILED"],
      [ev("mfa.verify.totp"), "MFA_VERIFIED"],
      [ev("mfa.verify.sms", "failure"), "MFA_VERIFY_FAILED"],
      [ev("mfa.enroll.totp"), "MFA_ENROLLED"],
      [ev("token.issue", "denied"), "TOKEN_DENIED"],
      [ev("refresh.reuse", "denied"), "REFRESH_REUSE_DETECTED"],
      [ev("client.auth", "failure"), "CLIENT_AUTH_FAILED"],
      [ev("admin.access", "denied"), "ADMIN_ACCESS_DENIED"],
      [ev("maker-checker.approve"), "MAKER_CHECKER_APPROVED"],
      [ev("key.rotate"), "KEY_ROTATED"],
      [ev("key.reject", "denied"), "KEY_ACCESS_DENIED"],
      [ev("admin.audit.verify"), "AUDIT_CHAIN_VERIFIED"],
      [ev("data_audit.anchor"), "DATA_AUDIT_ANCHORED"],
      [ev("admin.login-policy.update"), "LOGIN_POLICY_CHANGED"],
      [ev("admin.platform.branding.update"), "PLATFORM_BRANDING_CHANGED"],
      [ev("admin.notification-providers.test"), "NOTIFICATION_PROVIDER_TESTED"],
      [ev("admin.notification-providers.disable"), "NOTIFICATION_PROVIDER_CHANGED"],
      [ev("admin.users.create"), "CONFIG_CREATED"],
      [ev("admin.roles.restore"), "CONFIG_RESTORED"],
      [ev("admin.captcha-sites.delete"), "CONFIG_DELETED"],
      [ev("admin.captcha-sites.clear-client-data"), "CAPTCHA_CLIENT_DATA_CLEARED"],
      [ev("admin.captcha-sites.gateway-secret"), "CAPTCHA_GATEWAY_SECRET_CHANGED"],
      [ev("admin.captcha-sites.export-events"), "CAPTCHA_EVENTS_EXPORTED"],
      [ev("admin.api-clients.credential.rotate"), "CONFIG_UPDATED"],
      [ev("legal.accept"), "LEGAL_ACCEPTED"],
      [ev("admin.users.import"), "USERS_IMPORTED"],
      [ev("federation.binding-mismatch", "denied"), "FEDERATION_BINDING_MISMATCH"],
      [ev("federation.apple-notification"), "FEDERATION_APPLE_NOTIFICATION"],
      [ev("interaction.binding-mismatch", "denied"), "INTERACTION_BINDING_MISMATCH"],
      [ev("admin.legal.export"), "LEGAL_EXPORTED"],
      [ev("native.attestation"), "APP_ATTESTATION_VERIFIED"],
      [ev("native.attestation", "failure"), "APP_ATTESTATION_FAILED"],
      [ev("admin.oauth-clients.update-attestation"), "CLIENT_ATTESTATION_CHANGED"],
      [ev("admin.legal.create"), "CONFIG_CREATED"],
      [ev("algo.que.no.existe"), "OTHER_EVENT"],
    ];
    for (const [event, code] of table) expect(resolveAuditCode(event), event.action).toBe(code);
  });

  it("el detalle derivado siempre cumple el esquema de su código", () => {
    const samples: readonly ClassifiableEvent[] = [
      ev("login", "failure", { reason: "LOGIN_FAILED", resource: "client:web-spa" }),
      ev("mfa.verify.totp", "failure", { reason: "MFA_INVALID", resource: "client:web" }),
      ev("admin.users.update", "success", { resource: "user:abc123_-X" }),
      ev("admin.roles.roles.create", "success", { resource: "role:r1" }),
      ev("admin.notification-providers.test", "failure", {
        reason: "TIMEOUT",
        resource: "notification-provider:p1",
      }),
      ev("data_audit.anchor", "success", { resource: "data-audit:seq=12:hash=abc" }), // '=' no es seguro: se omite
      ev("key.rotate", "success", {
        reason: "alg=ES256 mk=1 retired=kid",
        resource: "signing_key:k1",
      }),
      ev("algo.raro", "denied", { reason: "NO SEGURO <script>" }),
      ev("admin.audit.verify", "failure", { reason: "HASH_MISMATCH" }),
    ];
    for (const event of samples) {
      const code = resolveAuditCode(event);
      const detail = deriveDetail(code, event);
      expect(
        validateDetail(code, detail),
        `${event.action} -> ${code} ${JSON.stringify(detail)}`,
      ).toBe(true);
    }
    const first = samples[0] ?? ev("login");
    expect(deriveDetail("LOGIN_FAILED", first)).toEqual({
      clientId: "web-spa",
      resourceId: undefined,
      reason: "LOGIN_FAILED",
    });
  });

  it("nunca deriva texto libre: razones o ids fuera del alfabeto seguro se omiten", () => {
    const d = deriveDetail("OTHER_EVENT", ev("x", "denied", { reason: "<img src=x onerror=1>" }));
    expect(d).toEqual({ action: "x" });
    expect(
      deriveDetail("KEY_ROTATED", ev("key.rotate", "success", { resource: "signing_key:a b" })),
    ).toEqual({});
  });

  it("validateDetail: claves desconocidas, tipos y valores fuera del alfabeto seguro", () => {
    expect(validateDetail("LOGIN_FAILED", { reason: "LOGIN_FAILED" })).toBe(true);
    expect(validateDetail("LOGIN_FAILED", { reason: "x".repeat(65) })).toBe(false);
    expect(validateDetail("LOGIN_FAILED", { reason: "con espacio" })).toBe(false);
    expect(validateDetail("LOGIN_FAILED", { reason: "<b>" })).toBe(false);
    expect(validateDetail("LOGIN_FAILED", { desconocida: "x" })).toBe(false);
    expect(validateDetail("LOGIN_FAILED", { reason: 3 })).toBe(false);
    expect(validateDetail("MASTER_KEY_RETIRED", { version: 3 })).toBe(true);
    expect(validateDetail("MASTER_KEY_RETIRED", { version: 3.5 })).toBe(false);
    expect(validateDetail("MASTER_KEY_RETIRED", { version: "3" })).toBe(false);
    expect(validateDetail("CREDENTIALS_VERIFIED", { ok: true })).toBe(true);
    expect(validateDetail("CREDENTIALS_VERIFIED", { ok: "true" })).toBe(false);
    expect(validateDetail("LOGIN_FAILED", null)).toBe(false);
    expect(validateDetail("LOGIN_FAILED", [])).toBe(false);
  });

  it("pt: cubre todos los códigos, con las mismas variables que es y sin textos vacíos", () => {
    expect(Object.keys(AUDIT_TEXTS_PT).sort()).toEqual([...AUDIT_CODE_LIST].sort());
    expect(AUDIT_LOCALES).toEqual(["es", "en", "pt"]);
    const vars = (t: string): string[] =>
      [...t.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1] ?? "").sort();
    for (const code of AUDIT_CODE_LIST) {
      const pt = AUDIT_TEXTS_PT[code];
      expect(pt.name.trim()).not.toBe("");
      expect(pt.description.trim()).not.toBe("");
      expect(vars(pt.description)).toEqual(vars(AUDIT_CODES[code].description.es));
    }
    expect(
      describeAuditEvent("CONFIG_UPDATED", "pt", { resource: "users", verb: "update" }),
    ).toEqual({
      name: "Configuração alterada",
      description: "users foi alterado (update).",
    });
  });

  it("nombre y descripción i18n (es/en) generados por código, con el detalle ya validado", () => {
    const d = { resource: "users", verb: "update" } as const;
    expect(describeAuditEvent("CONFIG_UPDATED", "es", d)).toEqual({
      name: "Configuración cambiada",
      description: "Se cambió users (update).",
    });
    expect(describeAuditEvent("CONFIG_UPDATED", "en", d)).toEqual({
      name: "Configuration changed",
      description: "users was changed (update).",
    });
    // una clave ausente se rinde vacía y no deja restos como "()"
    expect(describeAuditEvent("LOGIN_FAILED", "es", {}).description).toBe(
      "Credenciales incorrectas o cuenta no disponible.",
    );
    expect(describeAuditEvent("LOGOUT", "en", null).name).toBe("Sign-out");
    expect(resolveLocale("en-US")).toBe("en");
    expect(resolveLocale("pt-BR")).toBe("pt");
    expect(resolveLocale("PT")).toBe("pt");
    expect(resolveLocale("fr")).toBe("es");
    expect(resolveLocale(undefined)).toBe("es");
  });
});

describe("eventos de la oleada 20a (es/en/pt)", () => {
  it("USERS_IMPORTED: conteos y simulación en los tres idiomas, sin datos personales en el esquema", () => {
    const d = { created: 3, skipped: 1, rejected: 2, dryRun: true };
    expect(validateDetail("USERS_IMPORTED", d)).toBe(true);
    expect(validateDetail("USERS_IMPORTED", { ...d, email: "ana@example.com" })).toBe(false);
    expect(describeAuditEvent("USERS_IMPORTED", "es", d).description).toBe(
      "Importación de usuarios: 3 creados, 1 omitidos, 2 rechazados (simulación: true).",
    );
    expect(describeAuditEvent("USERS_IMPORTED", "en", d).description).toContain("3 created");
    expect(describeAuditEvent("USERS_IMPORTED", "pt", d).description).toContain("3 criados");
  });

  it("FEDERATION_BINDING_MISMATCH: solo fuente e interacción, nunca cookie ni hash", () => {
    const d = {
      source: "Kq9xT2mWlP0aVb7yNcRzE",
      interaction: "0192f1c2-7b3a-7c11-8d2e-3f4a5b6c7d8e",
    };
    expect(validateDetail("FEDERATION_BINDING_MISMATCH", d)).toBe(true);
    expect(Object.keys(AUDIT_CODES.FEDERATION_BINDING_MISMATCH.detail).sort()).toEqual([
      "interaction",
      "reason",
      "source",
    ]);
    for (const locale of AUDIT_LOCALES) {
      const text = describeAuditEvent("FEDERATION_BINDING_MISMATCH", locale, d);
      expect(text.name.length).toBeGreaterThan(0);
      expect(text.description).toContain(d.source);
      expect(text.description).toContain(d.interaction);
    }
  });

  it("FEDERATION_APPLE_NOTIFICATION e INTERACTION_BINDING_MISMATCH: detalle cerrado y textos es/en/pt", () => {
    const apple = {
      source: "Kq9xT2mWlP0aVb7yNcRzE",
      reason: "CONSENT_REVOKED",
      user: "u_abc",
      unlinked: true,
    };
    expect(validateDetail("FEDERATION_APPLE_NOTIFICATION", apple)).toBe(true);
    expect(validateDetail("FEDERATION_APPLE_NOTIFICATION", { ...apple, sub: "001.abc" })).toBe(
      false,
    );
    const ix = {
      interaction: "0192f1c2-7b3a-7c11-8d2e-3f4a5b6c7d8e",
      clientId: "cl_abc",
      reason: "BINDING_MISMATCH",
    };
    expect(validateDetail("INTERACTION_BINDING_MISMATCH", ix)).toBe(true);
    expect(validateDetail("INTERACTION_BINDING_MISMATCH", { ...ix, cookie: "x" })).toBe(false);
    for (const locale of AUDIT_LOCALES) {
      expect(
        describeAuditEvent("FEDERATION_APPLE_NOTIFICATION", locale, apple).description,
      ).toContain(apple.source);
      expect(describeAuditEvent("INTERACTION_BINDING_MISMATCH", locale, ix).description).toContain(
        ix.interaction,
      );
    }
  });

  it("APP_ATTESTATION_*: solo cliente, motivo, origen y modo; textos en es/en/pt", () => {
    const d = { clientId: "cl_abc", reason: "ANDROID_NONCE", origin: "native", mode: "shadow" };
    for (const code of ["APP_ATTESTATION_VERIFIED", "APP_ATTESTATION_FAILED"] as const) {
      expect(validateDetail(code, d)).toBe(true);
      expect(validateDetail(code, { ...d, token: "x" })).toBe(false);
      expect(Object.keys(AUDIT_CODES[code].detail).sort()).toEqual([
        "clientId",
        "mode",
        "origin",
        "reason",
      ]);
      for (const locale of AUDIT_LOCALES) {
        const text = describeAuditEvent(code, locale, d);
        expect(text.name.length).toBeGreaterThan(0);
        expect(text.description).toContain("cl_abc");
        expect(text.description).toContain("ANDROID_NONCE");
        expect(text.description).toContain("shadow");
      }
    }
  });
});
