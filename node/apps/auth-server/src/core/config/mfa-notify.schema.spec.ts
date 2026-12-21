import { ConfigError, parseEnv } from "./env.schema";

const BASE = {
  GUARDIAN_DATABASE_URL: "postgresql://u:p@localhost:5432/db",
  GUARDIAN_ROOT_V1: "ab".repeat(32),
};

describe("NOTIFY_SMS_PROVIDERS=none / NOTIFY_EMAIL_PROVIDERS", () => {
  it("none apaga sms: smsDisabled y cadena vacía", () => {
    const n = parseEnv({ ...BASE, NOTIFY_SMS_PROVIDERS: " None " }).notifications;
    expect(n.smsDisabled).toBe(true);
    expect(n.smsChain).toEqual([]);
  });

  it("sin la variable o con proveedores, sms no está apagado", () => {
    expect(parseEnv(BASE).notifications.smsDisabled).toBe(false);
    const n = parseEnv({ ...BASE, NOTIFY_SMS_PROVIDERS: "twilio" }).notifications;
    expect(n.smsDisabled).toBe(false);
    expect(n.smsChain).toEqual(["twilio"]);
  });

  it("none no se combina con otros nombres", () => {
    expect(() => parseEnv({ ...BASE, NOTIFY_SMS_PROVIDERS: "none,twilio" })).toThrow(ConfigError);
    expect(() => parseEnv({ ...BASE, NOTIFY_SMS_PROVIDERS: "twilio,none" })).toThrow(
      /none no se combina/,
    );
  });

  it("el email NO se puede apagar", () => {
    expect(() => parseEnv({ ...BASE, NOTIFY_EMAIL_PROVIDERS: "none" })).toThrow(
      /NOTIFY_EMAIL_PROVIDERS: none no se admite/,
    );
  });
});
