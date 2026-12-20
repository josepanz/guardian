// Registro de proveedores: sin configuración no se registra; cadena vacía -> console en dev y
// error de arranque en producción; la cadena explícita define el orden.
import { parseEnv } from "../../core/config";
import { BASE_ENV } from "../../../test/support/test-env";
import { ConsoleNotificationAdapter } from "./console-notification.adapter";
import { buildProviderChains, NotificationConfigError } from "./provider-registry";

const names = (l: readonly { name: string }[]): string[] => l.map((p) => p.name);
const cfg = (env: Record<string, string>) => parseEnv({ ...BASE_ENV, ...env });
const consoleProvider = new ConsoleNotificationAdapter();

const TWILIO = { TWILIO_ACCOUNT_SID: "ACfake", TWILIO_AUTH_TOKEN: "x", TWILIO_FROM: "+15550000" };
const SMTP = { SMTP_HOST: "smtp.example.com", NOTIFY_EMAIL_FROM: "no-reply@example.com" };

describe("buildProviderChains", () => {
  it("sin ninguna configuración, en desarrollo, la cadena es solo console (con aviso)", () => {
    const chains = buildProviderChains(cfg({}), consoleProvider);
    expect(names(chains.sms)).toEqual(["console"]);
    expect(names(chains.email)).toEqual(["console"]);
    expect(chains.warnings).toHaveLength(2);
  });

  it("solo se registran los proveedores con configuración completa, en el orden por defecto", () => {
    const chains = buildProviderChains(
      cfg({ ...TWILIO, ...SMTP, INFOBIP_BASE_URL: "https://api.example.com" }), // infobip sin clave
      consoleProvider,
    );
    expect(names(chains.sms)).toEqual(["twilio"]);
    expect(names(chains.email)).toEqual(["smtp"]);
  });

  it("la cadena explícita define el orden y avisa de los proveedores sin configuración", () => {
    const chains = buildProviderChains(
      cfg({
        ...TWILIO,
        AWS_SNS_REGION: "us-east-1",
        NOTIFY_SMS_PROVIDERS: "aws-sns, infobip, twilio",
      }),
      consoleProvider,
    );
    expect(names(chains.sms)).toEqual(["aws-sns", "twilio"]);
    expect(chains.warnings.some((w) => w.includes("infobip sin configuración"))).toBe(true);
  });

  it("en producción con la cadena vacía falla con un mensaje claro; console no se permite", () => {
    const prod = {
      NODE_ENV: "production",
      ISSUER_URL: "https://auth.example.com",
      LOGIN_UI_URL: "https://login.example.com",
      MASTER_KEY_PROVIDER: "env",
      MASTER_KEY_ALLOW_ENV_IN_PRODUCTION: "true",
    };
    expect(() => buildProviderChains(cfg({ ...prod, ...SMTP }), consoleProvider)).toThrow(
      NotificationConfigError,
    );
    expect(() =>
      buildProviderChains(
        cfg({ ...prod, ...SMTP, ...TWILIO, NOTIFY_SMS_PROVIDERS: "console" }),
        consoleProvider,
      ),
    ).toThrow(/sms/);
    const ok = buildProviderChains(cfg({ ...prod, ...SMTP, ...TWILIO }), consoleProvider);
    expect(names(ok.sms)).toEqual(["twilio"]);
  });

  it("NOTIFY_SMS_PROVIDERS=none apaga sms: cadena vacía, sin console ni error en producción", () => {
    const dev = buildProviderChains(cfg({ NOTIFY_SMS_PROVIDERS: "none" }), consoleProvider);
    expect(names(dev.sms)).toEqual([]);
    expect(names(dev.email)).toEqual(["console"]);
    const prod = {
      NODE_ENV: "production",
      ISSUER_URL: "https://auth.example.com",
      LOGIN_UI_URL: "https://login.example.com",
      MASTER_KEY_PROVIDER: "env",
      MASTER_KEY_ALLOW_ENV_IN_PRODUCTION: "true",
    };
    const chains = buildProviderChains(
      cfg({ ...prod, ...SMTP, NOTIFY_SMS_PROVIDERS: "none" }),
      consoleProvider,
    );
    expect(names(chains.sms)).toEqual([]);
    expect(names(chains.email)).toEqual(["smtp"]);
  });
});
