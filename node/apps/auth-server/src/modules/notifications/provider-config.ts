// Proveedores de notificación definidos en base. Patrón: tabla cerrada de tipos + validación pura —
// cada tipo declara qué `settings` (no secretos) y qué `secret` (solo escritura) admite; todo lo
// demás se rechaza (422 con razones de un conjunto cerrado, sin eco de valores). `buildProvider` es
// la factory (strategy) que arma el adaptador real a partir de la fila ya validada y el secreto
// abierto; el nombre del proveedor en la cadena y en el ledger es el de la fila.
import { isDestinationShapeAllowed } from "../../common/ip-policy";
import type { NotificationProvider, OutboundMessage } from "./provider";
import { AwsSnsSmsProvider } from "./providers/aws-sns.provider";
import { InfobipSmsProvider } from "./providers/infobip.provider";
import { SendgridEmailProvider } from "./providers/sendgrid.provider";
import { SesEmailProvider } from "./providers/ses.provider";
import { SmtpEmailProvider } from "./providers/smtp.provider";
import { TwilioSmsProvider } from "./providers/twilio.provider";

export type ProviderChannel = "sms" | "email";
export type ProviderType = "twilio" | "infobip" | "aws-sns" | "ses" | "sendgrid" | "smtp";

export const PROVIDER_TYPES: Readonly<Record<ProviderChannel, readonly ProviderType[]>> = {
  sms: ["twilio", "infobip", "aws-sns"],
  email: ["smtp", "ses", "sendgrid"],
};

export type SettingValue = string | number | boolean;
export type ProviderSettings = Readonly<Record<string, SettingValue>>;
export type ProviderSecret = Readonly<Record<string, string>>;

type Kind = "string" | "port" | "bool";

interface FieldSpec {
  readonly kind: Kind;
  readonly required: boolean;
  readonly pattern?: RegExp;
  readonly max?: number;
}

const SENDER = /^[+A-Za-z0-9 _.-]{1,32}$/;
const EMAIL = /^[^\s@<>"',;:()[\]\\]{1,64}@[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;
const HOST = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/;
const HTTPS_URL = /^https:\/\/[^\s"'<>]{1,500}$/;

interface TypeSpec {
  readonly channel: ProviderChannel;
  readonly settings: Readonly<Record<string, FieldSpec>>;
  /** Claves del secreto (solo escritura) y si cada una es obligatoria. */
  readonly secret: Readonly<Record<string, boolean>>;
}

const TYPES: Readonly<Record<ProviderType, TypeSpec>> = {
  twilio: {
    channel: "sms",
    settings: {
      accountSid: { kind: "string", required: true, pattern: /^[A-Za-z0-9]{1,64}$/ },
      from: { kind: "string", required: true, pattern: SENDER },
    },
    secret: { authToken: true },
  },
  infobip: {
    channel: "sms",
    settings: {
      baseUrl: { kind: "string", required: true, pattern: HTTPS_URL },
      from: { kind: "string", required: false, pattern: SENDER },
    },
    secret: { apiKey: true },
  },
  "aws-sns": {
    channel: "sms",
    settings: {
      region: { kind: "string", required: true, pattern: REGION },
      senderId: { kind: "string", required: false, pattern: /^[A-Za-z0-9]{1,11}$/ },
    },
    secret: {},
  },
  smtp: {
    channel: "email",
    settings: {
      host: { kind: "string", required: true, pattern: HOST },
      port: { kind: "port", required: false },
      secure: { kind: "bool", required: false },
      user: { kind: "string", required: false, max: 254 },
      from: { kind: "string", required: true, pattern: EMAIL },
    },
    secret: { password: false },
  },
  ses: {
    channel: "email",
    settings: {
      region: { kind: "string", required: true, pattern: REGION },
      from: { kind: "string", required: true, pattern: EMAIL },
    },
    secret: {},
  },
  sendgrid: {
    channel: "email",
    settings: { from: { kind: "string", required: true, pattern: EMAIL } },
    secret: { apiKey: true },
  },
};

/** Largo máximo del JSON del secreto: el bloque GKB-1 `raw` admite hasta 1024 bytes. */
export const SECRET_MAX_BYTES = 900;
const SECRET_VALUE_MAX = 512;
const CONTROL = /[\u0000-\u001f\u007f]/;
const SAFE_NAME = /^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$/;

export const isProviderType = (v: unknown): v is ProviderType =>
  typeof v === "string" && Object.hasOwn(TYPES, v);

export const channelOf = (type: ProviderType): ProviderChannel => TYPES[type].channel;
export const typeAcceptsSecret = (type: ProviderType): boolean =>
  Object.keys(TYPES[type].secret).length > 0;

export const isValidProviderName = (name: unknown): name is string =>
  typeof name === "string" && SAFE_NAME.test(name);

export interface Validated {
  readonly reasons: readonly string[];
  readonly settings: ProviderSettings;
  readonly secret: ProviderSecret | undefined;
}

const record = (v: unknown): Record<string, unknown> | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;

function checkField(
  name: string,
  spec: FieldSpec,
  v: unknown,
  out: Record<string, SettingValue>,
  reasons: string[],
): void {
  if (v === undefined) {
    if (spec.required) reasons.push(`SETTING_REQUIRED:${name}`);
    return;
  }
  if (spec.kind === "bool") {
    if (typeof v === "boolean") out[name] = v;
    else reasons.push(`SETTING_INVALID:${name}`);
  } else if (spec.kind === "port") {
    if (typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 65_535) out[name] = v;
    else reasons.push(`SETTING_INVALID:${name}`);
  } else if (
    typeof v === "string" &&
    v.length > 0 &&
    v.length <= (spec.max ?? 253) &&
    !CONTROL.test(v) &&
    (spec.pattern === undefined || spec.pattern.test(v))
  ) {
    out[name] = v;
  } else {
    reasons.push(`SETTING_INVALID:${name}`);
  }
}

/**
 * Valida `settings` (y `secret`, si viene) de un proveedor del `type` dado. `hasStoredSecret`
 * indica que la fila ya tiene secreto guardado (un PATCH sin secreto nuevo lo conserva).
 */
export function validateProvider(
  type: ProviderType,
  settingsRaw: unknown,
  secretRaw: unknown,
  hasStoredSecret: boolean,
): Validated {
  const spec = TYPES[type];
  const reasons: string[] = [];
  const settings: Record<string, SettingValue> = {};
  const input = record(settingsRaw) ?? {};
  if (settingsRaw !== undefined && record(settingsRaw) === undefined)
    reasons.push("SETTINGS_INVALID");
  for (const key of Object.keys(input)) {
    if (!Object.hasOwn(spec.settings, key)) reasons.push(`UNKNOWN_SETTING:${key.slice(0, 40)}`);
  }
  for (const [name, field] of Object.entries(spec.settings)) {
    checkField(name, field, input[name], settings, reasons);
  }

  let secret: Record<string, string> | undefined;
  if (secretRaw !== undefined) {
    const s = record(secretRaw);
    if (s === undefined || !typeAcceptsSecret(type)) {
      reasons.push("SECRET_INVALID");
    } else {
      secret = {};
      for (const key of Object.keys(s)) {
        if (!Object.hasOwn(spec.secret, key))
          reasons.push(`UNKNOWN_SECRET_FIELD:${key.slice(0, 40)}`);
      }
      for (const key of Object.keys(spec.secret)) {
        const v = s[key];
        if (v === undefined) continue;
        if (
          typeof v === "string" &&
          v.length > 0 &&
          v.length <= SECRET_VALUE_MAX &&
          !CONTROL.test(v)
        ) {
          secret[key] = v;
        } else {
          reasons.push(`SECRET_INVALID:${key}`);
        }
      }
      if (Buffer.byteLength(JSON.stringify(secret), "utf8") > SECRET_MAX_BYTES)
        reasons.push("SECRET_TOO_LARGE");
    }
  }
  // Anti-SSRF (21e): un destino configurado por un admin no puede ser localhost, `*.internal` ni
  // una IP literal no pública. Un relay interno legítimo se configura por variables de entorno.
  for (const key of ["host", "baseUrl"] as const) {
    const v = settings[key];
    if (typeof v !== "string") continue;
    try {
      const url = new URL(key === "host" ? `smtp://${v}` : v);
      if (!isDestinationShapeAllowed(url, [])) reasons.push(`SETTING_INVALID:${key}`);
    } catch {
      // ya lo reportó `checkField` por formato
    }
  }
  // Un PATCH sin secreto nuevo conserva el guardado: solo ahí no se exige.
  if (!(secret === undefined && hasStoredSecret)) {
    for (const [key, required] of Object.entries(spec.secret)) {
      const needed = required || (key === "password" && settings.user !== undefined);
      if (needed && secret?.[key] === undefined) reasons.push(`SECRET_REQUIRED:${key}`);
    }
  }
  return { reasons, settings, secret };
}

/** Adaptador con el nombre de la fila (el de la clase es el del tipo). */
class NamedProvider implements NotificationProvider {
  constructor(
    readonly name: string,
    private readonly inner: NotificationProvider,
  ) {}

  send(message: OutboundMessage): Promise<void> {
    return this.inner.send(message);
  }
}

const str = (s: ProviderSettings, k: string): string => String(s[k] ?? "");
const opt = (s: ProviderSettings, k: string): string | undefined =>
  typeof s[k] === "string" ? s[k] : undefined;

/** Arma el proveedor real. `undefined` si falta algo (fila inconsistente: no entra en la cadena). */
export function buildProvider(
  name: string,
  type: ProviderType,
  s: ProviderSettings,
  secret: ProviderSecret,
): NotificationProvider | undefined {
  const check = validateProvider(
    type,
    s,
    Object.keys(secret).length === 0 ? undefined : secret,
    false,
  );
  if (check.reasons.length > 0) return undefined;
  switch (type) {
    case "twilio":
      return new NamedProvider(
        name,
        new TwilioSmsProvider({
          accountSid: str(s, "accountSid"),
          authToken: secret.authToken ?? "",
          from: str(s, "from"),
        }),
      );
    case "infobip":
      return new NamedProvider(
        name,
        new InfobipSmsProvider({
          baseUrl: str(s, "baseUrl"),
          apiKey: secret.apiKey ?? "",
          from: opt(s, "from"),
        }),
      );
    case "aws-sns":
      return new NamedProvider(
        name,
        new AwsSnsSmsProvider({ region: str(s, "region"), senderId: opt(s, "senderId") }),
      );
    case "smtp":
      return new NamedProvider(
        name,
        new SmtpEmailProvider(
          {
            host: str(s, "host"),
            port: typeof s.port === "number" ? s.port : 587,
            secure: s.secure === true,
            user: opt(s, "user"),
            password: secret.password,
          },
          str(s, "from"),
        ),
      );
    case "ses":
      return new NamedProvider(
        name,
        new SesEmailProvider({ region: str(s, "region") }, str(s, "from")),
      );
    case "sendgrid":
      return new NamedProvider(
        name,
        new SendgridEmailProvider({ apiKey: secret.apiKey ?? "" }, str(s, "from")),
      );
  }
}
