// Plantillas i18n (es/en) de las notificaciones. Patrón: tabla cerrada plantilla x idioma con
// sustitución `{{var}}`; sin motor de plantillas (nada que evaluar, nada que inyectar). Un idioma
// desconocido cae al por defecto de la config. Las variables faltantes se rinden vacías.
import { escapeTenantText } from "../tenants/branding-schema";
import type { NotificationTemplate } from "./notification.port";

export type Locale = "es" | "en";

interface Text {
  readonly subject: string;
  readonly body: string;
}

const TEMPLATES: Readonly<Record<NotificationTemplate, Readonly<Record<Locale, Text>>>> = {
  "email-verification": {
    es: {
      subject: "Verifica tu correo",
      body: "Para verificar tu correo abre este enlace: {{link}}",
    },
    en: {
      subject: "Verify your email",
      body: "To verify your email open this link: {{link}}",
    },
  },
  "password-reset": {
    es: {
      subject: "Restablece tu contraseña",
      body: "Para elegir una contraseña nueva abre este enlace: {{link}}. Si no lo pediste, ignora este mensaje.",
    },
    en: {
      subject: "Reset your password",
      body: "To choose a new password open this link: {{link}}. If you did not ask for it, ignore this message.",
    },
  },
  "account-exists": {
    es: {
      subject: "Ya tienes una cuenta",
      body: "Alguien intentó registrarse con tu correo y ya tienes una cuenta. Puedes restablecer tu contraseña aquí: {{link}}",
    },
    en: {
      subject: "You already have an account",
      body: "Someone tried to sign up with your email and you already have an account. You can reset your password here: {{link}}",
    },
  },
  "password-changed": {
    es: {
      subject: "Tu contraseña cambió",
      body: "La contraseña de tu cuenta cambió y se cerraron tus sesiones. Si no fuiste tú, restablécela de inmediato.",
    },
    en: {
      subject: "Your password changed",
      body: "Your account password changed and your sessions were closed. If this was not you, reset it right away.",
    },
  },
  otp: {
    es: {
      subject: "Tu código de verificación",
      body: "Tu código de verificación es {{code}}. Vence en {{minutes}} minutos. No lo compartas con nadie.",
    },
    en: {
      subject: "Your verification code",
      body: "Your verification code is {{code}}. It expires in {{minutes}} minutes. Do not share it with anyone.",
    },
  },
  "login-alert": {
    es: {
      subject: "Nuevo inicio de sesión",
      body: "Se inició sesión en tu cuenta ({{client}}). Si no fuiste tú, cambia tu contraseña y revisa tus factores.",
    },
    en: {
      subject: "New sign-in",
      body: "Your account was signed in to ({{client}}). If this was not you, change your password and review your factors.",
    },
  },
  "factor-changed": {
    es: {
      subject: "Cambió un factor de tu cuenta",
      body: "Se modificó un factor de autenticación de tu cuenta ({{factor}}). Si no fuiste tú, contacta a soporte.",
    },
    en: {
      subject: "An account factor changed",
      body: "An authentication factor of your account was changed ({{factor}}). If this was not you, contact support.",
    },
  },
};

export function resolveLocale(requested: string | undefined, fallback: Locale): Locale {
  const base = requested?.toLowerCase().slice(0, 2);
  return base === "es" || base === "en" ? base : fallback;
}

function fill(text: string, vars: Readonly<Record<string, string>>): string {
  return text.replace(/\{\{(\w+)\}\}/g, (_m, key: string) => vars[key] ?? "");
}

export function renderTemplate(
  template: NotificationTemplate,
  locale: Locale,
  vars: Readonly<Record<string, string>>,
): { readonly subject: string; readonly text: string } {
  const entry = TEMPLATES[template][locale];
  return { subject: fill(entry.subject, vars), text: fill(entry.body, vars) };
}

/** Textos de notificación del tenant (ya validados al guardarse; se vuelven a limpiar al usarse). */
export interface TenantNotificationTexts {
  readonly emailSubject?: string;
  readonly emailHeader?: string;
  readonly emailFooter?: string;
  readonly smsPrefix?: string;
}

/**
 * Aplica los textos del tenant sobre la plantilla ya rendida. Los textos del tenant se ESCAPAN
 * (`escapeTenantText`) y se agregan DESPUÉS de sustituir las variables: no pasan por `{{var}}`, así
 * que un tenant no puede pedir `{{code}}` ni `{{link}}`; los códigos y enlaces los arma el servidor.
 */
export function applyTenantTexts(
  rendered: { readonly subject: string; readonly text: string },
  channel: "email" | "sms",
  texts: TenantNotificationTexts | undefined,
): { readonly subject: string; readonly text: string } {
  if (texts === undefined) return rendered;
  if (channel === "sms") {
    const prefix = texts.smsPrefix === undefined ? "" : escapeTenantText(texts.smsPrefix);
    return {
      subject: rendered.subject,
      text: prefix === "" ? rendered.text : `${prefix} ${rendered.text}`,
    };
  }
  const subject =
    texts.emailSubject === undefined ? rendered.subject : escapeTenantText(texts.emailSubject);
  const parts = [
    texts.emailHeader === undefined ? undefined : escapeTenantText(texts.emailHeader),
    rendered.text,
    texts.emailFooter === undefined ? undefined : escapeTenantText(texts.emailFooter),
  ].filter((p): p is string => p !== undefined && p !== "");
  return { subject, text: parts.join("\n\n") };
}
