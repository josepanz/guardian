// Modelo de las pestañas de detalle de un sitio de captcha: eventos, analytics e integración.
// Patrón: funciones puras (parsers defensivos, agregados y plantillas de snippets) sin React.
import {
  arrayOf,
  bool,
  num,
  numOrNull,
  obj,
  str,
  strOrNull,
  withDefault,
  type Parser,
} from "../api/parse";

export const OUTCOMES = [
  "issued",
  "solved",
  "failed",
  "verified",
  "invalid",
  "duplicate",
  "expired",
  "rejected-suspended",
  "bypass",
] as const;
export type Outcome = (typeof OUTCOMES)[number];
export const BROWSERS = ["chrome", "firefox", "safari", "edge", "other"] as const;
export const OSES = ["windows", "macos", "linux", "android", "ios", "other"] as const;
export const RANGES = { "24h": 24, "7d": 168, "30d": 720 } as const;
export type RangeKey = keyof typeof RANGES;

export interface CaptchaEvent {
  readonly id: string;
  readonly ts: string;
  readonly outcome: string;
  readonly kind: string | null;
  readonly level: number | null;
  readonly action: string;
  readonly hostname: string;
  readonly browser: string;
  readonly os: string;
  readonly interaction: string | null;
  readonly interacted: boolean | null;
  readonly solveMs: number | null;
  readonly score: number | null;
  readonly errorCode: string | null;
  /** IP y User-Agent en claro: `null` si el sitio no los guarda. */
  readonly ip: string | null;
  readonly userAgent: string | null;
}

const boolOrNull: Parser<boolean | null> = (v) => (v === null ? null : bool(v));

export const captchaEvent: Parser<CaptchaEvent> = obj<CaptchaEvent>({
  id: str,
  ts: str,
  outcome: str,
  kind: strOrNull,
  level: numOrNull,
  action: str,
  hostname: str,
  browser: str,
  os: str,
  interaction: strOrNull,
  interacted: boolOrNull,
  solveMs: numOrNull,
  score: numOrNull,
  errorCode: strOrNull,
  ip: withDefault(strOrNull, null),
  userAgent: withDefault(strOrNull, null),
});

/** `true` si algún evento de la página trae IP o User-Agent en claro (decide mostrar las columnas). */
export const hasClientData = (events: readonly CaptchaEvent[]): boolean =>
  events.some((e) => e.ip !== null || e.userAgent !== null);

/** Proveedores y niveles de las métricas (conjuntos cerrados del servidor; `other` = sin dato). */
export const METRIC_PROVIDERS = ["local", "turnstile", "hcaptcha", "recaptcha"] as const;
export const METRIC_LEVELS = [
  "pow",
  "arithmetic",
  "riddle",
  "slider",
  "gateway",
  "bypass",
  "failover",
] as const;

export interface MetricBucket {
  readonly bucket: string;
  readonly issued: number;
  readonly solved: number;
  readonly failed: number;
  readonly redeemed: number;
  readonly escalated: number;
}

const zero: Parser<number> = (v) => num(v) ?? 0;
export const metricBucket: Parser<MetricBucket> = obj<MetricBucket>({
  bucket: str,
  issued: zero,
  solved: zero,
  failed: zero,
  redeemed: zero,
  escalated: zero,
});
export const metricSeries: Parser<readonly MetricBucket[]> = arrayOf(metricBucket);

export interface Summary {
  readonly issued: number;
  readonly solved: number;
  readonly failed: number;
  readonly redeemed: number;
  readonly escalated: number;
  /** Resueltos / emitidos (0..1); `undefined` sin emisiones. */
  readonly solveRate: number | undefined;
  /** Escalados / emitidos (0..1); `undefined` sin emisiones. */
  readonly escalationRate: number | undefined;
  /** Solo las horas con actividad, de la más nueva a la más vieja. */
  readonly rows: readonly MetricBucket[];
}

const active = (b: MetricBucket): boolean =>
  b.issued + b.solved + b.failed + b.redeemed + b.escalated > 0;

export function summarize(buckets: readonly MetricBucket[]): Summary {
  const rows = buckets.filter(active).sort((a, b) => (a.bucket < b.bucket ? 1 : -1));
  const sum = (k: keyof Omit<MetricBucket, "bucket">): number =>
    rows.reduce((acc, r) => acc + r[k], 0);
  const issued = sum("issued");
  const escalated = sum("escalated");
  return {
    issued,
    solved: sum("solved"),
    failed: sum("failed"),
    redeemed: sum("redeemed"),
    escalated,
    solveRate: issued === 0 ? undefined : sum("solved") / issued,
    escalationRate: issued === 0 ? undefined : escalated / issued,
    rows,
  };
}

export const percent = (v: number | undefined, locale: string): string =>
  v === undefined
    ? "—"
    : new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 1 }).format(v);

// ------------------------------------------------------------------ snippets de integración

export const SNIPPET_KINDS = ["react", "next", "nestjs", "java", "env"] as const;
export type SnippetKind = (typeof SNIPPET_KINDS)[number];

export interface SnippetInput {
  readonly siteKey: string;
  /** Origen del servidor guardian (sin barra final). */
  readonly baseUrl: string;
}

/** Variables que necesita el backend. La secreta NUNCA se rellena: se muestra un marcador. */
export const SECRET_PLACEHOLDER = "<SECRETA_DEL_SITIO>";

const trimSlash = (u: string): string => u.replace(/\/+$/, "");

/** Código de integración con los paquetes reales de guardian y la sitekey/URLs del sitio. */
export function snippetOf(kind: SnippetKind, input: SnippetInput): string {
  const base = trimSlash(input.baseUrl);
  const key = input.siteKey;
  const verifyUrl = `${base}/captcha/v1/siteverify`;
  switch (kind) {
    case "react":
      return `// pnpm add @josepanz/guardian-captcha-widget
import { useRef, useState } from "react";
import { GuardianCaptcha, type GuardianCaptchaHandle } from "@josepanz/guardian-captcha-widget/react";

export function ContactForm() {
  const [token, setToken] = useState("");
  const captcha = useRef<GuardianCaptchaHandle>(null);

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const res = await fetch("/api/contact", {
      method: "POST",
      headers: { "content-type": "application/json", "x-captcha-token": token },
      body: JSON.stringify({ message: "hola" }),
    });
    if (!res.ok) captcha.current?.reset(); // el token es de un solo uso
  }

  return (
    <form onSubmit={(e) => void submit(e)}>
      <GuardianCaptcha
        ref={captcha}
        sitekey="${key}"
        baseUrl="${base}"
        action="login"
        onToken={setToken}
        onExpired={() => setToken("")}
      />
      <button type="submit" disabled={token === ""}>Enviar</button>
    </form>
  );
}
`;
    case "next":
      return `// pnpm add @josepanz/guardian-captcha-widget @josepanz/guardian-core

// app/contact/captcha-field.tsx  (componente de cliente: el widget es interactivo)
"use client";
import { GuardianCaptcha } from "@josepanz/guardian-captcha-widget/react";

export function CaptchaField({ onToken }: { onToken: (token: string) => void }) {
  return <GuardianCaptcha sitekey="${key}" baseUrl="${base}" action="contact" onToken={onToken} />;
}

// app/api/contact/route.ts  (servidor: confirma el token con la secreta, nunca en el navegador)
import { verifyCaptchaSiteverify } from "@josepanz/guardian-core";

export async function POST(req: Request): Promise<Response> {
  try {
    await verifyCaptchaSiteverify(
      {
        siteverifyUrl: process.env.GUARDIAN_CAPTCHA_SITEVERIFY_URL ?? "",
        secret: process.env.GUARDIAN_CAPTCHA_SECRET ?? "",
      },
      { token: req.headers.get("x-captcha-token") ?? undefined },
    );
  } catch {
    return Response.json({ error: "captcha" }, { status: 403 });
  }
  return Response.json({ ok: true });
}
`;
    case "nestjs":
      return `// pnpm add @josepanz/guardian-nestjs @josepanz/guardian-core
import { Controller, Module, Post } from "@nestjs/common";
import { GuardianCaptchaModule, RequireCaptcha } from "@josepanz/guardian-nestjs/captcha";

@Controller("contact")
class ContactController {
  @Post()
  @RequireCaptcha() // token en la cabecera X-Captcha-Token; 401 si no valida, 503 si el servidor no responde
  send(): { ok: true } {
    return { ok: true };
  }
}

@Module({
  imports: [
    GuardianCaptchaModule.forRoot({
      siteverifyUrl: process.env.GUARDIAN_CAPTCHA_SITEVERIFY_URL ?? "${verifyUrl}",
      secret: process.env.GUARDIAN_CAPTCHA_SECRET ?? "",
    }),
  ],
  controllers: [ContactController],
})
export class AppModule {}
`;
    case "java":
      return `// Gradle: implementation("io.github.josepanz.guardian:guardian-spring-boot3-starter:<versión>")
// (Spring Boot 2.7: guardian-spring-boot2-starter)

// application.yml
//   guardian:
//     captcha:
//       siteverify-url: ${verifyUrl}
//       secret: \${GUARDIAN_CAPTCHA_SECRET}
//       header: x-captcha-token

import io.github.josepanz.guardian.spring.boot3.RequireCaptcha;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ContactController {

  @PostMapping("/contact")
  @RequireCaptcha(action = "login") // 403 captcha_required / captcha_invalid; 503 si no está configurado
  public String send() {
    return "ok";
  }
}
`;
    case "env":
      return `# Variables del backend que verifica el token (la secreta se carga desde tu gestor de secretos)
GUARDIAN_CAPTCHA_SITEVERIFY_URL=${verifyUrl}
GUARDIAN_CAPTCHA_SECRET=${SECRET_PLACEHOLDER}
`;
  }
}
