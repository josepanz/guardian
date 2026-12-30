// Modelo de las pestañas de detalle de un sitio de captcha: eventos, analytics e integración.
// Patrón: funciones puras (parsers defensivos, agregados y plantillas de snippets) sin React.
import {
  arrayOf,
  bool,
  isRecord,
  num,
  numOrNull,
  obj,
  page,
  str,
  strOrNull,
  withDefault,
  type Page,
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
  /** Id del desafío y proveedor que actuó (`null` en servidores anteriores a 1.13.0). */
  readonly cid: string | null;
  readonly provider: string | null;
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
  cid: withDefault(strOrNull, null),
  provider: withDefault(strOrNull, null),
});

export interface EventsPageWithTotal extends Page<CaptchaEvent> {
  readonly total: number | undefined;
  readonly totalCapped: boolean;
}

/** Página de eventos; `total` solo llega si se pidió `withTotal`. */
export const eventsPage: Parser<EventsPageWithTotal> = (v) => {
  const base = page(captchaEvent)(v);
  if (base === undefined || !isRecord(v)) return undefined;
  return { ...base, total: num(v.total), totalCapped: v.totalCapped === true };
};

/** Códigos de error internos que la consola explica en palabras; los demás se muestran tal cual. */
export const ERROR_CODES = [
  "wrong",
  "too_fast",
  "honeypot",
  "ip_mismatch",
  "click_required",
  "risk_signals",
  "gateway-hostname-mismatch",
  "gateway-action-mismatch",
  "gateway-cdata-mismatch",
  "gateway-low-score",
  "gateway-client-failover",
  "gateway-client-failover-denied",
  "volume-blocked",
  "unavailable",
  "gateway_unavailable",
  "already-verified",
  "token-expired",
  "site-mismatch",
  "invalid-input-response",
  "already-redeemed",
] as const;
export const EVENT_KINDS = ["pow", "arithmetic", "riddle", "slider", "gateway", "bypass"] as const;
export const EVENT_PROVIDERS = ["local", "turnstile", "hcaptcha", "recaptcha", "other"] as const;
export const EVENT_RANGES = { "1h": 1, "24h": 24, "7d": 168, "30d": 720 } as const;
export type EventRange = "all" | keyof typeof EVENT_RANGES | "custom";
export const TOP_FIELDS = ["ip", "userAgent", "ipH"] as const;
export type TopField = (typeof TOP_FIELDS)[number];

export interface TopItem {
  readonly value: string;
  readonly count: number;
}
export const topItems: Parser<readonly TopItem[]> = (v) =>
  isRecord(v) ? arrayOf(obj<TopItem>({ value: str, count: num }))(v.items) : undefined;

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

export const METRIC_FIELDS = [
  "issued",
  "solved",
  "failed",
  "verified",
  "invalid",
  "duplicate",
  "expired",
  "bypass",
  "escalated",
  "redeemed",
] as const;
export type MetricField = (typeof METRIC_FIELDS)[number];
export type MetricTotals = Readonly<Record<MetricField, number>>;
export type MetricBucket = MetricTotals & { readonly bucket: string };

const zero: Parser<number> = (v) => num(v) ?? 0;
const counters = Object.fromEntries(METRIC_FIELDS.map((f) => [f, zero])) as Record<
  MetricField,
  Parser<number>
>;
export const metricBucket: Parser<MetricBucket> = obj<MetricBucket>({ bucket: str, ...counters });
export const metricSeries: Parser<readonly MetricBucket[]> = arrayOf(metricBucket);

export interface Metrics {
  readonly items: readonly MetricBucket[];
  /** Totales del servidor (`totals=true`); `undefined` si la respuesta es solo la serie. */
  readonly totals: MetricTotals | undefined;
}

export const metrics: Parser<Metrics> = (v) => {
  if (Array.isArray(v)) {
    const items = metricSeries(v);
    return items === undefined ? undefined : { items, totals: undefined };
  }
  if (!isRecord(v)) return undefined;
  const items = metricSeries(v.items);
  const totals = obj<MetricTotals>(counters)(v.totals);
  return items === undefined ? undefined : { items, totals };
};

export interface Summary extends MetricTotals {
  /** Resueltos / emitidos (0..1); `undefined` sin emisiones. */
  readonly solveRate: number | undefined;
  /** Escalados / emitidos (0..1); `undefined` sin emisiones. */
  readonly escalationRate: number | undefined;
  /** Solo las horas con actividad, de la más nueva a la más vieja. */
  readonly rows: readonly MetricBucket[];
}

const active = (b: MetricBucket): boolean => METRIC_FIELDS.some((f) => b[f] > 0);

const sumOf = (rows: readonly MetricBucket[]): MetricTotals =>
  Object.fromEntries(
    METRIC_FIELDS.map((f) => [f, rows.reduce((acc, r) => acc + r[f], 0)]),
  ) as Record<MetricField, number>;

export function summarize(buckets: readonly MetricBucket[], totals?: MetricTotals): Summary {
  const rows = buckets.filter(active).sort((a, b) => (a.bucket < b.bucket ? 1 : -1));
  const sum = totals ?? sumOf(rows);
  return {
    ...sum,
    solveRate: sum.issued === 0 ? undefined : sum.solved / sum.issued,
    escalationRate: sum.issued === 0 ? undefined : sum.escalated / sum.issued,
    rows,
  };
}

const two = (n: number): string => String(n).padStart(2, "0");

/** Suma las horas de cada día local (para rangos largos); el bucket queda al inicio del día. */
export function groupByDay(rows: readonly MetricBucket[]): readonly MetricBucket[] {
  const days = new Map<string, MetricBucket[]>();
  for (const r of rows) {
    const d = new Date(r.bucket);
    const key = `${String(d.getFullYear())}-${two(d.getMonth() + 1)}-${two(d.getDate())}T00:00:00`;
    days.set(key, [...(days.get(key) ?? []), r]);
  }
  return [...days].map(([bucket, hours]) => ({ bucket, ...sumOf(hours) }));
}

export const percent = (v: number | undefined, locale: string): string =>
  v === undefined
    ? "—"
    : new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 1 }).format(v);

// ------------------------------------------------------------------ snippets de integración

export const SNIPPET_KINDS = [
  "install",
  "html",
  "explicit",
  "react",
  "next",
  "nestjs",
  "java",
  "migrate",
  "env",
] as const;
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
  const script = `${base}/captcha/v1/api.js`;
  switch (kind) {
    case "install":
      return `# Navegador (React, Next.js o web component)
pnpm add @josepanz/guardian-captcha-widget
# Backend que verifica el token
pnpm add @josepanz/guardian-core

# Sin empaquetador: cargá el script que sirve guardian
<script src="${script}" async defer></script>
`;
    case "html":
      return `<!-- El widget se dibuja solo en cada .guardian-captcha -->
<form method="post" action="/contact">
  <div class="guardian-captcha" data-sitekey="${key}" data-action="contact"
       data-callback="onCaptcha"></div>
  <!-- El token viaja en el campo oculto guardian-captcha-response -->
  <button type="submit">Enviar</button>
</form>
<script>
  function onCaptcha(token) {
    // opcional: habilitar el envío
  }
</script>
<script src="${script}" async defer></script>
`;
    case "explicit":
      return `<div id="captcha"></div>
<script>
  function onGuardianLoad() {
    const widget = window.guardianCaptcha.render("#captcha", {
      sitekey: "${key}",
      action: "contact",
      callback: (token) => enviar(token), // tu función
      "expired-callback": () => window.guardianCaptcha.reset(widget),
      "error-callback": (code) => mostrarError(code),
    });
  }
</script>
<script src="${script}?render=explicit&onload=onGuardianLoad" async defer></script>
`;
    case "migrate":
      return `<!-- 1. Cambiá el script de Turnstile por el de guardian en modo compatible -->
<!-- antes: <script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script> -->
<script src="${script}?compat=turnstile" async defer></script>

<!-- 2. El contenedor no cambia: solo la sitekey. window.turnstile sigue disponible -->
<div class="cf-turnstile" data-sitekey="${key}" data-callback="onCaptcha"></div>

<!-- 3. En el backend, el campo sigue siendo cf-turnstile-response; cambian la URL y la secreta:
     POST ${verifyUrl}  { "secret": "<SECRETA_DEL_SITIO>", "response": "<token>" } -->
`;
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

const PROVIDER_CSP: Readonly<Record<string, Readonly<Record<string, readonly string[]>>>> = {
  turnstile: {
    "script-src": ["https://challenges.cloudflare.com"],
    "frame-src": ["https://challenges.cloudflare.com"],
  },
  hcaptcha: {
    "script-src": ["https://js.hcaptcha.com", "https://*.hcaptcha.com"],
    "frame-src": ["https://hcaptcha.com", "https://*.hcaptcha.com"],
    "style-src": ["https://hcaptcha.com", "https://*.hcaptcha.com"],
    "connect-src": ["https://hcaptcha.com", "https://*.hcaptcha.com"],
  },
  recaptcha: {
    "script-src": ["https://www.google.com", "https://www.gstatic.com"],
    "frame-src": ["https://www.google.com"],
  },
};

/**
 * Directivas CSP que necesita la página que muestra el captcha. `provider` solo cuando el sitio lo
 * dibuja en la página (`providerRender: "host"`): dentro del iframe de guardian no hace falta.
 */
export function cspSnippet(baseUrl: string, provider?: string): string {
  const base = trimSlash(baseUrl);
  const extra = provider === undefined ? undefined : PROVIDER_CSP[provider];
  const names = new Set(["script-src", "frame-src", "connect-src", ...Object.keys(extra ?? {})]);
  return `${[...names]
    .map((name) => `${name} 'self' ${[base, ...(extra?.[name] ?? [])].join(" ")};`)
    .join("\n")}\n`;
}
