// Texto del resultado de una entrega de webhook. El servidor guarda el último estado HTTP (`lastStatus`,
// 0 si no hubo respuesta) y un código cerrado (`lastError`): un 5xx del receptor se muestra como
// "HTTP 500 · se reintenta" y "red" solo cuando no hubo respuesta de verdad. Todo sale como texto.
import type { WebhookDelivery } from "../api/models";
import type { MessageKey, Translate } from "../i18n";

const CODE_KEYS: Readonly<Record<string, MessageKey>> = {
  NETWORK: "webhooks.res.network",
  TIMEOUT: "webhooks.res.timeout",
  CIRCUIT_OPEN: "webhooks.res.circuit",
  DESTINATION_NOT_ALLOWED: "webhooks.res.blocked",
  HOST_NOT_ALLOWED: "webhooks.res.blocked",
  INSECURE_URL: "webhooks.res.insecure",
  TOO_LARGE: "webhooks.res.tooLarge",
};

const HTTP_CODE = /^HTTP_(\d{3})$/;

/** Estado HTTP real de la entrega: `lastStatus` si hubo respuesta, o el del código `HTTP_nnn`. */
function httpStatusOf(d: Pick<WebhookDelivery, "lastStatus" | "lastError">): number | undefined {
  if (d.lastStatus !== null && d.lastStatus >= 100) return d.lastStatus;
  const m = d.lastError === null ? null : HTTP_CODE.exec(d.lastError);
  return m?.[1] === undefined ? undefined : Number(m[1]);
}

export function deliveryResult(
  t: Translate,
  d: Pick<WebhookDelivery, "status" | "lastStatus" | "lastError">,
): string {
  const http = httpStatusOf(d);
  const code = d.lastError;
  const parts: string[] = [];
  if (http !== undefined) {
    parts.push(t("webhooks.res.http", { status: String(http) }));
  } else if (code !== null && code !== "RETRIES_EXHAUSTED") {
    const key = CODE_KEYS[code];
    parts.push(key === undefined ? code : t(key));
  }
  if (d.status === "pending" && (http !== undefined || code !== null)) {
    parts.push(t("webhooks.res.retrying"));
  } else if (d.status === "failed") {
    parts.push(
      code === "RETRIES_EXHAUSTED" ? t("webhooks.res.exhausted") : t("webhooks.res.noRetry"),
    );
  }
  return parts.length === 0 ? t("common.none") : parts.join(" · ");
}
