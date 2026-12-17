// Reglas sobre la respuesta del `siteverify` del proveedor, ya con `success: true`. Patrón: función
// pura. Un incumplimiento es un FALLO (el llamador lo suma a la IP), no una caída del proveedor.
// Nunca recibe ni registra el token del proveedor.
import { hostAllowed } from "../hosts";
import type { GatewayExpectation, GatewayFailure } from "./gateway.types";

const text = (v: unknown): string => (typeof v === "string" ? v.trim() : "");

/**
 * - `hostname`: obligatorio; debe ser el host firmado (y estar entre los permitidos del sitio, con
 *   comodín) o el del propio servidor de captcha (donde corre el iframe del widget).
 * - `action` y `cdata`: solo si el proveedor los devuelve y no vienen vacíos.
 */
export function checkProviderBody(
  body: Readonly<Record<string, unknown>>,
  expect: GatewayExpectation,
): GatewayFailure | undefined {
  const host = text(body.hostname).toLowerCase();
  const signed = expect.host.toLowerCase();
  const onSite = host !== "" && host === signed && hostAllowed(host, expect.allowedHosts);
  const onFrame = host !== "" && host === expect.frameHost?.toLowerCase();
  if (!onSite && !onFrame) return "gateway-hostname-mismatch";
  const action = text(body.action);
  if (action !== "" && action !== expect.action) return "gateway-action-mismatch";
  const cdata = text(body.cdata);
  if (cdata !== "" && cdata !== expect.cdata) return "gateway-cdata-mismatch";
  return undefined;
}
