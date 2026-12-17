// Configuración por tenant del uso de reglas de email en los flujos propios de guardian (oleada 16a):
// `Tenant.settings.emailRules = { register?, adminCreate? }`, cada uno `{ ruleset, mode }` con `mode`
// off | shadow | enforce. Patrón: value object parseado de un JSON de la base (no confiable): lo
// inválido se ignora y cae al default seguro para el flujo (sin regla = comportamiento anterior).
// No hay flujo `invite`: guardian no tiene invitaciones por email (la membresía se agrega a usuarios
// que ya existen). El aprovisionamiento JIT tampoco: ya tiene sus reglas por fuente de identidad.
import { RULESET_CODE } from "./email-rule-input";

export const FLOW_NAMES = ["register", "adminCreate"] as const;
export type EmailFlowName = (typeof FLOW_NAMES)[number];
export const FLOW_MODES = ["off", "shadow", "enforce"] as const;
export type EmailFlowMode = (typeof FLOW_MODES)[number];

export interface EmailFlowConfig {
  readonly ruleset: string;
  readonly mode: EmailFlowMode;
}
export type EmailFlowsConfig = Readonly<Partial<Record<EmailFlowName, EmailFlowConfig>>>;

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Un flujo válido o `undefined` (código de ruleset con formato inválido o modo desconocido). */
export function parseFlow(raw: unknown): EmailFlowConfig | undefined {
  if (!isRecord(raw)) return undefined;
  const { ruleset, mode } = raw;
  if (typeof ruleset !== "string" || ruleset.length > 64 || !RULESET_CODE.test(ruleset)) {
    return undefined;
  }
  if (typeof mode !== "string" || !(FLOW_MODES as readonly string[]).includes(mode)) {
    return undefined;
  }
  return { ruleset, mode: mode as EmailFlowMode };
}

/** `settings.emailRules` de un tenant (solo los flujos válidos). */
export function parseFlows(settings: unknown): EmailFlowsConfig {
  const section = isRecord(settings) ? settings.emailRules : undefined;
  if (!isRecord(section)) return {};
  const out: Partial<Record<EmailFlowName, EmailFlowConfig>> = {};
  for (const name of FLOW_NAMES) {
    const flow = parseFlow(section[name]);
    if (flow !== undefined) out[name] = flow;
  }
  return out;
}
