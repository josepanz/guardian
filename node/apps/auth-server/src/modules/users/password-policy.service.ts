// Política de contraseñas NIST 800-63B (WORKPLAN §2.8). Patrón: validador compuesto — largo de
// 12 a 128 caracteres (puntos de código, no bytes), SIN reglas de composición forzada, rechazo de
// valores triviales o derivados del identificador, y chequeo contra contraseñas filtradas: HIBP
// por k-anonymity (opcional por config; solo viajan 5 hex del SHA-1) con la lista local como
// respaldo. Si HIBP no responde se usa solo la lista local y se deja un warning (no se bloquea
// el alta por una caída del tercero; la lista local sigue activa).
import { Inject, Injectable, Logger } from "@nestjs/common";
import { breachLookupKey } from "@josepanz/guardian-core";
import { APP_CONFIG, type AppConfig } from "../../core/config";
import { OutboundError, OutboundService } from "../outbound/outbound.service";
import { COMMON_PASSWORDS } from "./common-passwords";

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;

export type PasswordViolation =
  "too_short" | "too_long" | "breached" | "trivial" | "contains_identifier";

export type PasswordCheck =
  { readonly ok: true } | { readonly ok: false; readonly reasons: readonly PasswordViolation[] };

/** Contraseña de un solo carácter repetido o de una secuencia corta repetida (`abab...`). */
function isTrivial(password: string): boolean {
  const chars = Array.from(password);
  if (new Set(chars).size <= 2) return true;
  for (let period = 1; period <= 4; period++) {
    const unit = chars.slice(0, period).join("");
    if (unit.repeat(Math.ceil(chars.length / period)).startsWith(password)) return true;
  }
  return false;
}

@Injectable()
export class PasswordPolicyService {
  private readonly logger = new Logger(PasswordPolicyService.name);

  constructor(
    @Inject(APP_CONFIG) private readonly config: AppConfig,
    private readonly outbound: OutboundService,
  ) {}

  /** `identifiers`: valores que la contraseña no debe contener (email completo y parte local). */
  async check(password: string, identifiers: readonly string[] = []): Promise<PasswordCheck> {
    const length = Array.from(password).length;
    if (length < PASSWORD_MIN_LENGTH) return { ok: false, reasons: ["too_short"] };
    if (length > PASSWORD_MAX_LENGTH) return { ok: false, reasons: ["too_long"] };
    const reasons: PasswordViolation[] = [];
    const lower = password.toLowerCase();
    if (isTrivial(password)) reasons.push("trivial");
    if (
      identifiers.some((id) => id.trim().length >= 4 && lower.includes(id.trim().toLowerCase()))
    ) {
      reasons.push("contains_identifier");
    }
    if (COMMON_PASSWORDS.has(lower) || (await this.isPwned(password))) reasons.push("breached");
    return reasons.length === 0 ? { ok: true } : { ok: false, reasons };
  }

  /** HIBP por k-anonymity; `false` si está apagado o no responde (queda la lista local). */
  private async isPwned(password: string): Promise<boolean> {
    if (!this.config.password.hibpEnabled) return false;
    const { prefix, suffix } = breachLookupKey(password);
    try {
      const res = await this.outbound.request(`${this.config.password.hibpApiUrl}/${prefix}`, {
        headers: { "Add-Padding": "true" },
        skipAllowlist: true,
        purpose: "hibp",
      });
      if (res.status !== 200) throw new OutboundError("NETWORK");
      return Buffer.from(res.body)
        .toString("utf8")
        .split(/\r?\n/)
        .some((line) => {
          const [hashSuffix, count] = line.trim().split(":");
          return hashSuffix?.toUpperCase() === suffix && Number(count ?? "0") > 0;
        });
    } catch (e) {
      const code = e instanceof OutboundError ? e.code : "UNKNOWN";
      this.logger.warn(`HIBP no disponible (${code}); se usa solo la lista local`);
      return false;
    }
  }
}
