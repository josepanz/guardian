// Tipo `pow` (strategy). Prueba de trabajo SHA-256 con dificultad adaptativa: cuanto mayor el
// puntaje de riesgo, más bits en cero exige. El servidor solo recuerda semilla y dificultad
// (firmadas en el desafío) y verifica el nonce con la ayuda del core; no hay nada que filtrar.
import { randomToken, verifyPow } from "@josepanz/guardian-core";
import {
  isRecord,
  type ChallengeKind,
  type IssueContext,
  type VerifyContext,
} from "../captcha.types";

/** Dificultad = mínimo + (máximo - mínimo) * puntaje / 100, redondeada. */
export function adaptiveBits(min: number, max: number, score: number): number {
  const clamped = Math.min(100, Math.max(0, score));
  return Math.round(min + ((max - min) * clamped) / 100);
}

export const powKind: ChallengeKind = {
  id: "pow",
  isAvailable: () => true,
  issue(ctx: IssueContext) {
    const bits = adaptiveBits(ctx.config.powBits.min, ctx.config.powBits.max, ctx.score);
    const seed = randomToken(16);
    return {
      params: { seed, bits, alg: "sha256-leading-zero-bits" },
      state: { seed, bits },
    };
  },
  verify(ctx: VerifyContext) {
    const { seed, bits } = ctx.state;
    if (typeof seed !== "string" || typeof bits !== "number")
      return { ok: false, reason: "invalid" };
    const nonce = isRecord(ctx.answer) ? ctx.answer.nonce : undefined;
    if (typeof nonce !== "string") return { ok: false, reason: "invalid" };
    return verifyPow(seed, nonce, bits) ? { ok: true } : { ok: false, reason: "wrong" };
  },
};
