// Señales siempre activas: honeypot y timing. Patrón: función pura sobre datos ya medidos por el
// servidor. El honeypot es un campo oculto que un humano no completa; el timing compara el tiempo
// REAL entre la emisión y la respuesta (reloj del servidor) con el mínimo del tipo de desafío.
import type { SolveOutcome } from "./captcha.types";

export interface SignalInput {
  /** Valor del campo señuelo; cualquier texto no vacío delata a un bot. */
  readonly honeypot: string | undefined;
  readonly elapsedMs: number;
  readonly minSolveMs: number;
}

export function evaluateSignals(s: SignalInput): SolveOutcome {
  if (s.honeypot !== undefined && s.honeypot !== "") return { ok: false, reason: "honeypot" };
  if (s.elapsedMs < s.minSolveMs) return { ok: false, reason: "too_fast" };
  return { ok: true };
}

/** Aporte al puntaje de riesgo de las señales presentes al pedir un desafío. */
export function signalScore(honeypot: string | undefined): number {
  return honeypot !== undefined && honeypot !== "" ? 100 : 0;
}
