// Interacción del cliente (casilla "No soy un robot") y su aporte al riesgo. Patrón: funciones puras.
// Las señales las informa el cliente, así que NUNCA son prueba: se validan por rango, solo suman al
// puntaje y el reloj del servidor sigue mandando para el timing (`evaluateSignals`). Lo único que se
// exige de forma dura es que, si el desafío registró un click (`ix=click`), el canje lo declare.
import { isRecord, type ClickMode, type ScoringConfig } from "./captcha.types";

export type Interaction = "click" | "auto";

export const MAX_DELAY_MS = 600_000;
export const MAX_POINTER_MOVES = 10_000;
export const CLICK_TOO_FAST_MS = 150;

export interface InteractionSignals {
  readonly interacted: boolean;
  readonly clickDelayMs?: number;
  readonly pointerMoves?: number;
  readonly webdriver: boolean;
  readonly solveMs?: number;
}

const bounded = (v: unknown, max: number): number | undefined =>
  typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= max ? v : undefined;

/** Normaliza lo recibido: tipos y rangos inválidos se descartan (el campo queda ausente/falso). */
export function readSignals(raw: unknown): InteractionSignals {
  const o = isRecord(raw) ? raw : {};
  const clickDelayMs = bounded(o.clickDelayMs, MAX_DELAY_MS);
  const pointerMoves = bounded(o.pointerMoves, MAX_POINTER_MOVES);
  const solveMs = bounded(o.solveMs, MAX_DELAY_MS);
  return {
    interacted: o.interacted === true,
    webdriver: o.webdriver === true,
    ...(clickDelayMs === undefined ? {} : { clickDelayMs }),
    ...(pointerMoves === undefined ? {} : { pointerMoves }),
    ...(solveMs === undefined ? {} : { solveMs }),
  };
}

/** ¿Se exige click? `risk`: puntaje del escalón >= umbral o cliente sospechoso. */
export function clickRequired(
  mode: ClickMode,
  threshold: number,
  score: number,
  suspicious: boolean,
): boolean {
  if (mode === "always") return true;
  if (mode === "risk") return score >= threshold || suspicious;
  return false;
}

export interface InteractionVerdict {
  /** Puntaje 0..100 sumado por las señales. */
  readonly score: number;
  readonly reasons: readonly string[];
}

/** Suma los pesos configurados de cada señal presente. */
export function interactionScore(
  s: InteractionSignals,
  ctx: { readonly interaction: Interaction; readonly minSolveMs: number },
  w: ScoringConfig,
): InteractionVerdict {
  const reasons: string[] = [];
  let score = 0;
  const add = (reason: string, weight: number): void => {
    if (weight > 0) {
      reasons.push(reason);
      score += weight;
    }
  };
  if (s.webdriver) add("webdriver", w.webdriver);
  if (ctx.interaction === "click") {
    if (!s.interacted) add("clickSkipped", w.clickSkipped);
    if (s.interacted && s.clickDelayMs !== undefined && s.clickDelayMs < CLICK_TOO_FAST_MS) {
      add("clickTooFast", w.clickTooFast);
    }
    if (s.interacted && s.pointerMoves === 0) add("noPointerMoves", w.noPointerMoves);
  }
  // Solo donde el tipo tiene un mínimo humano (no en pow: resolverlo rápido es normal).
  if (ctx.minSolveMs > 0 && s.solveMs !== undefined && s.solveMs < Math.floor(ctx.minSolveMs / 2)) {
    add("solveTooFast", w.solveTooFast);
  }
  return { score: Math.min(100, score), reasons };
}
