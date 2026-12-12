// Tipo `arithmetic` (strategy). Suma, resta o producto chico. La respuesta correcta nunca viaja:
// el desafío firmado lleva solo `HMAC(clave del sitio, cid ‖ resultado)` y se compara en tiempo
// constante. La interfaz arma el texto a partir de los operandos (sin depender del idioma).
import { ctEqual, randomIntBelow } from "@josepanz/guardian-core";
import type { ChallengeKind, IssueContext, VerifyContext } from "../captcha.types";

const OPS = ["+", "-", "x"] as const;
type Op = (typeof OPS)[number];

function compute(a: number, b: number, op: Op): number {
  return op === "+" ? a + b : op === "-" ? a - b : a * b;
}

/** Entero decimal canónico (con signo) o `undefined`. */
export function parseIntegerAnswer(raw: unknown): string | undefined {
  const text = typeof raw === "number" ? String(raw) : typeof raw === "string" ? raw.trim() : "";
  return /^-?[0-9]{1,6}$/.test(text) ? String(Number(text)) : undefined;
}

export const arithmeticKind: ChallengeKind = {
  id: "arithmetic",
  isAvailable: () => true,
  issue(ctx: IssueContext) {
    const hard = ctx.score >= 70;
    const op = OPS[randomIntBelow(hard ? 3 : 2)] ?? "+";
    const a = 2 + randomIntBelow(hard ? 18 : 9);
    const b = 2 + randomIntBelow(op === "x" ? 8 : hard ? 18 : 9);
    const [x, y] = op === "-" && b > a ? [b, a] : [a, b];
    return {
      params: { a: x, b: y, op },
      state: { mac: ctx.services.answerMac(ctx.cid, String(compute(x, y, op))) },
    };
  },
  verify(ctx: VerifyContext) {
    const mac = ctx.state.mac;
    const given = parseIntegerAnswer(ctx.answer);
    if (typeof mac !== "string" || given === undefined) return { ok: false, reason: "invalid" };
    const expected = Buffer.from(mac);
    const actual = Buffer.from(ctx.services.answerMac(ctx.cid, given));
    return ctEqual(expected, actual) ? { ok: true } : { ok: false, reason: "wrong" };
  },
};
