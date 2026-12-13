// Tipo `riddle` (strategy). Banco de preguntas por sitio con i18n. La respuesta se normaliza
// (minúsculas, sin acentos, espacios recortados) y se compara contra su HMAC con clave guardado en
// la config del sitio: la base nunca contiene la respuesta en claro. Sin banco, el tipo no está
// disponible y la escalera baja al siguiente.
import { ctEqual, randomIntBelow } from "@josepanz/guardian-core";
import { normalizeAnswer } from "../site-config";
import type { ChallengeKind, IssueContext, RiddleEntry, VerifyContext } from "../captcha.types";

function promptFor(entry: RiddleEntry, locale: string, fallback: string): string {
  // `pt-BR` -> `pt`: los textos del banco se indexan por idioma base de dos letras.
  const base = locale.toLowerCase().slice(0, 2);
  return entry.prompts[base] ?? entry.prompts[fallback] ?? Object.values(entry.prompts)[0] ?? "";
}

export const riddleKind: ChallengeKind = {
  id: "riddle",
  isAvailable: (config) => config.riddles.length > 0,
  issue(ctx: IssueContext) {
    const entry = ctx.config.riddles[randomIntBelow(ctx.config.riddles.length)];
    if (entry === undefined) throw new Error("RIDDLE_BANK_EMPTY");
    return {
      params: {
        riddleId: entry.id,
        prompt: promptFor(entry, ctx.locale, ctx.config.defaultLocale),
      },
      state: { riddleId: entry.id },
    };
  },
  verify(ctx: VerifyContext) {
    const id = ctx.state.riddleId;
    const entry = ctx.config.riddles.find((r) => r.id === id);
    if (entry === undefined || typeof ctx.answer !== "string" || ctx.answer.length > 200) {
      return { ok: false, reason: "invalid" };
    }
    const normalized = normalizeAnswer(ctx.answer);
    if (normalized === "") return { ok: false, reason: "invalid" };
    const given = Buffer.from(ctx.services.riddleMac(entry.id, normalized));
    // Recorre todas las respuestas aceptadas sin cortar en la primera (tiempo estable).
    let match = false;
    for (const mac of entry.answerMacs) match = ctEqual(Buffer.from(mac), given) || match;
    return match ? { ok: true } : { ok: false, reason: "wrong" };
  },
};
