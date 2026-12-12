// Tipo `slider` (strategy). El cliente arrastra una pieza hasta la marca; el servidor valida el
// offset contra el objetivo firmado dentro de una tolerancia y exige un tiempo mínimo de arrastre
// medido con SU reloj (la señal de timing no la reporta el cliente).
import { randomIntBelow } from "@josepanz/guardian-core";
import {
  isRecord,
  type ChallengeKind,
  type IssueContext,
  type VerifyContext,
} from "../captcha.types";

export const sliderKind: ChallengeKind = {
  id: "slider",
  isAvailable: () => true,
  issue(ctx: IssueContext) {
    const { trackWidth } = ctx.config.slider;
    const margin = Math.floor(trackWidth * 0.2);
    const target = margin + randomIntBelow(trackWidth - 2 * margin);
    return { params: { trackWidth, target }, state: { target, trackWidth } };
  },
  verify(ctx: VerifyContext) {
    const { target, trackWidth } = ctx.state;
    const offset = isRecord(ctx.answer) ? ctx.answer.offset : undefined;
    if (
      typeof target !== "number" ||
      typeof trackWidth !== "number" ||
      typeof offset !== "number" ||
      !Number.isFinite(offset) ||
      offset < 0 ||
      offset > trackWidth
    ) {
      return { ok: false, reason: "invalid" };
    }
    if (ctx.elapsedMs < ctx.config.minSolveMs.slider) return { ok: false, reason: "too_fast" };
    return Math.abs(offset - target) <= ctx.config.slider.tolerancePx
      ? { ok: true }
      : { ok: false, reason: "wrong" };
  },
};
