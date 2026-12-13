import { describe, expect, it } from "vitest";
import type { RiddleEntry } from "./captcha.types";
import { answerRefs, validateRiddles } from "./site-config";

const seal = (id: string, answer: string): string => `mac(${id}:${answer})`;
const base: RiddleEntry[] = [
  { id: "q1", prompts: { es: "viejo" }, answerMacs: ["m1", "m2", "m3"] },
  { id: "q2", prompts: { es: "otro" }, answerMacs: ["n1"] },
];
const run = (raw: unknown): { out: readonly RiddleEntry[]; problems: string[] } => {
  const problems: string[] = [];
  return { out: validateRiddles(raw, seal, problems, base), problems };
};

describe("validateRiddles", () => {
  it("sin answers ni keepAnswers conserva todas las respuestas y reemplaza los prompts", () => {
    const { out, problems } = run([{ id: "q1", prompts: { es: "nuevo", en: "new" } }]);
    expect(problems).toEqual([]);
    expect(out).toEqual([
      { id: "q1", prompts: { es: "nuevo", en: "new" }, answerMacs: ["m1", "m2", "m3"] },
    ]);
  });

  it("answers reemplaza todas (normalizadas y selladas)", () => {
    const { out, problems } = run([
      { id: "q1", prompts: { es: "x" }, answers: ["  Árbol ", "arbol"] },
    ]);
    expect(problems).toEqual([]);
    expect(out[0]?.answerMacs).toEqual(["mac(q1:arbol)"]);
  });

  it("una pregunta nueva sin answers es un problema", () => {
    const { problems } = run([{ id: "nueva", prompts: { es: "x" } }]);
    expect(problems).toHaveLength(1);
  });

  it("answers vacías explícitas es un problema (también con valores en blanco)", () => {
    expect(run([{ id: "q1", prompts: { es: "x" }, answers: [] }]).problems).toHaveLength(1);
    expect(run([{ id: "q1", prompts: { es: "x" }, answers: ["  "] }]).problems).toHaveLength(1);
  });

  it("las preguntas no enviadas se eliminan", () => {
    const { out } = run([{ id: "q2", prompts: { es: "x" } }]);
    expect(out.map((r) => r.id)).toEqual(["q2"]);
  });

  it("keepAnswers conserva por referencia y suma las nuevas, sin duplicar", () => {
    const { out, problems } = run([
      { id: "q1", prompts: { es: "x" }, keepAnswers: ["r1", "r3"], answers: ["nueva", "Nueva"] },
    ]);
    expect(problems).toEqual([]);
    expect(out[0]?.answerMacs).toEqual(["m1", "m3", "mac(q1:nueva)"]);
  });

  it("keepAnswers solo (quitar una respuesta)", () => {
    const { out } = run([{ id: "q1", prompts: { es: "x" }, keepAnswers: ["r1", "r3"] }]);
    expect(out[0]?.answerMacs).toEqual(["m1", "m3"]);
  });

  it("referencia inexistente, keepAnswers en pregunta nueva o total 0 son problemas", () => {
    expect(run([{ id: "q1", prompts: { es: "x" }, keepAnswers: ["r9"] }]).problems).toHaveLength(1);
    expect(run([{ id: "q1", prompts: { es: "x" }, keepAnswers: ["m1"] }]).problems).toHaveLength(1);
    expect(run([{ id: "n", prompts: { es: "x" }, keepAnswers: ["r1"] }]).problems).toHaveLength(1);
    expect(run([{ id: "q1", prompts: { es: "x" }, keepAnswers: [] }]).problems).toHaveLength(1);
  });

  it("máximo 10 respuestas en total", () => {
    const answers = Array.from({ length: 8 }, (_, i) => `a${String(i)}`);
    const { problems } = run([
      { id: "q1", prompts: { es: "x" }, keepAnswers: ["r1", "r2", "r3"], answers },
    ]);
    expect(problems).toHaveLength(1);
  });

  it("answerRefs es posicional", () => {
    expect(answerRefs(3)).toEqual(["r1", "r2", "r3"]);
  });
});
