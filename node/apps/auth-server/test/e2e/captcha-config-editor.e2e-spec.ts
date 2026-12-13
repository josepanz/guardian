// Edición de la config del captcha: riddles con respuestas write-only, ETag/If-Match, motivo,
// dryRun y secreto de las respuestas (nunca en ninguna respuesta).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createTestApp, type TestApp } from "../support/app";
import { seedSite, type SiteSeed } from "../support/captcha-fixtures";
import { bodyOf, type JsonObject } from "../support/http";

let t: TestApp;
let s: SiteSeed;
const seen: string[] = [];
const path = (): string => `${s.basePath}/${s.siteId}`;
interface Riddle {
  id: string;
  prompts: Record<string, string>;
  answers: number;
  answerRefs: string[];
}

const riddlesOf = (body: JsonObject): Riddle[] => (body.config as { riddles: Riddle[] }).riddles;

beforeAll(async () => {
  t = await createTestApp({ THROTTLE_LIMIT: "100000", FORM_THROTTLE_LIMIT: "10000" });
  s = await seedSite(t, "cfg-editor", {
    config: {
      riddles: [
        { id: "q1", prompts: { es: "color del cielo" }, answers: ["Azul", "celeste", "añil"] },
      ],
    },
  });
});
afterAll(async () => {
  await t.app.close();
});

const track = (res: { text: string }): void => {
  seen.push(res.text);
};

describe("captcha: editor de configuración", () => {
  it("GET trae ETag, version, refs opacas y nunca respuestas ni HMAC", async () => {
    const res = await s.admin.get(path()).expect(200);
    track(res);
    const body = bodyOf(res);
    expect(res.headers.etag).toBe(`"${String(body.version)}"`);
    expect(riddlesOf(body)[0]).toEqual({
      id: "q1",
      prompts: { es: "color del cielo" },
      answers: 3,
      answerRefs: ["r1", "r2", "r3"],
    });
    expect(res.text).not.toMatch(/azul|celeste|añil|answerMacs/i);
  });

  it("sin If-Match sigue funcionando; el riddle sin answers conserva las respuestas; el motivo llega al contexto", async () => {
    const before = bodyOf(await s.admin.get(path()).expect(200));
    const res = await s.admin
      .patch(path(), {
        reason: "ajuste de prompts",
        config: {
          riddles: [{ id: "q1", prompts: { es: "color del cielo diurno", en: "sky color" } }],
        },
      })
      .expect(200);
    track(res);
    const body = bodyOf(res);
    expect(body.version).toBe(Number(before.version) + 1);
    expect(res.headers.etag).toBe(`"${String(body.version)}"`);
    expect(riddlesOf(body)[0]?.answers).toBe(3);
    const row = t.prisma.captchaSite.rows.find((r) => r.publicId === s.siteId);
    expect(row?.changedReason).toBe("ajuste de prompts");
  });

  it("If-Match correcto aplica (y quita una sola respuesta con keepAnswers); viejo da 412 VERSION_CONFLICT", async () => {
    const cur = bodyOf(await s.admin.get(path()).expect(200));
    const ok = await s.admin
      .patch(
        path(),
        {
          reason: "quitar una",
          config: { riddles: [{ id: "q1", prompts: { es: "x" }, keepAnswers: ["r1", "r3"] }] },
        },
        { "If-Match": `"${String(cur.version)}"` },
      )
      .expect(200);
    track(ok);
    expect(riddlesOf(bodyOf(ok))[0]?.answers).toBe(2);
    const stale = await s.admin
      .patch(
        path(),
        { reason: "viejo", config: { bindIp: false } },
        { "If-Match": `"${String(cur.version)}"` },
      )
      .expect(412);
    track(stale);
    expect(bodyOf(stale)).toMatchObject({ status: 412, code: "VERSION_CONFLICT" });
    await s.admin.patch(path(), {}, { "If-Match": "basura" }).expect(400);
  });

  it("422 con la lista de problemas: id nuevo sin answers, answers vacías y ref inexistente", async () => {
    for (const riddle of [
      { id: "nuevo", prompts: { es: "x" } },
      { id: "q1", prompts: { es: "x" }, answers: [] },
      { id: "q1", prompts: { es: "x" }, keepAnswers: ["r7"] },
      { id: "nuevo", prompts: { es: "x" }, keepAnswers: ["r1"] },
    ]) {
      const res = await s.admin.patch(path(), { config: { riddles: [riddle] } }).expect(422);
      track(res);
      expect(bodyOf(res)).toMatchObject({ code: "CAPTCHA_CONFIG_INVALID" });
      expect((bodyOf(res).reasons as string[]).length).toBeGreaterThan(0);
    }
  });

  it("dryRun no escribe y devuelve el resultado", async () => {
    const before = bodyOf(await s.admin.get(path()).expect(200));
    const res = await s.admin
      .patch(`${path()}?dryRun=true`, { config: { bindIp: false, riddles: [] } })
      .expect(200);
    track(res);
    expect(res.headers["x-dry-run"]).toBe("true");
    expect((bodyOf(res).config as JsonObject).bindIp).toBe(false);
    const after = bodyOf(await s.admin.get(path()).expect(200));
    expect(after.version).toBe(before.version);
    expect((after.config as JsonObject).bindIp).toBe(true);
    expect(riddlesOf(after)).toHaveLength(1);
  });

  it("eliminar de la lista borra la pregunta; ninguna respuesta contiene respuestas ni HMAC", async () => {
    const res = await s.admin.patch(path(), { config: { riddles: [] } }).expect(200);
    track(res);
    expect(riddlesOf(bodyOf(res))).toHaveLength(0);
    for (const text of seen) expect(text).not.toMatch(/azul|celeste|añil|answerMacs|mac/i);
  });
});
