import { describe, expect, it, vi } from "vitest";
import { collect, runHeadlessCaptcha, type CaptchaApi, type Challenge } from "./headless";

const pow: Challenge = {
  challenge: "c1",
  kind: "pow",
  level: 1,
  expiresAt: 1,
  params: { seed: "abc", bits: 4 },
};
const math: Challenge = {
  challenge: "c2",
  kind: "arithmetic",
  level: 2,
  expiresAt: 1,
  params: { a: 1, op: "+", b: 2 },
};

type Fn = ReturnType<typeof vi.fn>;
function api(over: { issue?: Fn; solve?: Fn; redeem?: Fn }): { fake: CaptchaApi; solve: Fn } {
  const solve = over.solve ?? vi.fn(() => Promise.resolve({ success: true, ticket: "t" }));
  const fake = {
    issue: over.issue ?? vi.fn(() => Promise.resolve(pow)),
    solve,
    redeem: over.redeem ?? vi.fn(() => Promise.resolve({ token: "tok", expiresAt: 9 })),
  } as unknown as CaptchaApi;
  return { fake, solve };
}
const base = { sitekey: "k", baseUrl: "https://captcha.example.com", host: "app.example.com" };

describe("captcha headless", () => {
  it("resuelve el PoW solo y devuelve el token", async () => {
    const answer = vi.fn();
    const { fake, solve } = api({});
    const out = await runHeadlessCaptcha({ ...base, answer }, fake);
    expect(out).toEqual({ token: "tok", expiresAt: 9 });
    expect(answer).not.toHaveBeenCalled();
    expect(solve).toHaveBeenCalledWith("c1", { nonce: expect.any(String) as string }, "");
  });

  it("envía el idioma base del locale (es-PY -> es) y no envía uno inválido", async () => {
    const issue = vi.fn(() => Promise.resolve(pow));
    await runHeadlessCaptcha({ ...base, locale: "es-PY", answer: vi.fn() }, api({ issue }).fake);
    expect(issue).toHaveBeenLastCalledWith("app.example.com", "default", "es", "", undefined);
    await runHeadlessCaptcha({ ...base, locale: "!!", answer: vi.fn() }, api({ issue }).fake);
    expect(issue).toHaveBeenLastCalledWith("app.example.com", "default", undefined, "", undefined);
  });

  it("los desafíos interactivos los responde la UI y se reintenta con el siguiente", async () => {
    const answer = vi.fn(() => Promise.resolve("3"));
    const solve = vi
      .fn()
      .mockResolvedValueOnce({ success: false, next: math })
      .mockResolvedValueOnce({ success: true, ticket: "t" });
    const out = await runHeadlessCaptcha(
      { ...base, answer },
      api({ issue: vi.fn(() => Promise.resolve(math)), solve }).fake,
    );
    expect(out?.token).toBe("tok");
    expect(answer).toHaveBeenCalledTimes(2);
  });

  it("sin éxito tras los intentos devuelve undefined", async () => {
    const out = await runHeadlessCaptcha(
      { ...base, attempts: 2, answer: () => Promise.resolve("x") },
      api({
        issue: vi.fn(() => Promise.resolve(math)),
        solve: vi.fn(() => Promise.resolve({ success: false })),
      }).fake,
    );
    expect(out).toBeUndefined();
  });

  it("params de PoW inválidos son un error", async () => {
    await expect(
      collect({ ...pow, params: { seed: 1 } }, { answer: () => Promise.resolve(1) }),
    ).rejects.toThrow("bad-params");
  });

  it("construye el cliente por defecto con el origen sin barra final", async () => {
    const fetchMock = vi.fn(() => Promise.resolve(new Response("{}", { status: 500 })));
    vi.stubGlobal("fetch", fetchMock);
    await expect(
      runHeadlessCaptcha({
        ...base,
        baseUrl: "https://captcha.example.com/",
        answer: () => Promise.resolve(1),
      }),
    ).rejects.toThrow("http-500");
    expect((fetchMock.mock.calls[0] as unknown as [string])[0]).toBe(
      "https://captcha.example.com/captcha/v1/issue",
    );
    vi.unstubAllGlobals();
  });
});

describe("headless: casilla y bypass", () => {
  it("con click exigido, `interact` aporta las señales y viajan al canje", async () => {
    const click: Challenge = { ...pow, interaction: "click" };
    const redeem = vi.fn(() => Promise.resolve({ token: "tok", expiresAt: 9 }));
    const { fake } = api({ issue: vi.fn(() => Promise.resolve(click)), redeem });
    const interact = vi.fn(() =>
      Promise.resolve({ interacted: true, clickDelayMs: 800, pointerMoves: 4 }),
    );
    const out = await runHeadlessCaptcha({ ...base, answer: vi.fn(), interact }, fake);
    expect(out?.token).toBe("tok");
    expect(interact).toHaveBeenCalledTimes(1);
    expect(redeem).toHaveBeenCalledWith(
      "t",
      expect.objectContaining({ interacted: true, clickDelayMs: 800, pointerMoves: 4 }),
    );
  });

  it("sin `interact` nunca se simula una interacción (interacted=false)", async () => {
    const click: Challenge = { ...pow, interaction: "click" };
    const redeem = vi.fn(() => Promise.resolve({ token: "tok", expiresAt: 9 }));
    const { fake } = api({ issue: vi.fn(() => Promise.resolve(click)), redeem });
    await runHeadlessCaptcha({ ...base, answer: vi.fn() }, fake);
    expect(redeem).toHaveBeenCalledWith("t", expect.objectContaining({ interacted: false }));
  });

  it("kind bypass responde {} sin pedir nada a la UI", async () => {
    const bypass: Challenge = { ...pow, kind: "bypass", params: {} };
    const answer = vi.fn();
    const { fake, solve } = api({ issue: vi.fn(() => Promise.resolve(bypass)) });
    await runHeadlessCaptcha({ ...base, answer }, fake);
    expect(answer).not.toHaveBeenCalled();
    expect(solve).toHaveBeenCalledWith("c1", {}, "");
  });
});
