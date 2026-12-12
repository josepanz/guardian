import { describe, expect, it } from "vitest";
import { isTrustedMessage, originOf, parseFrameMessage, parseParentMessage } from "./protocol";

describe("protocolo postMessage", () => {
  const win = {};
  it("acepta solo el origen y la ventana esperados", () => {
    const ok = { origin: "https://captcha.example.com", source: win, data: {} };
    expect(isTrustedMessage(ok, "https://captcha.example.com", win)).toBe(true);
    expect(
      isTrustedMessage(
        { ...ok, origin: "https://evil.example.org" },
        "https://captcha.example.com",
        win,
      ),
    ).toBe(false);
    expect(isTrustedMessage({ ...ok, source: {} }, "https://captcha.example.com", win)).toBe(false);
    expect(isTrustedMessage(ok, "", win)).toBe(false);
    expect(isTrustedMessage(ok, "https://captcha.example.com", null)).toBe(false);
  });

  it("descarta mensajes con forma inválida", () => {
    expect(parseFrameMessage(null)).toBeUndefined();
    expect(parseFrameMessage({ ns: "otro", type: "expired" })).toBeUndefined();
    expect(
      parseFrameMessage({ ns: "guardian-captcha", type: "token", token: "", expiresAt: 1 }),
    ).toBeUndefined();
    expect(
      parseFrameMessage({ ns: "guardian-captcha", type: "resize", height: 9999 }),
    ).toBeUndefined();
    expect(
      parseFrameMessage({ ns: "guardian-captcha", type: "error", code: "X Y" }),
    ).toBeUndefined();
    expect(
      parseFrameMessage({ ns: "guardian-captcha", type: "token", token: "t", expiresAt: 5 }),
    ).toEqual({
      ns: "guardian-captcha",
      type: "token",
      token: "t",
      expiresAt: 5,
    });
    expect(parseParentMessage({ ns: "guardian-captcha", type: "boom" })).toBeUndefined();
    expect(parseParentMessage({ ns: "guardian-captcha", type: "refresh" })?.type).toBe("refresh");
  });

  it("originOf normaliza y rechaza lo que no es una URL absoluta", () => {
    expect(originOf("https://a.example.com/x?y#z")).toBe("https://a.example.com");
    expect(originOf("no es url")).toBeUndefined();
  });
});
