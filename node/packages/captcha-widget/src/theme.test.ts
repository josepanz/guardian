import { describe, expect, it } from "vitest";
import { framePalette, parseThemeTokens, themeFromData, themeQuery } from "./theme";

describe("tokens de tema del widget", () => {
  it("valida theme, primary y radius; descarta lo inválido", () => {
    expect(parseThemeTokens({ theme: "dark", primary: "#AABBCC", radius: "12" })).toEqual({
      theme: "dark",
      primary: "#aabbcc",
      radius: 12,
    });
    expect(parseThemeTokens({ theme: "neon", primary: "red; x", radius: "99" })).toEqual({});
    expect(parseThemeTokens({ radius: 24 })).toEqual({ radius: 24 });
    expect(parseThemeTokens({ radius: 1.5 })).toEqual({});
    expect(parseThemeTokens({ radius: "-1" })).toEqual({});
    expect(parseThemeTokens({ primary: 5, theme: null })).toEqual({});
  });

  it("themeQuery y themeFromData son inversos", () => {
    const tokens = parseThemeTokens({ theme: "light", primary: "#102030", radius: 4 });
    const q = themeQuery(tokens);
    expect(q).toEqual([
      ["theme", "light"],
      ["primary", "102030"],
      ["radius", "4"],
    ]);
    expect(themeFromData({ theme: "light", primary: "102030", radius: "4" })).toEqual(tokens);
    expect(themeFromData({})).toEqual({});
  });

  it("la paleta del frame sigue el modo y el color primario", () => {
    expect(framePalette({}, false).bg).toBe("transparent");
    expect(framePalette({}, true).text).toBe("#f3f4f6");
    expect(framePalette({ theme: "light" }, true).text).toBe("#1a1a1a");
    expect(framePalette({ theme: "dark", primary: "#123456" }, false).primary).toBe("#123456");
  });
});
