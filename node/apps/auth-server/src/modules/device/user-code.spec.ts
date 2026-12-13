import {
  USER_CODE_ALPHABET,
  USER_CODE_LENGTH,
  formatUserCode,
  generateUserCode,
  normalizeUserCode,
} from "./user-code";

describe("user_code del device grant (RFC 8628 §6.1)", () => {
  it("el alfabeto no tiene vocales, dígitos ni letras confundibles con ellos", () => {
    expect(USER_CODE_ALPHABET).toHaveLength(20);
    expect(new Set(USER_CODE_ALPHABET).size).toBe(20);
    expect(USER_CODE_ALPHABET).not.toMatch(/[AEIOUY0-9]/);
  });

  it("genera 8 caracteres del alfabeto con distribución pareja", () => {
    const counts = new Map<string, number>();
    for (let i = 0; i < 4000; i++) {
      const code = generateUserCode();
      expect(code).toHaveLength(USER_CODE_LENGTH);
      for (const ch of code) counts.set(ch, (counts.get(ch) ?? 0) + 1);
    }
    expect(counts.size).toBe(20);
    // 32000 caracteres sobre 20 símbolos: ~1600 cada uno; sin sesgo grosero
    for (const n of counts.values()) expect(n).toBeGreaterThan(1300);
    expect(new Set(Array.from({ length: 500 }, generateUserCode)).size).toBe(500);
  });

  it("se muestra como WDJB-MJHT y se normaliza lo que tipea la persona", () => {
    expect(formatUserCode("WDJBMJHT")).toBe("WDJB-MJHT");
    for (const typed of ["WDJB-MJHT", "wdjb-mjht", " wdjb mjht ", "WDJB_MJHT", "wdjbmjht"]) {
      expect(normalizeUserCode(typed)).toBe("WDJBMJHT");
    }
  });

  it("rechaza largo erróneo y caracteres fuera del alfabeto", () => {
    for (const bad of [
      "",
      "WDJB",
      "WDJB-MJHTT",
      "WDJB-MJH1",
      "WDJB-MJHA",
      "WDJB-MJ#T",
      "O0O0-O0O0",
    ]) {
      expect(normalizeUserCode(bad)).toBeUndefined();
    }
  });
});
