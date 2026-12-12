import { parseAuthSettings } from "./auth-settings";

describe("parseAuthSettings", () => {
  it("passkeyLogin solo se activa con `true` explícito; todo lo demás es apagado", () => {
    expect(parseAuthSettings({ auth: { passkeyLogin: true } })).toEqual({ passkeyLogin: true });
    for (const bad of [
      null,
      undefined,
      1,
      "x",
      [],
      {},
      { auth: null },
      { auth: [] },
      { auth: { passkeyLogin: "true" } },
      { auth: { passkeyLogin: 1 } },
    ]) {
      expect(parseAuthSettings(bad)).toEqual({ passkeyLogin: false });
    }
  });
});
