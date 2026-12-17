import { parseFlow, parseFlows } from "./email-rule-flows";

describe("configuración de flujos (settings.emailRules)", () => {
  it("parsea los flujos válidos y descarta lo inválido (sin regla = comportamiento anterior)", () => {
    expect(
      parseFlows({
        emailRules: {
          register: { ruleset: "altas", mode: "enforce" },
          adminCreate: { ruleset: "Mal_Code", mode: "enforce" },
          invite: { ruleset: "altas", mode: "enforce" },
        },
      }),
    ).toEqual({ register: { ruleset: "altas", mode: "enforce" } });
  });

  it("tolera un documento ausente, de otro tipo o con modos desconocidos", () => {
    for (const settings of [undefined, null, "x", [], { emailRules: 3 }, { emailRules: [] }]) {
      expect(parseFlows(settings)).toEqual({});
    }
    expect(parseFlow({ ruleset: "altas", mode: "block" })).toBeUndefined();
    expect(parseFlow({ ruleset: 5, mode: "off" })).toBeUndefined();
    expect(parseFlow({ ruleset: "a".repeat(65), mode: "off" })).toBeUndefined();
    expect(parseFlow({ ruleset: "altas", mode: "off" })).toEqual({ ruleset: "altas", mode: "off" });
  });
});
