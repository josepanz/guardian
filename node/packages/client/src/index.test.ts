import { describe, expect, it } from "vitest";
import { MODULE } from "./index.js";

describe("@josepanz/guardian-client", () => {
  it("expone el nombre del módulo", () => {
    expect(MODULE).toBe("@josepanz/guardian-client");
  });
});
