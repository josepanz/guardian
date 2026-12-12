import { describe, expect, it } from "vitest";
import { APP_NAME } from "./index.js";

describe("admin-console", () => {
  it("expone el nombre de la aplicación", () => {
    expect(APP_NAME).toBe("guardian-admin-console");
  });
});
