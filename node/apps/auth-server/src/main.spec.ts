import { APP_NAME } from "./main";

describe("auth-server", () => {
  it("expone el nombre de la aplicación", () => {
    expect(APP_NAME).toBe("guardian-auth-server");
  });
});
