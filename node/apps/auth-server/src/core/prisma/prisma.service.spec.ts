import { withApplicationName } from "./prisma.service";

describe("withApplicationName", () => {
  it("agrega application_name para el actor system:<app> del trigger", () => {
    const url = withApplicationName("postgresql://u:p@localhost:5432/db?schema=public");
    expect(new URL(url).searchParams.get("application_name")).toBe("guardian-auth-server");
    expect(new URL(url).searchParams.get("schema")).toBe("public");
  });

  it("respeta el application_name que ya trae la URL", () => {
    const url = withApplicationName("postgresql://u:p@localhost/db?application_name=mi-app");
    expect(new URL(url).searchParams.get("application_name")).toBe("mi-app");
  });

  it("deja intacta una URL no parseable", () => {
    expect(withApplicationName("no-es-una-url")).toBe("no-es-una-url");
  });
});
