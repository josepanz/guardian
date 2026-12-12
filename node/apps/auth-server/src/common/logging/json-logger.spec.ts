import { JsonLogger } from "./json-logger";
import { runWithContext } from "../http/request-context";

describe("JsonLogger", () => {
  const clock = (): Date => new Date("2026-01-01T00:00:00.000Z");

  it("escribe una línea JSON con nivel, mensaje, contexto y traceId", () => {
    const lines: string[] = [];
    const log = new JsonLogger("debug", (l) => lines.push(l), clock);
    runWithContext({ traceId: "a".repeat(32) }, () => {
      log.log("hola", "Ctx");
    });
    expect(JSON.parse(lines[0] ?? "")).toEqual({
      time: "2026-01-01T00:00:00.000Z",
      level: "info",
      msg: "hola",
      context: "Ctx",
      traceId: "a".repeat(32),
    });
  });

  it("respeta el nivel mínimo", () => {
    const lines: string[] = [];
    const log = new JsonLogger("warn", (l) => lines.push(l), clock);
    log.debug("no");
    log.log("no");
    log.warn("sí");
    log.error("sí");
    expect(lines).toHaveLength(2);
  });

  it("no serializa objetos (podrían contener secretos o PII)", () => {
    const lines: string[] = [];
    const log = new JsonLogger("info", (l) => lines.push(l), clock);
    log.log({ token: "secreto-123" });
    expect(lines[0]).not.toContain("secreto-123");
  });
});
