import { currentTraceId, runWithContext, traceIdFrom } from "./request-context";

describe("traceIdFrom", () => {
  it("toma el trace-id de un traceparent válido", () => {
    const id = "0af7651916cd43dd8448eb211c80319c";
    expect(traceIdFrom(`00-${id}-b7ad6b7169203331-01`)).toBe(id);
  });

  it("genera uno propio si el header es inválido o es todo ceros", () => {
    for (const bad of [undefined, "basura", `00-${"0".repeat(32)}-b7ad6b7169203331-01`]) {
      expect(traceIdFrom(bad)).toMatch(/^[0-9a-f]{32}$/);
    }
    expect(traceIdFrom(`00-${"0".repeat(32)}-b7ad6b7169203331-01`)).not.toBe("0".repeat(32));
  });

  it("expone el traceId solo dentro del contexto", () => {
    expect(currentTraceId()).toBeUndefined();
    runWithContext({ traceId: "x" }, () => {
      expect(currentTraceId()).toBe("x");
    });
  });
});
