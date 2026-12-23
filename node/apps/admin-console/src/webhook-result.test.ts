// Resultado de una entrega de webhook: el estado HTTP real del receptor, no "red (0)".
import { describe, expect, it } from "vitest";
import { makeTranslate } from "./i18n";
import { deliveryResult } from "./pages/webhookResult";

const base = { status: "pending", lastStatus: null, lastError: null };

describe("deliveryResult", () => {
  const es = makeTranslate("es");
  const en = makeTranslate("en");
  const pt = makeTranslate("pt");

  it("un 5xx del receptor se muestra con su código HTTP y se avisa del reintento", () => {
    expect(deliveryResult(es, { ...base, lastStatus: 500, lastError: "HTTP_500" })).toBe(
      "HTTP 500 · se reintenta",
    );
    expect(deliveryResult(en, { ...base, lastStatus: 502, lastError: "HTTP_502" })).toBe(
      "HTTP 502 · will retry",
    );
    expect(deliveryResult(pt, { ...base, lastStatus: 503, lastError: "HTTP_503" })).toBe(
      "HTTP 503 · será repetida",
    );
  });

  it('"red" solo cuando no hubo respuesta (estado 0)', () => {
    expect(deliveryResult(es, { ...base, lastStatus: 0, lastError: "NETWORK" })).toBe(
      "Error de red (sin respuesta) · se reintenta",
    );
    expect(deliveryResult(es, { ...base, lastStatus: 0, lastError: "TIMEOUT" })).toBe(
      "Tiempo de espera agotado · se reintenta",
    );
    expect(deliveryResult(es, { ...base, lastStatus: 500, lastError: "NETWORK" })).toContain(
      "HTTP 500",
    );
  });

  it("agotados, no reintentables y entregadas", () => {
    expect(
      deliveryResult(es, { status: "failed", lastStatus: 503, lastError: "RETRIES_EXHAUSTED" }),
    ).toBe("HTTP 503 · reintentos agotados");
    expect(deliveryResult(es, { status: "failed", lastStatus: 404, lastError: "HTTP_404" })).toBe(
      "HTTP 404 · no se reintenta",
    );
    expect(
      deliveryResult(es, { status: "failed", lastStatus: 0, lastError: "DESTINATION_NOT_ALLOWED" }),
    ).toBe("Destino no permitido · no se reintenta");
    expect(deliveryResult(es, { status: "delivered", lastStatus: 204, lastError: null })).toBe(
      "HTTP 204",
    );
  });

  it("sin dato: ninguno; un código desconocido se muestra tal cual, como texto", () => {
    expect(deliveryResult(es, { ...base, status: "pending" })).toBe("—");
    expect(
      deliveryResult(es, { status: "discarded", lastStatus: null, lastError: "ENDPOINT_DELETED" }),
    ).toBe("ENDPOINT_DELETED");
  });
});
