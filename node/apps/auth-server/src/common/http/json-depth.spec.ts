import { describe, expect, it } from "vitest";
import { JsonRejectedError, JsonTooDeepError, MAX_JSON_DEPTH, assertJsonDepth } from "./json-depth";

const nested = (n: number): Buffer => Buffer.from(`${"[".repeat(n)}1${"]".repeat(n)}`);

describe("assertJsonDepth", () => {
  it("acepta cuerpos normales y hasta el tope", () => {
    expect(() => {
      assertJsonDepth(Buffer.from('{"a":[{"b":{"c":[1,2,3]}}],"d":"x"}'));
    }).not.toThrow();
    expect(() => {
      assertJsonDepth(nested(MAX_JSON_DEPTH));
    }).not.toThrow();
  });

  it("rechaza un nivel más del tope y los anidamientos enormes (que antes daban 500)", () => {
    for (const n of [MAX_JSON_DEPTH + 1, 5_000, 200_000]) {
      expect(() => {
        assertJsonDepth(nested(n));
      }).toThrow(JsonTooDeepError);
    }
    const objs = Buffer.from(
      `${'{"a":'.repeat(MAX_JSON_DEPTH + 1)}1${"}".repeat(MAX_JSON_DEPTH + 1)}`,
    );
    expect(() => {
      assertJsonDepth(objs);
    }).toThrow(JsonTooDeepError);
  });

  it("los corchetes dentro de cadenas (con escapes) no cuentan", () => {
    const inStr = Buffer.from(
      JSON.stringify({ a: "[".repeat(5_000), b: 'comilla " y [[[ ' + "\\".repeat(3) }),
    );
    expect(() => {
      assertJsonDepth(inStr);
    }).not.toThrow();
  });

  it("rechaza el NUL (byte crudo o `\\u0000` escapado, en cualquier caja) que PostgreSQL no admite", () => {
    for (const body of ['{"a":"x\\u0000y"}', '{"a":"x\\U0000y"}', '["\\u0000"]']) {
      expect(() => {
        assertJsonDepth(Buffer.from(body));
      }).toThrow(JsonRejectedError);
    }
    expect(() => {
      assertJsonDepth(Buffer.from([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0x00, 0x22, 0x7d]));
    }).toThrow(JsonRejectedError);
    // un backslash escapado seguido de u0000 es el texto literal, no un NUL
    expect(() => {
      assertJsonDepth(Buffer.from('{"a":"\\\\u0000"}'));
    }).not.toThrow();
  });

  it("el error es un 400 que no expone detalle", () => {
    const e = new JsonTooDeepError("entity.too.deep");
    expect(e.status).toBe(400);
    expect(e.expose).toBe(false);
  });
});
